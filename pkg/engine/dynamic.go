package engine

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/internal/updater"
	"github.com/ikozinov/mcp-wasi/internal/wasmlint"
	"github.com/ikozinov/mcp-wasi/pkg/bundle"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

// BundleInspection contains the verified metadata, static lint outcome, and
// structured capability diff produced by Engine.InspectBundleBytes.
type BundleInspection struct {
	Manifest       bundle.Manifest       `json:"manifest"`
	Kind           string                `json:"kind"`
	KeyID          string                `json:"key_id"`
	BundleSHA256   string                `json:"bundle_sha256"`
	WasmSize       int                   `json:"wasm_size"`
	CapabilityDiff policy.CapabilityDiff `json:"capability_diff"`
}

// InspectBundleBytes verifies Ed25519 signature, SHA-256, and wasmlint rules on
// raw .mcpw or .mcpwm archive bytes, and computes policy.DiffCapabilities against
// targetModuleID (or an empty ModulePolicy if targetModuleID is empty or new).
func (e *Engine) InspectBundleBytes(ctx context.Context, bundleBytes []byte, targetModuleID string) (*BundleInspection, error) {
	e.mu.RLock()
	if e.closing {
		e.mu.RUnlock()
		return nil, errors.New("engine is closed")
	}
	keys := make(map[string]ed25519.PublicKey, len(e.policy.ResolvedKeys))
	for k, v := range e.policy.ResolvedKeys {
		keys[k] = slices.Clone(v)
	}
	var currentPol policy.ModulePolicy
	if targetModuleID != "" {
		currentPol = e.policy.Modules[targetModuleID]
	}
	e.mu.RUnlock()

	b, err := bundle.OpenAndVerifyAny(bundleBytes, keys)
	if err != nil {
		return nil, fmt.Errorf("verify bundle: %w", err)
	}

	var diff policy.CapabilityDiff
	switch b.Manifest.Kind {
	case bundle.KindTool:
		if _, lintErr := wasmlint.Check(ctx, b.WasmBytes); lintErr != nil {
			return nil, fmt.Errorf("wasmlint: %w", lintErr)
		}
		diff = policy.DiffCapabilities(b.Manifest, currentPol)
	case bundle.KindMiddleware:
		lintRes, lintErr := wasmlint.CheckMiddleware(ctx, b.WasmBytes)
		if lintErr != nil {
			return nil, fmt.Errorf("wasmlint: %w", lintErr)
		}
		if b.Manifest.Middleware == nil {
			return nil, errors.New("missing middleware section in manifest")
		}
		if hookErr := wasmlint.CheckMiddlewareHooks(lintRes, b.Manifest.Middleware.Hooks); hookErr != nil {
			return nil, fmt.Errorf("wasmlint: %w", hookErr)
		}
	default:
		return nil, fmt.Errorf("unsupported bundle kind %q", b.Manifest.Kind)
	}

	return &BundleInspection{
		Manifest:       b.Manifest,
		Kind:           b.Manifest.Kind,
		KeyID:          b.Signature.KeyID,
		BundleSHA256:   b.BundleSHA256,
		WasmSize:       len(b.WasmBytes),
		CapabilityDiff: diff,
	}, nil
}

// RegisterModule dynamically verifies and registers a new .mcpw module slot
// in a running Engine, enforcing fail-closed validation and name-collision checks.
func (e *Engine) RegisterModule(ctx context.Context, id string, modPol policy.ModulePolicy) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("module id is required")
	}
	if e.mode == ModeSingle {
		return errors.New("RegisterModule is not supported in ModeSingle")
	}

	e.updateMu.Lock()
	defer e.updateMu.Unlock()

	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return errors.New("engine is closed")
	}
	if _, exists := e.prefixes[id]; exists {
		e.mu.Unlock()
		return fmt.Errorf("module %q is already registered", id)
	}
	defs := e.policy.Defaults
	roOverride := defs.EffectiveTools.ReadOnlyOverride
	e.mu.Unlock()

	resolvedPol, err := policy.ResolveModulePolicy(id, modPol, defs, "", policy.LoadOptions{})
	if err != nil {
		return fmt.Errorf("resolve module %q policy: %w", id, err)
	}
	if roOverride {
		resolvedPol.EffectiveTools.ReadOnlyOverride = true
	}
	if e.spillMgr != nil {
		if spErr := e.spillMgr.registerModule(id, resolvedPol.EffectiveSpill, defs.EffectiveSpill, e.logger); spErr != nil {
			return fmt.Errorf("register module %q spill: %w", id, spErr)
		}
	}

	prefix := effectivePrefix(e.mode, id, resolvedPol.ToolPrefix)

	e.mu.Lock()
	e.prefixes[id] = prefix
	e.mu.Unlock()

	slot := e.newModuleSlot(id, resolvedPol)
	if loadErr := slot.LoadInitial(ctx); loadErr != nil {
		e.mu.Lock()
		delete(e.prefixes, id)
		e.mu.Unlock()
		return loadErr
	}

	desc, scopes, _ := slot.CurrentDescribeWithScopes()
	e.mu.Lock()
	e.policy.Modules[id] = resolvedPol
	e.descs[id] = desc
	e.toolScopes[id] = scopes
	e.slots = append(e.slots, managedSlot{
		id:         id,
		toolPrefix: prefix,
		slot:       slot,
	})
	e.rebuildCatalogLocked()
	e.mu.Unlock()

	e.notifyCatalogChanged()
	return nil
}

// HotSwapModuleBytes verifies bundleBytes (and optional updatedPolicy), shadow-probes
// the replacement, atomically swaps the active slot with graceful drain, and keeps
// the previous revision on any failure.
func (e *Engine) HotSwapModuleBytes(
	ctx context.Context,
	id string,
	bundleBytes []byte,
	updatedPolicy *policy.ModulePolicy,
) error {
	e.updateMu.Lock()
	defer e.updateMu.Unlock()

	e.mu.RLock()
	if e.closing {
		e.mu.RUnlock()
		return errors.New("engine is closed")
	}
	slot := e.findSlotLocked(id)
	curPol, hasPol := e.policy.Modules[id]
	defs := e.policy.Defaults
	e.mu.RUnlock()

	if slot == nil || !hasPol {
		return fmt.Errorf("module %q is not registered", id)
	}

	var nextPolPtr *policy.ModulePolicy
	var nextRes *provider.ScopedResolver
	var nextScrub *dlp.Scrubber
	if updatedPolicy != nil {
		resolvedPol, err := resolveUpdatedModulePolicy(id, *updatedPolicy, curPol, defs)
		if err != nil {
			return err
		}
		nextPolPtr = &resolvedPol
		nextScrub = dlp.NewScrubber()
		nextRes = provider.NewScopedResolver(id, resolvedPol, e.chain, nextScrub.RegisterSecret)
	}

	catalogChanged, err := slot.HotSwapBytes(ctx, bundleBytes, nextPolPtr, nextRes, nextScrub)
	if err != nil {
		return err
	}

	if nextPolPtr != nil {
		desc, scopes, _ := slot.CurrentDescribeWithScopes()
		e.mu.Lock()
		e.policy.Modules[id] = *nextPolPtr
		e.descs[id] = desc
		e.toolScopes[id] = scopes
		e.rebuildCatalogLocked()
		e.mu.Unlock()
		catalogChanged = true
	}

	if catalogChanged {
		e.notifyCatalogChanged()
	}
	return nil
}

func resolveUpdatedModulePolicy(
	id string,
	updated, current policy.ModulePolicy,
	defs policy.Defaults,
) (policy.ModulePolicy, error) {
	cand := updated
	inheritedEmptyBundle := false
	if strings.TrimSpace(cand.Bundle) == "" {
		if strings.TrimSpace(current.Bundle) != "" {
			cand.Bundle = current.Bundle
		} else {
			cand.Bundle = "in-memory://" + id
			inheritedEmptyBundle = true
		}
	}
	resolved, err := policy.ResolveModulePolicy(id, cand, defs, "", policy.LoadOptions{})
	if err != nil {
		return policy.ModulePolicy{}, fmt.Errorf("resolve updated policy for %q: %w", id, err)
	}
	if inheritedEmptyBundle {
		resolved.Bundle = ""
	}
	if defs.EffectiveTools.ReadOnlyOverride || current.EffectiveTools.ReadOnlyOverride {
		resolved.EffectiveTools.ReadOnlyOverride = true
	}
	return resolved, nil
}

// HotSwapMiddlewareBytes verifies and atomically replaces a .mcpwm middleware
// bundle across all pipeline steps referencing middlewareID (keep-previous on error).
func (e *Engine) HotSwapMiddlewareBytes(ctx context.Context, middlewareID string, bundleBytes []byte) error {
	e.updateMu.Lock()
	defer e.updateMu.Unlock()

	e.mu.RLock()
	closed := e.closing
	e.mu.RUnlock()
	if closed {
		return errors.New("engine is closed")
	}
	if e.mwEngine == nil {
		return errors.New("middleware engine is not initialized")
	}

	filterChanged, err := e.mwEngine.HotSwapMiddlewareBytes(ctx, middlewareID, bundleBytes)
	if err != nil {
		return err
	}
	if filterChanged {
		e.notifyCatalogChanged()
	}
	return nil
}

// RemoveModule removes module id from the exposed catalog, drains in-flight
// calls, and closes the underlying slot.
func (e *Engine) RemoveModule(ctx context.Context, id string) error {
	e.updateMu.Lock()
	defer e.updateMu.Unlock()

	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return errors.New("engine is closed")
	}
	idx := -1
	for i, ms := range e.slots {
		if ms.id == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		e.mu.Unlock()
		return fmt.Errorf("module %q is not registered", id)
	}
	removed := e.slots[idx]
	e.slots = slices.Delete(e.slots, idx, idx+1)
	delete(e.prefixes, id)
	delete(e.descs, id)
	delete(e.toolScopes, id)
	delete(e.policy.Modules, id)
	e.rebuildCatalogLocked()
	e.mu.Unlock()

	closeErr := removed.slot.Close(ctx)
	e.notifyCatalogChanged()
	return closeErr
}

func (e *Engine) findSlotLocked(id string) *updater.ModuleSlot {
	for _, ms := range e.slots {
		if ms.id == id {
			return ms.slot
		}
	}
	return nil
}
