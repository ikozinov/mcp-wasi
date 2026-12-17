package engine

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	pkgmw "github.com/ikozinov/mcp-wasi/pkg/middleware"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

type spillManager struct {
	custom       pkgmw.WorkspaceSpillStore
	customIsNoop bool

	defaultStore  pkgmw.ArtifactSpillStore
	resourceStore *pkgmw.MCPResourceSpillStore
	fallbackStore *pkgmw.MCPResourceSpillStore
	ownedClosers  []func() error
	cleanups      []pkgmw.SessionCleanupSpillStore

	mu        sync.RWMutex
	modStores map[string]pkgmw.ArtifactSpillStore
}

func newSpillManager(pol *policy.Policy, custom pkgmw.WorkspaceSpillStore, logger *slog.Logger) (*spillManager, error) {
	mgr := &spillManager{
		custom:    custom,
		modStores: make(map[string]pkgmw.ArtifactSpillStore),
	}

	if custom != nil {
		mgr.customIsNoop = isNoopSpillStore(custom)
		if mgr.customIsNoop {
			mgr.fallbackStore = newBoundedFallbackResourceStore(pol.Defaults.EffectiveSpill, logger)
			mgr.cleanups = append(mgr.cleanups, mgr.fallbackStore)
		} else if cl, ok := custom.(pkgmw.SessionCleanupSpillStore); ok {
			mgr.cleanups = append(mgr.cleanups, cl)
		}
		return mgr, nil
	}

	defEff := pol.Defaults.EffectiveSpill
	defStore, defRes, defCloser, err := buildStoreForPolicy(defEff, logger)
	if err != nil {
		_ = mgr.Close()
		return nil, fmt.Errorf("defaults.spill: %w", err)
	}
	mgr.defaultStore = defStore
	if defRes != nil {
		mgr.resourceStore = defRes
	}
	if defCloser != nil {
		mgr.ownedClosers = append(mgr.ownedClosers, defCloser)
	}
	if cl, ok := defStore.(pkgmw.SessionCleanupSpillStore); ok {
		mgr.cleanups = append(mgr.cleanups, cl)
	}
	if defEff.Backend == policy.SpillBackendNone || defEff.Backend == "" {
		mgr.fallbackStore = newBoundedFallbackResourceStore(defEff, logger)
		mgr.cleanups = append(mgr.cleanups, mgr.fallbackStore)
	}

	for id, mod := range pol.Modules {
		if err := mgr.registerModuleLocked(id, mod.EffectiveSpill, defEff, logger); err != nil {
			_ = mgr.Close()
			return nil, fmt.Errorf("module %q spill: %w", id, err)
		}
	}
	return mgr, nil
}

func (m *spillManager) registerModule(id string, modEff, defEff policy.EffectiveSpillPolicy, logger *slog.Logger) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.registerModuleLocked(id, modEff, defEff, logger)
}

func (m *spillManager) registerModuleLocked(id string, modEff, defEff policy.EffectiveSpillPolicy, logger *slog.Logger) error {
	if modEff.Backend == defEff.Backend && modEff.HostDir == defEff.HostDir && modEff.GuestPrefix == defEff.GuestPrefix &&
		modEff.MaxFileBytes == defEff.MaxFileBytes && modEff.MaxSessionBytes == defEff.MaxSessionBytes &&
		modEff.PreviewBytes == defEff.PreviewBytes && modEff.ResourceTTL == defEff.ResourceTTL {
		return nil
	}
	if modEff.Backend == policy.SpillBackendMCPResource && m.resourceStore != nil {
		m.modStores[id] = m.resourceStore
		return nil
	}
	st, res, closer, err := buildStoreForPolicy(modEff, logger)
	if err != nil {
		return err
	}
	if res != nil && m.resourceStore == nil {
		m.resourceStore = res
	}
	if closer != nil {
		m.ownedClosers = append(m.ownedClosers, closer)
	}
	if cl, ok := st.(pkgmw.SessionCleanupSpillStore); ok {
		m.cleanups = append(m.cleanups, cl)
	}
	m.modStores[id] = st
	return nil
}

func buildStoreForPolicy(
	eff policy.EffectiveSpillPolicy,
	logger *slog.Logger,
) (pkgmw.ArtifactSpillStore, *pkgmw.MCPResourceSpillStore, func() error, error) {
	switch eff.Backend {
	case policy.SpillBackendFilesystem:
		fs, err := pkgmw.NewFileSpillStore(pkgmw.FileSpillConfig{
			HostDir:         eff.HostDir,
			GuestPrefix:     eff.GuestPrefix,
			MaxFileBytes:    eff.MaxFileBytes,
			MaxSessionBytes: eff.MaxSessionBytes,
			PreviewBytes:    eff.PreviewBytes,
			Logger:          logger,
		})
		if err != nil {
			return nil, nil, nil, err
		}
		return fs, nil, fs.Close, nil

	case policy.SpillBackendMCPResource:
		rs := pkgmw.NewMCPResourceSpillStore(pkgmw.MCPResourceSpillConfig{
			MaxFileBytes:    eff.MaxFileBytes,
			MaxSessionBytes: eff.MaxSessionBytes,
			PreviewBytes:    eff.PreviewBytes,
			TTL:             eff.ResourceTTL,
			Logger:          logger,
		})
		return rs, rs, nil, nil

	default:
		return nil, nil, nil, nil
	}
}

func newBoundedFallbackResourceStore(eff policy.EffectiveSpillPolicy, logger *slog.Logger) *pkgmw.MCPResourceSpillStore {
	return pkgmw.NewMCPResourceSpillStore(pkgmw.MCPResourceSpillConfig{
		MaxFileBytes:    eff.MaxFileBytes,
		MaxSessionBytes: eff.MaxSessionBytes,
		PreviewBytes:    eff.PreviewBytes,
		TTL:             eff.ResourceTTL,
		Logger:          logger,
	})
}

func isNoopSpillStore(s pkgmw.WorkspaceSpillStore) bool {
	switch s.(type) {
	case pkgmw.NoopSpillStore, *pkgmw.NoopSpillStore:
		return true
	default:
		return false
	}
}

func (m *spillManager) sinkEnabledForModule(moduleID string, eff policy.EffectiveSpillPolicy) bool {
	if eff.Mode == policy.SpillModeNever {
		return false
	}
	if m.custom != nil {
		return !m.customIsNoop
	}
	if st := m.moduleStore(moduleID); st != nil {
		return true
	}
	return eff.Backend == policy.SpillBackendFilesystem || eff.Backend == policy.SpillBackendMCPResource
}

func (m *spillManager) moduleStore(moduleID string) pkgmw.ArtifactSpillStore {
	m.mu.RLock()
	st := m.modStores[moduleID]
	m.mu.RUnlock()
	if st != nil {
		return st
	}
	return m.defaultStore
}

// Spill implements pkgmw.WorkspaceSpillStore.
func (m *spillManager) Spill(ctx context.Context, req pkgmw.SpillRequest) (abi.CallToolResponse, error) {
	res, err := m.SpillWithArtifacts(ctx, req)
	return res.Response, err
}

// SpillWithArtifacts implements pkgmw.ArtifactSpillStore.
func (m *spillManager) SpillWithArtifacts(ctx context.Context, req pkgmw.SpillRequest) (pkgmw.SpillResult, error) {
	if m.custom != nil {
		if m.customIsNoop && hasMustPersistArtifact(req.Response.Artifacts) && m.fallbackStore != nil {
			return m.fallbackStore.SpillWithArtifacts(ctx, filterMustPersistOnly(req))
		}
		if artStore, ok := m.custom.(pkgmw.ArtifactSpillStore); ok {
			return artStore.SpillWithArtifacts(ctx, req)
		}
		resp, err := m.custom.Spill(ctx, req)
		return pkgmw.SpillResult{Response: resp}, err
	}

	if st := m.moduleStore(req.ModuleID); st != nil {
		return st.SpillWithArtifacts(ctx, req)
	}

	// backend: "none" defensive fallback for MustPersist artifacts.
	if hasMustPersistArtifact(req.Response.Artifacts) && m.fallbackStore != nil {
		return m.fallbackStore.SpillWithArtifacts(ctx, filterMustPersistOnly(req))
	}
	if req.Rule.ForcedByHint {
		_, _ = (pkgmw.NoopSpillStore{}).Spill(ctx, req)
	}
	resp := req.Response
	resp.Artifacts = nil
	return pkgmw.SpillResult{Response: resp}, nil
}

// ReadResource implements pkgmw.ResourceReadableSpillStore.
func (m *spillManager) ReadResource(ctx context.Context, sessionID, uri string) (abi.ReadResourceResponse, bool, error) {
	if rr, ok := m.custom.(pkgmw.ResourceReadableSpillStore); ok {
		if resp, handled, err := rr.ReadResource(ctx, sessionID, uri); handled {
			return resp, true, err
		}
	}
	if m.resourceStore != nil {
		if resp, handled, err := m.resourceStore.ReadResource(ctx, sessionID, uri); handled {
			return resp, true, err
		}
	}
	if m.fallbackStore != nil {
		if resp, handled, err := m.fallbackStore.ReadResource(ctx, sessionID, uri); handled {
			return resp, true, err
		}
	}
	return abi.ReadResourceResponse{}, false, nil
}

// ResourceTemplate implements pkgmw.ResourceReadableSpillStore.
func (m *spillManager) ResourceTemplate() *abi.ResourceTemplateSpec {
	if rr, ok := m.custom.(pkgmw.ResourceReadableSpillStore); ok {
		if tmpl := rr.ResourceTemplate(); tmpl != nil {
			return tmpl
		}
	}
	if m.resourceStore != nil {
		return m.resourceStore.ResourceTemplate()
	}
	if m.fallbackStore != nil {
		return m.fallbackStore.ResourceTemplate()
	}
	return nil
}

// CleanupSession implements pkgmw.SessionCleanupSpillStore.
func (m *spillManager) CleanupSession(sessionID string) error {
	var firstErr error
	for _, cl := range m.cleanups {
		if err := cl.CleanupSession(sessionID); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close closes any engine-owned spill stores (e.g. FileSpillStore os.Root).
func (m *spillManager) Close() error {
	var firstErr error
	for _, fn := range m.ownedClosers {
		if err := fn(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func hasMustPersistArtifact(artifacts []abi.Artifact) bool {
	for _, a := range artifacts {
		if a.MustPersist {
			return true
		}
	}
	return false
}

func filterMustPersistOnly(req pkgmw.SpillRequest) pkgmw.SpillRequest {
	var filtered []abi.Artifact
	for _, a := range req.Response.Artifacts {
		if a.MustPersist {
			filtered = append(filtered, a)
		}
	}
	req.Response.Artifacts = filtered
	return req
}
