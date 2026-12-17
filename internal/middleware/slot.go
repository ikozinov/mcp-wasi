package middleware

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/runtime"
	"github.com/ikozinov/mcp-wasi/internal/updater"
	"github.com/ikozinov/mcp-wasi/internal/wasmlint"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/bundle"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

type mwRevision struct {
	pool         *InstancePool
	manifest     bundle.Manifest
	bundleSHA256 string
	fingerprint  string
	hooks        []string
	hookSet      map[string]struct{}

	inFlight sync.WaitGroup
}

// SlotConfig configures a MiddlewareSlot backed by a signed .mcpwm bundle.
type SlotConfig struct {
	InstanceID       string
	MiddlewareID     string
	BundlePath       string
	TrustedKeys      map[string]ed25519.PublicKey
	Limits           policy.EffectiveMiddlewareLimits
	MWDefConfig      map[string]any
	StepConfig       map[string]any
	CompilationCache *runtime.CompilationCache
	Trigger          updater.UpdateTrigger
	Logger           *slog.Logger
}

// MiddlewareSlot manages the active .mcpwm revision, Warm Instance Pool, and
// safe keep-previous in-place updates for a single pipeline step.
type MiddlewareSlot struct {
	cfg    SlotConfig
	logger *slog.Logger

	updateMu sync.Mutex

	mu                 sync.RWMutex
	closed             bool
	active             *mwRevision
	lastStamp          updater.FileStamp
	lastRejectedSHA256 string

	drainWG sync.WaitGroup
}

// NewMiddlewareSlot constructs a MiddlewareSlot (call LoadInitial before use).
func NewMiddlewareSlot(cfg SlotConfig) *MiddlewareSlot {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Trigger == nil {
		cfg.Trigger = updater.OnCallStatTrigger{}
	}
	return &MiddlewareSlot{
		cfg:    cfg,
		logger: logger,
	}
}

// Name returns the signed manifest name of the active middleware revision.
func (s *MiddlewareSlot) Name() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil {
		return ""
	}
	return s.active.manifest.Name
}

// InstanceID returns the pipeline step's unique instance identifier.
func (s *MiddlewareSlot) InstanceID() string {
	return s.cfg.InstanceID
}

// LoadInitial runs fail-closed static pre-flight verification and optionally
// warms up the InstancePool when init_mode == "eager" or min_warm > 0.
func (s *MiddlewareSlot) LoadInitial(ctx context.Context) error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	stamp, _, err := s.cfg.Trigger.HasChanged(s.cfg.BundlePath, updater.FileStamp{})
	if err != nil {
		return fmt.Errorf("stat initial middleware bundle %s: %w", s.cfg.BundlePath, err)
	}
	raw, err := os.ReadFile(filepath.Clean(s.cfg.BundlePath))
	if err != nil {
		return fmt.Errorf("read initial middleware bundle %s: %w", s.cfg.BundlePath, err)
	}

	eagerWarmup := s.cfg.Limits.InitMode == policy.MiddlewareInitModeEager || s.cfg.Limits.MinWarm > 0
	rev, stage, err := s.loadRevision(ctx, raw, eagerWarmup)
	if err != nil {
		return fmt.Errorf("cold start middleware %s failed at %s: %w", s.cfg.InstanceID, stage, err)
	}

	s.mu.Lock()
	s.active = rev
	s.lastStamp = stamp
	s.lastRejectedSHA256 = ""
	s.mu.Unlock()

	s.logger.InfoContext(ctx, "loaded initial middleware revision",
		"instance_id", s.cfg.InstanceID,
		"name", rev.manifest.Name,
		"version", rev.manifest.Version,
		"init_mode", s.cfg.Limits.InitMode,
		"min_warm", s.cfg.Limits.MinWarm,
		"bundle_sha256", rev.bundleSHA256,
	)
	return nil
}

// EnsureLatest checks whether the .mcpwm bundle changed on disk and performs a
// shadow warm-up + atomic swap, rolling back to keep-previous on any failure.
// Returns true if the active revision changed and declares filter_tools.
func (s *MiddlewareSlot) EnsureLatest(ctx context.Context) (bool, error) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return false, errors.New("middleware slot is closed")
	}
	lastStamp := s.lastStamp
	hasActive := s.active != nil
	s.mu.RUnlock()

	if !hasActive {
		return false, errors.New("middleware slot is not initialized")
	}

	if _, changed, err := s.cfg.Trigger.HasChanged(s.cfg.BundlePath, lastStamp); err == nil && !changed {
		return false, nil
	}

	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	s.mu.RLock()
	lastStamp = s.lastStamp
	active := s.active
	lastRejected := s.lastRejectedSHA256
	s.mu.RUnlock()

	newStamp, changed, err := s.cfg.Trigger.HasChanged(s.cfg.BundlePath, lastStamp)
	if err != nil {
		s.logger.WarnContext(ctx, "stat check failed during middleware update; keeping previous",
			"instance_id", s.cfg.InstanceID,
			"error", err.Error(),
		)
		return false, nil
	}
	if !changed {
		return false, nil
	}

	raw, err := os.ReadFile(filepath.Clean(s.cfg.BundlePath))
	if err != nil {
		s.logger.WarnContext(ctx, "read middleware bundle failed during update; keeping previous",
			"instance_id", s.cfg.InstanceID,
			"error", err.Error(),
		)
		return false, nil
	}

	sum := sha256.Sum256(raw)
	bundleSHA := hex.EncodeToString(sum[:])

	if bundleSHA == active.bundleSHA256 || bundleSHA == lastRejected {
		s.mu.Lock()
		s.lastStamp = newStamp
		s.mu.Unlock()
		return false, nil
	}

	// Shadow warm-up always probes mw_describe + mw_init before swapping.
	newRev, stage, err := s.loadRevision(ctx, raw, true)
	if err != nil {
		s.mu.Lock()
		s.lastStamp = newStamp
		s.lastRejectedSHA256 = bundleSHA
		s.mu.Unlock()

		s.logger.WarnContext(ctx, "middleware in-place update rejected; keeping previous revision",
			"instance_id", s.cfg.InstanceID,
			"bundle_sha256", bundleSHA,
			"stage", stage,
			"error", err.Error(),
		)
		return false, nil
	}

	s.mu.Lock()
	oldRev := s.active
	s.active = newRev
	s.lastStamp = newStamp
	s.lastRejectedSHA256 = ""
	s.mu.Unlock()

	s.logger.InfoContext(ctx, "middleware in-place update activated",
		"instance_id", s.cfg.InstanceID,
		"from_version", oldRev.manifest.Version,
		"to_version", newRev.manifest.Version,
		"bundle_sha256", newRev.bundleSHA256,
	)

	s.drainRevisionAsync(ctx, oldRev)
	return hasHookInSet(oldRev.hookSet, abi.MWHookFilterTools) || hasHookInSet(newRev.hookSet, abi.MWHookFilterTools), nil
}

// HotSwapBytes verifies bundleBytes, shadow-warms the new pool, optionally persists
// via bundle.WriteAtomic if BundlePath is configured, and swaps atomically (keep-previous on error).
func (s *MiddlewareSlot) HotSwapBytes(ctx context.Context, bundleBytes []byte) (bool, error) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	s.mu.RLock()
	closed := s.closed
	oldRev := s.active
	targetPath := s.cfg.BundlePath
	s.mu.RUnlock()

	if closed || oldRev == nil {
		return false, errors.New("middleware slot is not initialized")
	}

	newRev, stage, err := s.loadRevision(ctx, bundleBytes, true)
	if err != nil {
		return false, fmt.Errorf("middleware hot-swap %s failed at %s: %w", s.cfg.InstanceID, stage, err)
	}

	var newStamp updater.FileStamp
	if targetPath != "" {
		if writeErr := bundle.WriteAtomic(targetPath, bundleBytes); writeErr != nil {
			_ = newRev.pool.DrainAndClose(context.WithoutCancel(ctx), time.Second)
			return false, fmt.Errorf("persist hot-swapped middleware bundle %s: %w", targetPath, writeErr)
		}
		if st, _, stErr := s.cfg.Trigger.HasChanged(targetPath, updater.FileStamp{}); stErr == nil {
			newStamp = st
		}
	}

	s.mu.Lock()
	s.active = newRev
	s.lastStamp = newStamp
	s.lastRejectedSHA256 = ""
	s.mu.Unlock()

	s.logger.InfoContext(ctx, "middleware hot-swapped",
		"instance_id", s.cfg.InstanceID,
		"from_version", oldRev.manifest.Version,
		"to_version", newRev.manifest.Version,
		"bundle_sha256", newRev.bundleSHA256,
	)

	s.drainRevisionAsync(ctx, oldRev)
	return hasHookInSet(oldRev.hookSet, abi.MWHookFilterTools) || hasHookInSet(newRev.hookSet, abi.MWHookFilterTools), nil
}

func (s *MiddlewareSlot) loadRevision(ctx context.Context, bundleBytes []byte, warmup bool) (*mwRevision, string, error) {
	b, err := bundle.OpenAndVerifyMiddleware(bundleBytes, s.cfg.TrustedKeys)
	if err != nil {
		return nil, "bundle_verify", err
	}
	lintRes, err := wasmlint.CheckMiddleware(ctx, b.WasmBytes)
	if err != nil {
		return nil, "wasmlint", err
	}
	if b.Manifest.Middleware == nil {
		return nil, "wasmlint", errors.New("missing middleware section in manifest")
	}
	if err = wasmlint.CheckMiddlewareHooks(lintRes, b.Manifest.Middleware.Hooks); err != nil {
		return nil, "wasmlint", err
	}

	effectiveCfg, err := MergeConfigs(b.ConfigJSON, s.cfg.MWDefConfig, s.cfg.StepConfig)
	if err != nil {
		return nil, "config_merge", err
	}

	hooks := slices.Clone(b.Manifest.Middleware.Hooks)
	hookSet := make(map[string]struct{}, len(hooks))
	for _, h := range hooks {
		hookSet[h] = struct{}{}
	}

	pool := NewInstancePool(b.WasmBytes, PoolConfig{
		InstanceID:       s.cfg.InstanceID,
		Limits:           s.cfg.Limits,
		EffectiveConfig:  effectiveCfg,
		DeclaredHooks:    hooks,
		CompilationCache: s.cfg.CompilationCache,
		Logger:           s.logger,
	})

	if warmup {
		if err = pool.Warmup(ctx); err != nil {
			_ = pool.DrainAndClose(context.WithoutCancel(ctx), time.Second)
			return nil, "mw_warmup", err
		}
	}

	return &mwRevision{
		pool:         pool,
		manifest:     b.Manifest,
		bundleSHA256: b.BundleSHA256,
		fingerprint:  ComputeFingerprint(b.BundleSHA256, effectiveCfg),
		hooks:        hooks,
		hookSet:      hookSet,
	}, "", nil
}

func (s *MiddlewareSlot) drainRevisionAsync(ctx context.Context, old *mwRevision) {
	if old == nil || old.pool == nil {
		return
	}
	drainTimeout := s.cfg.Limits.DrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = 10 * time.Second
	}
	baseCtx := context.WithoutCancel(ctx)
	s.drainWG.Go(func() {
		old.inFlight.Wait()
		_ = old.pool.DrainAndClose(baseCtx, drainTimeout)
	})
}

func (s *MiddlewareSlot) acquireActive() (*mwRevision, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.active == nil {
		return nil, errors.New("middleware slot is not available")
	}
	s.active.inFlight.Add(1)
	return s.active, nil
}

// Hooks returns the signed hooks supported by the active revision.
func (s *MiddlewareSlot) Hooks() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil {
		return nil
	}
	return slices.Clone(s.active.hooks)
}

// HasHook reports whether the active revision declares hook.
func (s *MiddlewareSlot) HasHook(hook string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil {
		return false
	}
	return hasHookInSet(s.active.hookSet, hook)
}

func hasHookInSet(set map[string]struct{}, hook string) bool {
	_, ok := set[hook]
	return ok
}

// Fingerprint returns the deterministic revision+config digest for cache invalidation.
func (s *MiddlewareSlot) Fingerprint() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil {
		return ""
	}
	return s.active.fingerprint
}

// PoolStats returns stats from the active InstancePool (useful for testing/diagnostics).
func (s *MiddlewareSlot) PoolStats() (PoolStats, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil || s.active.pool == nil {
		return PoolStats{}, false
	}
	return s.active.pool.Stats(), true
}

// FilterTools invokes mw_filter_tools on the active revision's Warm Instance Pool.
func (s *MiddlewareSlot) FilterTools(ctx context.Context, req abi.MWFilterToolsRequest) (abi.MWFilterToolsResponse, error) {
	rev, err := s.acquireActive()
	if err != nil {
		return abi.MWFilterToolsResponse{}, err
	}
	defer rev.inFlight.Done()

	raw, err := rev.pool.Execute(ctx, abi.ExportMWFilterTools, req)
	if err != nil {
		return abi.MWFilterToolsResponse{}, err
	}
	var resp abi.MWFilterToolsResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return abi.MWFilterToolsResponse{}, fmt.Errorf("unmarshal MWFilterToolsResponse: %w", err)
	}
	return resp, nil
}

// PreCall invokes mw_pre_call on the active revision's Warm Instance Pool.
func (s *MiddlewareSlot) PreCall(ctx context.Context, env abi.MWCallEnvelope) (abi.MWVerdict, error) {
	return s.executeCallHook(ctx, abi.ExportMWPreCall, env)
}

// PostCall invokes mw_post_call on the active revision's Warm Instance Pool.
func (s *MiddlewareSlot) PostCall(ctx context.Context, env abi.MWCallEnvelope) (abi.MWVerdict, error) {
	return s.executeCallHook(ctx, abi.ExportMWPostCall, env)
}

func (s *MiddlewareSlot) executeCallHook(ctx context.Context, exportName string, env abi.MWCallEnvelope) (abi.MWVerdict, error) {
	rev, err := s.acquireActive()
	if err != nil {
		return abi.MWVerdict{}, err
	}
	defer rev.inFlight.Done()

	raw, err := rev.pool.Execute(ctx, exportName, env)
	if err != nil {
		return abi.MWVerdict{}, err
	}
	var verdict abi.MWVerdict
	if err := json.Unmarshal(raw, &verdict); err != nil {
		return abi.MWVerdict{}, fmt.Errorf("unmarshal MWVerdict: %w", err)
	}
	return verdict, nil
}

// Close drains and closes the active pool and any draining prior revisions.
func (s *MiddlewareSlot) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	active := s.active
	s.active = nil
	s.mu.Unlock()

	var closeErr error
	if active != nil && active.pool != nil {
		active.inFlight.Wait()
		closeErr = active.pool.DrainAndClose(ctx, s.cfg.Limits.DrainTimeout)
	}
	s.drainWG.Wait()
	return closeErr
}
