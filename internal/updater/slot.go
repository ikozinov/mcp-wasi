package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/internal/httpbridge"
	"github.com/ikozinov/mcp-wasi/internal/runtime"
	"github.com/ikozinov/mcp-wasi/internal/wasmlint"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/bundle"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

// DescribeCache caches deterministic mcp_describe metadata keyed by verified bundle SHA-256.
type DescribeCache interface {
	Get(bundleSHA256 string) (abi.DescribeResponse, bool)
	Set(bundleSHA256 string, desc abi.DescribeResponse)
}

// Revision represents one verified, initialized Wasm module revision.
// In lazy mode or after idle_timeout eviction, Module may be nil until the next call.
type Revision struct {
	Module        *runtime.Module
	Manifest      bundle.Manifest
	BundleSHA256  string
	RawDescribe   abi.DescribeResponse
	Describe      abi.DescribeResponse
	ToolDecisions map[string]policy.ToolDecision
	DescribeHash  string

	wasmBytes   []byte
	runtimeCfg  runtime.Config
	initReq     abi.InitRequest
	idleTimeout time.Duration

	inFlight sync.WaitGroup

	modMu        sync.Mutex
	modUsers     int
	modClosed    bool
	lastUsed     time.Time
	idleTimer    *time.Timer
	evictedCount uint64
}

func (r *Revision) acquireModule(ctx context.Context) (*runtime.Module, func(), error) {
	r.modMu.Lock()
	if r.modClosed {
		r.modMu.Unlock()
		return nil, nil, errors.New("module revision is closed")
	}
	if r.idleTimer != nil {
		r.idleTimer.Stop()
		r.idleTimer = nil
	}
	if r.Module == nil {
		mod, _, err := instantiateAndInit(ctx, r.wasmBytes, r.runtimeCfg, r.initReq)
		if err != nil {
			r.modMu.Unlock()
			return nil, nil, err
		}
		r.Module = mod
	}
	r.modUsers++
	mod := r.Module
	r.modMu.Unlock()
	return mod, r.releaseModule, nil
}

func (r *Revision) releaseModule() {
	r.modMu.Lock()
	r.modUsers--
	r.lastUsed = time.Now()
	if r.modUsers == 0 && !r.modClosed && r.idleTimeout > 0 && r.Module != nil {
		if r.idleTimer != nil {
			r.idleTimer.Stop()
		}
		r.idleTimer = time.AfterFunc(r.idleTimeout, r.tryEvictIdle)
	}
	r.modMu.Unlock()
}

func (r *Revision) scheduleInitialIdleTimer() {
	r.modMu.Lock()
	defer r.modMu.Unlock()
	if r.modClosed || r.idleTimeout <= 0 || r.Module == nil {
		return
	}
	r.lastUsed = time.Now()
	r.idleTimer = time.AfterFunc(r.idleTimeout, r.tryEvictIdle)
}

func (r *Revision) tryEvictIdle() {
	r.modMu.Lock()
	if r.modClosed || r.modUsers > 0 || r.Module == nil || time.Since(r.lastUsed) < r.idleTimeout {
		r.modMu.Unlock()
		return
	}
	mod := r.Module
	r.Module = nil
	r.idleTimer = nil
	r.evictedCount++
	r.modMu.Unlock()

	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = mod.Close(closeCtx)
}

func (r *Revision) closeModule(ctx context.Context) error {
	r.modMu.Lock()
	r.modClosed = true
	if r.idleTimer != nil {
		r.idleTimer.Stop()
		r.idleTimer = nil
	}
	mod := r.Module
	r.Module = nil
	r.modMu.Unlock()

	if mod != nil {
		return mod.Close(ctx)
	}
	return nil
}

func (r *Revision) hasLiveInstance() bool {
	r.modMu.Lock()
	defer r.modMu.Unlock()
	return r.Module != nil
}

func (r *Revision) evictions() uint64 {
	r.modMu.Lock()
	defer r.modMu.Unlock()
	return r.evictedCount
}

// SlotConfig configures a ModuleSlot managed by the safe in-place updater.
type SlotConfig struct {
	ModuleID         string
	BundlePath       string
	Policy           policy.ModulePolicy
	TrustedKeys      map[string]ed25519.PublicKey
	Resolver         *provider.ScopedResolver
	Scrubber         *dlp.Scrubber
	HTTPTransport    http.RoundTripper
	CompilationCache *runtime.CompilationCache
	DescribeCache    DescribeCache
	HostCapabilities *abi.HostCapabilities
	Trigger          UpdateTrigger
	ValidateTools    func(moduleID string, desc abi.DescribeResponse) error
	OnToolsChanged   func(moduleID string, desc abi.DescribeResponse)
	Logger           *slog.Logger
}

// ModuleSlot manages the active revision and safe in-place updates for a single module.
type ModuleSlot struct {
	cfg    SlotConfig
	logger *slog.Logger

	updateMu sync.Mutex

	mu                 sync.RWMutex
	closed             bool
	active             *Revision
	lastStamp          FileStamp
	lastRejectedSHA256 string

	drainWG sync.WaitGroup
}

// NewModuleSlot constructs a ModuleSlot (call LoadInitial before serving traffic).
func NewModuleSlot(cfg SlotConfig) *ModuleSlot {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Trigger == nil {
		cfg.Trigger = OnCallStatTrigger{}
	}
	if cfg.Scrubber == nil {
		cfg.Scrubber = dlp.NewScrubber()
	}
	return &ModuleSlot{
		cfg:    cfg,
		logger: logger,
	}
}

// HasLiveInstance reports whether the active revision currently holds an instantiated Wasm module.
func (s *ModuleSlot) HasLiveInstance() bool {
	s.mu.RLock()
	active := s.active
	s.mu.RUnlock()
	if active == nil {
		return false
	}
	return active.hasLiveInstance()
}

// EvictionCount returns the number of idle evictions performed on the active revision.
func (s *ModuleSlot) EvictionCount() uint64 {
	s.mu.RLock()
	active := s.active
	s.mu.RUnlock()
	if active == nil {
		return 0
	}
	return active.evictions()
}

// LoadInitial performs a strict fail-closed cold start load of the bundle.
func (s *ModuleSlot) LoadInitial(ctx context.Context) error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	stamp, _, err := s.cfg.Trigger.HasChanged(s.cfg.BundlePath, FileStamp{})
	if err != nil {
		return fmt.Errorf("stat initial bundle %s: %w", s.cfg.BundlePath, err)
	}
	raw, err := os.ReadFile(filepath.Clean(s.cfg.BundlePath))
	if err != nil {
		return fmt.Errorf("read initial bundle %s: %w", s.cfg.BundlePath, err)
	}

	rev, stage, err := s.loadRevision(ctx, raw, false)
	if err != nil {
		return fmt.Errorf("cold start %s failed at %s: %w", s.cfg.ModuleID, stage, err)
	}

	s.mu.Lock()
	s.active = rev
	s.lastStamp = stamp
	s.lastRejectedSHA256 = ""
	s.mu.Unlock()

	s.logger.InfoContext(ctx, "loaded initial module revision",
		"module", s.cfg.ModuleID,
		"name", rev.Manifest.Name,
		"version", rev.Manifest.Version,
		"init_mode", s.cfg.Policy.EffectiveLimits.InitMode,
		"idle_timeout", s.cfg.Policy.EffectiveLimits.IdleTimeout.String(),
		"bundle_sha256", rev.BundleSHA256,
	)
	return nil
}

// EnsureLatest checks whether the bundle changed on disk and performs a safe
// shadow warm-up + atomic swap, rolling back to keep-previous on any failure.
func (s *ModuleSlot) EnsureLatest(ctx context.Context) error {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return errors.New("module slot is closed")
	}
	lastStamp := s.lastStamp
	hasActive := s.active != nil
	s.mu.RUnlock()

	if !hasActive {
		return errors.New("module slot is not initialized")
	}

	if _, changed, err := s.cfg.Trigger.HasChanged(s.cfg.BundlePath, lastStamp); err == nil && !changed {
		return nil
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
		s.logger.WarnContext(ctx, "stat check failed during update; keeping previous",
			"module", s.cfg.ModuleID,
			"error", err.Error(),
		)
		return nil
	}
	if !changed {
		return nil
	}

	raw, err := os.ReadFile(filepath.Clean(s.cfg.BundlePath))
	if err != nil {
		s.logger.WarnContext(ctx, "read bundle failed during update; keeping previous",
			"module", s.cfg.ModuleID,
			"error", err.Error(),
		)
		return nil
	}

	sum := sha256.Sum256(raw)
	bundleSHA := hex.EncodeToString(sum[:])

	if bundleSHA == active.BundleSHA256 || bundleSHA == lastRejected {
		s.mu.Lock()
		s.lastStamp = newStamp
		s.mu.Unlock()
		return nil
	}

	// Shadow probe always verifies mcp_describe + mcp_init on disk updates before swapping.
	newRev, stage, err := s.loadRevision(ctx, raw, true)
	if err != nil {
		s.mu.Lock()
		s.lastStamp = newStamp
		s.lastRejectedSHA256 = bundleSHA
		s.mu.Unlock()

		s.logger.WarnContext(ctx, "in-place update rejected; keeping previous revision",
			"module", s.cfg.ModuleID,
			"bundle_sha256", bundleSHA,
			"stage", stage,
			"error", err.Error(),
		)
		return nil
	}

	s.mu.Lock()
	oldRev := s.active
	s.active = newRev
	s.lastStamp = newStamp
	s.lastRejectedSHA256 = ""
	s.mu.Unlock()

	s.logger.InfoContext(ctx, "in-place update activated",
		"module", s.cfg.ModuleID,
		"from_version", oldRev.Manifest.Version,
		"to_version", newRev.Manifest.Version,
		"bundle_sha256", newRev.BundleSHA256,
	)

	s.drainRevisionAsync(ctx, oldRev)

	if newRev.DescribeHash != oldRev.DescribeHash && s.cfg.OnToolsChanged != nil {
		s.cfg.OnToolsChanged(s.cfg.ModuleID, newRev.Describe)
	}
	return nil
}

// HotSwapBytes verifies bundleBytes (and optional updatedPolicy), shadow-probes
// the new revision, optionally persists it via bundle.WriteAtomic if BundlePath is set,
// and atomically swaps the active revision with graceful drain (keep-previous on error).
func (s *ModuleSlot) HotSwapBytes(
	ctx context.Context,
	bundleBytes []byte,
	updatedPolicy *policy.ModulePolicy,
	updatedResolver *provider.ScopedResolver,
	updatedScrubber *dlp.Scrubber,
) (bool, error) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	s.mu.RLock()
	closed := s.closed
	oldRev := s.active
	candPol := s.cfg.Policy
	candRes := s.cfg.Resolver
	candScrub := s.cfg.Scrubber
	targetPath := s.cfg.BundlePath
	s.mu.RUnlock()

	if closed || oldRev == nil {
		return false, errors.New("module slot is not initialized")
	}
	if updatedPolicy != nil {
		candPol = *updatedPolicy
		candRes = updatedResolver
		candScrub = updatedScrubber
		if candPol.Bundle != "" {
			targetPath = candPol.Bundle
		}
	}

	newRev, stage, err := s.loadRevisionWithConfig(ctx, bundleBytes, true, candPol, candRes, candScrub)
	if err != nil {
		return false, fmt.Errorf("hot-swap %s failed at %s: %w", s.cfg.ModuleID, stage, err)
	}

	var newStamp FileStamp
	if targetPath != "" {
		if writeErr := bundle.WriteAtomic(targetPath, bundleBytes); writeErr != nil {
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = newRev.closeModule(closeCtx)
			cancel()
			return false, fmt.Errorf("persist hot-swapped bundle %s: %w", targetPath, writeErr)
		}
		if st, _, stErr := s.cfg.Trigger.HasChanged(targetPath, FileStamp{}); stErr == nil {
			newStamp = st
		}
	}

	s.mu.Lock()
	s.active = newRev
	s.cfg.Policy = candPol
	s.cfg.Resolver = candRes
	s.cfg.Scrubber = candScrub
	s.cfg.BundlePath = targetPath
	s.lastStamp = newStamp
	s.lastRejectedSHA256 = ""
	s.mu.Unlock()

	s.logger.InfoContext(ctx, "hot-swapped module revision",
		"module", s.cfg.ModuleID,
		"from_version", oldRev.Manifest.Version,
		"to_version", newRev.Manifest.Version,
		"bundle_sha256", newRev.BundleSHA256,
	)

	s.drainRevisionAsync(ctx, oldRev)
	catalogChanged := newRev.DescribeHash != oldRev.DescribeHash
	if catalogChanged && s.cfg.OnToolsChanged != nil {
		s.cfg.OnToolsChanged(s.cfg.ModuleID, newRev.Describe)
	}
	return catalogChanged, nil
}

func (s *ModuleSlot) loadRevision(ctx context.Context, bundleBytes []byte, forceProbe bool) (*Revision, string, error) {
	return s.loadRevisionWithConfig(ctx, bundleBytes, forceProbe, s.cfg.Policy, s.cfg.Resolver, s.cfg.Scrubber)
}

func (s *ModuleSlot) loadRevisionWithConfig(
	ctx context.Context,
	bundleBytes []byte,
	forceProbe bool,
	modPol policy.ModulePolicy,
	resolver *provider.ScopedResolver,
	scrubber *dlp.Scrubber,
) (*Revision, string, error) {
	if scrubber == nil {
		scrubber = dlp.NewScrubber()
	}
	b, err := bundle.OpenAndVerify(bundleBytes, s.cfg.TrustedKeys)
	if err != nil {
		return nil, "bundle_verify", err
	}
	if _, err = wasmlint.Check(ctx, b.WasmBytes); err != nil {
		return nil, "wasmlint", err
	}
	if err = policy.CheckCapabilities(b.Manifest, modPol); err != nil {
		return nil, "capability_diff", err
	}

	initCfg, configFn, cfgStage, err := resolveRevisionConfig(ctx, b.Manifest, modPol, resolver)
	if err != nil {
		return nil, cfgStage, err
	}

	rtCfg := s.buildRuntimeConfig(modPol, resolver, scrubber, configFn)
	grantedScopes := modPol.EffectiveTools.GrantedManifestScopes(b.Manifest.Capabilities.Tools.Scopes)
	initReq := abi.InitRequest{
		Config:           initCfg,
		GrantedScopes:    grantedScopes,
		HostCapabilities: cloneHostCapabilities(s.cfg.HostCapabilities),
	}

	isLazy := modPol.EffectiveLimits.InitMode == policy.ModuleInitModeLazy
	desc, liveMod, stage, err := s.resolveDescribeAndInstance(ctx, b, rtCfg, initReq, isLazy, forceProbe)
	if err != nil {
		return nil, stage, err
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr && liveMod != nil {
			_ = liveMod.Close(context.WithoutCancel(ctx))
		}
	}()

	if err = policy.ValidateDescribeScopes(b.Manifest, desc); err != nil {
		return nil, "validate_scopes", err
	}

	effectiveDesc, decisions, effectiveScopes := filterDescribeTools(desc, modPol.EffectiveTools)
	if len(desc.Tools) > 0 && len(effectiveDesc.Tools) == 0 {
		s.logger.WarnContext(ctx, "all module tools filtered out by tools policy",
			"module", s.cfg.ModuleID,
			"declared_tools", len(desc.Tools),
		)
	}

	if s.cfg.ValidateTools != nil {
		if err = s.cfg.ValidateTools(s.cfg.ModuleID, effectiveDesc); err != nil {
			return nil, "validate_tools", err
		}
	}

	cleanupOnErr = false
	rev := &Revision{
		Module:        liveMod,
		Manifest:      b.Manifest,
		BundleSHA256:  b.BundleSHA256,
		RawDescribe:   desc,
		Describe:      effectiveDesc,
		ToolDecisions: decisions,
		DescribeHash:  hashDescribe(effectiveDesc, effectiveScopes),
		wasmBytes:     slices.Clone(b.WasmBytes),
		runtimeCfg:    rtCfg,
		initReq:       initReq,
		idleTimeout:   modPol.EffectiveLimits.IdleTimeout,
	}
	if liveMod != nil {
		rev.scheduleInitialIdleTimer()
	}
	return rev, "", nil
}

func resolveRevisionConfig(
	ctx context.Context,
	manifest bundle.Manifest,
	modPol policy.ModulePolicy,
	resolver *provider.ScopedResolver,
) (map[string]string, func(context.Context, string) (string, bool), string, error) {
	if resolver == nil {
		if err := policy.CheckResolvedCapabilities(manifest, modPol, nil); err != nil {
			return nil, nil, "capability_diff", err
		}
		return nil, nil, "", nil
	}
	initCfg, err := resolver.ResolveAllInitConfig(ctx)
	if err != nil {
		return nil, nil, "resolve_config", err
	}
	if err = policy.CheckResolvedCapabilities(manifest, modPol, initCfg); err != nil {
		return nil, nil, "capability_diff", err
	}
	return initCfg, resolver.ResolveGuestKey, "", nil
}

func (s *ModuleSlot) buildRuntimeConfig(
	modPol policy.ModulePolicy,
	resolver *provider.ScopedResolver,
	scrubber *dlp.Scrubber,
	configFn func(context.Context, string) (string, bool),
) runtime.Config {
	mounts := make([]runtime.Mount, 0, len(modPol.FS.Mounts))
	for _, m := range modPol.FS.Mounts {
		mounts = append(mounts, runtime.Mount{
			HostPath:  m.HostPath,
			GuestPath: m.GuestPath,
			ReadOnly:  m.Mode == "ro",
		})
	}
	bridge := httpbridge.NewBridge(httpbridge.Config{
		ModuleID:      s.cfg.ModuleID,
		Policy:        modPol.HTTP,
		Resolver:      resolver,
		Scrubber:      scrubber,
		MaxResponseMB: modPol.EffectiveLimits.MaxHTTPResponseMB,
		Transport:     s.cfg.HTTPTransport,
		Logger:        s.logger,
	})
	return runtime.Config{
		ModuleID:    s.cfg.ModuleID,
		MaxMemoryMB: modPol.EffectiveLimits.MaxMemoryMB,
		CallTimeout: modPol.EffectiveLimits.CallTimeout,
		Mounts:      mounts,
		Handlers: runtime.HostHandlers{
			HTTP:     bridge.HandleRequest,
			HTTPOpen: bridge.OpenStream,
			Config:   configFn,
			Scrub:    scrubber.Scrub,
		},
		CompilationCache: s.cfg.CompilationCache,
		Logger:           s.logger,
	}
}

func (s *ModuleSlot) resolveDescribeAndInstance(
	ctx context.Context,
	b *bundle.Bundle,
	rtCfg runtime.Config,
	initReq abi.InitRequest,
	isLazy, forceProbe bool,
) (abi.DescribeResponse, *runtime.Module, string, error) {
	if isLazy && !forceProbe && s.cfg.DescribeCache != nil {
		if cached, ok := s.cfg.DescribeCache.Get(b.BundleSHA256); ok {
			return cached, nil, "", nil
		}
	}

	mod, stage, err := instantiateAndInit(ctx, b.WasmBytes, rtCfg, initReq)
	if err != nil {
		return abi.DescribeResponse{}, nil, stage, err
	}

	desc, err := mod.Describe(ctx)
	if err != nil {
		_ = mod.Close(context.WithoutCancel(ctx))
		return abi.DescribeResponse{}, nil, "mcp_describe", err
	}

	if s.cfg.DescribeCache != nil {
		s.cfg.DescribeCache.Set(b.BundleSHA256, desc)
	}

	if isLazy {
		_ = mod.Close(context.WithoutCancel(ctx))
		return desc, nil, "", nil
	}
	return desc, mod, "", nil
}

func instantiateAndInit(
	ctx context.Context,
	wasmBytes []byte,
	rtCfg runtime.Config,
	initReq abi.InitRequest,
) (*runtime.Module, string, error) {
	mod, err := runtime.NewModule(ctx, wasmBytes, rtCfg)
	if err != nil {
		return nil, "runtime_instantiate", err
	}
	if _, err = mod.Init(ctx, initReq); err != nil {
		_ = mod.Close(context.WithoutCancel(ctx))
		return nil, "mcp_init", err
	}
	return mod, "", nil
}

func filterDescribeTools(
	desc abi.DescribeResponse,
	eff policy.EffectiveToolsPolicy,
) (abi.DescribeResponse, map[string]policy.ToolDecision, map[string][]string) {
	effectiveDesc := abi.DescribeResponse{
		Name:              desc.Name,
		Version:           desc.Version,
		ResourceTemplates: desc.ResourceTemplates,
	}
	decisions := make(map[string]policy.ToolDecision, len(desc.Tools))
	effectiveScopes := make(map[string][]string, len(desc.Tools))
	for _, tool := range desc.Tools {
		dec := policy.EvaluateTool(tool, eff)
		decisions[tool.Name] = dec
		if dec.Allowed {
			effectiveDesc.Tools = append(effectiveDesc.Tools, tool)
			effectiveScopes[tool.Name] = dec.EffectiveScopes
		}
	}
	return effectiveDesc, decisions, effectiveScopes
}

func (s *ModuleSlot) drainRevisionAsync(ctx context.Context, old *Revision) {
	if old == nil {
		return
	}
	drainTimeout := s.cfg.Policy.EffectiveLimits.DrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = 30 * time.Second
	}
	baseCtx := context.WithoutCancel(ctx)

	s.drainWG.Go(func() {
		done := make(chan struct{})
		go func() {
			old.inFlight.Wait()
			close(done)
		}()

		timer := time.NewTimer(drainTimeout)
		defer timer.Stop()

		select {
		case <-done:
		case <-timer.C:
			s.logger.WarnContext(baseCtx, "drain timeout elapsed; forcing close of previous revision",
				"module", s.cfg.ModuleID,
				"version", old.Manifest.Version,
				"drain_timeout", drainTimeout.String(),
			)
		}

		closeCtx, cancel := context.WithTimeout(baseCtx, 5*time.Second)
		defer cancel()
		_ = old.closeModule(closeCtx)
	})
}

func (s *ModuleSlot) acquireActive() (*Revision, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed || s.active == nil {
		return nil, errors.New("module slot is not available")
	}
	s.active.inFlight.Add(1)
	return s.active, nil
}

// CurrentDescribe returns the active revision's filtered DescribeResponse without checking disk.
func (s *ModuleSlot) CurrentDescribe() (abi.DescribeResponse, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil {
		return abi.DescribeResponse{}, false
	}
	return s.active.Describe, true
}

// CurrentDescribeWithScopes returns the active revision's filtered DescribeResponse
// alongside a map of allowed tool raw names to their resolved EffectiveScopes.
func (s *ModuleSlot) CurrentDescribeWithScopes() (abi.DescribeResponse, map[string][]string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil {
		return abi.DescribeResponse{}, nil, false
	}
	scopes := make(map[string][]string, len(s.active.Describe.Tools))
	for _, tool := range s.active.Describe.Tools {
		if dec, ok := s.active.ToolDecisions[tool.Name]; ok && dec.Allowed {
			scopes[tool.Name] = slices.Clone(dec.EffectiveScopes)
		}
	}
	return s.active.Describe, scopes, true
}

// Describe ensures the latest valid bundle is loaded and returns its DescribeResponse.
func (s *ModuleSlot) Describe(ctx context.Context) (abi.DescribeResponse, error) {
	if err := s.EnsureLatest(ctx); err != nil {
		return abi.DescribeResponse{}, err
	}
	rev, err := s.acquireActive()
	if err != nil {
		return abi.DescribeResponse{}, err
	}
	defer rev.inFlight.Done()
	return rev.Describe, nil
}

// CallTool checks for updates, enforces tool policy, injects granted scopes, and invokes the tool.
func (s *ModuleSlot) CallTool(ctx context.Context, req abi.CallToolRequest) (abi.CallToolResponse, error) {
	if err := s.EnsureLatest(ctx); err != nil {
		return abi.CallToolResponse{}, err
	}
	rev, err := s.acquireActive()
	if err != nil {
		return abi.CallToolResponse{}, err
	}
	defer rev.inFlight.Done()

	decision, known := rev.ToolDecisions[req.Name]
	if !known {
		msg := fmt.Sprintf("unknown tool %q", req.Name)
		return abi.CallToolResponse{
			Content: []abi.ContentBlock{{Type: "text", Text: msg}},
			IsError: true,
			Error:   msg,
		}, nil
	}
	if !decision.Allowed {
		s.logger.WarnContext(ctx, "tool_call denied by policy",
			"module", s.cfg.ModuleID,
			"tool", req.Name,
			"reason", decision.Reason,
			"denied_scope", decision.DeniedScope,
		)
		msg := fmt.Sprintf("tool %q denied by policy (%s)", req.Name, decision.Reason)
		if decision.DeniedScope != "" {
			msg = fmt.Sprintf("tool %q denied by policy (%s: %s)", req.Name, decision.Reason, decision.DeniedScope)
		}
		return abi.CallToolResponse{
			Content: []abi.ContentBlock{{Type: "text", Text: msg}},
			IsError: true,
			Error:   msg,
		}, nil
	}

	mod, release, err := rev.acquireModule(ctx)
	if err != nil {
		return abi.CallToolResponse{}, err
	}
	defer release()

	req.GrantedScopes = slices.Clone(decision.EffectiveScopes)
	req.PreCallMiddlewares = slices.Clone(req.PreCallMiddlewares)
	if req.HostCapabilities == nil {
		req.HostCapabilities = cloneHostCapabilities(s.cfg.HostCapabilities)
	} else {
		req.HostCapabilities = cloneHostCapabilities(req.HostCapabilities)
	}
	return mod.CallTool(ctx, req)
}

func cloneHostCapabilities(in *abi.HostCapabilities) *abi.HostCapabilities {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

// ReadResource checks for updates, acquires the active revision, and reads the resource.
func (s *ModuleSlot) ReadResource(ctx context.Context, req abi.ReadResourceRequest) (abi.ReadResourceResponse, error) {
	if err := s.EnsureLatest(ctx); err != nil {
		return abi.ReadResourceResponse{}, err
	}
	rev, err := s.acquireActive()
	if err != nil {
		return abi.ReadResourceResponse{}, err
	}
	defer rev.inFlight.Done()

	mod, release, err := rev.acquireModule(ctx)
	if err != nil {
		return abi.ReadResourceResponse{}, err
	}
	defer release()

	return mod.ReadResource(ctx, req)
}

// Close drains in-flight calls and closes active and draining revisions.
func (s *ModuleSlot) Close(ctx context.Context) error {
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
	if active != nil {
		active.inFlight.Wait()
		closeErr = active.closeModule(ctx)
	}
	s.drainWG.Wait()
	return closeErr
}

func hashDescribe(desc abi.DescribeResponse, effectiveScopes map[string][]string) string {
	type hashedTool struct {
		Spec            abi.ToolSpec `json:"spec"`
		EffectiveScopes []string     `json:"effective_scopes,omitempty"`
	}
	tools := make([]hashedTool, 0, len(desc.Tools))
	for _, t := range desc.Tools {
		tools = append(tools, hashedTool{
			Spec:            t,
			EffectiveScopes: effectiveScopes[t.Name],
		})
	}
	payload := struct {
		Tools             []hashedTool               `json:"tools"`
		ResourceTemplates []abi.ResourceTemplateSpec `json:"resource_templates"`
	}{
		Tools:             tools,
		ResourceTemplates: desc.ResourceTemplates,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
