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

	"github.com/ikozinov/mcp-wasi/internal/abi"
	"github.com/ikozinov/mcp-wasi/internal/bundle"
	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/internal/httpbridge"
	"github.com/ikozinov/mcp-wasi/internal/policy"
	"github.com/ikozinov/mcp-wasi/internal/provider"
	"github.com/ikozinov/mcp-wasi/internal/runtime"
	"github.com/ikozinov/mcp-wasi/internal/wasmlint"
)

// Revision represents one verified, initialized Wasm module instance.
type Revision struct {
	Module        *runtime.Module
	Manifest      bundle.Manifest
	BundleSHA256  string
	RawDescribe   abi.DescribeResponse
	Describe      abi.DescribeResponse
	ToolDecisions map[string]policy.ToolDecision
	DescribeHash  string

	inFlight sync.WaitGroup
}

// SlotConfig configures a ModuleSlot managed by the safe in-place updater.
type SlotConfig struct {
	ModuleID       string
	BundlePath     string
	Policy         policy.ModulePolicy
	TrustedKeys    map[string]ed25519.PublicKey
	Resolver       *provider.ScopedResolver
	Scrubber       *dlp.Scrubber
	HTTPTransport  http.RoundTripper
	Trigger        UpdateTrigger
	ValidateTools  func(moduleID string, desc abi.DescribeResponse) error
	OnToolsChanged func(moduleID string, desc abi.DescribeResponse)
	Logger         *slog.Logger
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

	rev, stage, err := s.loadRevision(ctx, raw)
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

	newRev, stage, err := s.loadRevision(ctx, raw)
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

func (s *ModuleSlot) loadRevision(ctx context.Context, bundleBytes []byte) (*Revision, string, error) {
	b, err := bundle.OpenAndVerify(bundleBytes, s.cfg.TrustedKeys)
	if err != nil {
		return nil, "bundle_verify", err
	}
	if _, err = wasmlint.Check(ctx, b.WasmBytes); err != nil {
		return nil, "wasmlint", err
	}
	if err = policy.CheckCapabilities(b.Manifest, s.cfg.Policy); err != nil {
		return nil, "capability_diff", err
	}

	mounts := make([]runtime.Mount, 0, len(s.cfg.Policy.FS.Mounts))
	for _, m := range s.cfg.Policy.FS.Mounts {
		mounts = append(mounts, runtime.Mount{
			HostPath:  m.HostPath,
			GuestPath: m.GuestPath,
			ReadOnly:  m.Mode == "ro",
		})
	}

	bridge := httpbridge.NewBridge(httpbridge.Config{
		ModuleID:      s.cfg.ModuleID,
		Policy:        s.cfg.Policy.HTTP,
		Resolver:      s.cfg.Resolver,
		Scrubber:      s.cfg.Scrubber,
		MaxResponseMB: s.cfg.Policy.EffectiveLimits.MaxHTTPResponseMB,
		Transport:     s.cfg.HTTPTransport,
		Logger:        s.logger,
	})

	var configFn func(context.Context, string) (string, bool)
	var initCfg map[string]string
	if s.cfg.Resolver != nil {
		configFn = s.cfg.Resolver.ResolveGuestKey
		initCfg, err = s.cfg.Resolver.ResolveAllInitConfig(ctx)
		if err != nil {
			return nil, "resolve_config", err
		}
	}
	if err = policy.CheckResolvedCapabilities(b.Manifest, s.cfg.Policy, initCfg); err != nil {
		return nil, "capability_diff", err
	}

	mod, err := runtime.NewModule(ctx, b.WasmBytes, runtime.Config{
		ModuleID:    s.cfg.ModuleID,
		MaxMemoryMB: s.cfg.Policy.EffectiveLimits.MaxMemoryMB,
		CallTimeout: s.cfg.Policy.EffectiveLimits.CallTimeout,
		Mounts:      mounts,
		Handlers: runtime.HostHandlers{
			HTTP:   bridge.HandleRequest,
			Config: configFn,
			Scrub:  s.cfg.Scrubber.Scrub,
		},
		Logger: s.logger,
	})
	if err != nil {
		return nil, "runtime_instantiate", err
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = mod.Close(context.WithoutCancel(ctx))
		}
	}()

	grantedScopes := s.cfg.Policy.EffectiveTools.GrantedManifestScopes(b.Manifest.Capabilities.Tools.Scopes)
	if _, err = mod.Init(ctx, abi.InitRequest{Config: initCfg, GrantedScopes: grantedScopes}); err != nil {
		return nil, "mcp_init", err
	}

	desc, err := mod.Describe(ctx)
	if err != nil {
		return nil, "mcp_describe", err
	}
	if err = policy.ValidateDescribeScopes(b.Manifest, desc); err != nil {
		return nil, "validate_scopes", err
	}

	effectiveDesc, decisions, effectiveScopes := filterDescribeTools(desc, s.cfg.Policy.EffectiveTools)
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
	return &Revision{
		Module:        mod,
		Manifest:      b.Manifest,
		BundleSHA256:  b.BundleSHA256,
		RawDescribe:   desc,
		Describe:      effectiveDesc,
		ToolDecisions: decisions,
		DescribeHash:  hashDescribe(effectiveDesc, effectiveScopes),
	}, "", nil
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
		_ = old.Module.Close(closeCtx)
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

	req.GrantedScopes = slices.Clone(decision.EffectiveScopes)
	req.PreCallMiddlewares = slices.Clone(req.PreCallMiddlewares)
	return rev.Module.CallTool(ctx, req)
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
	return rev.Module.ReadResource(ctx, req)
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
		closeErr = active.Module.Close(ctx)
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
