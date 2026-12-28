package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/ikozinov/mcp-wasi/internal/dlp"
	internalmw "github.com/ikozinov/mcp-wasi/internal/middleware"
	"github.com/ikozinov/mcp-wasi/internal/updater"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	pkgmw "github.com/ikozinov/mcp-wasi/pkg/middleware"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

// Mode selects multi-module aggregation (ModeGateway) or single-module execution (ModeSingle).
type Mode int

const (
	ModeGateway Mode = iota
	ModeSingle
)

// Config configures a transport-agnostic embeddable runtime Engine.
type Config struct {
	Mode                Mode
	Policy              *policy.Policy
	SingleModuleID      string
	CompilationCache    *CompilationCache
	DescribeCache       *DescribeCache
	ExtraProviders      []provider.Provider
	HTTPTransport       http.RoundTripper
	ApprovalHandler     pkgmw.ApprovalHandler
	AuditSink           pkgmw.AuditSink
	ResponseCache       pkgmw.ResponseCache
	WorkspaceSpillStore pkgmw.WorkspaceSpillStore
	HostModules         []HostModuleBinding
	Logger              *slog.Logger
}

// ToolDescriptor describes an exposed tool in the Engine catalog after REQ-006
// scope evaluation and safety annotation clamping.
type ToolDescriptor struct {
	Name            string
	ModuleID        string
	RawName         string
	Description     string
	InputSchema     json.RawMessage
	EffectiveScopes []string
	Tags            []string
	Keywords        []string
	Annotations     *abi.ToolAnnotations
	IsHostTool      bool
}

// ResourceTemplateDescriptor describes an exposed resource template from a module.
type ResourceTemplateDescriptor struct {
	ModuleID    string
	URITemplate string
	Name        string
	Description string
	MIMEType    string
}

// CallRequest represents a transport-agnostic tool invocation against Engine.
type CallRequest struct {
	CallID        string
	SessionID     string
	Tool          string
	Arguments     json.RawMessage
	Meta          abi.MWCallMeta
	ApprovalGrant *pkgmw.ApprovalGrant
	DryRun        bool
}

// CallResult represents the outcome of Engine.CallTool.
type CallResult struct {
	Response        abi.CallToolResponse
	Artifacts       []pkgmw.PersistedArtifact
	SpillWarning    string
	CallOrigin      string
	EscalateModel   string
	AuditTags       map[string]string
	DurationMS      int64
	PendingApproval *pkgmw.PendingApproval
}

type managedSlot struct {
	id         string
	toolPrefix string
	slot       *updater.ModuleSlot
}

type exposedToolEntry struct {
	moduleID        string
	rawName         string
	spec            abi.ToolSpec
	effectiveScopes []string
	approvalRule    string
	tags            []string
	slot            *updater.ModuleSlot
	hostMod         HostModule
}

type resourceTemplateEntry struct {
	desc    ResourceTemplateDescriptor
	pattern *regexp.Regexp
	slot    *updater.ModuleSlot
}

// Engine orchestrates verified .mcpw WASI slots, native Go HostModules,
// Tool Scopes (REQ-006), and the Onion Middleware Pipeline (REQ-007).
type Engine struct {
	mode      Mode
	policy    *policy.Policy
	logger    *slog.Logger
	chain     *provider.ChainProvider
	compCache *CompilationCache
	descCache *DescribeCache
	httpTrans http.RoundTripper
	mwEngine  *internalmw.Engine
	spillMgr  *spillManager

	updateMu sync.Mutex

	mu          sync.RWMutex
	closing     bool
	slots       []managedSlot
	hostModules []*managedHostModule
	prefixes    map[string]string
	descs       map[string]abi.DescribeResponse
	toolScopes  map[string]map[string][]string
	exposedMeta map[string]exposedToolEntry
	baseTools   []ToolDescriptor
	resEntries  []resourceTemplateEntry
	listeners   []func()
}

// New initializes all enabled .mcpw modules, HostModules, and middleware steps
// fail-closed and returns a ready Engine.
func New(ctx context.Context, cfg Config) (*Engine, error) {
	if cfg.Policy == nil {
		return nil, errors.New("policy is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	chain, err := provider.BuildWithExtras(cfg.Policy.Providers, cfg.ExtraProviders, logger)
	if err != nil {
		return nil, fmt.Errorf("build provider chain: %w", err)
	}

	descCache := cfg.DescribeCache
	if descCache == nil && cfg.CompilationCache != nil {
		descCache = cfg.CompilationCache.DescribeCache()
	}

	pol := cfg.Policy.Clone()
	if pol.Modules == nil {
		pol.Modules = make(map[string]policy.ModulePolicy)
	}

	spillMgr, err := newSpillManager(pol, cfg.WorkspaceSpillStore, logger)
	if err != nil {
		return nil, fmt.Errorf("init spill store: %w", err)
	}

	hostBindings, err := buildHostModulesForMode(cfg, pol.Defaults.EffectiveTools)
	if err != nil {
		_ = spillMgr.Close()
		return nil, err
	}
	moduleIDs, err := selectWasmModules(cfg, pol, hostBindings)
	if err != nil {
		_ = spillMgr.Close()
		return nil, err
	}

	mwEngine, err := internalmw.NewEngine(ctx, internalmw.EngineConfig{
		Policy:              pol,
		ApprovalHandler:     cfg.ApprovalHandler,
		AuditSink:           cfg.AuditSink,
		ResponseCache:       cfg.ResponseCache,
		WorkspaceSpillStore: spillMgr,
		CompilationCache:    cfg.CompilationCache.internal(),
		Logger:              logger,
	})
	if err != nil {
		_ = spillMgr.Close()
		return nil, fmt.Errorf("init middleware engine: %w", err)
	}

	e := &Engine{
		mode:        cfg.Mode,
		policy:      pol,
		logger:      logger,
		chain:       chain,
		compCache:   cfg.CompilationCache,
		descCache:   descCache,
		httpTrans:   cfg.HTTPTransport,
		mwEngine:    mwEngine,
		spillMgr:    spillMgr,
		hostModules: hostBindings,
		prefixes:    make(map[string]string, len(moduleIDs)+len(hostBindings)),
		descs:       make(map[string]abi.DescribeResponse, len(moduleIDs)+len(hostBindings)),
		toolScopes:  make(map[string]map[string][]string, len(moduleIDs)+len(hostBindings)),
		exposedMeta: make(map[string]exposedToolEntry),
	}

	if err := e.initCatalog(ctx, moduleIDs); err != nil {
		_ = e.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	return e, nil
}

func (e *Engine) initCatalog(ctx context.Context, moduleIDs []string) error {
	for _, hm := range e.hostModules {
		if _, dup := e.prefixes[hm.id]; dup {
			return fmt.Errorf("duplicate host module id %q", hm.id)
		}
		if _, existsWasm := e.policy.Modules[hm.id]; existsWasm && e.mode == ModeGateway {
			return fmt.Errorf("module id %q collides between policy.modules and host_modules", hm.id)
		}
		e.prefixes[hm.id] = hm.toolPrefix
		e.descs[hm.id] = hm.desc
		e.toolScopes[hm.id] = hm.scopes
	}
	if err := e.validateNoCollisionsLocked("", abi.DescribeResponse{}); err != nil {
		return err
	}

	for _, id := range moduleIDs {
		modPol := e.policy.Modules[id]
		prefix := effectivePrefix(e.mode, id, modPol.ToolPrefix)
		e.prefixes[id] = prefix

		slot := e.newModuleSlot(id, modPol)
		if err := slot.LoadInitial(ctx); err != nil {
			return err
		}
		desc, scopes, _ := slot.CurrentDescribeWithScopes()
		e.mu.Lock()
		e.descs[id] = desc
		e.toolScopes[id] = scopes
		e.slots = append(e.slots, managedSlot{
			id:         id,
			toolPrefix: prefix,
			slot:       slot,
		})
		e.mu.Unlock()
	}

	e.mu.Lock()
	e.rebuildCatalogLocked()
	e.mu.Unlock()
	return nil
}

func (e *Engine) newModuleSlot(id string, modPol policy.ModulePolicy) *updater.ModuleSlot {
	scrubber := dlp.NewScrubber()
	resolver := provider.NewScopedResolver(id, modPol, e.chain, scrubber.RegisterSecret)
	hostCaps := &abi.HostCapabilities{
		ArtifactSink:   e.spillMgr != nil && e.spillMgr.sinkEnabledForModule(id, modPol.EffectiveSpill),
		MaxInlineBytes: modPol.EffectiveSpill.MaxInlineBytes,
		HTTPStreaming:  true,
	}
	return updater.NewModuleSlot(updater.SlotConfig{
		ModuleID:         id,
		BundlePath:       modPol.Bundle,
		Policy:           modPol,
		TrustedKeys:      e.policy.ResolvedKeys,
		Resolver:         resolver,
		Scrubber:         scrubber,
		HTTPTransport:    e.httpTrans,
		CompilationCache: e.compCache.internal(),
		DescribeCache:    e.descCache,
		HostCapabilities: hostCaps,
		ValidateTools:    e.validateNoCollisions,
		OnToolsChanged: func(changedID string, newDesc abi.DescribeResponse) {
			e.onSlotToolsChanged(changedID, newDesc)
		},
		Logger: e.logger,
	})
}

func buildHostModulesForMode(cfg Config, defaultTools policy.EffectiveToolsPolicy) ([]*managedHostModule, error) {
	if len(cfg.HostModules) == 0 {
		return nil, nil
	}
	out := make([]*managedHostModule, 0, len(cfg.HostModules))
	seen := make(map[string]struct{}, len(cfg.HostModules))
	for _, b := range cfg.HostModules {
		hm, err := buildManagedHostModule(b, cfg.Mode, defaultTools)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[hm.id]; dup {
			return nil, fmt.Errorf("duplicate host module id %q", hm.id)
		}
		seen[hm.id] = struct{}{}
		if cfg.Mode == ModeSingle && hm.id != cfg.SingleModuleID {
			continue
		}
		out = append(out, hm)
	}
	return out, nil
}

func selectWasmModules(cfg Config, pol *policy.Policy, hosts []*managedHostModule) ([]string, error) {
	if cfg.Mode == ModeSingle {
		if cfg.SingleModuleID == "" {
			return nil, errors.New("--module is required in run mode")
		}
		if _, ok := pol.Modules[cfg.SingleModuleID]; ok {
			return []string{cfg.SingleModuleID}, nil
		}
		for _, hm := range hosts {
			if hm.id == cfg.SingleModuleID {
				return nil, nil
			}
		}
		return nil, fmt.Errorf("module %q not found in policy.yaml", cfg.SingleModuleID)
	}

	var ids []string
	for id, mod := range pol.Modules {
		if mod.IsEnabled() {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 && len(hosts) == 0 {
		return nil, errors.New("no enabled modules found in policy.yaml")
	}
	slices.Sort(ids)
	return ids, nil
}

func effectivePrefix(mode Mode, moduleID string, override *string) string {
	if override != nil {
		return *override
	}
	if mode == ModeGateway {
		return moduleID + "_"
	}
	return ""
}

func (e *Engine) validateNoCollisions(updatingID string, candidate abi.DescribeResponse) error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.validateNoCollisionsLocked(updatingID, candidate)
}

func (e *Engine) validateNoCollisionsLocked(updatingID string, candidate abi.DescribeResponse) error {
	snapshot := make(map[string]abi.DescribeResponse, len(e.descs)+1)
	maps.Copy(snapshot, e.descs)
	if updatingID != "" {
		snapshot[updatingID] = candidate
	}

	seenTools := make(map[string]string)
	seenURIs := make(map[string]string)

	for _, id := range e.orderedModuleIDsLocked(updatingID) {
		desc, ok := snapshot[id]
		if !ok {
			continue
		}
		prefix := e.prefixes[id]
		for _, tool := range desc.Tools {
			exposed := prefix + tool.Name
			if e.policy.Discovery.Enabled && (exposed == MetaToolSearch || exposed == MetaToolCall) {
				return fmt.Errorf("tool name %q in module %q conflicts with reserved discovery meta-tool", exposed, id)
			}
			if owner, dup := seenTools[exposed]; dup {
				return fmt.Errorf("tool name collision %q between modules %q and %q", exposed, owner, id)
			}
			seenTools[exposed] = id
		}
		for _, rt := range desc.ResourceTemplates {
			if owner, dup := seenURIs[rt.URITemplate]; dup {
				return fmt.Errorf("resource template collision %q between modules %q and %q", rt.URITemplate, owner, id)
			}
			seenURIs[rt.URITemplate] = id
		}
	}
	return nil
}

func (e *Engine) orderedModuleIDsLocked(extraID string) []string {
	ids := make([]string, 0, len(e.slots)+len(e.hostModules)+1)
	seen := make(map[string]struct{}, len(e.slots)+len(e.hostModules)+1)
	for _, ms := range e.slots {
		ids = append(ids, ms.id)
		seen[ms.id] = struct{}{}
	}
	for _, hm := range e.hostModules {
		ids = append(ids, hm.id)
		seen[hm.id] = struct{}{}
	}
	if extraID != "" {
		if _, ok := seen[extraID]; !ok {
			ids = append(ids, extraID)
		}
	}
	return ids
}

func (e *Engine) onSlotToolsChanged(moduleID string, newDesc abi.DescribeResponse) {
	var slot *updater.ModuleSlot
	e.mu.RLock()
	for _, ms := range e.slots {
		if ms.id == moduleID {
			slot = ms.slot
			break
		}
	}
	e.mu.RUnlock()

	desc := newDesc
	var scopes map[string][]string
	if slot != nil {
		if curDesc, curScopes, ok := slot.CurrentDescribeWithScopes(); ok {
			desc = curDesc
			scopes = curScopes
		}
	}

	e.mu.Lock()
	e.descs[moduleID] = desc
	e.toolScopes[moduleID] = scopes
	e.rebuildCatalogLocked()
	e.mu.Unlock()
}

func (e *Engine) rebuildCatalogLocked() {
	nextExposed := make(map[string]exposedToolEntry)
	var base []ToolDescriptor
	var resEntries []resourceTemplateEntry

	for _, ms := range e.slots {
		desc, ok := e.descs[ms.id]
		if !ok {
			continue
		}
		modScopes := e.toolScopes[ms.id]
		modPol := e.policy.Modules[ms.id]
		modTags := modPol.Tags
		for _, tool := range desc.Tools {
			exposedName := ms.toolPrefix + tool.Name
			effScopes := modScopes[tool.Name]
			combinedTags := combineUniqueStrings(modTags, tool.Tags)
			combinedKeywords := combineUniqueStrings(tool.Keywords, modPol.Keywords, modPol.ToolKeywords[tool.Name])
			td := buildToolDescriptor(exposedName, ms.id, tool, effScopes, combinedTags, combinedKeywords, false)
			base = append(base, td)
			_, approvalRule := modPol.EffectiveTools.RequiresApproval(tool.Name, effScopes)
			nextExposed[exposedName] = exposedToolEntry{
				moduleID:        ms.id,
				rawName:         tool.Name,
				spec:            tool,
				effectiveScopes: slices.Clone(effScopes),
				approvalRule:    approvalRule,
				tags:            combinedTags,
				slot:            ms.slot,
			}
		}
		for _, rt := range desc.ResourceTemplates {
			resEntries = append(resEntries, resourceTemplateEntry{
				desc: ResourceTemplateDescriptor{
					ModuleID:    ms.id,
					URITemplate: rt.URITemplate,
					Name:        rt.Name,
					Description: rt.Description,
					MIMEType:    rt.MIMEType,
				},
				pattern: compileURITemplatePattern(rt.URITemplate),
				slot:    ms.slot,
			})
		}
	}

	for _, hm := range e.hostModules {
		for _, tool := range hm.desc.Tools {
			exposedName := hm.toolPrefix + tool.Name
			effScopes := hm.scopes[tool.Name]
			combinedTags := combineUniqueStrings(hm.tags, tool.Tags)
			combinedKeywords := combineUniqueStrings(tool.Keywords, hm.keywords)
			td := buildToolDescriptor(exposedName, hm.id, tool, effScopes, combinedTags, combinedKeywords, true)
			base = append(base, td)
			_, approvalRule := hm.effectiveTools.RequiresApproval(tool.Name, effScopes)
			nextExposed[exposedName] = exposedToolEntry{
				moduleID:        hm.id,
				rawName:         tool.Name,
				spec:            tool,
				effectiveScopes: slices.Clone(effScopes),
				approvalRule:    approvalRule,
				tags:            combinedTags,
				hostMod:         hm.module,
			}
		}
	}

	e.exposedMeta = nextExposed
	e.baseTools = base
	e.resEntries = resEntries
}

func buildToolDescriptor(
	exposedName, moduleID string,
	tool abi.ToolSpec,
	effScopes, combinedTags, combinedKeywords []string,
	isHost bool,
) ToolDescriptor {
	schema := slices.Clone(tool.InputSchema)
	if len(schema) == 0 {
		schema = json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return ToolDescriptor{
		Name:            exposedName,
		ModuleID:        moduleID,
		RawName:         tool.Name,
		Description:     tool.Description,
		InputSchema:     schema,
		EffectiveScopes: slices.Clone(effScopes),
		Tags:            slices.Clone(combinedTags),
		Keywords:        slices.Clone(combinedKeywords),
		Annotations:     DeriveAnnotations(tool, effScopes),
		IsHostTool:      isHost,
	}
}

func combineUniqueStrings(groups ...[]string) []string {
	total := 0
	for _, g := range groups {
		total += len(g)
	}
	if total == 0 {
		return nil
	}
	seen := make(map[string]struct{}, total)
	out := make([]string, 0, total)
	for _, g := range groups {
		for _, item := range g {
			if item == "" {
				continue
			}
			if _, ok := seen[item]; !ok {
				seen[item] = struct{}{}
				out = append(out, item)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// EnsureAllLatest checks all .mcpw and .mcpwm slots for in-place updates and
// notifies OnCatalogChanged listeners if the exposed tool catalog changed.
func (e *Engine) EnsureAllLatest(ctx context.Context) bool {
	e.mu.RLock()
	if e.closing {
		e.mu.RUnlock()
		return false
	}
	slots := slices.Clone(e.slots)
	beforeTools := e.baseTools
	e.mu.RUnlock()

	for _, ms := range slots {
		if err := ms.slot.EnsureLatest(ctx); err != nil {
			e.logger.WarnContext(ctx, "EnsureLatest error", "module", ms.id, "error", err.Error())
		}
	}

	filterChanged := e.mwEngine != nil && e.mwEngine.EnsureAllLatest(ctx)

	e.mu.RLock()
	afterTools := e.baseTools
	e.mu.RUnlock()

	catalogChanged := filterChanged || !toolDescriptorSlicesEqual(beforeTools, afterTools)
	if catalogChanged {
		e.notifyCatalogChanged()
	}
	return catalogChanged
}

func toolDescriptorSlicesEqual(a, b []ToolDescriptor) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Description != b[i].Description || string(a[i].InputSchema) != string(b[i].InputSchema) {
			return false
		}
	}
	return true
}

// OnCatalogChanged registers a listener invoked whenever the exposed tool or
// resource template catalog changes (e.g., due to hot-swap or registration).
func (e *Engine) OnCatalogChanged(fn func()) {
	if fn == nil {
		return
	}
	e.mu.Lock()
	e.listeners = append(e.listeners, fn)
	e.mu.Unlock()
}

func (e *Engine) notifyCatalogChanged() {
	e.mu.RLock()
	listeners := slices.Clone(e.listeners)
	e.mu.RUnlock()
	for _, fn := range listeners {
		fn()
	}
}

// BaseTools returns a defensive snapshot of the exposed tool catalog prior to
// per-session/per-call filter_tools middlewares.
func (e *Engine) BaseTools() []ToolDescriptor {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return cloneToolDescriptors(e.baseTools)
}

// HasFilterTools reports whether any active middleware declares filter_tools.
func (e *Engine) HasFilterTools() bool {
	return e.mwEngine != nil && e.mwEngine.HasFilterTools()
}

// FilterTools runs active filter_tools middlewares on real tools for sessionID/meta,
// re-applies REQ-006 annotation clamping, and applies discovery proxy projection when enabled.
func (e *Engine) FilterTools(
	ctx context.Context,
	sessionID string,
	meta abi.MWCallMeta,
	tools []ToolDescriptor,
) []ToolDescriptor {
	e.mu.RLock()
	disc := e.policy.Discovery
	e.mu.RUnlock()

	realInput := tools
	if disc.Enabled {
		realInput = stripMetaTools(tools)
	}

	realFiltered := e.filterRealTools(ctx, sessionID, meta, realInput)
	if !disc.Enabled {
		return realFiltered
	}
	return e.projectDiscoveryCatalog(realFiltered, disc)
}

func stripMetaTools(tools []ToolDescriptor) []ToolDescriptor {
	out := make([]ToolDescriptor, 0, len(tools))
	for _, td := range tools {
		if td.Name == MetaToolSearch || td.Name == MetaToolCall {
			continue
		}
		out = append(out, td)
	}
	return out
}

func (e *Engine) filterRealTools(
	ctx context.Context,
	sessionID string,
	meta abi.MWCallMeta,
	tools []ToolDescriptor,
) []ToolDescriptor {
	if e.mwEngine == nil || !e.mwEngine.HasFilterTools() || len(tools) == 0 {
		return tools
	}

	e.mu.RLock()
	metaSnap := make(map[string]exposedToolEntry, len(e.exposedMeta))
	maps.Copy(metaSnap, e.exposedMeta)
	e.mu.RUnlock()

	toolByName := make(map[string]ToolDescriptor, len(tools))
	exposed := make([]abi.MWExposedTool, 0, len(tools))
	for _, t := range tools {
		toolByName[t.Name] = t
		em := metaSnap[t.Name]
		exposed = append(exposed, abi.MWExposedTool{
			Name:            t.Name,
			ModuleID:        em.moduleID,
			RawName:         em.rawName,
			Description:     t.Description,
			InputSchema:     slices.Clone(t.InputSchema),
			EffectiveScopes: slices.Clone(em.effectiveScopes),
			Tags:            slices.Clone(em.tags),
			Annotations:     cloneAnnotations(em.spec.Annotations),
		})
	}

	filtered := e.mwEngine.FilterTools(ctx, sessionID, meta, exposed)
	out := make([]ToolDescriptor, 0, len(filtered))
	for _, ft := range filtered {
		orig, ok := toolByName[ft.Name]
		if !ok {
			continue
		}
		em := metaSnap[ft.Name]
		orig.Description = ft.Description
		if len(ft.InputSchema) > 0 {
			orig.InputSchema = slices.Clone(ft.InputSchema)
		}
		clampedSpec := em.spec
		clampedSpec.Annotations = MergeClampedAnnotations(em.spec.Annotations, ft.Annotations)
		orig.Annotations = DeriveAnnotations(clampedSpec, em.effectiveScopes)
		out = append(out, orig)
	}
	return out
}

// ListTools ensures updates are applied and returns the filtered, clamped tool catalog
// (projected to pinned_tools + search_tools + call_tool when discovery.enabled is true).
func (e *Engine) ListTools(ctx context.Context, sessionID string, meta abi.MWCallMeta) []ToolDescriptor {
	e.EnsureAllLatest(ctx)
	base := e.BaseTools()
	return e.FilterTools(ctx, sessionID, meta, base)
}

// ListResourceTemplates returns all exposed resource templates across modules and artifact stores.
func (e *Engine) ListResourceTemplates(_ context.Context) []ResourceTemplateDescriptor {
	e.mu.RLock()
	out := make([]ResourceTemplateDescriptor, len(e.resEntries))
	for i, entry := range e.resEntries {
		out[i] = entry.desc
	}
	e.mu.RUnlock()

	if e.spillMgr != nil {
		if tmpl := e.spillMgr.ResourceTemplate(); tmpl != nil {
			out = append(out, ResourceTemplateDescriptor{
				ModuleID:    "_artifacts",
				URITemplate: tmpl.URITemplate,
				Name:        tmpl.Name,
				Description: tmpl.Description,
				MIMEType:    tmpl.MIMEType,
			})
		}
	}
	return out
}

// CallTool executes req through discovery meta-tools (when enabled), the Onion
// Middleware Pipeline, and the underlying .mcpw ModuleSlot or native Go HostModule.
func (e *Engine) CallTool(ctx context.Context, req CallRequest) CallResult {
	e.EnsureAllLatest(ctx)

	e.mu.RLock()
	discEnabled := e.policy.Discovery.Enabled
	e.mu.RUnlock()

	if discEnabled {
		switch req.Tool {
		case MetaToolSearch:
			return e.handleMetaSearchTools(ctx, req)
		case MetaToolCall:
			return e.handleMetaCallTool(ctx, req)
		}
	}

	return e.callRealTool(ctx, req)
}

func (e *Engine) callRealTool(ctx context.Context, req CallRequest) CallResult {
	e.mu.RLock()
	em, known := e.exposedMeta[req.Tool]
	effSpill := e.effectiveSpillLocked(em.moduleID)
	e.mu.RUnlock()

	if !known {
		msg := fmt.Sprintf("unknown tool %q", req.Tool)
		return CallResult{
			Response: abi.CallToolResponse{
				Content: []abi.ContentBlock{{Type: "text", Text: msg}},
				IsError: true,
				Error:   msg,
			},
			CallOrigin: abi.MWOriginTool,
		}
	}

	mode, maxInline, previewBytes := effSpill.EffectiveForTool(em.rawName)
	sinkEnabled := e.spillMgr != nil && e.spillMgr.sinkEnabledForModule(em.moduleID, effSpill) && mode != policy.SpillModeNever
	hostCaps := &abi.HostCapabilities{
		ArtifactSink:   sinkEnabled,
		MaxInlineBytes: maxInline,
		HTTPStreaming:  true,
	}

	res := e.mwEngine.ExecuteCall(ctx, internalmw.CallRequest{
		CallID:          req.CallID,
		SessionID:       req.SessionID,
		ModuleID:        em.moduleID,
		Tool:            req.Tool,
		RawTool:         em.rawName,
		EffectiveScopes: slices.Clone(em.effectiveScopes),
		Tags:            slices.Clone(em.tags),
		Args:            slices.Clone(req.Arguments),
		Meta:            req.Meta,
		SpillRule: pkgmw.SpillRule{
			Mode:           mode,
			MaxInlineBytes: maxInline,
			PreviewBytes:   previewBytes,
		},
		ApprovalGrant:      req.ApprovalGrant,
		PolicyApprovalRule: em.approvalRule,
		DryRun:             req.DryRun,
	}, func(callCtx context.Context, finalArgs json.RawMessage) (abi.CallToolResponse, error) {
		abiReq := abi.CallToolRequest{
			Name:               em.rawName,
			Arguments:          finalArgs,
			GrantedScopes:      slices.Clone(em.effectiveScopes),
			PreCallMiddlewares: internalmw.PreCallMiddlewaresFromContext(callCtx),
			HostCapabilities:   hostCaps,
		}
		if em.hostMod != nil {
			return em.hostMod.CallTool(callCtx, abiReq)
		}
		return em.slot.CallTool(callCtx, abiReq)
	})

	return CallResult{
		Response:        res.Response,
		Artifacts:       res.Artifacts,
		SpillWarning:    res.SpillWarning,
		CallOrigin:      res.CallOrigin,
		EscalateModel:   res.EscalateModel,
		AuditTags:       res.AuditTags,
		DurationMS:      res.DurationMS,
		PendingApproval: res.PendingApproval,
	}
}

func (e *Engine) effectiveSpillLocked(moduleID string) policy.EffectiveSpillPolicy {
	if modPol, ok := e.policy.Modules[moduleID]; ok {
		return modPol.EffectiveSpill
	}
	return e.policy.Defaults.EffectiveSpill
}

// ReadResource resolves uri against artifact spill stores and registered resource templates.
func (e *Engine) ReadResource(ctx context.Context, uri string) (abi.ReadResourceResponse, error) {
	return e.ReadResourceForSession(ctx, "", uri)
}

// ReadResourceForSession resolves uri for sessionID (enforcing session isolation on
// spilled mcpwasi://artifacts/... resources) or routes to owning module resource templates.
func (e *Engine) ReadResourceForSession(ctx context.Context, sessionID, uri string) (abi.ReadResourceResponse, error) {
	e.EnsureAllLatest(ctx)

	if e.spillMgr != nil {
		if resp, handled, err := e.spillMgr.ReadResource(ctx, sessionID, uri); handled {
			return resp, err
		}
	}

	e.mu.RLock()
	entries := slices.Clone(e.resEntries)
	e.mu.RUnlock()

	for _, entry := range entries {
		if entry.pattern != nil && entry.pattern.MatchString(uri) {
			return entry.slot.ReadResource(ctx, abi.ReadResourceRequest{URI: uri})
		}
	}
	return abi.ReadResourceResponse{}, fmt.Errorf("no resource template matches URI %q", uri)
}

// CleanupSession removes all session-scoped middleware state, taints, and spilled artifacts.
func (e *Engine) CleanupSession(sessionID string) {
	if e.mwEngine != nil {
		e.mwEngine.CleanupSession(sessionID)
	}
	if e.spillMgr != nil {
		_ = e.spillMgr.CleanupSession(sessionID)
	}
}

// ContextPolicy returns the policy's context configuration (defaults and trusted headers).
func (e *Engine) ContextPolicy() policy.ContextPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy.Context
}

// Policy returns a defensive clone of the Engine's active policy.
func (e *Engine) Policy() *policy.Policy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy.Clone()
}

// SlotHasLiveInstance reports whether moduleID currently holds a live Wasm instance.
func (e *Engine) SlotHasLiveInstance(moduleID string) (bool, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, ms := range e.slots {
		if ms.id == moduleID {
			return ms.slot.HasLiveInstance(), true
		}
	}
	return false, false
}

// SlotEvictionCount returns the idle eviction count for moduleID.
func (e *Engine) SlotEvictionCount(moduleID string) (uint64, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, ms := range e.slots {
		if ms.id == moduleID {
			return ms.slot.EvictionCount(), true
		}
	}
	return 0, false
}

// Close gracefully drains and closes all module slots and the middleware engine.
// It does not close a caller-provided CompilationCache.
func (e *Engine) Close(ctx context.Context) error {
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return nil
	}
	e.closing = true
	slots := slices.Clone(e.slots)
	e.mu.Unlock()

	var firstErr error
	for _, ms := range slots {
		if err := ms.slot.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.mwEngine != nil {
		if err := e.mwEngine.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.spillMgr != nil {
		if err := e.spillMgr.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func cloneToolDescriptors(in []ToolDescriptor) []ToolDescriptor {
	if len(in) == 0 {
		return nil
	}
	out := make([]ToolDescriptor, len(in))
	for i, td := range in {
		td.InputSchema = slices.Clone(td.InputSchema)
		td.EffectiveScopes = slices.Clone(td.EffectiveScopes)
		td.Tags = slices.Clone(td.Tags)
		td.Keywords = slices.Clone(td.Keywords)
		td.Annotations = cloneAnnotations(td.Annotations)
		out[i] = td
	}
	return out
}

var uriPlaceholderRe = regexp.MustCompile(`\{[^}]+\}`)

func compileURITemplatePattern(tmpl string) *regexp.Regexp {
	if tmpl == "" {
		return nil
	}
	var b strings.Builder
	b.WriteByte('^')
	last := 0
	for _, loc := range uriPlaceholderRe.FindAllStringIndex(tmpl, -1) {
		b.WriteString(regexp.QuoteMeta(tmpl[last:loc[0]]))
		expr := tmpl[loc[0]+1 : loc[1]-1]
		if strings.HasPrefix(expr, "+") || strings.HasPrefix(expr, "/") {
			b.WriteString("(.+)")
		} else {
			b.WriteString("([^/]+)")
		}
		last = loc[1]
	}
	b.WriteString(regexp.QuoteMeta(tmpl[last:]))
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}
