package mcphost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/internal/middleware"
	"github.com/ikozinov/mcp-wasi/internal/updater"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	pkgmw "github.com/ikozinov/mcp-wasi/pkg/middleware"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

// Mode selects single-module execution (run) or multi-module aggregation (serve).
type Mode int

const (
	ModeSingle Mode = iota
	ModeGateway
)

// Config configures the MCP Host.
type Config struct {
	Mode                Mode
	Policy              *policy.Policy
	SingleModuleID      string
	HTTPTransport       http.RoundTripper
	ApprovalHandler     pkgmw.ApprovalHandler
	AuditSink           pkgmw.AuditSink
	ResponseCache       pkgmw.ResponseCache
	WorkspaceSpillStore pkgmw.WorkspaceSpillStore
	Logger              *slog.Logger
}

type managedSlot struct {
	id         string
	toolPrefix string
	slot       *updater.ModuleSlot
}

type exposedToolMeta struct {
	moduleID        string
	rawName         string
	spec            abi.ToolSpec
	effectiveScopes []string
	tags            []string
}

// Host bridges verified WASI ModuleSlots to an MCPServer (stdio or Streamable HTTP).
type Host struct {
	mode      Mode
	policy    *policy.Policy
	logger    *slog.Logger
	mcpServer *server.MCPServer
	mwEngine  *middleware.Engine

	slots       []managedSlot
	mu          sync.RWMutex
	prefixes    map[string]string
	descs       map[string]abi.DescribeResponse
	toolScopes  map[string]map[string][]string
	exposedMeta map[string]exposedToolMeta
	syncMu      sync.Mutex
	closing     bool
}

// NewHost initializes module slots from Policy (fail-closed) and builds the MCPServer.
func NewHost(ctx context.Context, cfg Config) (*Host, error) {
	if cfg.Policy == nil {
		return nil, errors.New("policy is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	chain, err := provider.BuildFromPolicy(cfg.Policy.Providers, logger)
	if err != nil {
		return nil, fmt.Errorf("build provider chain: %w", err)
	}

	moduleIDs, err := selectModules(cfg)
	if err != nil {
		return nil, err
	}

	mwEngine, err := middleware.NewEngine(ctx, middleware.EngineConfig{
		Policy:              cfg.Policy,
		ApprovalHandler:     cfg.ApprovalHandler,
		AuditSink:           cfg.AuditSink,
		ResponseCache:       cfg.ResponseCache,
		WorkspaceSpillStore: cfg.WorkspaceSpillStore,
		Logger:              logger,
	})
	if err != nil {
		return nil, fmt.Errorf("init middleware engine: %w", err)
	}

	h := &Host{
		mode:        cfg.Mode,
		policy:      cfg.Policy,
		logger:      logger,
		mwEngine:    mwEngine,
		prefixes:    make(map[string]string, len(moduleIDs)),
		descs:       make(map[string]abi.DescribeResponse, len(moduleIDs)),
		toolScopes:  make(map[string]map[string][]string, len(moduleIDs)),
		exposedMeta: make(map[string]exposedToolMeta),
	}
	for _, id := range moduleIDs {
		h.prefixes[id] = effectivePrefix(cfg.Mode, id, cfg.Policy.Modules[id].ToolPrefix)
	}

	hooks := &server.Hooks{}
	hooks.AddBeforeListTools(func(hookCtx context.Context, _ any, _ *mcp.ListToolsRequest) {
		h.ensureAllLatest(hookCtx)
	})
	hooks.AddBeforeCallTool(func(hookCtx context.Context, _ any, _ *mcp.CallToolRequest) {
		h.ensureAllLatest(hookCtx)
	})
	hooks.AddBeforeListResourceTemplates(func(hookCtx context.Context, _ any, _ *mcp.ListResourceTemplatesRequest) {
		h.ensureAllLatest(hookCtx)
	})
	hooks.AddBeforeReadResource(func(hookCtx context.Context, _ any, _ *mcp.ReadResourceRequest) {
		h.ensureAllLatest(hookCtx)
	})
	hooks.AddOnUnregisterSession(func(_ context.Context, session server.ClientSession) {
		if session != nil {
			h.mwEngine.CleanupSession(session.SessionID())
		}
	})

	h.mcpServer = server.NewMCPServer(
		"mcp-wasi",
		"0.1.0",
		server.WithHooks(hooks),
		server.WithToolFilter(h.filterTools),
		server.WithToolCapabilities(true),
		server.WithResourceCapabilities(false, false),
	)

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = h.Close(context.WithoutCancel(ctx))
		}
	}()

	for _, id := range moduleIDs {
		modPol := cfg.Policy.Modules[id]
		prefix := h.prefixes[id]
		scrubber := dlp.NewScrubber()
		resolver := provider.NewScopedResolver(id, modPol, chain, scrubber.RegisterSecret)

		slot := updater.NewModuleSlot(updater.SlotConfig{
			ModuleID:      id,
			BundlePath:    modPol.Bundle,
			Policy:        modPol,
			TrustedKeys:   cfg.Policy.ResolvedKeys,
			Resolver:      resolver,
			Scrubber:      scrubber,
			HTTPTransport: cfg.HTTPTransport,
			ValidateTools: h.validateNoCollisions,
			OnToolsChanged: func(changedID string, newDesc abi.DescribeResponse) {
				h.onSlotToolsChanged(changedID, newDesc)
			},
			Logger: logger,
		})

		if loadErr := slot.LoadInitial(ctx); loadErr != nil {
			return nil, loadErr
		}
		desc, scopes, _ := slot.CurrentDescribeWithScopes()
		h.mu.Lock()
		h.descs[id] = desc
		h.toolScopes[id] = scopes
		h.mu.Unlock()

		h.slots = append(h.slots, managedSlot{
			id:         id,
			toolPrefix: prefix,
			slot:       slot,
		})
	}

	h.syncServerRegistry()
	cleanupOnErr = false
	return h, nil
}

func selectModules(cfg Config) ([]string, error) {
	if cfg.Mode == ModeSingle {
		if cfg.SingleModuleID == "" {
			return nil, errors.New("--module is required in run mode")
		}
		if _, ok := cfg.Policy.Modules[cfg.SingleModuleID]; !ok {
			return nil, fmt.Errorf("module %q not found in policy.yaml", cfg.SingleModuleID)
		}
		return []string{cfg.SingleModuleID}, nil
	}

	var ids []string
	for id, mod := range cfg.Policy.Modules {
		if mod.IsEnabled() {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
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

func (h *Host) validateNoCollisions(updatingID string, candidate abi.DescribeResponse) error {
	h.mu.RLock()
	snapshot := make(map[string]abi.DescribeResponse, len(h.descs)+1)
	maps.Copy(snapshot, h.descs)
	h.mu.RUnlock()
	snapshot[updatingID] = candidate

	seenTools := make(map[string]string)
	seenURIs := make(map[string]string)

	for _, ms := range h.slotsForValidation(updatingID) {
		desc, ok := snapshot[ms.id]
		if !ok {
			continue
		}
		for _, tool := range desc.Tools {
			exposed := ms.toolPrefix + tool.Name
			if owner, dup := seenTools[exposed]; dup {
				return fmt.Errorf("tool name collision %q between modules %q and %q", exposed, owner, ms.id)
			}
			seenTools[exposed] = ms.id
		}
		for _, rt := range desc.ResourceTemplates {
			if owner, dup := seenURIs[rt.URITemplate]; dup {
				return fmt.Errorf("resource template collision %q between modules %q and %q", rt.URITemplate, owner, ms.id)
			}
			seenURIs[rt.URITemplate] = ms.id
		}
	}
	return nil
}

func (h *Host) slotsForValidation(updatingID string) []managedSlot {
	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make([]managedSlot, len(h.slots))
	copy(out, h.slots)
	for _, ms := range out {
		if ms.id == updatingID {
			return out
		}
	}
	// Initial load case before updatingID is appended to h.slots.
	out = append(out, managedSlot{
		id:         updatingID,
		toolPrefix: h.prefixes[updatingID],
	})
	return out
}

func (h *Host) ensureAllLatest(ctx context.Context) {
	for _, ms := range h.slots {
		if err := ms.slot.EnsureLatest(ctx); err != nil {
			h.logger.WarnContext(ctx, "EnsureLatest error", "module", ms.id, "error", err.Error())
		}
	}
	if h.mwEngine != nil && h.mwEngine.EnsureAllLatest(ctx) {
		h.syncServerRegistry()
	}
}

func (h *Host) onSlotToolsChanged(moduleID string, newDesc abi.DescribeResponse) {
	var slot *updater.ModuleSlot
	h.mu.RLock()
	for _, ms := range h.slots {
		if ms.id == moduleID {
			slot = ms.slot
			break
		}
	}
	h.mu.RUnlock()

	desc := newDesc
	var scopes map[string][]string
	if slot != nil {
		if curDesc, curScopes, ok := slot.CurrentDescribeWithScopes(); ok {
			desc = curDesc
			scopes = curScopes
		}
	}

	h.mu.Lock()
	h.descs[moduleID] = desc
	h.toolScopes[moduleID] = scopes
	h.mu.Unlock()
	h.syncServerRegistry()
}

func (h *Host) syncServerRegistry() {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()

	h.mu.RLock()
	descs := make(map[string]abi.DescribeResponse, len(h.descs))
	maps.Copy(descs, h.descs)
	toolScopes := make(map[string]map[string][]string, len(h.toolScopes))
	maps.Copy(toolScopes, h.toolScopes)
	slots := make([]managedSlot, len(h.slots))
	copy(slots, h.slots)
	h.mu.RUnlock()

	var serverTools []server.ServerTool
	var serverTemplates []server.ServerResourceTemplate
	nextExposedMeta := make(map[string]exposedToolMeta)

	for _, ms := range slots {
		desc, ok := descs[ms.id]
		if !ok {
			continue
		}
		modScopes := toolScopes[ms.id]
		modTags := h.policy.Modules[ms.id].Tags
		for _, tool := range desc.Tools {
			exposedName := ms.toolPrefix + tool.Name
			rawName := tool.Name
			slotRef := ms.slot
			effScopes := modScopes[rawName]
			combinedTags := combineTags(modTags, tool.Tags)

			schema := tool.InputSchema
			if len(schema) == 0 {
				schema = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			mcpTool := mcp.NewToolWithRawSchema(exposedName, tool.Description, schema)
			mcpTool.Annotations = deriveMCPAnnotations(tool, effScopes)
			nextExposedMeta[exposedName] = exposedToolMeta{
				moduleID:        ms.id,
				rawName:         rawName,
				spec:            tool,
				effectiveScopes: slices.Clone(effScopes),
				tags:            combinedTags,
			}
			serverTools = append(serverTools, server.ServerTool{
				Tool:    mcpTool,
				Handler: h.makeToolHandler(slotRef, ms.id, exposedName, rawName),
			})
		}
		for _, rt := range desc.ResourceTemplates {
			slotRef := ms.slot
			opts := []mcp.ResourceTemplateOption{}
			if rt.Description != "" {
				opts = append(opts, mcp.WithTemplateDescription(rt.Description))
			}
			if rt.MIMEType != "" {
				opts = append(opts, mcp.WithTemplateMIMEType(rt.MIMEType))
			}
			tmpl := mcp.NewResourceTemplate(rt.URITemplate, rt.Name, opts...)
			serverTemplates = append(serverTemplates, server.ServerResourceTemplate{
				Template: tmpl,
				Handler:  h.makeResourceHandler(slotRef),
			})
		}
	}

	h.mu.Lock()
	h.exposedMeta = nextExposedMeta
	h.mu.Unlock()

	h.mcpServer.SetTools(serverTools...)
	h.mcpServer.SetResourceTemplates(serverTemplates...)
}

func combineTags(modTags, toolTags []string) []string {
	if len(modTags) == 0 && len(toolTags) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(modTags)+len(toolTags))
	out := make([]string, 0, len(modTags)+len(toolTags))
	for _, t := range modTags {
		if _, ok := seen[t]; !ok && t != "" {
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	for _, t := range toolTags {
		if _, ok := seen[t]; !ok && t != "" {
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

func (h *Host) filterTools(ctx context.Context, tools []mcp.Tool) []mcp.Tool {
	if h.mwEngine == nil || !h.mwEngine.HasFilterTools() || len(tools) == 0 {
		return tools
	}

	h.mu.RLock()
	metaSnap := make(map[string]exposedToolMeta, len(h.exposedMeta))
	maps.Copy(metaSnap, h.exposedMeta)
	h.mu.RUnlock()

	toolByName := make(map[string]mcp.Tool, len(tools))
	exposed := make([]abi.MWExposedTool, 0, len(tools))
	for _, t := range tools {
		toolByName[t.Name] = t
		em := metaSnap[t.Name]
		schema := t.RawInputSchema
		if len(schema) == 0 {
			schema, _ = json.Marshal(t.InputSchema)
		}
		exposed = append(exposed, abi.MWExposedTool{
			Name:            t.Name,
			ModuleID:        em.moduleID,
			RawName:         em.rawName,
			Description:     t.Description,
			InputSchema:     schema,
			EffectiveScopes: slices.Clone(em.effectiveScopes),
			Tags:            slices.Clone(em.tags),
			Annotations:     em.spec.Annotations,
		})
	}

	sid := resolveSessionID(ctx)
	callMeta := h.buildCallMeta(ctx, sid)
	filtered := h.mwEngine.FilterTools(ctx, sid, callMeta, exposed)

	out := make([]mcp.Tool, 0, len(filtered))
	for _, ft := range filtered {
		orig, ok := toolByName[ft.Name]
		if !ok {
			continue
		}
		em := metaSnap[ft.Name]
		orig.Description = ft.Description
		if len(ft.InputSchema) > 0 {
			orig.RawInputSchema = ft.InputSchema
			orig.InputSchema = mcp.ToolInputSchema{}
		}
		// Enforce REQ-006 safety clamping after middleware patches so a middleware
		// can never weaken readOnlyHint/destructiveHint invariants.
		clampedSpec := em.spec
		clampedSpec.Annotations = mergeClampedAnnotations(em.spec.Annotations, ft.Annotations)
		orig.Annotations = deriveMCPAnnotations(clampedSpec, em.effectiveScopes)
		out = append(out, orig)
	}
	return out
}

func mergeClampedAnnotations(orig, patched *abi.ToolAnnotations) *abi.ToolAnnotations {
	if patched == nil {
		return orig
	}
	merged := *patched
	if orig != nil && orig.ReadOnlyHint != nil && !*orig.ReadOnlyHint {
		merged.ReadOnlyHint = new(false)
	}
	if orig != nil && orig.DestructiveHint != nil && *orig.DestructiveHint {
		merged.DestructiveHint = new(true)
	}
	return &merged
}

func deriveMCPAnnotations(tool abi.ToolSpec, effectiveScopes []string) mcp.ToolAnnotation {
	allRead := len(effectiveScopes) > 0
	anyDelete := false
	for _, s := range effectiveScopes {
		if !abi.IsReadScope(s) {
			allRead = false
		}
		if abi.IsDeleteScope(s) {
			anyDelete = true
		}
	}

	readOnly := allRead
	if tool.Annotations != nil && tool.Annotations.ReadOnlyHint != nil && !*tool.Annotations.ReadOnlyHint {
		readOnly = false
	}

	destructive := false
	switch {
	case allRead:
		destructive = false
	case anyDelete:
		destructive = true
	case tool.Annotations != nil && tool.Annotations.DestructiveHint != nil:
		destructive = *tool.Annotations.DestructiveHint
	}

	ann := mcp.ToolAnnotation{
		ReadOnlyHint:    new(readOnly),
		DestructiveHint: new(destructive),
	}
	if tool.Annotations != nil {
		ann.Title = tool.Annotations.Title
		if tool.Annotations.IdempotentHint != nil {
			ann.IdempotentHint = new(*tool.Annotations.IdempotentHint)
		}
		if tool.Annotations.OpenWorldHint != nil {
			ann.OpenWorldHint = new(*tool.Annotations.OpenWorldHint)
		}
	}
	return ann
}

func (h *Host) makeToolHandler(slot *updater.ModuleSlot, moduleID, exposedName, rawToolName string) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		argsJSON, err := json.Marshal(req.GetArguments())
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("marshal arguments: %v", err)), nil
		}

		h.mu.RLock()
		em := h.exposedMeta[exposedName]
		h.mu.RUnlock()

		sid := resolveSessionID(ctx)
		callMeta := h.buildCallMeta(ctx, sid)
		res := h.mwEngine.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       sid,
			ModuleID:        moduleID,
			Tool:            exposedName,
			RawTool:         rawToolName,
			EffectiveScopes: slices.Clone(em.effectiveScopes),
			Tags:            slices.Clone(em.tags),
			Args:            argsJSON,
			Meta:            callMeta,
		}, func(callCtx context.Context, finalArgs json.RawMessage) (abi.CallToolResponse, error) {
			return slot.CallTool(callCtx, abi.CallToolRequest{
				Name:               rawToolName,
				Arguments:          finalArgs,
				PreCallMiddlewares: middleware.PreCallMiddlewaresFromContext(callCtx),
			})
		})

		mcpRes := toMCPCallToolResult(res.Response)
		if res.EscalateModel != "" {
			mcpRes.Meta = mcp.NewMetaFromMap(map[string]any{
				"escalate_model": res.EscalateModel,
			})
		}
		return mcpRes, nil
	}
}

func toMCPCallToolResult(resp abi.CallToolResponse) *mcp.CallToolResult {
	contents := make([]mcp.Content, 0, len(resp.Content))
	for _, block := range resp.Content {
		switch block.Type {
		case "image":
			contents = append(contents, mcp.ImageContent{
				Type:     "image",
				Data:     block.Data,
				MIMEType: block.MIMEType,
			})
		default:
			contents = append(contents, mcp.NewTextContent(block.Text))
		}
	}
	if len(contents) == 0 && resp.Error != "" {
		contents = append(contents, mcp.NewTextContent(resp.Error))
	}
	return &mcp.CallToolResult{
		Content: contents,
		IsError: resp.IsError,
	}
}

func (h *Host) makeResourceHandler(slot *updater.ModuleSlot) server.ResourceTemplateHandlerFunc {
	return func(ctx context.Context, req mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
		resp, err := slot.ReadResource(ctx, abi.ReadResourceRequest{URI: req.Params.URI})
		if err != nil {
			return nil, err
		}
		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}
		out := make([]mcp.ResourceContents, 0, len(resp.Contents))
		for _, c := range resp.Contents {
			if c.BlobBase64 != "" {
				out = append(out, mcp.BlobResourceContents{
					URI:      c.URI,
					MIMEType: c.MIMEType,
					Blob:     c.BlobBase64,
				})
				continue
			}
			out = append(out, mcp.TextResourceContents{
				URI:      c.URI,
				MIMEType: c.MIMEType,
				Text:     c.Text,
			})
		}
		return out, nil
	}
}

// ServeStdio serves MCP JSON-RPC over stdin/stdout until ctx is cancelled or EOF.
func (h *Host) ServeStdio(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	errLog := slog.NewLogLogger(h.logger.Handler(), slog.LevelError)
	srv := server.NewStdioServer(h.mcpServer)
	server.WithErrorLogger(errLog)(srv)
	server.WithStdioContextFunc(withStdioTransport)(srv)
	return srv.Listen(ctx, stdin, stdout)
}

// HTTPHandler returns an http.Handler serving MCP Streamable HTTP at endpointPath.
func (h *Host) HTTPHandler(endpointPath string) http.Handler {
	if endpointPath == "" {
		endpointPath = "/mcp"
	}
	return server.NewStreamableHTTPServer(
		h.mcpServer,
		server.WithEndpointPath(endpointPath),
		server.WithHTTPContextFunc(h.httpContextFunc),
	)
}

// ServeHTTP listens on addr, serves Streamable HTTP at endpointPath, and shuts down gracefully on ctx.Done().
func (h *Host) ServeHTTP(ctx context.Context, addr, endpointPath string) error {
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	if endpointPath == "" {
		endpointPath = "/mcp"
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	return h.ServeListener(ctx, ln, endpointPath)
}

// ServeListener serves Streamable HTTP on an already-bound net.Listener.
func (h *Host) ServeListener(ctx context.Context, ln net.Listener, endpointPath string) error {
	if endpointPath == "" {
		endpointPath = "/mcp"
	}
	streamable := server.NewStreamableHTTPServer(
		h.mcpServer,
		server.WithEndpointPath(endpointPath),
		server.WithHTTPContextFunc(h.httpContextFunc),
	)
	httpSrv := &http.Server{
		Handler:           streamable,
		ReadHeaderTimeout: 10 * time.Second,
	}

	h.logger.InfoContext(ctx, "serving MCP Streamable HTTP",
		"addr", ln.Addr().String(),
		"endpoint", endpointPath,
	)

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		_ = streamable.Shutdown(shutCtx)
		srvErr := <-errCh
		if errors.Is(srvErr, http.ErrServerClosed) {
			return nil
		}
		return srvErr
	case srvErr := <-errCh:
		if errors.Is(srvErr, http.ErrServerClosed) {
			return nil
		}
		return srvErr
	}
}

// Close drains and closes all managed module slots.
func (h *Host) Close(ctx context.Context) error {
	h.mu.Lock()
	if h.closing {
		h.mu.Unlock()
		return nil
	}
	h.closing = true
	slots := make([]managedSlot, len(h.slots))
	copy(slots, h.slots)
	h.mu.Unlock()

	var firstErr error
	for _, ms := range slots {
		if err := ms.slot.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if h.mwEngine != nil {
		if err := h.mwEngine.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
