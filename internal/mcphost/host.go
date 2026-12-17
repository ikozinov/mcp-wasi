package mcphost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/engine"
	pkgmw "github.com/ikozinov/mcp-wasi/pkg/middleware"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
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

// Host is a thin MCP JSON-RPC transport adapter (stdio & Streamable HTTP) over *engine.Engine.
type Host struct {
	eng       *engine.Engine
	logger    *slog.Logger
	mcpServer *server.MCPServer

	syncMu  sync.Mutex
	mu      sync.Mutex
	closing bool
}

// NewHost initializes the underlying Engine (fail-closed) and builds the MCPServer.
func NewHost(ctx context.Context, cfg Config) (*Host, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	engMode := engine.ModeGateway
	if cfg.Mode == ModeSingle {
		engMode = engine.ModeSingle
	}

	eng, err := engine.New(ctx, engine.Config{
		Mode:                engMode,
		Policy:              cfg.Policy,
		SingleModuleID:      cfg.SingleModuleID,
		HTTPTransport:       cfg.HTTPTransport,
		ApprovalHandler:     cfg.ApprovalHandler,
		AuditSink:           cfg.AuditSink,
		ResponseCache:       cfg.ResponseCache,
		WorkspaceSpillStore: cfg.WorkspaceSpillStore,
		Logger:              logger,
	})
	if err != nil {
		return nil, err
	}

	h := &Host{
		eng:    eng,
		logger: logger,
	}

	hooks := &server.Hooks{}
	hooks.AddBeforeListTools(func(hookCtx context.Context, _ any, _ *mcp.ListToolsRequest) {
		h.eng.EnsureAllLatest(hookCtx)
	})
	hooks.AddBeforeCallTool(func(hookCtx context.Context, _ any, _ *mcp.CallToolRequest) {
		h.eng.EnsureAllLatest(hookCtx)
	})
	hooks.AddBeforeListResourceTemplates(func(hookCtx context.Context, _ any, _ *mcp.ListResourceTemplatesRequest) {
		h.eng.EnsureAllLatest(hookCtx)
	})
	hooks.AddBeforeReadResource(func(hookCtx context.Context, _ any, _ *mcp.ReadResourceRequest) {
		h.eng.EnsureAllLatest(hookCtx)
	})
	hooks.AddOnUnregisterSession(func(_ context.Context, session server.ClientSession) {
		if session != nil {
			h.eng.CleanupSession(session.SessionID())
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

	baseCtx := context.WithoutCancel(ctx)
	h.eng.OnCatalogChanged(func() {
		h.syncServerRegistry(baseCtx)
	})
	h.syncServerRegistry(ctx)
	return h, nil
}

func (h *Host) syncServerRegistry(ctx context.Context) {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()

	baseTools := h.eng.BaseTools()
	metaTools := h.eng.MetaTools()
	serverTools := make([]server.ServerTool, 0, len(baseTools)+len(metaTools))
	for _, td := range baseTools {
		serverTools = append(serverTools, server.ServerTool{
			Tool:    toMCPTool(td),
			Handler: h.makeToolHandler(td.Name),
		})
	}
	for _, td := range metaTools {
		serverTools = append(serverTools, server.ServerTool{
			Tool:    toMCPTool(td),
			Handler: h.makeToolHandler(td.Name),
		})
	}

	templates := h.eng.ListResourceTemplates(ctx)
	serverTemplates := make([]server.ServerResourceTemplate, 0, len(templates))
	resHandler := h.makeResourceHandler()
	for _, rt := range templates {
		var opts []mcp.ResourceTemplateOption
		if rt.Description != "" {
			opts = append(opts, mcp.WithTemplateDescription(rt.Description))
		}
		if rt.MIMEType != "" {
			opts = append(opts, mcp.WithTemplateMIMEType(rt.MIMEType))
		}
		serverTemplates = append(serverTemplates, server.ServerResourceTemplate{
			Template: mcp.NewResourceTemplate(rt.URITemplate, rt.Name, opts...),
			Handler:  resHandler,
		})
	}

	h.mcpServer.SetTools(serverTools...)
	h.mcpServer.SetResourceTemplates(serverTemplates...)
}

func toMCPTool(td engine.ToolDescriptor) mcp.Tool {
	schema := td.InputSchema
	if len(schema) == 0 {
		schema = json.RawMessage(`{"type":"object","properties":{}}`)
	}
	tool := mcp.NewToolWithRawSchema(td.Name, td.Description, schema)
	tool.Annotations = toMCPAnnotations(td.Annotations)
	return tool
}

func toMCPAnnotations(in *abi.ToolAnnotations) mcp.ToolAnnotation {
	if in == nil {
		return mcp.ToolAnnotation{}
	}
	ann := mcp.ToolAnnotation{Title: in.Title}
	if in.ReadOnlyHint != nil {
		ann.ReadOnlyHint = new(*in.ReadOnlyHint)
	}
	if in.DestructiveHint != nil {
		ann.DestructiveHint = new(*in.DestructiveHint)
	}
	if in.IdempotentHint != nil {
		ann.IdempotentHint = new(*in.IdempotentHint)
	}
	if in.OpenWorldHint != nil {
		ann.OpenWorldHint = new(*in.OpenWorldHint)
	}
	return ann
}

func (h *Host) filterTools(ctx context.Context, tools []mcp.Tool) []mcp.Tool {
	if (!h.eng.HasFilterTools() && !h.eng.HasDiscovery()) || len(tools) == 0 {
		return tools
	}

	baseByName := make(map[string]engine.ToolDescriptor)
	for _, td := range h.eng.BaseTools() {
		baseByName[td.Name] = td
	}
	for _, td := range h.eng.MetaTools() {
		baseByName[td.Name] = td
	}

	toolByName := make(map[string]mcp.Tool, len(tools))
	descs := make([]engine.ToolDescriptor, 0, len(tools))
	for _, t := range tools {
		toolByName[t.Name] = t
		if td, ok := baseByName[t.Name]; ok {
			descs = append(descs, td)
		} else {
			schema := t.RawInputSchema
			if len(schema) == 0 {
				schema, _ = json.Marshal(t.InputSchema)
			}
			descs = append(descs, engine.ToolDescriptor{
				Name:        t.Name,
				Description: t.Description,
				InputSchema: schema,
			})
		}
	}

	sid := resolveSessionID(ctx)
	callMeta := h.buildCallMeta(ctx, sid)
	filtered := h.eng.FilterTools(ctx, sid, callMeta, descs)

	out := make([]mcp.Tool, 0, len(filtered))
	for _, ft := range filtered {
		orig, ok := toolByName[ft.Name]
		if !ok {
			continue
		}
		orig.Description = ft.Description
		if len(ft.InputSchema) > 0 {
			orig.RawInputSchema = ft.InputSchema
			orig.InputSchema = mcp.ToolInputSchema{}
		}
		orig.Annotations = toMCPAnnotations(ft.Annotations)
		out = append(out, orig)
	}
	return out
}

func (h *Host) makeToolHandler(exposedName string) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		argsJSON, err := json.Marshal(req.GetArguments())
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("marshal arguments: %v", err)), nil
		}

		sid := resolveSessionID(ctx)
		callMeta := h.buildCallMeta(ctx, sid)
		res := h.eng.CallTool(ctx, engine.CallRequest{
			SessionID: sid,
			Tool:      exposedName,
			Arguments: argsJSON,
			Meta:      callMeta,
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

func (h *Host) makeResourceHandler() server.ResourceTemplateHandlerFunc {
	return func(ctx context.Context, req mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
		resp, err := h.eng.ReadResourceForSession(ctx, resolveSessionID(ctx), req.Params.URI)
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

// Close drains and closes the underlying Engine.
func (h *Host) Close(ctx context.Context) error {
	h.mu.Lock()
	if h.closing {
		h.mu.Unlock()
		return nil
	}
	h.closing = true
	h.mu.Unlock()

	return h.eng.Close(ctx)
}
