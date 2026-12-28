package runtime

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"

	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/internal/httpbridge"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

const (
	defaultMaxMemoryMB uint32 = 128
	pagesPerMiB        uint32 = 16
	defaultCallTimeout        = 60 * time.Second
)

var defaultCompilationCache = wazero.NewCompilationCache()

// Mount configures a preopened WASI filesystem directory for the guest module.
type Mount struct {
	HostPath  string
	GuestPath string
	ReadOnly  bool
}

// HostHandlers provides the host-side callbacks backing mcpwasi imports.
type HostHandlers struct {
	HTTP     func(ctx context.Context, req abi.HTTPRequest) abi.HTTPResponse
	HTTPOpen func(ctx context.Context, req abi.HTTPRequest) (*httpbridge.Stream, abi.HTTPOpenResponse)
	Config   func(ctx context.Context, key string) (string, bool)
	Log      func(ctx context.Context, level uint32, msg string)
	Scrub    func(text string) string
}

// Config configures a wazero Reactor Module instance.
type Config struct {
	ModuleID         string
	MaxMemoryMB      uint32
	CallTimeout      time.Duration
	Mounts           []Mount
	Handlers         HostHandlers
	CompilationCache *CompilationCache
	Logger           *slog.Logger
}

// Module wraps a compiled wazero Wasm module and manages a single-threaded
// wasip1 Reactor instance with memory limits, timeouts, and automatic taint recovery.
type Module struct {
	cfg      Config
	logger   *slog.Logger
	rt       wazero.Runtime
	compiled wazero.CompiledModule
	bufs     *hostBufStore
	streams  *httpStreamStore

	callMu     sync.Mutex
	closed     bool
	inst       api.Module
	hasInit    bool
	savedReq   abi.InitRequest
	activeDone atomic.Pointer[<-chan struct{}]
}

// NewModule compiles wasmBytes, instantiates host modules, starts the wasip1 Reactor
// (_initialize), and verifies ABI version compatibility.
func NewModule(ctx context.Context, wasmBytes []byte, cfg Config) (*Module, error) {
	if cfg.MaxMemoryMB == 0 {
		cfg.MaxMemoryMB = defaultMaxMemoryMB
	}
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = defaultCallTimeout
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	maxPages := cfg.MaxMemoryMB * pagesPerMiB
	rtCfg := wazero.NewRuntimeConfig().
		WithCompilationCache(cfg.CompilationCache.Raw()).
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(maxPages)
	rt := wazero.NewRuntimeWithConfig(ctx, rtCfg)

	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("instantiate wasi_snapshot_preview1: %w", err)
	}

	bufs := newHostBufStore()
	streams := newHTTPStreamStore()
	if err := instantiateHostModule(ctx, rt, bufs, streams, cfg, logger); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("instantiate mcpwasi host module: %w", err)
	}

	compiled, err := rt.CompileModule(ctx, wasmBytes)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("compile wasm module: %w", err)
	}

	m := &Module{
		cfg:      cfg,
		logger:   logger,
		rt:       rt,
		compiled: compiled,
		bufs:     bufs,
		streams:  streams,
	}

	if err := m.instantiateLocked(ctx); err != nil {
		_ = m.Close(ctx)
		return nil, err
	}

	return m, nil
}

func instantiateHostModule(
	ctx context.Context,
	rt wazero.Runtime,
	bufs *hostBufStore,
	streams *httpStreamStore,
	cfg Config,
	logger *slog.Logger,
) error {
	builder := rt.NewHostModuleBuilder(abi.HostModuleName)

	builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(fnCtx context.Context, mod api.Module, stack []uint64) {
			reqPtr := api.DecodeU32(stack[0])
			reqLen := api.DecodeU32(stack[1])
			stack[0] = handleHostHTTP(fnCtx, mod, bufs, cfg.Handlers, logger, reqPtr, reqLen)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export(abi.ImportHTTPRequest)

	builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(fnCtx context.Context, mod api.Module, stack []uint64) {
			reqPtr := api.DecodeU32(stack[0])
			reqLen := api.DecodeU32(stack[1])
			stack[0] = handleHostHTTPOpen(fnCtx, mod, bufs, streams, cfg.Handlers, logger, reqPtr, reqLen)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export(abi.ImportHTTPOpen)

	builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(fnCtx context.Context, mod api.Module, stack []uint64) {
			streamID := api.DecodeU32(stack[0])
			dstPtr := api.DecodeU32(stack[1])
			dstLen := api.DecodeU32(stack[2])
			timeoutMS := api.DecodeU32(stack[3])
			stack[0] = handleHostHTTPRead(fnCtx, mod, streams, cfg.Handlers, streamID, dstPtr, dstLen, timeoutMS)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export(abi.ImportHTTPRead)

	builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(_ context.Context, _ api.Module, stack []uint64) {
			streams.Close(api.DecodeU32(stack[0]))
		}), []api.ValueType{api.ValueTypeI32}, nil).
		Export(abi.ImportHTTPClose)

	builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(fnCtx context.Context, mod api.Module, stack []uint64) {
			keyPtr := api.DecodeU32(stack[0])
			keyLen := api.DecodeU32(stack[1])
			stack[0] = handleHostConfigGet(fnCtx, mod, bufs, cfg.Handlers, keyPtr, keyLen)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export(abi.ImportConfigGet)

	builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(_ context.Context, mod api.Module, stack []uint64) {
			handle := api.DecodeU32(stack[0])
			dstPtr := api.DecodeU32(stack[1])
			dstLen := api.DecodeU32(stack[2])
			stack[0] = api.EncodeU32(handleReadHostBuf(mod, bufs, handle, dstPtr, dstLen))
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI32}).
		Export(abi.ImportReadHostBuf)

	builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(fnCtx context.Context, mod api.Module, stack []uint64) {
			level := api.DecodeU32(stack[0])
			msgPtr := api.DecodeU32(stack[1])
			msgLen := api.DecodeU32(stack[2])
			handleHostLog(fnCtx, mod, cfg.Handlers, logger, cfg.ModuleID, level, msgPtr, msgLen)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, nil).
		Export(abi.ImportLog)

	_, err := builder.Instantiate(ctx)
	return err
}

func handleHostHTTP(
	ctx context.Context,
	mod api.Module,
	bufs *hostBufStore,
	handlers HostHandlers,
	logger *slog.Logger,
	reqPtr, reqLen uint32,
) uint64 {
	resp := executeHostHTTP(ctx, mod, handlers, reqPtr, reqLen)
	if resp.Error != "" && handlers.Scrub != nil {
		resp.Error = handlers.Scrub(resp.Error)
	}
	rawResp, err := json.Marshal(resp)
	if err != nil {
		logger.ErrorContext(ctx, "failed to marshal HTTPResponse", "error", err.Error())
		return 0
	}
	handle, ok := bufs.Put(rawResp)
	if !ok {
		return 0
	}
	return abi.PackPtrLen(handle, lenUint32(rawResp))
}

func executeHostHTTP(
	ctx context.Context,
	mod api.Module,
	handlers HostHandlers,
	reqPtr, reqLen uint32,
) abi.HTTPResponse {
	rawReq, ok := mod.Memory().Read(reqPtr, reqLen)
	if !ok {
		return abi.HTTPResponse{Error: "invalid guest memory pointer for http_request"}
	}
	var req abi.HTTPRequest
	if err := json.Unmarshal(rawReq, &req); err != nil {
		return abi.HTTPResponse{Error: fmt.Sprintf("invalid http_request JSON: %v", err)}
	}
	if handlers.HTTP == nil {
		return abi.HTTPResponse{Error: "http_request denied by policy: no HTTP capability enabled"}
	}
	return handlers.HTTP(ctx, req)
}

func handleHostHTTPOpen(
	ctx context.Context,
	mod api.Module,
	bufs *hostBufStore,
	streams *httpStreamStore,
	handlers HostHandlers,
	logger *slog.Logger,
	reqPtr, reqLen uint32,
) uint64 {
	resp := executeHostHTTPOpen(ctx, mod, streams, handlers, reqPtr, reqLen)
	if resp.Error != "" && handlers.Scrub != nil {
		resp.Error = handlers.Scrub(resp.Error)
	}
	rawResp, err := json.Marshal(resp)
	if err != nil {
		logger.ErrorContext(ctx, "failed to marshal HTTPOpenResponse", "error", err.Error())
		return 0
	}
	handle, ok := bufs.Put(rawResp)
	if !ok {
		if resp.StreamID != 0 {
			streams.Close(resp.StreamID)
		}
		return 0
	}
	return abi.PackPtrLen(handle, lenUint32(rawResp))
}

func executeHostHTTPOpen(
	ctx context.Context,
	mod api.Module,
	streams *httpStreamStore,
	handlers HostHandlers,
	reqPtr, reqLen uint32,
) abi.HTTPOpenResponse {
	rawReq, ok := mod.Memory().Read(reqPtr, reqLen)
	if !ok {
		return abi.HTTPOpenResponse{Error: "invalid guest memory pointer for http_open"}
	}
	var req abi.HTTPRequest
	if err := json.Unmarshal(rawReq, &req); err != nil {
		return abi.HTTPOpenResponse{Error: fmt.Sprintf("invalid http_open JSON: %v", err)}
	}
	if handlers.HTTPOpen == nil {
		return abi.HTTPOpenResponse{Error: "http_open denied by policy: no HTTP capability enabled"}
	}
	if !streams.HasCapacity() {
		return abi.HTTPOpenResponse{Error: fmt.Sprintf("max open HTTP streams exceeded (%d)", maxOpenHTTPStreams)}
	}
	st, resp := handlers.HTTPOpen(ctx, req)
	if resp.Error != "" || st == nil {
		if st != nil {
			st.Close()
		}
		if resp.Error == "" {
			resp.Error = "http_open returned nil stream"
		}
		return resp
	}
	id, ok := streams.Put(st)
	if !ok {
		st.Close()
		return abi.HTTPOpenResponse{Error: fmt.Sprintf("max open HTTP streams exceeded (%d)", maxOpenHTTPStreams)}
	}
	resp.StreamID = id
	return resp
}

func writeHostReadError(mod api.Module, handlers HostHandlers, status uint32, dstPtr, dstLen uint32, errMsg string) uint64 {
	if handlers.Scrub != nil {
		errMsg = handlers.Scrub(errMsg)
	}
	errBytes := truncateUTF8(errMsg, int(min(dstLen, maxHTTPReadScratchBytes)))
	if len(errBytes) > 0 && dstPtr != 0 {
		if !mod.Memory().Write(dstPtr, errBytes) {
			return abi.PackPtrLen(status, 0)
		}
	}
	return abi.PackPtrLen(status, lenUint32(errBytes))
}

func handleHostHTTPRead(
	ctx context.Context,
	mod api.Module,
	streams *httpStreamStore,
	handlers HostHandlers,
	streamID, dstPtr, dstLen, timeoutMS uint32,
) uint64 {
	if dstPtr == 0 || dstLen == 0 {
		return writeHostReadError(mod, handlers, abi.HTTPReadError, dstPtr, dstLen, "invalid guest destination buffer")
	}
	st, ok := streams.Get(streamID)
	if !ok {
		return writeHostReadError(mod, handlers, abi.HTTPReadError, dstPtr, dstLen, "invalid or closed http stream handle")
	}

	readLen := min(dstLen, maxHTTPReadScratchBytes)
	scratch := make([]byte, readLen)
	n, status, errMsg := st.Read(ctx, scratch, time.Duration(timeoutMS)*time.Millisecond)

	switch status {
	case abi.HTTPReadOK:
		if !mod.Memory().Write(dstPtr, scratch[:n]) {
			streams.Close(streamID)
			return abi.PackPtrLen(abi.HTTPReadError, 0)
		}
		return abi.PackPtrLen(abi.HTTPReadOK, lenUint32(scratch[:n]))
	case abi.HTTPReadEOF:
		streams.Close(streamID)
		if n > 0 && !mod.Memory().Write(dstPtr, scratch[:n]) {
			return abi.PackPtrLen(abi.HTTPReadError, 0)
		}
		return abi.PackPtrLen(abi.HTTPReadEOF, lenUint32(scratch[:n]))
	case abi.HTTPReadTimeout:
		return abi.PackPtrLen(abi.HTTPReadTimeout, 0)
	default:
		streams.Close(streamID)
		return writeHostReadError(mod, handlers, status, dstPtr, dstLen, errMsg)
	}
}

func handleHostConfigGet(
	ctx context.Context,
	mod api.Module,
	bufs *hostBufStore,
	handlers HostHandlers,
	keyPtr, keyLen uint32,
) uint64 {
	if handlers.Config == nil {
		return 0
	}
	keyBytes, ok := mod.Memory().Read(keyPtr, keyLen)
	if !ok {
		return 0
	}
	val, found := handlers.Config(ctx, string(keyBytes))
	if !found {
		return 0
	}
	data := []byte(val)
	handle, ok := bufs.Put(data)
	if !ok {
		return 0
	}
	return abi.PackPtrLen(handle, lenUint32(data))
}

func handleReadHostBuf(mod api.Module, bufs *hostBufStore, handle, dstPtr, dstLen uint32) uint32 {
	data, ok := bufs.Take(handle)
	if !ok || len(data) == 0 || dstPtr == 0 || dstLen == 0 {
		return 0
	}
	n := min(len(data), int(dstLen))
	if !mod.Memory().Write(dstPtr, data[:n]) {
		return 0
	}
	return lenUint32(data[:n])
}

func handleHostLog(
	ctx context.Context,
	mod api.Module,
	handlers HostHandlers,
	logger *slog.Logger,
	moduleID string,
	level, msgPtr, msgLen uint32,
) {
	raw, ok := mod.Memory().Read(msgPtr, msgLen)
	if !ok {
		return
	}
	msg := string(raw)
	if handlers.Scrub != nil {
		msg = handlers.Scrub(msg)
	}
	if handlers.Log != nil {
		handlers.Log(ctx, level, msg)
		return
	}
	switch level {
	case abi.LogDebug:
		logger.DebugContext(ctx, "guest log", "module", moduleID, "msg", msg)
	case abi.LogWarn:
		logger.WarnContext(ctx, "guest log", "module", moduleID, "msg", msg)
	case abi.LogError:
		logger.ErrorContext(ctx, "guest log", "module", moduleID, "msg", msg)
	default:
		logger.InfoContext(ctx, "guest log", "module", moduleID, "msg", msg)
	}
}

func (m *Module) withActiveDone(ctx context.Context) func() {
	done := ctx.Done()
	prev := m.activeDone.Swap(&done)
	return func() {
		m.activeDone.Store(prev)
	}
}

func (m *Module) nanosleep(ns int64) {
	if ns <= 0 {
		return
	}
	timer := time.NewTimer(time.Duration(ns))
	defer timer.Stop()
	if donePtr := m.activeDone.Load(); donePtr != nil && *donePtr != nil {
		select {
		case <-timer.C:
		case <-*donePtr:
		}
		return
	}
	<-timer.C
}

func (m *Module) buildModuleConfig() wazero.ModuleConfig {
	fsCfg := wazero.NewFSConfig()
	for _, mt := range m.cfg.Mounts {
		if mt.ReadOnly {
			fsCfg = fsCfg.WithReadOnlyDirMount(mt.HostPath, mt.GuestPath)
		} else {
			fsCfg = fsCfg.WithDirMount(mt.HostPath, mt.GuestPath)
		}
	}

	return wazero.NewModuleConfig().
		WithName(m.cfg.ModuleID).
		WithStartFunctions(abi.ExportInitialize).
		WithFSConfig(fsCfg).
		WithSysWalltime().
		WithSysNanotime().
		WithNanosleep(m.nanosleep).
		WithRandSource(rand.Reader).
		WithStdout(io.Discard).
		WithStderr(io.Discard)
}

func (m *Module) instantiateLocked(ctx context.Context) error {
	callCtx, cancel := context.WithTimeout(ctx, m.cfg.CallTimeout)
	defer cancel()
	defer m.withActiveDone(callCtx)()

	inst, err := m.rt.InstantiateModule(callCtx, m.compiled, m.buildModuleConfig())
	if err != nil {
		return fmt.Errorf("instantiate reactor module: %w", err)
	}

	abiFn := inst.ExportedFunction(abi.ExportABIVersion)
	if abiFn == nil {
		_ = inst.Close(ctx)
		return fmt.Errorf("missing export %s", abi.ExportABIVersion)
	}
	res, err := abiFn.Call(callCtx)
	if err != nil {
		_ = inst.Close(ctx)
		return fmt.Errorf("call %s: %w", abi.ExportABIVersion, err)
	}
	if len(res) != 1 || api.DecodeU32(res[0]) != abi.Version {
		_ = inst.Close(ctx)
		return errors.New("unsupported guest ABI version")
	}

	m.inst = inst
	if m.hasInit {
		if _, err := m.callJSONExportLocked(callCtx, abi.ExportInit, m.savedReq); err != nil {
			_ = m.inst.Close(ctx)
			m.inst = nil
			return fmt.Errorf("replay %s after recovery: %w", abi.ExportInit, err)
		}
	}
	return nil
}

func (m *Module) ensureInstanceLocked(ctx context.Context) error {
	if m.closed {
		return errors.New("module is closed")
	}
	if m.inst != nil {
		return nil
	}
	m.logger.InfoContext(ctx, "re-instantiating tainted wasm module", "module", m.cfg.ModuleID)
	return m.instantiateLocked(ctx)
}

func (m *Module) taintLocked(ctx context.Context) {
	m.streams.CloseAll()
	m.bufs.Clear()
	if m.inst != nil {
		_ = m.inst.Close(ctx)
		m.inst = nil
	}
}

func (m *Module) callJSONExportLocked(ctx context.Context, exportName string, payload any) ([]byte, error) {
	if err := m.ensureInstanceLocked(ctx); err != nil {
		return nil, err
	}
	defer m.streams.CloseAll()

	fn := m.inst.ExportedFunction(exportName)
	if fn == nil {
		return nil, fmt.Errorf("export %s not found", exportName)
	}
	allocFn := m.inst.ExportedFunction(abi.ExportAlloc)
	deallocFn := m.inst.ExportedFunction(abi.ExportDealloc)
	if allocFn == nil || deallocFn == nil {
		return nil, errors.New("missing mcp_alloc/mcp_dealloc exports")
	}

	callCtx, cancel := context.WithTimeout(ctx, m.cfg.CallTimeout)
	defer cancel()
	defer m.withActiveDone(callCtx)()

	var args []uint64
	if payload != nil {
		reqBytes, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("marshal %s request: %w", exportName, err)
		}
		reqPtr, reqSize, err := m.allocAndWrite(callCtx, allocFn, reqBytes)
		if err != nil {
			m.taintLocked(ctx)
			return nil, err
		}
		defer m.safeDealloc(ctx, deallocFn, reqPtr, reqSize)
		args = []uint64{api.EncodeU32(reqPtr), api.EncodeU32(reqSize)}
	}

	results, err := fn.Call(callCtx, args...)
	if err != nil {
		m.taintLocked(ctx)
		return nil, fmt.Errorf("wasm call %s failed: %w", exportName, err)
	}
	if len(results) != 1 {
		return nil, fmt.Errorf("unexpected result count from %s: %d", exportName, len(results))
	}

	respPtr, respSize := abi.UnpackPtrLen(results[0])
	if respPtr == 0 && respSize == 0 {
		return nil, nil
	}
	defer m.safeDealloc(ctx, deallocFn, respPtr, respSize)

	rawResp, ok := m.inst.Memory().Read(respPtr, respSize)
	if !ok {
		return nil, fmt.Errorf("invalid guest response pointer from %s", exportName)
	}
	out := make([]byte, len(rawResp))
	copy(out, rawResp)
	return out, nil
}

func (m *Module) allocAndWrite(ctx context.Context, allocFn api.Function, data []byte) (uint32, uint32, error) {
	size := lenUint32(data)
	if size == 0 {
		return 0, 0, nil
	}
	res, err := allocFn.Call(ctx, api.EncodeU32(size))
	if err != nil {
		return 0, 0, fmt.Errorf("mcp_alloc(%d): %w", size, err)
	}
	ptr := api.DecodeU32(res[0])
	if ptr == 0 || !m.inst.Memory().Write(ptr, data) {
		return 0, 0, fmt.Errorf("failed writing %d bytes to guest ptr %d", size, ptr)
	}
	return ptr, size, nil
}

func (m *Module) safeDealloc(ctx context.Context, deallocFn api.Function, ptr, size uint32) {
	if ptr == 0 || m.inst == nil {
		return
	}
	deallocCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	defer m.withActiveDone(deallocCtx)()
	_, _ = deallocFn.Call(deallocCtx, api.EncodeU32(ptr), api.EncodeU32(size))
}

// Describe queries the guest's metadata, tools, and resource templates.
func (m *Module) Describe(ctx context.Context) (abi.DescribeResponse, error) {
	m.callMu.Lock()
	defer m.callMu.Unlock()

	raw, err := m.callJSONExportLocked(ctx, abi.ExportDescribe, nil)
	if err != nil {
		return abi.DescribeResponse{}, err
	}
	var resp abi.DescribeResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return abi.DescribeResponse{}, fmt.Errorf("unmarshal DescribeResponse: %w", err)
	}
	return resp, nil
}

// Init sends allowed non-secret config to mcp_init and remembers it for taint recovery.
func (m *Module) Init(ctx context.Context, req abi.InitRequest) (abi.InitResponse, error) {
	m.callMu.Lock()
	defer m.callMu.Unlock()

	raw, err := m.callJSONExportLocked(ctx, abi.ExportInit, req)
	if err != nil {
		return abi.InitResponse{}, err
	}
	var resp abi.InitResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return abi.InitResponse{}, fmt.Errorf("unmarshal InitResponse: %w", err)
	}
	if !resp.OK {
		return resp, fmt.Errorf("guest init failed: %s", resp.Error)
	}

	cp := make(map[string]string, len(req.Config))
	maps.Copy(cp, req.Config)
	var savedCaps *abi.HostCapabilities
	if req.HostCapabilities != nil {
		c := *req.HostCapabilities
		savedCaps = &c
	}
	m.savedReq = abi.InitRequest{
		Config:           cp,
		GrantedScopes:    slices.Clone(req.GrantedScopes),
		HostCapabilities: savedCaps,
	}
	m.hasInit = true
	return resp, nil
}

// CallTool executes a guest tool and optionally scrubs output via HostHandlers.Scrub.
func (m *Module) CallTool(ctx context.Context, req abi.CallToolRequest) (abi.CallToolResponse, error) {
	m.callMu.Lock()
	defer m.callMu.Unlock()

	raw, err := m.callJSONExportLocked(ctx, abi.ExportCallTool, req)
	if err != nil {
		errMsg := err.Error()
		if m.cfg.Handlers.Scrub != nil {
			errMsg = m.cfg.Handlers.Scrub(errMsg)
		}
		return abi.CallToolResponse{}, errors.New(errMsg)
	}
	var resp abi.CallToolResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return abi.CallToolResponse{}, fmt.Errorf("unmarshal CallToolResponse: %w", err)
	}
	m.scrubToolResponse(&resp)
	return resp, nil
}

func (m *Module) scrubToolResponse(resp *abi.CallToolResponse) {
	if m.cfg.Handlers.Scrub == nil {
		return
	}
	dlp.ScrubCallToolResponse(resp, m.cfg.Handlers.Scrub)
}

// ReadResource reads a resource matching a guest resource template.
func (m *Module) ReadResource(ctx context.Context, req abi.ReadResourceRequest) (abi.ReadResourceResponse, error) {
	m.callMu.Lock()
	defer m.callMu.Unlock()

	raw, err := m.callJSONExportLocked(ctx, abi.ExportReadResource, req)
	if err != nil {
		return abi.ReadResourceResponse{}, err
	}
	var resp abi.ReadResourceResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return abi.ReadResourceResponse{}, fmt.Errorf("unmarshal ReadResourceResponse: %w", err)
	}
	if m.cfg.Handlers.Scrub != nil {
		if resp.Error != "" {
			resp.Error = m.cfg.Handlers.Scrub(resp.Error)
		}
		for i := range resp.Contents {
			if resp.Contents[i].Text != "" {
				resp.Contents[i].Text = m.cfg.Handlers.Scrub(resp.Contents[i].Text)
			}
		}
	}
	return resp, nil
}

// Close closes the underlying wazero Runtime and releases all linear memory.
func (m *Module) Close(ctx context.Context) error {
	m.callMu.Lock()
	defer m.callMu.Unlock()

	if m.closed {
		return nil
	}
	m.closed = true
	m.streams.CloseAll()
	m.bufs.Clear()
	m.inst = nil
	return m.rt.Close(ctx)
}
