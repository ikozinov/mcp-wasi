//go:build wasm

package guest

import (
	"encoding/json"
	"errors"
	"math"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

//go:wasmimport mcpwasi http_request
func hostHTTPRequest(reqPtr, reqLen uint32) uint64

//go:wasmimport mcpwasi http_open
func hostHTTPOpen(reqPtr, reqLen uint32) uint64

//go:wasmimport mcpwasi http_read
func hostHTTPRead(streamID, dstPtr, dstLen, timeoutMS uint32) uint64

//go:wasmimport mcpwasi http_close
func hostHTTPClose(streamID uint32)

//go:wasmimport mcpwasi config_get
func hostConfigGet(keyPtr, keyLen uint32) uint64

//go:wasmimport mcpwasi read_host_buf
func hostReadHostBuf(handle, dstPtr, dstLen uint32) uint32

//go:wasmimport mcpwasi log
func hostLog(level, msgPtr, msgLen uint32)

var (
	pinnedMu sync.Mutex
	pinned   = make(map[uint32][]byte)
)

//nolint:gosec // G103: linear memory pointer extraction is required by the Wasm ABI.
func slicePtr(b []byte) uint32 {
	if len(b) == 0 {
		return 0
	}
	return uint32(uintptr(unsafe.Pointer(unsafe.SliceData(b))))
}

func lenU32(b []byte) uint32 {
	n := len(b)
	if n <= 0 {
		return 0
	}
	if n > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}

func bytesFromPinned(ptr, size uint32) []byte {
	if ptr == 0 || size == 0 {
		return nil
	}
	pinnedMu.Lock()
	buf, ok := pinned[ptr]
	pinnedMu.Unlock()
	if !ok {
		return nil
	}
	n := min(int(size), len(buf))
	out := make([]byte, n)
	copy(out, buf[:n])
	return out
}

func allocAndPin(data []byte) uint64 {
	if len(data) == 0 {
		return 0
	}
	size := lenU32(data)
	ptr := MCPAlloc(size)
	pinnedMu.Lock()
	buf := pinned[ptr]
	pinnedMu.Unlock()
	copy(buf, data)
	return abi.PackPtrLen(ptr, size)
}

func allocMarshal(v any) uint64 {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte(`{"error":"marshal failure"}`)
	}
	return allocAndPin(raw)
}

// MCPAlloc allocates and pins a byte buffer in guest linear memory for ABI transfers.
//
//go:wasmexport mcp_alloc
func MCPAlloc(size uint32) uint32 {
	if size == 0 {
		return 0
	}
	buf := make([]byte, size)
	ptr := slicePtr(buf)
	pinnedMu.Lock()
	pinned[ptr] = buf
	pinnedMu.Unlock()
	return ptr
}

// MCPDealloc unpins a previously allocated ABI buffer so Go GC can reclaim it.
//
//go:wasmexport mcp_dealloc
func MCPDealloc(ptr, _ uint32) {
	if ptr == 0 {
		return
	}
	pinnedMu.Lock()
	delete(pinned, ptr)
	pinnedMu.Unlock()
}

// MCPABIVersion returns the supported Tool-level ABI version.
//
//go:wasmexport mcp_abi_version
func MCPABIVersion() uint32 {
	return abi.Version
}

// MCPDescribe returns the JSON-encoded DescribeResponse for the default guest server.
//
//go:wasmexport mcp_describe
func MCPDescribe() uint64 {
	s, err := GetDefault()
	if err != nil {
		return allocMarshal(abi.DescribeResponse{})
	}
	return allocMarshal(s.Describe())
}

// MCPInit initializes the default guest server with host-provided config.
//
//go:wasmexport mcp_init
func MCPInit(ptr, size uint32) uint64 {
	s, err := GetDefault()
	if err != nil {
		return allocMarshal(abi.InitResponse{OK: false, Error: err.Error()})
	}
	var req abi.InitRequest
	if raw := bytesFromPinned(ptr, size); len(raw) > 0 {
		if uErr := json.Unmarshal(raw, &req); uErr != nil {
			return allocMarshal(abi.InitResponse{OK: false, Error: uErr.Error()})
		}
	}
	return allocMarshal(s.Init(req))
}

// MCPCallTool executes a named tool on the default guest server.
//
//go:wasmexport mcp_call_tool
func MCPCallTool(ptr, size uint32) uint64 {
	s, err := GetDefault()
	if err != nil {
		return allocMarshal(ErrorResult(err.Error()))
	}
	var req abi.CallToolRequest
	if raw := bytesFromPinned(ptr, size); len(raw) > 0 {
		if uErr := json.Unmarshal(raw, &req); uErr != nil {
			return allocMarshal(ErrorResult("invalid CallToolRequest: " + uErr.Error()))
		}
	}
	return allocMarshal(s.CallTool(req))
}

// MCPReadResource reads a resource matching a registered URI template.
//
//go:wasmexport mcp_read_resource
func MCPReadResource(ptr, size uint32) uint64 {
	s, err := GetDefault()
	if err != nil {
		return allocMarshal(abi.ReadResourceResponse{Error: err.Error()})
	}
	var req abi.ReadResourceRequest
	if raw := bytesFromPinned(ptr, size); len(raw) > 0 {
		if uErr := json.Unmarshal(raw, &req); uErr != nil {
			return allocMarshal(abi.ReadResourceResponse{Error: "invalid ReadResourceRequest: " + uErr.Error()})
		}
	}
	return allocMarshal(s.ReadResource(req))
}

func readHostBuffer(packed uint64) ([]byte, bool) {
	handle, size := abi.UnpackPtrLen(packed)
	if handle == 0 && size == 0 {
		return nil, false
	}
	if size == 0 {
		hostReadHostBuf(handle, 0, 0)
		return []byte{}, true
	}
	dst := make([]byte, size)
	dstPtr := slicePtr(dst)
	written := hostReadHostBuf(handle, dstPtr, size)
	if written < size {
		dst = dst[:written]
	}
	return dst, true
}

// ConfigGet queries an allowed config key (or exposed secret) from the host.
func ConfigGet(key string) (string, bool) {
	keyBytes := []byte(key)
	packed := hostConfigGet(slicePtr(keyBytes), lenU32(keyBytes))
	data, ok := readHostBuffer(packed)
	if !ok {
		return "", false
	}
	return string(data), true
}

// Log emits a structured log line to the host logger (passed through DLP scrubbing).
func Log(level uint32, msg string) {
	msgBytes := []byte(msg)
	hostLog(level, slicePtr(msgBytes), lenU32(msgBytes))
}

// DoHTTP sends an HTTPRequest through the mcpwasi.http_request host function.
func DoHTTP(req abi.HTTPRequest) (abi.HTTPResponse, error) {
	rawReq, err := json.Marshal(req)
	if err != nil {
		return abi.HTTPResponse{}, err
	}
	packed := hostHTTPRequest(slicePtr(rawReq), lenU32(rawReq))
	rawResp, ok := readHostBuffer(packed)
	if !ok {
		return abi.HTTPResponse{}, errors.New("host returned empty HTTP response buffer")
	}
	var resp abi.HTTPResponse
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return abi.HTTPResponse{}, err
	}
	if resp.Error != "" {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

func rawHTTPOpen(req abi.HTTPRequest) (abi.HTTPOpenResponse, error) {
	rawReq, err := json.Marshal(req)
	if err != nil {
		return abi.HTTPOpenResponse{}, err
	}
	packed := hostHTTPOpen(slicePtr(rawReq), lenU32(rawReq))
	runtime.KeepAlive(rawReq)
	rawResp, ok := readHostBuffer(packed)
	if !ok {
		return abi.HTTPOpenResponse{}, errors.New("host returned empty HTTP open response buffer")
	}
	var resp abi.HTTPOpenResponse
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return abi.HTTPOpenResponse{}, err
	}
	return resp, nil
}

func rawHTTPRead(streamID uint32, dst []byte, timeoutMS uint32) (uint32, uint32) {
	if len(dst) == 0 {
		return abi.HTTPReadOK, 0
	}
	packed := hostHTTPRead(streamID, slicePtr(dst), lenU32(dst), timeoutMS)
	runtime.KeepAlive(dst)
	return abi.UnpackPtrLen(packed)
}

func rawHTTPClose(streamID uint32) {
	hostHTTPClose(streamID)
}
