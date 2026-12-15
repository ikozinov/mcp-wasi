//go:build wasm

package middleware

import (
	"encoding/json"
	"math"
	"sync"
	"unsafe"

	"github.com/ikozinov/mcp-wasi/internal/abi"
)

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

// MWABIVersion returns the supported Middleware ABI version.
//
//go:wasmexport mw_abi_version
func MWABIVersion() uint32 {
	return abi.MiddlewareABIVersion
}

// MWDescribe returns the JSON-encoded MWDescribeResponse for the default middleware.
//
//go:wasmexport mw_describe
func MWDescribe() uint64 {
	m, err := GetDefault()
	if err != nil {
		return allocMarshal(DescribeResponse{})
	}
	return allocMarshal(m.Describe())
}

// MWInit initializes the default middleware instance with host-provided merged config.
//
//go:wasmexport mw_init
func MWInit(ptr, size uint32) uint64 {
	m, err := GetDefault()
	if err != nil {
		return allocMarshal(InitResponse{OK: false, Error: err.Error()})
	}
	var req InitRequest
	if raw := bytesFromPinned(ptr, size); len(raw) > 0 {
		if uErr := json.Unmarshal(raw, &req); uErr != nil {
			return allocMarshal(InitResponse{OK: false, Error: uErr.Error()})
		}
	}
	return allocMarshal(m.Init(req))
}

// MWFilterTools executes the filter_tools hook on the default middleware.
//
//go:wasmexport mw_filter_tools
func MWFilterTools(ptr, size uint32) uint64 {
	m, err := GetDefault()
	if err != nil {
		return allocMarshal(FilterToolsResponse{})
	}
	var req FilterToolsRequest
	if raw := bytesFromPinned(ptr, size); len(raw) > 0 {
		if uErr := json.Unmarshal(raw, &req); uErr != nil {
			return allocMarshal(FilterToolsResponse{})
		}
	}
	return allocMarshal(m.FilterTools(req))
}

// MWPreCall executes the pre_call hook on the default middleware.
//
//go:wasmexport mw_pre_call
func MWPreCall(ptr, size uint32) uint64 {
	m, err := GetDefault()
	if err != nil {
		return allocMarshal(Deny(err.Error()))
	}
	var env CallEnvelope
	if raw := bytesFromPinned(ptr, size); len(raw) > 0 {
		if uErr := json.Unmarshal(raw, &env); uErr != nil {
			return allocMarshal(Deny("invalid MWCallEnvelope: " + uErr.Error()))
		}
	}
	return allocMarshal(m.PreCall(env))
}

// MWPostCall executes the post_call hook on the default middleware.
//
//go:wasmexport mw_post_call
func MWPostCall(ptr, size uint32) uint64 {
	m, err := GetDefault()
	if err != nil {
		return allocMarshal(Deny(err.Error()))
	}
	var env CallEnvelope
	if raw := bytesFromPinned(ptr, size); len(raw) > 0 {
		if uErr := json.Unmarshal(raw, &env); uErr != nil {
			return allocMarshal(Deny("invalid MWCallEnvelope: " + uErr.Error()))
		}
	}
	return allocMarshal(m.PostCall(env))
}

// Log emits a structured log line to the host logger via mcpwasi.log.
func Log(level uint32, msg string) {
	msgBytes := []byte(msg)
	hostLog(level, slicePtr(msgBytes), lenU32(msgBytes))
}
