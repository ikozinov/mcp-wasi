package wasmlint

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"github.com/ikozinov/mcp-wasi/internal/abi"
)

const (
	// WarnWasmBytes triggers a size warning (25 MiB).
	WarnWasmBytes = 25 * 1024 * 1024
	// MaxWasmBytes is the hard size cap for a single .wasm binary (64 MiB).
	MaxWasmBytes = 64 * 1024 * 1024
)

// Result contains static inspection metadata from Check.
type Result struct {
	WasmSize        int
	HasReadResource bool
	Warnings        []string
}

type fnSignature struct {
	params  []api.ValueType
	results []api.ValueType
}

var requiredExports = map[string]fnSignature{
	abi.ExportInitialize: {},
	abi.ExportAlloc:      {params: []api.ValueType{api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI32}},
	abi.ExportDealloc:    {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}},
	abi.ExportABIVersion: {results: []api.ValueType{api.ValueTypeI32}},
	abi.ExportDescribe:   {results: []api.ValueType{api.ValueTypeI64}},
	abi.ExportInit:       {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI64}},
	abi.ExportCallTool:   {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI64}},
}

var readResourceSig = fnSignature{
	params:  []api.ValueType{api.ValueTypeI32, api.ValueTypeI32},
	results: []api.ValueType{api.ValueTypeI64},
}

var allowedHostImports = map[string]fnSignature{
	abi.ImportHTTPRequest: {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI64}},
	abi.ImportConfigGet:   {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI64}},
	abi.ImportReadHostBuf: {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI32}},
	abi.ImportLog:         {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}},
}

var forbiddenWASISockets = map[string]struct{}{
	"sock_accept":   {},
	"sock_recv":     {},
	"sock_send":     {},
	"sock_shutdown": {},
}

// Check validates a compiled .wasm binary without executing any guest code.
func Check(ctx context.Context, wasmBytes []byte) (*Result, error) {
	if len(wasmBytes) == 0 {
		return nil, errors.New("wasm binary is empty")
	}
	if len(wasmBytes) > MaxWasmBytes {
		return nil, fmt.Errorf("wasm binary size %d exceeds max limit %d bytes", len(wasmBytes), MaxWasmBytes)
	}

	res := &Result{WasmSize: len(wasmBytes)}
	if len(wasmBytes) > WarnWasmBytes {
		res.Warnings = append(res.Warnings, fmt.Sprintf("wasm binary size %d exceeds recommended 25 MiB threshold", len(wasmBytes)))
	}

	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter())
	defer func() { _ = rt.Close(ctx) }()

	compiled, err := rt.CompileModule(ctx, wasmBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid wasm bytecode: %w", err)
	}
	defer func() { _ = compiled.Close(ctx) }()

	if _, hasMem := compiled.ExportedMemories()["memory"]; !hasMem {
		return nil, errors.New("wasm module must export linear memory named \"memory\"")
	}

	exports := compiled.ExportedFunctions()
	if _, hasStart := exports["_start"]; hasStart {
		return nil, errors.New("wasm module exports _start; reactor mode (-buildmode=c-shared with _initialize) is required")
	}

	if err := checkExports(exports, res); err != nil {
		return nil, err
	}
	if err := checkImports(compiled.ImportedFunctions()); err != nil {
		return nil, err
	}
	return res, nil
}

func checkExports(exports map[string]api.FunctionDefinition, res *Result) error {
	for name, want := range requiredExports {
		fn, ok := exports[name]
		if !ok {
			return fmt.Errorf("missing required ABI v1 export %q", name)
		}
		if err := matchSig("export "+name, fn, want); err != nil {
			return err
		}
	}
	if fn, ok := exports[abi.ExportReadResource]; ok {
		if err := matchSig("export "+abi.ExportReadResource, fn, readResourceSig); err != nil {
			return err
		}
		res.HasReadResource = true
	}
	return nil
}

func checkImports(imports []api.FunctionDefinition) error {
	for _, fn := range imports {
		modName, fnName, ok := fn.Import()
		if !ok {
			continue
		}
		switch modName {
		case "wasi_snapshot_preview1":
			if _, banned := forbiddenWASISockets[fnName]; banned {
				return fmt.Errorf("forbidden WASI socket import %s.%s", modName, fnName)
			}
		case abi.HostModuleName:
			want, allowed := allowedHostImports[fnName]
			if !allowed {
				return fmt.Errorf("unknown host import %s.%s", modName, fnName)
			}
			if err := matchSig("import "+modName+"."+fnName, fn, want); err != nil {
				return err
			}
		default:
			return fmt.Errorf("forbidden import module %s.%s", modName, fnName)
		}
	}
	return nil
}

func matchSig(label string, fn api.FunctionDefinition, want fnSignature) error {
	if !slices.Equal(fn.ParamTypes(), want.params) || !slices.Equal(fn.ResultTypes(), want.results) {
		return fmt.Errorf("%s has signature (%v)->(%v), want (%v)->(%v)",
			label, fn.ParamTypes(), fn.ResultTypes(), want.params, want.results)
	}
	return nil
}
