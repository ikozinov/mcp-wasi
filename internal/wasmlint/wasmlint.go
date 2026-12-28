package wasmlint

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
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

// MiddlewareLintResult contains static inspection metadata from CheckMiddleware.
type MiddlewareLintResult struct {
	WasmSize       int
	HasFilterTools bool
	HasPreCall     bool
	HasPostCall    bool
	Warnings       []string
}

// HasHook reports whether the compiled middleware exports the named hook.
func (r *MiddlewareLintResult) HasHook(hook string) bool {
	if r == nil {
		return false
	}
	switch hook {
	case abi.MWHookFilterTools:
		return r.HasFilterTools
	case abi.MWHookPreCall:
		return r.HasPreCall
	case abi.MWHookPostCall:
		return r.HasPostCall
	default:
		return false
	}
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

var mwHookSig = fnSignature{
	params:  []api.ValueType{api.ValueTypeI32, api.ValueTypeI32},
	results: []api.ValueType{api.ValueTypeI64},
}

var requiredMWExports = map[string]fnSignature{
	abi.ExportInitialize:   {},
	abi.ExportAlloc:        {params: []api.ValueType{api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI32}},
	abi.ExportDealloc:      {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}},
	abi.ExportMWABIVersion: {results: []api.ValueType{api.ValueTypeI32}},
	abi.ExportMWDescribe:   {results: []api.ValueType{api.ValueTypeI64}},
	abi.ExportMWInit:       mwHookSig,
}

var readResourceSig = fnSignature{
	params:  []api.ValueType{api.ValueTypeI32, api.ValueTypeI32},
	results: []api.ValueType{api.ValueTypeI64},
}

var allowedHostImports = map[string]fnSignature{
	abi.ImportHTTPRequest: {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI64}},
	abi.ImportHTTPOpen:    {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI64}},
	abi.ImportHTTPRead:    {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI64}},
	abi.ImportHTTPClose:   {params: []api.ValueType{api.ValueTypeI32}},
	abi.ImportConfigGet:   {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI64}},
	abi.ImportReadHostBuf: {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, results: []api.ValueType{api.ValueTypeI32}},
	abi.ImportLog:         {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}},
}

var allowedMiddlewareHostImports = map[string]fnSignature{
	abi.ImportLog: {params: []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}},
}

var forbiddenWASISockets = map[string]struct{}{
	"sock_accept":   {},
	"sock_recv":     {},
	"sock_send":     {},
	"sock_shutdown": {},
}

// Check validates a compiled .wasm tool module without executing any guest code.
func Check(ctx context.Context, wasmBytes []byte) (*Result, error) {
	var warnings []string
	var hasReadResource bool

	err := inspectCompiledWasm(ctx, wasmBytes, &warnings, func(compiled wazero.CompiledModule) error {
		exports := compiled.ExportedFunctions()
		if err := checkRequiredExports(exports, requiredExports, "ABI v1"); err != nil {
			return err
		}
		if fn, ok := exports[abi.ExportReadResource]; ok {
			if err := matchSig("export "+abi.ExportReadResource, fn, readResourceSig); err != nil {
				return err
			}
			hasReadResource = true
		}
		return checkImports(compiled.ImportedFunctions(), allowedHostImports, false)
	})
	if err != nil {
		return nil, err
	}
	return &Result{
		WasmSize:        len(wasmBytes),
		HasReadResource: hasReadResource,
		Warnings:        warnings,
	}, nil
}

// CheckMiddleware validates a compiled .wasm middleware module (strict Zero I/O)
// without executing any guest code.
func CheckMiddleware(ctx context.Context, wasmBytes []byte) (*MiddlewareLintResult, error) {
	res := &MiddlewareLintResult{WasmSize: len(wasmBytes)}
	err := inspectCompiledWasm(ctx, wasmBytes, &res.Warnings, func(compiled wazero.CompiledModule) error {
		exports := compiled.ExportedFunctions()
		if err := checkRequiredExports(exports, requiredMWExports, "Middleware ABI v1"); err != nil {
			return err
		}
		if err := checkMiddlewareHookExports(exports, res); err != nil {
			return err
		}
		return checkImports(compiled.ImportedFunctions(), allowedMiddlewareHostImports, true)
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// CheckMiddlewareHooks verifies that every hook declared in manifest.yaml is exported by the Wasm binary.
func CheckMiddlewareHooks(res *MiddlewareLintResult, declaredHooks []string) error {
	if res == nil {
		return errors.New("middleware lint result is nil")
	}
	for _, h := range declaredHooks {
		if !res.HasHook(h) {
			return fmt.Errorf("manifest declares hook %q, but corresponding Wasm export is missing", h)
		}
	}
	return nil
}

func inspectCompiledWasm(
	ctx context.Context,
	wasmBytes []byte,
	warnings *[]string,
	validateFn func(compiled wazero.CompiledModule) error,
) error {
	if len(wasmBytes) == 0 {
		return errors.New("wasm binary is empty")
	}
	if len(wasmBytes) > MaxWasmBytes {
		return fmt.Errorf("wasm binary size %d exceeds max limit %d bytes", len(wasmBytes), MaxWasmBytes)
	}
	if len(wasmBytes) > WarnWasmBytes {
		*warnings = append(*warnings, fmt.Sprintf("wasm binary size %d exceeds recommended 25 MiB threshold", len(wasmBytes)))
	}

	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter())
	defer func() { _ = rt.Close(ctx) }()

	compiled, err := rt.CompileModule(ctx, wasmBytes)
	if err != nil {
		return fmt.Errorf("invalid wasm bytecode: %w", err)
	}
	defer func() { _ = compiled.Close(ctx) }()

	if _, hasMem := compiled.ExportedMemories()["memory"]; !hasMem {
		return errors.New("wasm module must export linear memory named \"memory\"")
	}
	if _, hasStart := compiled.ExportedFunctions()["_start"]; hasStart {
		return errors.New("wasm module exports _start; reactor mode (-buildmode=c-shared with _initialize) is required")
	}
	return validateFn(compiled)
}

func checkRequiredExports(exports map[string]api.FunctionDefinition, required map[string]fnSignature, abiLabel string) error {
	for name, want := range required {
		fn, ok := exports[name]
		if !ok {
			return fmt.Errorf("missing required %s export %q", abiLabel, name)
		}
		if err := matchSig("export "+name, fn, want); err != nil {
			return err
		}
	}
	return nil
}

func checkMiddlewareHookExports(exports map[string]api.FunctionDefinition, res *MiddlewareLintResult) error {
	if fn, ok := exports[abi.ExportMWFilterTools]; ok {
		if err := matchSig("export "+abi.ExportMWFilterTools, fn, mwHookSig); err != nil {
			return err
		}
		res.HasFilterTools = true
	}
	if fn, ok := exports[abi.ExportMWPreCall]; ok {
		if err := matchSig("export "+abi.ExportMWPreCall, fn, mwHookSig); err != nil {
			return err
		}
		res.HasPreCall = true
	}
	if fn, ok := exports[abi.ExportMWPostCall]; ok {
		if err := matchSig("export "+abi.ExportMWPostCall, fn, mwHookSig); err != nil {
			return err
		}
		res.HasPostCall = true
	}
	if !res.HasFilterTools && !res.HasPreCall && !res.HasPostCall {
		return errors.New("middleware module must export at least one hook (mw_filter_tools, mw_pre_call, or mw_post_call)")
	}
	return nil
}

func checkImports(imports []api.FunctionDefinition, allowedHost map[string]fnSignature, strictZeroIO bool) error {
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
			want, allowed := allowedHost[fnName]
			if !allowed {
				if strictZeroIO {
					return fmt.Errorf("forbidden middleware host import %s.%s (Zero I/O: only mcpwasi.log is allowed)", modName, fnName)
				}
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
