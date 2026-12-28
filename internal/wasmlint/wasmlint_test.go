package wasmlint_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/wasmlint"
)

func loadHelloWasm(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join("..", "..", "dist", "fixtures", "hello.wasm")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("failed to read %s (run `task build-fixtures`): %v", p, err)
	}
	return data
}

func TestCheckValidHelloWasm(t *testing.T) {
	wasmBytes := loadHelloWasm(t)
	res, err := wasmlint.Check(t.Context(), wasmBytes)
	if err != nil {
		t.Fatalf("wasmlint.Check(hello.wasm) failed: %v", err)
	}
	if res.WasmSize != len(wasmBytes) {
		t.Fatalf("unexpected WasmSize %d != %d", res.WasmSize, len(wasmBytes))
	}
	if !res.HasReadResource {
		t.Fatal("expected HasReadResource=true for sdk/guest module")
	}
}

// buildMinimalWasm constructs a valid Core Wasm 1.0 binary with custom imports, functions, memory, and exports.
func buildMinimalWasm(opts struct {
	includeMemory   bool
	includeStart    bool
	includeCallTool bool
	badAllocSig     bool
	extraImportMod  string
	extraImportName string
},
) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})

	writeSec := func(id byte, payload []byte) {
		buf.WriteByte(id)
		writeULEB(&buf, uint32(len(payload)))
		buf.Write(payload)
	}

	// Type section (1):
	// 0: ()->()
	// 1: (i32)->(i32)
	// 2: (i32,i32)->()
	// 3: ()->(i32)
	// 4: ()->(i64)
	// 5: (i32,i32)->(i64)
	var typeSec bytes.Buffer
	writeULEB(&typeSec, 6)
	typeSec.Write([]byte{0x60, 0x00, 0x00})             // 0: ()->()
	typeSec.Write([]byte{0x60, 0x01, 0x7f, 0x01, 0x7f}) // 1: (i32)->(i32)
	typeSec.Write([]byte{0x60, 0x02, 0x7f, 0x7f, 0x00}) // 2: (i32,i32)->()
	typeSec.Write([]byte{0x60, 0x00, 0x01, 0x7f})       // 3: ()->(i32)
	typeSec.Write([]byte{0x60, 0x00, 0x01, 0x7e})       // 4: ()->(i64)
	typeSec.Write([]byte{0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e})
	writeSec(1, typeSec.Bytes())

	// Import section (2)
	numImports := 0
	if opts.extraImportMod != "" {
		numImports = 1
		var impSec bytes.Buffer
		writeULEB(&impSec, 1)
		writeStr(&impSec, opts.extraImportMod)
		writeStr(&impSec, opts.extraImportName)
		impSec.WriteByte(0x00) // func
		writeULEB(&impSec, 0)  // type 0: ()->()
		writeSec(2, impSec.Bytes())
	}

	// Function section (3): 6 defined funcs matching types 0,1,2,3,4,5 (plus badAlloc if requested)
	funcTypes := []uint32{0, 1, 2, 3, 4, 5, 5}
	if opts.badAllocSig {
		funcTypes[1] = 0 // ()->() instead of (i32)->(i32)
	}
	var fnSec bytes.Buffer
	writeULEB(&fnSec, uint32(len(funcTypes)))
	for _, ft := range funcTypes {
		writeULEB(&fnSec, ft)
	}
	writeSec(3, fnSec.Bytes())

	// Memory section (5)
	if opts.includeMemory {
		writeSec(5, []byte{0x01, 0x00, 0x01})
	}

	// Export section (7)
	type expEntry struct {
		name string
		kind byte
		idx  uint32
	}
	base := uint32(numImports)
	var exps []expEntry
	if opts.includeMemory {
		exps = append(exps, expEntry{"memory", 0x02, 0})
	}
	if opts.includeStart {
		exps = append(exps, expEntry{"_start", 0x00, base + 0})
	} else {
		exps = append(exps, expEntry{"_initialize", 0x00, base + 0})
	}
	exps = append(exps,
		expEntry{"mcp_alloc", 0x00, base + 1},
		expEntry{"mcp_dealloc", 0x00, base + 2},
		expEntry{"mcp_abi_version", 0x00, base + 3},
		expEntry{"mcp_describe", 0x00, base + 4},
		expEntry{"mcp_init", 0x00, base + 5},
	)
	if opts.includeCallTool {
		exps = append(exps, expEntry{"mcp_call_tool", 0x00, base + 6})
	}
	var expSec bytes.Buffer
	writeULEB(&expSec, uint32(len(exps)))
	for _, e := range exps {
		writeStr(&expSec, e.name)
		expSec.WriteByte(e.kind)
		writeULEB(&expSec, e.idx)
	}
	writeSec(7, expSec.Bytes())

	// Code section (10)
	var codeSec bytes.Buffer
	writeULEB(&codeSec, uint32(len(funcTypes)))
	for _, ft := range funcTypes {
		var body bytes.Buffer
		body.WriteByte(0x00) // 0 locals
		switch ft {
		case 1, 3:
			body.Write([]byte{0x41, 0x00}) // i32.const 0
		case 4, 5:
			body.Write([]byte{0x42, 0x00}) // i64.const 0
		}
		body.WriteByte(0x0b) // end
		writeULEB(&codeSec, uint32(body.Len()))
		codeSec.Write(body.Bytes())
	}
	writeSec(10, codeSec.Bytes())

	return buf.Bytes()
}

func writeULEB(buf *bytes.Buffer, v uint32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		buf.WriteByte(b)
		if v == 0 {
			break
		}
	}
}

func writeStr(buf *bytes.Buffer, s string) {
	writeULEB(buf, uint32(len(s)))
	buf.WriteString(s)
}

func TestCheckRejectsInvalidModules(t *testing.T) {
	ctx := t.Context()

	t.Run("minimal valid reactor", func(t *testing.T) {
		w := buildMinimalWasm(struct {
			includeMemory   bool
			includeStart    bool
			includeCallTool bool
			badAllocSig     bool
			extraImportMod  string
			extraImportName string
		}{includeMemory: true, includeCallTool: true})
		if _, err := wasmlint.Check(ctx, w); err != nil {
			t.Fatalf("expected minimal valid reactor to pass, got: %v", err)
		}
	})

	cases := []struct {
		name string
		opts struct {
			includeMemory   bool
			includeStart    bool
			includeCallTool bool
			badAllocSig     bool
			extraImportMod  string
			extraImportName string
		}
		wantErr string
	}{
		{
			name: "rejects _start command module",
			opts: struct {
				includeMemory   bool
				includeStart    bool
				includeCallTool bool
				badAllocSig     bool
				extraImportMod  string
				extraImportName string
			}{includeMemory: true, includeStart: true, includeCallTool: true},
			wantErr: "_start",
		},
		{
			name: "rejects missing mcp_call_tool",
			opts: struct {
				includeMemory   bool
				includeStart    bool
				includeCallTool bool
				badAllocSig     bool
				extraImportMod  string
				extraImportName string
			}{includeMemory: true, includeCallTool: false},
			wantErr: "mcp_call_tool",
		},
		{
			name: "rejects bad mcp_alloc signature",
			opts: struct {
				includeMemory   bool
				includeStart    bool
				includeCallTool bool
				badAllocSig     bool
				extraImportMod  string
				extraImportName string
			}{includeMemory: true, includeCallTool: true, badAllocSig: true},
			wantErr: "mcp_alloc",
		},
		{
			name: "rejects forbidden import module",
			opts: struct {
				includeMemory   bool
				includeStart    bool
				includeCallTool bool
				badAllocSig     bool
				extraImportMod  string
				extraImportName string
			}{includeMemory: true, includeCallTool: true, extraImportMod: "env", extraImportName: "system"},
			wantErr: "forbidden import",
		},
		{
			name: "rejects WASI socket import",
			opts: struct {
				includeMemory   bool
				includeStart    bool
				includeCallTool bool
				badAllocSig     bool
				extraImportMod  string
				extraImportName string
			}{includeMemory: true, includeCallTool: true, extraImportMod: "wasi_snapshot_preview1", extraImportName: "sock_recv"},
			wantErr: "sock_recv",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := buildMinimalWasm(tc.opts)
			_, err := wasmlint.Check(ctx, w)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}

	t.Run("rejects oversize > 64 MiB", func(t *testing.T) {
		oversize := make([]byte, wasmlint.MaxWasmBytes+1)
		if _, err := wasmlint.Check(ctx, oversize); err == nil {
			t.Fatal("expected oversize binary to be rejected")
		}
	})
}

func buildMinimalMiddlewareWasm(opts struct {
	includeStart  bool
	includePre    bool
	includePost   bool
	includeFilter bool
	importMod     string
	importName    string
	importTypeIdx uint32
},
) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})

	writeSec := func(id byte, payload []byte) {
		buf.WriteByte(id)
		writeULEB(&buf, uint32(len(payload)))
		buf.Write(payload)
	}

	// Types:
	// 0: ()->()
	// 1: (i32)->(i32)
	// 2: (i32,i32)->()
	// 3: ()->(i32)
	// 4: ()->(i64)
	// 5: (i32,i32)->(i64)
	// 6: (i32,i32,i32)->()  (mcpwasi.log)
	var typeSec bytes.Buffer
	writeULEB(&typeSec, 7)
	typeSec.Write([]byte{0x60, 0x00, 0x00})
	typeSec.Write([]byte{0x60, 0x01, 0x7f, 0x01, 0x7f})
	typeSec.Write([]byte{0x60, 0x02, 0x7f, 0x7f, 0x00})
	typeSec.Write([]byte{0x60, 0x00, 0x01, 0x7f})
	typeSec.Write([]byte{0x60, 0x00, 0x01, 0x7e})
	typeSec.Write([]byte{0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e})
	typeSec.Write([]byte{0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x00})
	writeSec(1, typeSec.Bytes())

	numImports := 0
	if opts.importMod != "" {
		numImports = 1
		var impSec bytes.Buffer
		writeULEB(&impSec, 1)
		writeStr(&impSec, opts.importMod)
		writeStr(&impSec, opts.importName)
		impSec.WriteByte(0x00)
		writeULEB(&impSec, opts.importTypeIdx)
		writeSec(2, impSec.Bytes())
	}

	funcTypes := []uint32{0, 1, 2, 3, 4, 5, 5, 5, 5}
	var fnSec bytes.Buffer
	writeULEB(&fnSec, uint32(len(funcTypes)))
	for _, ft := range funcTypes {
		writeULEB(&fnSec, ft)
	}
	writeSec(3, fnSec.Bytes())

	writeSec(5, []byte{0x01, 0x00, 0x01})

	type expEntry struct {
		name string
		kind byte
		idx  uint32
	}
	base := uint32(numImports)
	exps := []expEntry{
		{"memory", 0x02, 0},
	}
	if opts.includeStart {
		exps = append(exps, expEntry{"_start", 0x00, base + 0})
	} else {
		exps = append(exps, expEntry{"_initialize", 0x00, base + 0})
	}
	exps = append(exps,
		expEntry{"mcp_alloc", 0x00, base + 1},
		expEntry{"mcp_dealloc", 0x00, base + 2},
		expEntry{"mw_abi_version", 0x00, base + 3},
		expEntry{"mw_describe", 0x00, base + 4},
		expEntry{"mw_init", 0x00, base + 5},
	)
	if opts.includeFilter {
		exps = append(exps, expEntry{"mw_filter_tools", 0x00, base + 6})
	}
	if opts.includePre {
		exps = append(exps, expEntry{"mw_pre_call", 0x00, base + 7})
	}
	if opts.includePost {
		exps = append(exps, expEntry{"mw_post_call", 0x00, base + 8})
	}
	var expSec bytes.Buffer
	writeULEB(&expSec, uint32(len(exps)))
	for _, e := range exps {
		writeStr(&expSec, e.name)
		expSec.WriteByte(e.kind)
		writeULEB(&expSec, e.idx)
	}
	writeSec(7, expSec.Bytes())

	var codeSec bytes.Buffer
	writeULEB(&codeSec, uint32(len(funcTypes)))
	for _, ft := range funcTypes {
		var body bytes.Buffer
		body.WriteByte(0x00)
		switch ft {
		case 1, 3:
			body.Write([]byte{0x41, 0x00})
		case 4, 5:
			body.Write([]byte{0x42, 0x00})
		}
		body.WriteByte(0x0b)
		writeULEB(&codeSec, uint32(body.Len()))
		codeSec.Write(body.Bytes())
	}
	writeSec(10, codeSec.Bytes())

	return buf.Bytes()
}

func TestCheckMiddleware(t *testing.T) {
	ctx := t.Context()

	t.Run("accepts valid middleware with mcpwasi.log only", func(t *testing.T) {
		w := buildMinimalMiddlewareWasm(struct {
			includeStart  bool
			includePre    bool
			includePost   bool
			includeFilter bool
			importMod     string
			importName    string
			importTypeIdx uint32
		}{
			includePre:    true,
			importMod:     "mcpwasi",
			importName:    "log",
			importTypeIdx: 6,
		})
		res, err := wasmlint.CheckMiddleware(ctx, w)
		if err != nil {
			t.Fatalf("CheckMiddleware failed: %v", err)
		}
		if !res.HasPreCall || res.HasPostCall || res.HasFilterTools {
			t.Fatalf("unexpected hook flags: %+v", res)
		}
		if err := wasmlint.CheckMiddlewareHooks(res, []string{"pre_call"}); err != nil {
			t.Fatalf("CheckMiddlewareHooks failed: %v", err)
		}
		if err := wasmlint.CheckMiddlewareHooks(res, []string{"post_call"}); err == nil {
			t.Fatal("expected CheckMiddlewareHooks to fail for missing post_call")
		}
	})

	cases := []struct {
		name string
		opts struct {
			includeStart  bool
			includePre    bool
			includePost   bool
			includeFilter bool
			importMod     string
			importName    string
			importTypeIdx uint32
		}
		wantSub string
	}{
		{
			name: "rejects _start",
			opts: struct {
				includeStart  bool
				includePre    bool
				includePost   bool
				includeFilter bool
				importMod     string
				importName    string
				importTypeIdx uint32
			}{includeStart: true, includePre: true},
			wantSub: "_start",
		},
		{
			name: "rejects zero hooks",
			opts: struct {
				includeStart  bool
				includePre    bool
				includePost   bool
				includeFilter bool
				importMod     string
				importName    string
				importTypeIdx uint32
			}{},
			wantSub: "at least one hook",
		},
		{
			name: "rejects mcpwasi.http_request (Zero I/O)",
			opts: struct {
				includeStart  bool
				includePre    bool
				includePost   bool
				includeFilter bool
				importMod     string
				importName    string
				importTypeIdx uint32
			}{includePre: true, importMod: "mcpwasi", importName: "http_request", importTypeIdx: 5},
			wantSub: "Zero I/O",
		},
		{
			name: "rejects mcpwasi.config_get (Zero I/O)",
			opts: struct {
				includeStart  bool
				includePre    bool
				includePost   bool
				includeFilter bool
				importMod     string
				importName    string
				importTypeIdx uint32
			}{includePre: true, importMod: "mcpwasi", importName: "config_get", importTypeIdx: 5},
			wantSub: "Zero I/O",
		},
		{
			name: "rejects mcpwasi.read_host_buf (Zero I/O)",
			opts: struct {
				includeStart  bool
				includePre    bool
				includePost   bool
				includeFilter bool
				importMod     string
				importName    string
				importTypeIdx uint32
			}{includePre: true, importMod: "mcpwasi", importName: "read_host_buf", importTypeIdx: 6},
			wantSub: "Zero I/O",
		},
		{
			name: "rejects WASI sockets",
			opts: struct {
				includeStart  bool
				includePre    bool
				includePost   bool
				includeFilter bool
				importMod     string
				importName    string
				importTypeIdx uint32
			}{includePre: true, importMod: "wasi_snapshot_preview1", importName: "sock_accept", importTypeIdx: 0},
			wantSub: "sock_accept",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := buildMinimalMiddlewareWasm(tc.opts)
			if _, err := wasmlint.CheckMiddleware(ctx, w); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSub, err)
			}
		})
	}
}

func buildMinimalToolWithImport(importMod, importName string, params, results []byte) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})

	writeSec := func(id byte, payload []byte) {
		buf.WriteByte(id)
		writeULEB(&buf, uint32(len(payload)))
		buf.Write(payload)
	}

	var typeSec bytes.Buffer
	writeULEB(&typeSec, 7)
	typeSec.Write([]byte{0x60, 0x00, 0x00})                   // 0: ()->()
	typeSec.Write([]byte{0x60, 0x01, 0x7f, 0x01, 0x7f})       // 1: (i32)->(i32)
	typeSec.Write([]byte{0x60, 0x02, 0x7f, 0x7f, 0x00})       // 2: (i32,i32)->()
	typeSec.Write([]byte{0x60, 0x00, 0x01, 0x7f})             // 3: ()->(i32)
	typeSec.Write([]byte{0x60, 0x00, 0x01, 0x7e})             // 4: ()->(i64)
	typeSec.Write([]byte{0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e}) // 5: (i32,i32)->(i64)
	typeSec.WriteByte(0x60)                                   // 6: custom import sig
	writeULEB(&typeSec, uint32(len(params)))
	typeSec.Write(params)
	writeULEB(&typeSec, uint32(len(results)))
	typeSec.Write(results)
	writeSec(1, typeSec.Bytes())

	var impSec bytes.Buffer
	writeULEB(&impSec, 1)
	writeStr(&impSec, importMod)
	writeStr(&impSec, importName)
	impSec.WriteByte(0x00)
	writeULEB(&impSec, 6)
	writeSec(2, impSec.Bytes())

	funcTypes := []uint32{0, 1, 2, 3, 4, 5, 5}
	var fnSec bytes.Buffer
	writeULEB(&fnSec, uint32(len(funcTypes)))
	for _, ft := range funcTypes {
		writeULEB(&fnSec, ft)
	}
	writeSec(3, fnSec.Bytes())

	writeSec(5, []byte{0x01, 0x00, 0x01})

	names := []string{"_initialize", "mcp_alloc", "mcp_dealloc", "mcp_abi_version", "mcp_describe", "mcp_init", "mcp_call_tool"}
	var expSec bytes.Buffer
	writeULEB(&expSec, uint32(len(names)+1))
	writeStr(&expSec, "memory")
	expSec.WriteByte(0x02)
	writeULEB(&expSec, 0)
	for i, n := range names {
		writeStr(&expSec, n)
		expSec.WriteByte(0x00)
		writeULEB(&expSec, uint32(i+1))
	}
	writeSec(7, expSec.Bytes())

	var codeSec bytes.Buffer
	writeULEB(&codeSec, uint32(len(funcTypes)))
	for _, ft := range funcTypes {
		var body bytes.Buffer
		body.WriteByte(0x00)
		switch ft {
		case 1, 3:
			body.Write([]byte{0x41, 0x00})
		case 4, 5:
			body.Write([]byte{0x42, 0x00})
		}
		body.WriteByte(0x0b)
		writeULEB(&codeSec, uint32(body.Len()))
		codeSec.Write(body.Bytes())
	}
	writeSec(10, codeSec.Bytes())
	return buf.Bytes()
}

func TestCheckHTTPStreamingImports(t *testing.T) {
	ctx := t.Context()

	valid := []struct {
		name    string
		params  []byte
		results []byte
	}{
		{"http_open", []byte{0x7f, 0x7f}, []byte{0x7e}},
		{"http_read", []byte{0x7f, 0x7f, 0x7f, 0x7f}, []byte{0x7e}},
		{"http_close", []byte{0x7f}, nil},
	}
	for _, tc := range valid {
		t.Run("tool allows "+tc.name, func(t *testing.T) {
			w := buildMinimalToolWithImport("mcpwasi", tc.name, tc.params, tc.results)
			if _, err := wasmlint.Check(ctx, w); err != nil {
				t.Fatalf("expected %s allowed for tool module, got: %v", tc.name, err)
			}
		})

		t.Run("tool rejects bad sig "+tc.name, func(t *testing.T) {
			w := buildMinimalToolWithImport("mcpwasi", tc.name, nil, nil)
			if _, err := wasmlint.Check(ctx, w); err == nil || !strings.Contains(err.Error(), "signature") {
				t.Fatalf("expected signature mismatch for %s, got: %v", tc.name, err)
			}
		})

		t.Run("middleware rejects "+tc.name+" (Zero I/O)", func(t *testing.T) {
			w := buildMinimalMiddlewareWasm(struct {
				includeStart  bool
				includePre    bool
				includePost   bool
				includeFilter bool
				importMod     string
				importName    string
				importTypeIdx uint32
			}{includePre: true, importMod: "mcpwasi", importName: tc.name, importTypeIdx: 5})
			if _, err := wasmlint.CheckMiddleware(ctx, w); err == nil || !strings.Contains(err.Error(), "Zero I/O") {
				t.Fatalf("expected Zero I/O rejection for middleware importing %s, got: %v", tc.name, err)
			}
		})
	}
}
