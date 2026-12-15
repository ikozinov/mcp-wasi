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
