package runtime_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/runtime"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	p := filepath.Join("..", "..", "dist", "fixtures", name)
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("failed to read fixture %s (run `task build-fixtures` first): %v", p, err)
	}
	return data
}

func TestHelloModuleLifecycle(t *testing.T) {
	ctx := t.Context()
	wasmBytes := loadFixture(t, "hello.wasm")

	mod, err := runtime.NewModule(ctx, wasmBytes, runtime.Config{
		ModuleID:    "hello",
		MaxMemoryMB: 64,
		CallTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewModule(hello) failed: %v", err)
	}
	defer func() { _ = mod.Close(ctx) }()

	desc, err := mod.Describe(ctx)
	if err != nil {
		t.Fatalf("Describe failed: %v", err)
	}
	if desc.Name != "hello" || desc.Version != "1.0.0" {
		t.Fatalf("unexpected Describe metadata: %+v", desc)
	}
	if len(desc.Tools) != 1 || desc.Tools[0].Name != "hello_world" {
		t.Fatalf("unexpected tools: %+v", desc.Tools)
	}

	if _, initErr := mod.Init(ctx, abi.InitRequest{}); initErr != nil {
		t.Fatalf("Init failed: %v", initErr)
	}

	resp, err := mod.CallTool(ctx, abi.CallToolRequest{
		Name:      "hello_world",
		Arguments: json.RawMessage(`{"name":"World"}`),
	})
	if err != nil {
		t.Fatalf("CallTool failed: %v", err)
	}
	if resp.IsError || len(resp.Content) != 1 || resp.Content[0].Text != "Hello, World!" {
		t.Fatalf("unexpected CallToolResponse: %+v", resp)
	}
}

func TestEvilModuleTimeoutAndRecovery(t *testing.T) {
	ctx := t.Context()
	wasmBytes := loadFixture(t, "evil-module.wasm")

	mod, err := runtime.NewModule(ctx, wasmBytes, runtime.Config{
		ModuleID:    "evil",
		MaxMemoryMB: 64,
		CallTimeout: 1 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewModule(evil) failed: %v", err)
	}
	defer func() { _ = mod.Close(ctx) }()

	if _, initErr := mod.Init(ctx, abi.InitRequest{}); initErr != nil {
		t.Fatalf("Init failed: %v", initErr)
	}

	_, err = mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_infinite_loop"})
	if err == nil {
		t.Fatal("expected timeout error from evil_infinite_loop, got nil")
	}

	// Next call must automatically recover a fresh Reactor instance and succeed.
	resp, err := mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_ping"})
	if err != nil {
		t.Fatalf("expected recovery after timeout, got error: %v", err)
	}
	if resp.IsError || len(resp.Content) != 1 || resp.Content[0].Text != "pong" {
		t.Fatalf("unexpected ping response after recovery: %+v", resp)
	}
}

func TestEvilModuleOOMLimitAndRecovery(t *testing.T) {
	ctx := t.Context()
	wasmBytes := loadFixture(t, "evil-module.wasm")

	mod, err := runtime.NewModule(ctx, wasmBytes, runtime.Config{
		ModuleID:    "evil-oom",
		MaxMemoryMB: 32,
		CallTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewModule(evil) failed: %v", err)
	}
	defer func() { _ = mod.Close(ctx) }()

	if _, initErr := mod.Init(ctx, abi.InitRequest{}); initErr != nil {
		t.Fatalf("Init failed: %v", initErr)
	}

	_, err = mod.CallTool(ctx, abi.CallToolRequest{
		Name:      "evil_oom",
		Arguments: json.RawMessage(`{"mb":64}`),
	})
	if err == nil {
		t.Fatal("expected OOM failure when exceeding max_memory_mb=32, got nil")
	}

	// Next call on recovered instance must succeed.
	resp, err := mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_ping"})
	if err != nil {
		t.Fatalf("expected recovery after OOM, got error: %v", err)
	}
	if len(resp.Content) != 1 || resp.Content[0].Text != "pong" {
		t.Fatalf("unexpected ping response after OOM recovery: %+v", resp)
	}
}

func TestEvilModuleZeroFSCapability(t *testing.T) {
	ctx := t.Context()
	wasmBytes := loadFixture(t, "evil-module.wasm")

	mod, err := runtime.NewModule(ctx, wasmBytes, runtime.Config{
		ModuleID:    "evil-nofs",
		MaxMemoryMB: 64,
		CallTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewModule(evil) failed: %v", err)
	}
	defer func() { _ = mod.Close(ctx) }()

	if _, initErr := mod.Init(ctx, abi.InitRequest{}); initErr != nil {
		t.Fatalf("Init failed: %v", initErr)
	}

	resp, err := mod.CallTool(ctx, abi.CallToolRequest{
		Name:      "evil_read_file",
		Arguments: json.RawMessage(`{"path":"/etc/passwd"}`),
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !resp.IsError || len(resp.Content) == 0 {
		t.Fatalf("expected error response when reading /etc/passwd with no FS mounts, got: %+v", resp)
	}
	if strings.Contains(resp.Content[0].Text, "root:") {
		t.Fatalf("sandbox breach: /etc/passwd contents leaked: %s", resp.Content[0].Text)
	}

	// Verify HTTP is also denied when no HTTP handler is wired.
	httpResp, err := mod.CallTool(ctx, abi.CallToolRequest{
		Name:      "evil_http",
		Arguments: json.RawMessage(`{"url":"https://example.com"}`),
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !httpResp.IsError {
		t.Fatalf("expected HTTP call to be denied by default, got: %+v", httpResp)
	}
}

func TestModuleNanosleepAndTimeoutRecovery(t *testing.T) {
	ctx := t.Context()
	wasmBytes := loadFixture(t, "evil-module.wasm")

	t.Run("real sleep honors duration", func(t *testing.T) {
		mod, err := runtime.NewModule(ctx, wasmBytes, runtime.Config{
			ModuleID:    "evil-sleep-ok",
			MaxMemoryMB: 64,
			CallTimeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewModule failed: %v", err)
		}
		defer func() { _ = mod.Close(ctx) }()

		if _, initErr := mod.Init(ctx, abi.InitRequest{}); initErr != nil {
			t.Fatalf("Init failed: %v", initErr)
		}

		start := time.Now()
		resp, err := mod.CallTool(ctx, abi.CallToolRequest{
			Name:      "sleep",
			Arguments: json.RawMessage(`{"ms":80}`),
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("CallTool(sleep) failed: %v", err)
		}
		if resp.IsError || len(resp.Content) != 1 || resp.Content[0].Text != "slept 80ms" {
			t.Fatalf("unexpected sleep response: %+v", resp)
		}
		if elapsed < 60*time.Millisecond {
			t.Fatalf("expected sleep >= 60ms, got %s (nanosleep behaved as no-op)", elapsed)
		}
	})

	t.Run("long sleep interrupted by call_timeout and recovered", func(t *testing.T) {
		mod, err := runtime.NewModule(ctx, wasmBytes, runtime.Config{
			ModuleID:    "evil-sleep-timeout",
			MaxMemoryMB: 64,
			CallTimeout: 500 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewModule failed: %v", err)
		}
		defer func() { _ = mod.Close(ctx) }()

		if _, initErr := mod.Init(ctx, abi.InitRequest{}); initErr != nil {
			t.Fatalf("Init failed: %v", initErr)
		}

		start := time.Now()
		_, err = mod.CallTool(ctx, abi.CallToolRequest{
			Name:      "sleep",
			Arguments: json.RawMessage(`{"ms":5000}`),
		})
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected timeout error from long sleep, got nil")
		}
		if elapsed > 2*time.Second {
			t.Fatalf("sleep exceeded call_timeout bound: elapsed=%s", elapsed)
		}

		// Next call must recover a fresh instance and succeed.
		resp, err := mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_ping"})
		if err != nil {
			t.Fatalf("expected recovery after sleep timeout, got error: %v", err)
		}
		if resp.IsError || len(resp.Content) != 1 || resp.Content[0].Text != "pong" {
			t.Fatalf("unexpected ping response after recovery: %+v", resp)
		}
	})
}

func TestEvilModuleTaintRecoveryPreservesGrantedScopes(t *testing.T) {
	ctx := t.Context()
	wasmBytes := loadFixture(t, "evil-module.wasm")

	mod, err := runtime.NewModule(ctx, wasmBytes, runtime.Config{
		ModuleID:    "evil-scopes",
		MaxMemoryMB: 64,
		CallTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewModule(evil) failed: %v", err)
	}
	defer func() { _ = mod.Close(ctx) }()

	wantInit := []string{"read", "fs:write"}
	if _, initErr := mod.Init(ctx, abi.InitRequest{GrantedScopes: wantInit}); initErr != nil {
		t.Fatalf("Init failed: %v", initErr)
	}

	// Verify initial instance received GrantedScopes.
	resp1, err := mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_granted_scopes"})
	if err != nil || resp1.IsError {
		t.Fatalf("evil_granted_scopes before timeout failed: resp=%+v err=%v", resp1, err)
	}
	var got1 struct {
		Init []string `json:"init"`
		Call []string `json:"call"`
	}
	if uErr := json.Unmarshal([]byte(resp1.Content[0].Text), &got1); uErr != nil {
		t.Fatal(uErr)
	}
	if !slices.Equal(got1.Init, wantInit) {
		t.Fatalf("before timeout init scopes = %v, want %v", got1.Init, wantInit)
	}

	// Trigger timeout taint.
	if _, err = mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_infinite_loop"}); err == nil {
		t.Fatal("expected timeout error from evil_infinite_loop")
	}

	// Recovered instance must retain exact InitRequest.GrantedScopes.
	resp2, err := mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_granted_scopes"})
	if err != nil || resp2.IsError {
		t.Fatalf("evil_granted_scopes after recovery failed: resp=%+v err=%v", resp2, err)
	}
	var got2 struct {
		Init []string `json:"init"`
		Call []string `json:"call"`
	}
	if uErr := json.Unmarshal([]byte(resp2.Content[0].Text), &got2); uErr != nil {
		t.Fatal(uErr)
	}
	if !slices.Equal(got2.Init, wantInit) {
		t.Fatalf("after taint recovery init scopes = %v, want %v", got2.Init, wantInit)
	}
}

func TestEvilModuleTaintRecoveryPreservesHostCapabilitiesAndDLPScrubsArtifacts(t *testing.T) {
	ctx := t.Context()
	wasmBytes := loadFixture(t, "evil-module.wasm")

	secret := "top-secret-token-xyz123"
	mod, err := runtime.NewModule(ctx, wasmBytes, runtime.Config{
		ModuleID:    "evil-caps",
		MaxMemoryMB: 64,
		CallTimeout: 500 * time.Millisecond,
		Handlers: runtime.HostHandlers{
			Config: func(_ context.Context, key string) (string, bool) {
				if key == "EXPOSED_SECRET" {
					return secret, true
				}
				return "", false
			},
			Scrub: func(text string) string {
				return strings.ReplaceAll(text, secret, "[REDACTED]")
			},
		},
	})
	if err != nil {
		t.Fatalf("NewModule(evil) failed: %v", err)
	}
	defer func() { _ = mod.Close(ctx) }()

	wantCaps := abi.HostCapabilities{ArtifactSink: true, MaxInlineBytes: 4096, HTTPStreaming: true}
	if _, initErr := mod.Init(ctx, abi.InitRequest{
		GrantedScopes:    []string{"read"},
		HostCapabilities: &wantCaps,
	}); initErr != nil {
		t.Fatalf("Init failed: %v", initErr)
	}

	// Verify HostCapabilities before timeout.
	resp1, err := mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_host_caps"})
	if err != nil || resp1.IsError {
		t.Fatalf("evil_host_caps before timeout failed: resp=%+v err=%v", resp1, err)
	}
	var caps1 struct {
		Init abi.HostCapabilities `json:"init"`
		Call abi.HostCapabilities `json:"call"`
	}
	if uErr := json.Unmarshal([]byte(resp1.Content[0].Text), &caps1); uErr != nil {
		t.Fatal(uErr)
	}
	if caps1.Init != wantCaps || caps1.Call != wantCaps {
		t.Fatalf("before timeout caps = %+v, want %+v", caps1, wantCaps)
	}

	// Trigger timeout taint.
	if _, err = mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_infinite_loop"}); err == nil {
		t.Fatal("expected timeout error from evil_infinite_loop")
	}

	// Verify HostCapabilities after taint recovery.
	resp2, err := mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_host_caps"})
	if err != nil || resp2.IsError {
		t.Fatalf("evil_host_caps after recovery failed: resp=%+v err=%v", resp2, err)
	}
	var caps2 struct {
		Init abi.HostCapabilities `json:"init"`
		Call abi.HostCapabilities `json:"call"`
	}
	if uErr := json.Unmarshal([]byte(resp2.Content[0].Text), &caps2); uErr != nil {
		t.Fatal(uErr)
	}
	if caps2.Init != wantCaps || caps2.Call != wantCaps {
		t.Fatalf("after recovery caps = %+v, want %+v", caps2, wantCaps)
	}

	// Verify DLP scrubbing on guest-emitted Artifact fields (Name, Text, Metadata).
	artResp, err := mod.CallTool(ctx, abi.CallToolRequest{
		Name:      "evil_emit_artifact",
		Arguments: json.RawMessage(`{"name":"report.txt","kind":"text","mime_type":"text/plain","secret_key":"EXPOSED_SECRET"}`),
	})
	if err != nil || artResp.IsError || len(artResp.Artifacts) != 1 {
		t.Fatalf("evil_emit_artifact failed: resp=%+v err=%v", artResp, err)
	}
	a := artResp.Artifacts[0]
	if strings.Contains(a.Name, secret) || strings.Contains(a.Text, secret) || strings.Contains(a.Metadata["secret"], secret) {
		t.Fatalf("secret leaked in artifact: %+v", a)
	}
	if !strings.Contains(a.Name, "[REDACTED]") || !strings.Contains(a.Text, "[REDACTED]") || a.Metadata["secret"] != "[REDACTED]" {
		t.Fatalf("expected [REDACTED] in artifact fields, got %+v", a)
	}
}
