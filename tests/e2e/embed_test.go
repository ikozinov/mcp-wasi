package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/engine"
	pkgmw "github.com/ikozinov/mcp-wasi/pkg/middleware"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

type e2eAuditSink struct {
	mu     sync.Mutex
	events []pkgmw.AuditEvent
}

func (s *e2eAuditSink) Record(_ context.Context, ev pkgmw.AuditEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *e2eAuditSink) snapshot() []pkgmw.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events)
}

type e2eNotesHostModule struct{}

func (*e2eNotesHostModule) ID() string { return "notes" }

func (*e2eNotesHostModule) Describe() abi.DescribeResponse {
	return abi.DescribeResponse{
		Name:    "notes",
		Version: "1.0.0",
		Tools: []abi.ToolSpec{
			{
				Name:        "read_note",
				Description: "Read a note",
				Scopes:      []string{"notes:read"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`),
			},
			{
				Name:        "save_note",
				Description: "Save a note",
				Scopes:      []string{"notes:write"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`),
			},
		},
	}
}

func (*e2eNotesHostModule) CallTool(_ context.Context, req abi.CallToolRequest) (abi.CallToolResponse, error) {
	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{
			Type: "text",
			Text: fmt.Sprintf("notes:%s:scopes=%s", req.Name, strings.Join(req.GrantedScopes, ",")),
		}},
	}, nil
}

func embedRepoRoot(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return abs
}

func TestEmbeddedAgentHostE2E(t *testing.T) {
	ctx := t.Context()
	repoRoot := embedRepoRoot(t)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "embed-dev")

	evilBundle := filepath.Join(dir, "evil.mcpw")
	const evilManifest = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "1.0.0"
abi_version: 1
capabilities:
  fs:
    mounts:
      - guest_path: "/work"
        mode: "rw"
  tools:
    scopes:
      - "fs:read"
      - "fs:write"
      - "http:read"
      - "read"
`
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "fixtures", "evil-module.wasm"), evilManifest, keys, evilBundle)

	const dryRunMan = `schema_version: "1"
kind: "middleware"
name: "mw-dry-run"
version: "1.0.0"
abi_version: 1
middleware:
  hooks:
    - "pre_call"
`
	dryRunBundle := filepath.Join(dir, "mw-dry-run.mcpwm")
	packMiddlewareBundleE2E(t, filepath.Join(repoRoot, "dist", "mw-dry-run.wasm"), dryRunMan, `{"enabled":true}`, keys, dryRunBundle)

	wsRO := filepath.Join(dir, "ws-ro")
	wsRW := filepath.Join(dir, "ws-rw")
	if err := os.MkdirAll(wsRO, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(wsRW, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsRO, "data.txt"), []byte("ro-workspace-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsRW, "data.txt"), []byte("rw-workspace-data"), 0o600); err != nil {
		t.Fatal(err)
	}

	polTemplate := fmt.Sprintf(`version: "1"
trusted_keys:
  embed-dev:
    algorithm: ed25519
    public_key_file: %q
defaults:
  init_mode: "lazy"
  idle_timeout: "50ms"
  tools:
    mode: "ro"
modules:
  sandbox:
    bundle: %q
    fs:
      mounts:
        - host_path: "${WORK_DIR}"
          guest_path: "/work"
          mode: "rw"
middlewares:
  dry_run:
    bundle: %q
pipeline:
  - middleware: "dry_run"
    match:
      scopes: ["*:write", "*:delete"]
`, keys.PubPem, evilBundle, dryRunBundle)

	basePol, err := policy.ParseBytes([]byte(polTemplate), dir, policy.LoadOptions{SkipMountHostCheck: true})
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}

	polRO, err := basePol.BindPathVars(map[string]string{"WORK_DIR": wsRO})
	if err != nil {
		t.Fatalf("BindPathVars RO: %v", err)
	}
	polRW, err := basePol.BindPathVars(map[string]string{"WORK_DIR": wsRW})
	if err != nil {
		t.Fatalf("BindPathVars RW: %v", err)
	}
	// Elevate RW workspace profile to rw tools mode.
	rwMod := polRW.Modules["sandbox"]
	rwMod.EffectiveTools = policy.EffectiveToolsPolicy{
		AllowedScopes: []string{"read", "*:read", "write", "*:write"},
	}
	polRW.Modules["sandbox"] = rwMod

	compCache := engine.NewCompilationCache()
	defer func() { _ = compCache.Close(ctx) }()

	auditRO := &e2eAuditSink{}
	engRO, err := engine.New(ctx, engine.Config{
		Mode:             engine.ModeGateway,
		Policy:           polRO,
		CompilationCache: compCache,
		AuditSink:        auditRO,
		ExtraProviders:   []provider.Provider{provider.NewMapProvider("host-secrets", map[string]string{"KEY": "VAL"})},
		HostModules: []engine.HostModuleBinding{{
			Module: &e2eNotesHostModule{},
			Tools:  policy.ToolsPolicy{Mode: policy.ToolsModeRO},
		}},
	})
	if err != nil {
		t.Fatalf("engine.New RO: %v", err)
	}
	defer func() { _ = engRO.Close(ctx) }()

	auditRW := &e2eAuditSink{}
	engRW, err := engine.New(ctx, engine.Config{
		Mode:             engine.ModeGateway,
		Policy:           polRW,
		CompilationCache: compCache,
		AuditSink:        auditRW,
		HostModules: []engine.HostModuleBinding{{
			Module: &e2eNotesHostModule{},
			Tools:  policy.ToolsPolicy{Mode: policy.ToolsModeRW},
		}},
	})
	if err != nil {
		t.Fatalf("engine.New RW: %v", err)
	}
	defer func() { _ = engRW.Close(ctx) }()

	// Lazy startup: zero live instances initially.
	if live, ok := engRO.SlotHasLiveInstance("sandbox"); !ok || live {
		t.Fatalf("expected lazy RO slot to have 0 live instances, live=%v ok=%v", live, ok)
	}
	if live, ok := engRW.SlotHasLiveInstance("sandbox"); !ok || live {
		t.Fatalf("expected lazy RW slot to have 0 live instances, live=%v ok=%v", live, ok)
	}

	// RO workspace cannot see write tools.
	roTools := engRO.ListTools(ctx, "s-ro", abi.MWCallMeta{})
	for _, td := range roTools {
		if td.Name == "notes_save_note" || td.Name == "sandbox_evil_write_file" {
			t.Fatalf("RO workspace exposed write tool %q", td.Name)
		}
	}

	// WASI FS isolation + read works in each workspace.
	roRead := engRO.CallTool(ctx, engine.CallRequest{
		SessionID: "s-ro",
		Tool:      "sandbox_evil_read_file",
		Arguments: json.RawMessage(`{"path":"/work/data.txt"}`),
	})
	if roRead.Response.IsError || roRead.Response.Content[0].Text != "ro-workspace-data" {
		t.Fatalf("RO read failed: %+v", roRead)
	}
	rwRead := engRW.CallTool(ctx, engine.CallRequest{
		SessionID: "s-rw",
		Tool:      "sandbox_evil_read_file",
		Arguments: json.RawMessage(`{"path":"/work/data.txt"}`),
	})
	if rwRead.Response.IsError || rwRead.Response.Content[0].Text != "rw-workspace-data" {
		t.Fatalf("RW read failed: %+v", rwRead)
	}

	// HostModule write tool in RW workspace flows through mw-dry-run.mcpwm.
	rwSave := engRW.CallTool(ctx, engine.CallRequest{
		SessionID: "s-rw",
		Tool:      "notes_save_note",
		Arguments: json.RawMessage(`{"id":"1"}`),
	})
	if rwSave.Response.IsError || rwSave.CallOrigin != abi.MWOriginRespond {
		t.Fatalf("expected mw-dry-run respond for notes_save_note, got: %+v", rwSave)
	}

	// Verify idle_timeout eviction triggers.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		live, _ := engRO.SlotHasLiveInstance("sandbox")
		ev, _ := engRO.SlotEvictionCount("sandbox")
		if !live && ev >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if live, _ := engRO.SlotHasLiveInstance("sandbox"); live {
		t.Fatal("expected RO sandbox slot to be evicted after idle_timeout")
	}

	if len(auditRO.snapshot()) != 1 || len(auditRW.snapshot()) != 2 {
		t.Fatalf("unexpected audit counts: ro=%d rw=%d", len(auditRO.snapshot()), len(auditRW.snapshot()))
	}
}

func TestPkgEngineZeroMCPGoAndOrasDepsAndExternalModule(t *testing.T) {
	ctx := t.Context()
	repoRoot := embedRepoRoot(t)

	// 1. Verify go list -deps ./pkg/engine contains zero mark3labs/mcp-go or oras-go.
	depsCmd := exec.CommandContext(ctx, "go", "list", "-deps", "./pkg/engine")
	depsCmd.Dir = repoRoot
	out, err := depsCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps ./pkg/engine failed: %v\n%s", err, string(out))
	}
	depsText := string(out)
	if strings.Contains(depsText, "github.com/mark3labs/mcp-go") {
		t.Fatal("pkg/engine transitively depends on github.com/mark3labs/mcp-go")
	}
	if strings.Contains(depsText, "oras.land/oras-go") {
		t.Fatal("pkg/engine transitively depends on oras.land/oras-go")
	}

	// 2. External Go module integration check (GOWORK=off).
	extDir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, extDir, "ext-dev")
	helloBundle := filepath.Join(extDir, "hello.mcpw")
	const helloMan = `schema_version: "1"
kind: "tool"
name: "hello"
version: "1.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "read"
`
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "fixtures", "hello.wasm"), helloMan, keys, helloBundle)

	goMod := fmt.Sprintf(`module example.com/external-host

go 1.27

require github.com/ikozinov/mcp-wasi v0.0.0

replace github.com/ikozinov/mcp-wasi => %s
`, repoRoot)
	if err := os.WriteFile(filepath.Join(extDir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}

	extTest := fmt.Sprintf(`package external_test

import (
	"encoding/json"
	"testing"

	"github.com/ikozinov/mcp-wasi/pkg/engine"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

func TestExternalConsumer(t *testing.T) {
	polYAML := %q
	pol, err := policy.ParseBytes([]byte(polYAML), %q, policy.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(t.Context(), engine.Config{
		Mode:   engine.ModeGateway,
		Policy: pol,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Close(t.Context()) }()

	res := eng.CallTool(t.Context(), engine.CallRequest{
		Tool:      "hello_hello_world",
		Arguments: json.RawMessage(`+"`"+`{"name":"External"}`+"`"+`),
	})
	if res.Response.IsError || res.Response.Content[0].Text != "Hello, External!" {
		t.Fatalf("unexpected result: %%+v", res)
	}
}
`, fmt.Sprintf(`version: "1"
trusted_keys:
  ext-dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  hello:
    bundle: %q
`, keys.PubPem, helloBundle), extDir)

	if err := os.WriteFile(filepath.Join(extDir, "ext_test.go"), []byte(extTest), 0o600); err != nil {
		t.Fatal(err)
	}

	tidyCmd := exec.CommandContext(ctx, "go", "mod", "tidy")
	tidyCmd.Dir = extDir
	tidyCmd.Env = append(os.Environ(), "GOWORK=off")
	if tidyOut, tidyErr := tidyCmd.CombinedOutput(); tidyErr != nil {
		t.Fatalf("external go mod tidy failed: %v\n%s", tidyErr, string(tidyOut))
	}

	testCmd := exec.CommandContext(ctx, "go", "test", "-v", "./...")
	testCmd.Dir = extDir
	testCmd.Env = append(os.Environ(), "GOWORK=off")
	if testOut, testErr := testCmd.CombinedOutput(); testErr != nil {
		t.Fatalf("external go test failed: %v\n%s", testErr, string(testOut))
	}
}
