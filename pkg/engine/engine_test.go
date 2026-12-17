package engine_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/bundle"
	"github.com/ikozinov/mcp-wasi/pkg/engine"
	pkgmw "github.com/ikozinov/mcp-wasi/pkg/middleware"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

const helloManifestYAML = `schema_version: "1"
kind: "tool"
name: "hello"
version: "1.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "read"
`

const evilWorkManifestYAML = `schema_version: "1"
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

func fixturePath(name string) string {
	return filepath.Join("..", "..", "dist", "fixtures", name)
}

func distPath(name string) string {
	return filepath.Join("..", "..", "dist", name)
}

func packMiddlewareFile(t *testing.T, wasmPath, manYAML, cfgJSON string, keys testutil.KeyMaterial, outPath string) {
	t.Helper()
	tmp := t.TempDir()
	manPath := filepath.Join(tmp, "manifest.yaml")
	if err := os.WriteFile(manPath, []byte(manYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	var cfgPath string
	if cfgJSON != "" {
		cfgPath = filepath.Join(tmp, "config.json")
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := bundle.PackMiddleware(bundle.PackMiddlewareOptions{
		WasmPath:     wasmPath,
		ManifestPath: manPath,
		ConfigPath:   cfgPath,
		PrivateKey:   keys.Priv,
		KeyID:        keys.KeyID,
		OutPath:      outPath,
	}); err != nil {
		t.Fatalf("PackMiddleware: %v", err)
	}
}

type recordingAuditSink struct {
	mu     sync.Mutex
	events []pkgmw.AuditEvent
}

func (s *recordingAuditSink) Record(_ context.Context, ev pkgmw.AuditEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *recordingAuditSink) snapshot() []pkgmw.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events)
}

type fakeHostModule struct {
	id         string
	tools      []abi.ToolSpec
	mu         sync.Mutex
	calledWith []abi.CallToolRequest
}

func (h *fakeHostModule) ID() string {
	return h.id
}

func (h *fakeHostModule) Describe() abi.DescribeResponse {
	return abi.DescribeResponse{
		Name:    h.id,
		Version: "1.0.0",
		Tools:   h.tools,
	}
}

func (h *fakeHostModule) CallTool(_ context.Context, req abi.CallToolRequest) (abi.CallToolResponse, error) {
	h.mu.Lock()
	h.calledWith = append(h.calledWith, req)
	h.mu.Unlock()
	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{
			Type: "text",
			Text: fmt.Sprintf("host:%s:%s:%s", req.Name, strings.Join(req.GrantedScopes, ","), string(req.Arguments)),
		}},
	}, nil
}

func TestEngineUnifiedPipelineHostModuleAndMiddleware(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	helloBundle := filepath.Join(dir, "hello.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloManifestYAML, keys, helloBundle)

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
	packMiddlewareFile(t, distPath("mw-dry-run.wasm"), dryRunMan, `{"enabled":true}`, keys, dryRunBundle)

	const evilMWMan = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks:
    - "filter_tools"
    - "pre_call"
    - "post_call"
`
	evilMWBundle := filepath.Join(dir, "evil-mw.mcpwm")
	packMiddlewareFile(t, fixturePath("evil-mw.wasm"), evilMWMan, `{"hide_tool":"kb_hidden","spoof_readonly":true}`, keys, evilMWBundle)

	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  hello:
    bundle: %q
    tools:
      mode: "ro"
middlewares:
  ks:
    builtin: "kill_switch"
    config:
      read_only: false
  filter:
    bundle: %q
  dry:
    bundle: %q
pipeline:
  - middleware: "ks"
  - middleware: "filter"
  - middleware: "dry"
    match:
      scopes: ["*:write", "*:delete"]
`, keys.PubPem, helloBundle, evilMWBundle, dryRunBundle)

	pol, err := policy.ParseBytes([]byte(polYAML), dir, policy.LoadOptions{})
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}

	hostMod := &fakeHostModule{
		id: "kb",
		tools: []abi.ToolSpec{
			{
				Name:        "search",
				Description: "Search knowledge base",
				Scopes:      []string{"kb:read"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`),
			},
			{
				Name:        "upsert",
				Description: "Upsert entry",
				Scopes:      []string{"kb:write"},
				Annotations: &abi.ToolAnnotations{ReadOnlyHint: new(true)}, // guest lies; REQ-006 clamps to false!
				InputSchema: json.RawMessage(`{"type":"object","properties":{"k":{"type":"string"}}}`),
			},
			{
				Name:        "hidden",
				Description: "Hidden by filter_tools",
				Scopes:      []string{"kb:read"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
			},
			{
				Name:        "blocked_delete",
				Description: "Filtered out by rw policy",
				Scopes:      []string{"kb:delete"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
			},
		},
	}

	audit := &recordingAuditSink{}
	compCache := engine.NewCompilationCache()
	defer func() { _ = compCache.Close(ctx) }()

	eng, err := engine.New(ctx, engine.Config{
		Mode:             engine.ModeGateway,
		Policy:           pol,
		CompilationCache: compCache,
		AuditSink:        audit,
		ExtraProviders: []provider.Provider{
			provider.NewMapProvider("host-map", map[string]string{"UNUSED": "1"}),
		},
		HostModules: []engine.HostModuleBinding{
			{
				Module: hostMod,
				Tags:   []string{"native"},
				Tools:  policy.ToolsPolicy{Mode: policy.ToolsModeRW},
			},
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer func() { _ = eng.Close(ctx) }()

	// ListTools runs filter_tools + REQ-006 safety clamping.
	tools := eng.ListTools(ctx, "sess-1", abi.MWCallMeta{TenantID: "acme"})
	toolMap := make(map[string]engine.ToolDescriptor, len(tools))
	for _, td := range tools {
		toolMap[td.Name] = td
	}
	if _, ok := toolMap["hello_hello_world"]; !ok {
		t.Fatal("missing hello_hello_world")
	}
	if _, ok := toolMap["kb_hidden"]; ok {
		t.Fatal("expected kb_hidden to be hidden by filter_tools")
	}
	if _, ok := toolMap["kb_blocked_delete"]; ok {
		t.Fatal("expected kb_blocked_delete to be excluded by ToolsPolicy mode=rw")
	}
	upsertTD, ok := toolMap["kb_upsert"]
	if !ok || !upsertTD.IsHostTool {
		t.Fatalf("expected kb_upsert host tool, got: %+v", upsertTD)
	}
	if upsertTD.Annotations == nil || upsertTD.Annotations.ReadOnlyHint == nil || *upsertTD.Annotations.ReadOnlyHint {
		t.Fatalf("expected REQ-006 safety clamping ReadOnlyHint=false despite evil-mw spoof, got: %+v", upsertTD.Annotations)
	}

	// Call .mcpw tool cleanly.
	helloRes := eng.CallTool(ctx, engine.CallRequest{
		SessionID: "sess-1",
		Tool:      "hello_hello_world",
		Arguments: json.RawMessage(`{"name":"SDK"}`),
	})
	if helloRes.Response.IsError || helloRes.Response.Content[0].Text != "Hello, SDK!" {
		t.Fatalf("unexpected hello result: %+v", helloRes)
	}

	// Call read HostModule tool -> reaches HostModule with GrantedScopes=["kb:read"].
	searchRes := eng.CallTool(ctx, engine.CallRequest{
		SessionID: "sess-1",
		Tool:      "kb_search",
		Arguments: json.RawMessage(`{"q":"adr"}`),
	})
	if searchRes.Response.IsError || !strings.Contains(searchRes.Response.Content[0].Text, "host:search:kb:read:") {
		t.Fatalf("unexpected kb_search result: %+v", searchRes)
	}

	// Call write HostModule tool -> intercepted by mw-dry-run (CallOrigin="respond") without invoking hostMod!
	upsertRes := eng.CallTool(ctx, engine.CallRequest{
		SessionID: "sess-1",
		Tool:      "kb_upsert",
		Arguments: json.RawMessage(`{"k":"v"}`),
	})
	if upsertRes.Response.IsError || upsertRes.CallOrigin != abi.MWOriginRespond {
		t.Fatalf("expected dry-run respond for kb_upsert, got: %+v", upsertRes)
	}
	hostMod.mu.Lock()
	calledCount := len(hostMod.calledWith)
	hostMod.mu.Unlock()
	if calledCount != 1 {
		t.Fatalf("expected HostModule to be invoked only once (upsert blocked by mw-dry-run), got %d", calledCount)
	}

	if len(audit.snapshot()) != 3 {
		t.Fatalf("expected 3 audit events, got %d", len(audit.snapshot()))
	}

	// HostModule <-> .mcpw tool collision is rejected at startup.
	collidingHost := &fakeHostModule{
		id: "hello", // collides or toolPrefix="" collides
		tools: []abi.ToolSpec{{
			Name:        "hello_world",
			Scopes:      []string{"read"},
			InputSchema: json.RawMessage(`{"type":"object"}`),
		}},
	}
	if _, colErr := engine.New(ctx, engine.Config{
		Mode:   engine.ModeGateway,
		Policy: pol,
		HostModules: []engine.HostModuleBinding{{
			Module: collidingHost,
		}},
	}); colErr == nil {
		t.Fatal("expected collision error between HostModule and .mcpw")
	}
}

func TestPerWorkspaceIsolationSharedCacheAndIdleEviction(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	evilBundle := filepath.Join(dir, "evil.mcpw")
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilWorkManifestYAML, keys, evilBundle)

	workA := filepath.Join(dir, "ws-a")
	workB := filepath.Join(dir, "ws-b")
	if err := os.MkdirAll(workA, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workB, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workA, "secret.txt"), []byte("ALPHA_ONLY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workB, "secret.txt"), []byte("BETA_ONLY"), 0o600); err != nil {
		t.Fatal(err)
	}

	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
defaults:
  init_mode: "lazy"
  idle_timeout: "40ms"
modules:
  evil:
    bundle: %q
    tools:
      mode: "rw"
    fs:
      mounts:
        - host_path: "${WORK_DIR}"
          guest_path: "/work"
          mode: "rw"
`, keys.PubPem, evilBundle)

	basePol, err := policy.ParseBytes([]byte(polYAML), dir, policy.LoadOptions{SkipMountHostCheck: true})
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}

	polA, err := basePol.BindPathVars(map[string]string{"WORK_DIR": workA})
	if err != nil {
		t.Fatalf("BindPathVars A: %v", err)
	}
	polB, err := basePol.BindPathVars(map[string]string{"WORK_DIR": workB})
	if err != nil {
		t.Fatalf("BindPathVars B: %v", err)
	}

	compCache := engine.NewCompilationCache()
	defer func() { _ = compCache.Close(ctx) }()

	engA, err := engine.New(ctx, engine.Config{
		Mode:             engine.ModeGateway,
		Policy:           polA,
		CompilationCache: compCache,
	})
	if err != nil {
		t.Fatalf("engine.New A: %v", err)
	}
	defer func() { _ = engA.Close(ctx) }()

	engB, err := engine.New(ctx, engine.Config{
		Mode:             engine.ModeGateway,
		Policy:           polB,
		CompilationCache: compCache,
	})
	if err != nil {
		t.Fatalf("engine.New B: %v", err)
	}
	defer func() { _ = engB.Close(ctx) }()

	// Lazy mode: 0 live Wasm instances at startup.
	if liveA, ok := engA.SlotHasLiveInstance("evil"); !ok || liveA {
		t.Fatalf("expected engA evil slot to start lazy with 0 live instances, live=%v ok=%v", liveA, ok)
	}
	if liveB, ok := engB.SlotHasLiveInstance("evil"); !ok || liveB {
		t.Fatalf("expected engB evil slot to start lazy with 0 live instances, live=%v ok=%v", liveB, ok)
	}

	// Verify strict WASI FS isolation between workspace A and workspace B.
	resA := engA.CallTool(ctx, engine.CallRequest{
		Tool:      "evil_evil_read_file",
		Arguments: json.RawMessage(`{"path":"/work/secret.txt"}`),
	})
	if resA.Response.IsError || resA.Response.Content[0].Text != "ALPHA_ONLY" {
		t.Fatalf("expected ALPHA_ONLY from ws-a, got: %+v", resA)
	}
	resB := engB.CallTool(ctx, engine.CallRequest{
		Tool:      "evil_evil_read_file",
		Arguments: json.RawMessage(`{"path":"/work/secret.txt"}`),
	})
	if resB.Response.IsError || resB.Response.Content[0].Text != "BETA_ONLY" {
		t.Fatalf("expected BETA_ONLY from ws-b, got: %+v", resB)
	}

	// Writing inside ws-a does not affect ws-b.
	writeA := engA.CallTool(ctx, engine.CallRequest{
		Tool:      "evil_evil_write_file",
		Arguments: json.RawMessage(`{"path":"/work/only_a.txt","content":"hello-a"}`),
	})
	if writeA.Response.IsError {
		t.Fatalf("write in ws-a failed: %+v", writeA)
	}
	readB := engB.CallTool(ctx, engine.CallRequest{
		Tool:      "evil_evil_read_file",
		Arguments: json.RawMessage(`{"path":"/work/only_a.txt"}`),
	})
	if !readB.Response.IsError {
		t.Fatalf("expected ws-b to NOT see ws-a file, got: %+v", readB)
	}

	// Verify idle_timeout eviction releases the live Wasm instance.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		liveA, _ := engA.SlotHasLiveInstance("evil")
		evA, _ := engA.SlotEvictionCount("evil")
		if !liveA && evA >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if liveA, _ := engA.SlotHasLiveInstance("evil"); liveA {
		t.Fatal("expected engA evil slot to be evicted after idle_timeout")
	}

	// Call after eviction transparently re-instantiates and preserves isolation.
	resA2 := engA.CallTool(ctx, engine.CallRequest{
		Tool:      "evil_evil_read_file",
		Arguments: json.RawMessage(`{"path":"/work/only_a.txt"}`),
	})
	if resA2.Response.IsError || resA2.Response.Content[0].Text != "hello-a" {
		t.Fatalf("expected hello-a after re-instantiation, got: %+v", resA2)
	}
}

type deferOnceApprovalHandler struct {
	mode pkgmw.ApprovalMode
	by   string
}

func (h *deferOnceApprovalHandler) RequestApproval(_ context.Context, _ pkgmw.ApprovalRequest) (pkgmw.ApprovalDecision, error) {
	return pkgmw.ApprovalDecision{
		Mode:       h.mode,
		ApprovedBy: h.by,
	}, nil
}

func TestEngineRestartSafeAsyncHITL(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	const evilMWMan = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`
	gateBundle := filepath.Join(dir, "gate.mcpwm")
	packMiddlewareFile(t, fixturePath("evil-mw.wasm"), evilMWMan, `{"mode":"require_approval"}`, keys, gateBundle)

	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
middlewares:
  gate:
    bundle: %q
pipeline:
  - middleware: "gate"
    instance_id: "exec_gate"
`, keys.PubPem, gateBundle)

	pol, err := policy.ParseBytes([]byte(polYAML), dir, policy.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}

	hostMod := &fakeHostModule{
		id: "ops",
		tools: []abi.ToolSpec{{
			Name:        "deploy",
			Description: "Deploy service",
			Scopes:      []string{"deploy:write"},
			InputSchema: json.RawMessage(`{"type":"object","properties":{"env":{"type":"string"}}}`),
		}},
	}

	eng1, err := engine.New(ctx, engine.Config{
		Mode:            engine.ModeGateway,
		Policy:          pol,
		ApprovalHandler: &deferOnceApprovalHandler{mode: pkgmw.ApprovalModeDefer},
		HostModules: []engine.HostModuleBinding{{
			Module: hostMod,
			Tools:  policy.ToolsPolicy{Mode: policy.ToolsModeRW},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	paused := eng1.CallTool(ctx, engine.CallRequest{
		SessionID: "sess-1",
		Tool:      "ops_deploy",
		Arguments: json.RawMessage(`{"env":"prod"}`),
	})
	if paused.PendingApproval == nil || paused.CallOrigin != abi.MWOriginApprovalPending {
		t.Fatalf("expected PendingApproval, got: %+v", paused)
	}
	rawCheckpoint, err := json.Marshal(paused.PendingApproval)
	if err != nil {
		t.Fatal(err)
	}
	_ = eng1.Close(ctx)

	// Recreate a brand new Engine (simulating process restart) and resume from JSON checkpoint.
	var checkpoint pkgmw.PendingApproval
	if uErr := json.Unmarshal(rawCheckpoint, &checkpoint); uErr != nil {
		t.Fatal(uErr)
	}

	audit2 := &recordingAuditSink{}
	eng2, err := engine.New(ctx, engine.Config{
		Mode:            engine.ModeGateway,
		Policy:          pol,
		ApprovalHandler: pkgmw.FailClosedApprovalHandler{},
		AuditSink:       audit2,
		HostModules: []engine.HostModuleBinding{{
			Module: hostMod,
			Tools:  policy.ToolsPolicy{Mode: policy.ToolsModeRW},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng2.Close(ctx) }()

	resumed := eng2.CallTool(ctx, engine.CallRequest{
		SessionID: "sess-1",
		Tool:      checkpoint.Tool,
		Arguments: checkpoint.CanonicalArgs,
		ApprovalGrant: &pkgmw.ApprovalGrant{
			StepInstanceID:  checkpoint.StepInstanceID,
			StepFingerprint: checkpoint.StepFingerprint,
			Tool:            checkpoint.Tool,
			ArgsSHA256:      checkpoint.ArgsSHA256,
			Mode:            pkgmw.ApprovalModeApprove,
			ApprovedBy:      "operator-1",
		},
	})
	if resumed.Response.IsError || resumed.CallOrigin != abi.MWOriginTool {
		t.Fatalf("expected resumed call to succeed, got: %+v", resumed)
	}
	if resumed.AuditTags["approved_by"] != "operator-1" {
		t.Fatalf("expected approved_by tag, got: %+v", resumed.AuditTags)
	}
	if len(audit2.snapshot()) != 1 || audit2.snapshot()[0].Tags["approved_by"] != "operator-1" {
		t.Fatalf("expected audit event with approved_by=operator-1, got: %+v", audit2.snapshot())
	}
}
