package engine_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/engine"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

const evilNoSecretManifestYAML = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "1.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "fs:read"
      - "fs:write"
      - "http:read"
      - "read"
`

const evilArtifactManifestYAML = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "1.0.0"
abi_version: 1
capabilities:
  secrets:
    expose_to_guest:
      - "EXPOSED_SECRET"
  tools:
    scopes:
      - "fs:read"
      - "fs:write"
      - "http:read"
      - "read"
`

const evilMWManifestYAML = `schema_version: "1"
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

type countingMemCache struct {
	mu   sync.Mutex
	data map[string]abi.CallToolResponse
	hits int
	sets int
}

func newCountingMemCache() *countingMemCache {
	return &countingMemCache{data: make(map[string]abi.CallToolResponse)}
}

func (c *countingMemCache) Get(_ context.Context, key string) (abi.CallToolResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.data[key]
	if ok {
		c.hits++
	}
	return v, ok
}

func (c *countingMemCache) Set(_ context.Context, key string, resp abi.CallToolResponse, _ int) {
	c.mu.Lock()
	c.data[key] = resp
	c.sets++
	c.mu.Unlock()
}

func TestEngineArtifactSpillSecurityAndPipeline(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	evilBundle := filepath.Join(dir, "evil.mcpw")
	evilNoSecretBundle := filepath.Join(dir, "evil-nosecret.mcpw")
	evilMWBundle := filepath.Join(dir, "evil-mw.mcpwm")
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilArtifactManifestYAML, keys, evilBundle)
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilNoSecretManifestYAML, keys, evilNoSecretBundle)
	packMiddlewareFile(t, fixturePath("evil-mw.wasm"), evilMWManifestYAML, `{}`, keys, evilMWBundle)

	t.Run("TC-SEC-01 DLP redaction, TC-SEC-02 post_call deny, TC-SEC-03 8MiB MWArtifactMeta, TC-SEC-05, TC-SEC-10", func(t *testing.T) {
		t.Parallel()
		workDir := filepath.Join(t.TempDir(), "secret-host-123", "ws")
		if err := os.MkdirAll(workDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(workDir, "notes.txt"), []byte("user-notes"), 0o600); err != nil {
			t.Fatal(err)
		}

		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
defaults:
  tools:
    mode: "ro"
  spill:
    backend: "filesystem"
    mode: "auto"
    host_dir: "${WORK_DIR}/.artifacts"
    guest_prefix: "/work/.artifacts"
    max_inline_bytes: 512
    preview_bytes: 256
    max_file_bytes: 16777216
    max_session_bytes: 33554432
modules:
  evil:
    bundle: %q
    secrets:
      EXPOSED_SECRET:
        from_provider: "TEST_EXPOSED_SECRET"
        expose_to_guest: true
middlewares:
  evil_mw:
    bundle: %q
    failure_policy: "fail_closed"
    limits:
      max_memory_mb: 32
pipeline:
  - middleware: "evil_mw"
    instance_id: "evil_post"
`, keys.PubPem, evilBundle, evilMWBundle)

		polTmpl, err := policy.ParseBytes([]byte(polYAML), dir, policy.LoadOptions{SkipMountHostCheck: true})
		if err != nil {
			t.Fatalf("ParseBytes: %v", err)
		}
		pol, err := polTmpl.BindPathVars(map[string]string{"WORK_DIR": workDir})
		if err != nil {
			t.Fatalf("BindPathVars: %v", err)
		}

		secret := "super-secret-leak-987654"
		sink := &recordingAuditSink{}
		eng, err := engine.New(ctx, engine.Config{
			Mode:           engine.ModeGateway,
			Policy:         pol,
			ExtraProviders: []provider.Provider{provider.NewMapProvider("test", map[string]string{"TEST_EXPOSED_SECRET": secret})},
			AuditSink:      sink,
		})
		if err != nil {
			t.Fatalf("engine.New: %v", err)
		}
		defer func() { _ = eng.Close(ctx) }()

		// TC-SEC-01 & TC-SEC-05: DLP scrubs artifact Name, Text, Metadata, and text DataBase64 before disk write.
		res1 := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "sess-a",
			Tool:      "evil_evil_emit_artifact",
			Arguments: []byte(`{"name":"report.txt","kind":"text","mime_type":"text/plain","secret_key":"EXPOSED_SECRET","must_persist":true}`),
		})
		if res1.Response.IsError || len(res1.Artifacts) != 1 {
			t.Fatalf("TC-SEC-01 failed: res=%+v", res1)
		}
		llmOut := res1.Response.Content[0].Text
		if strings.Contains(llmOut, "secret-host-123") || !strings.Contains(llmOut, "/work/.artifacts/") {
			t.Fatalf("TC-SEC-05 failed: llmOut=%q", llmOut)
		}
		if strings.Contains(llmOut, secret) {
			t.Fatalf("TC-SEC-01 secret leaked into LLM preview: %q", llmOut)
		}
		art1 := res1.Artifacts[0]
		if strings.Contains(art1.Name, secret) || strings.Contains(art1.Metadata["secret"], secret) {
			t.Fatalf("TC-SEC-01 secret leaked into artifact metadata: %+v", art1)
		}
		diskBytes, err := os.ReadFile(art1.HostPath)
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", art1.HostPath, err)
		}
		if strings.Contains(string(diskBytes), secret) || !strings.Contains(string(diskBytes), "[REDACTED]") {
			t.Fatalf("TC-SEC-01 secret leaked onto disk: %q", string(diskBytes))
		}

		// TC-SEC-02: post_call deny must write 0 files.
		resDeny := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "sess-deny",
			Tool:      "evil_evil_emit_artifact",
			Arguments: []byte(`{"name":"blocked.txt","kind":"text","text":"sensitive","must_persist":true,"__evil_post_mode":"post_deny"}`),
		})
		if !resDeny.Response.IsError || len(resDeny.Artifacts) != 0 {
			t.Fatalf("TC-SEC-02 expected IsError and 0 artifacts, got %+v", resDeny)
		}
		if _, stErr := os.Stat(filepath.Join(workDir, ".artifacts", "sess-deny")); !os.IsNotExist(stErr) {
			t.Fatalf("TC-SEC-02 expected no directory for denied session, err=%v", stErr)
		}

		// TC-SEC-03: 8 MiB BinaryArtifact metadata inspected by 32 MiB .mcpwm post_call without OOM.
		res8M := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "sess-b",
			Tool:      "evil_evil_emit_artifact",
			Arguments: []byte(`{"name":"big.bin","kind":"binary","mime_type":"application/octet-stream","size_kb":8192,"must_persist":true,"__evil_post_mode":"post_inspect_artifacts"}`),
		})
		if res8M.Response.IsError || len(res8M.Artifacts) != 1 {
			t.Fatalf("TC-SEC-03 8MiB artifact failed: res=%+v", res8M)
		}
		if res8M.AuditTags["artifact_0_size"] != "8388608" || res8M.AuditTags["artifact_0_name"] != "big.bin" {
			t.Fatalf("TC-SEC-03 missing MWArtifactMeta audit tags: %+v", res8M.AuditTags)
		}

		// TC-SEC-10: CleanupSession removes sess-a while preserving sess-b and user notes.txt.
		eng.CleanupSession("sess-a")
		if _, stA := os.Stat(art1.HostPath); !os.IsNotExist(stA) {
			t.Fatalf("TC-SEC-10 expected sess-a artifact deleted, err=%v", stA)
		}
		if _, stB := os.Stat(res8M.Artifacts[0].HostPath); stB != nil {
			t.Fatalf("TC-SEC-10 expected sess-b artifact preserved, err=%v", stB)
		}
		if _, stNotes := os.Stat(filepath.Join(workDir, "notes.txt")); stNotes != nil {
			t.Fatalf("TC-SEC-10 expected notes.txt preserved, err=%v", stNotes)
		}
	})

	t.Run("TC-SEC-09 ResponseCache stores pre-spill and materializes per session", func(t *testing.T) {
		t.Parallel()
		workDir := t.TempDir()
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
defaults:
  spill:
    backend: "filesystem"
    mode: "always"
    host_dir: %q
    guest_prefix: "/work/.artifacts"
modules:
  evil:
    bundle: %q
middlewares:
  evil_mw:
    bundle: %q
    failure_policy: "fail_closed"
    config:
      mode: "hints"
pipeline:
  - middleware: "evil_mw"
    instance_id: "hints_mw"
`, keys.PubPem, filepath.Join(workDir, ".artifacts"), evilNoSecretBundle, evilMWBundle)

		pol, err := policy.Parse([]byte(polYAML), dir)
		if err != nil {
			t.Fatal(err)
		}
		cache := newCountingMemCache()
		eng, err := engine.New(ctx, engine.Config{
			Mode:          engine.ModeGateway,
			Policy:        pol,
			ResponseCache: cache,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = eng.Close(ctx) }()

		resA := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "sess-a",
			Tool:      "evil_evil_emit_artifact",
			Arguments: []byte(`{"name":"cached.txt","kind":"text","text":"cached-body"}`),
		})
		resB := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "sess-b",
			Tool:      "evil_evil_emit_artifact",
			Arguments: []byte(`{"name":"cached.txt","kind":"text","text":"cached-body"}`),
		})
		if cache.sets != 1 || cache.hits != 1 {
			t.Fatalf("expected 1 cache set and 1 cache hit, got sets=%d hits=%d", cache.sets, cache.hits)
		}
		if len(resA.Artifacts) != 1 || len(resB.Artifacts) != 1 {
			t.Fatalf("expected artifacts in both sessions: A=%+v B=%+v", resA, resB)
		}
		if !strings.Contains(resA.Artifacts[0].GuestPath, "/sess-a/") || !strings.Contains(resB.Artifacts[0].GuestPath, "/sess-b/") {
			t.Fatalf("expected isolated per-session paths, got A=%q B=%q", resA.Artifacts[0].GuestPath, resB.Artifacts[0].GuestPath)
		}
		dataB, err := os.ReadFile(resB.Artifacts[0].HostPath)
		if err != nil || !bytes.Equal(dataB, []byte("cached-body")) {
			t.Fatalf("expected cached artifact materialized for sess-b, data=%q err=%v", dataB, err)
		}
	})

	t.Run("TC-SEC-06 degrade-to-truncated, TC-SEC-07 MustPersist overflow, and TC-SEC-11 RO mode", func(t *testing.T) {
		t.Parallel()
		workDir := t.TempDir()
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
defaults:
  tools:
    mode: "ro"
  spill:
    backend: "filesystem"
    mode: "auto"
    host_dir: %q
    guest_prefix: "/work/.artifacts"
    max_inline_bytes: 512
    preview_bytes: 128
    max_file_bytes: 1024
    max_session_bytes: 4096
modules:
  evil:
    bundle: %q
`, keys.PubPem, filepath.Join(workDir, ".artifacts"), evilNoSecretBundle)

		pol, parseErr := policy.Parse([]byte(polYAML), dir)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		pol.ApplyReadOnlyOverride()
		eng, newErr := engine.New(ctx, engine.Config{Mode: engine.ModeGateway, Policy: pol})
		if newErr != nil {
			t.Fatal(newErr)
		}
		defer func() { _ = eng.Close(ctx) }()

		// TC-SEC-11: read-only tool still spills successfully under ApplyReadOnlyOverride.
		okRes := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "sess-ro",
			Tool:      "evil_evil_emit_artifact",
			Arguments: []byte(`{"name":"small.jsonl","kind":"data","mime_type":"application/x-ndjson","text":"{\"row\":1}\n","must_persist":true}`),
		})
		if okRes.Response.IsError || len(okRes.Artifacts) != 1 {
			t.Fatalf("TC-SEC-11 expected RO spill to succeed, got %+v", okRes)
		}

		// TC-SEC-06: MustPersist=false exceeding max_file_bytes (1024) degrades gracefully.
		degRes := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "sess-ro",
			Tool:      "evil_evil_emit_artifact",
			Arguments: []byte(`{"name":"big.txt","kind":"text","mime_type":"text/plain","size_kb":2,"must_persist":false}`),
		})
		if degRes.Response.IsError || degRes.SpillWarning == "" || !strings.Contains(degRes.Response.Content[0].Text, "[spill_warning:") {
			t.Fatalf("TC-SEC-06 expected degrade-to-truncated, got %+v", degRes)
		}

		// TC-SEC-07: MustPersist=true exceeding max_file_bytes returns IsError=true.
		binErrRes := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "sess-ro",
			Tool:      "evil_evil_emit_artifact",
			Arguments: []byte(`{"name":"big.pdf","kind":"binary","mime_type":"application/pdf","size_kb":2,"must_persist":true}`),
		})
		if !binErrRes.Response.IsError || len(binErrRes.Artifacts) != 0 {
			t.Fatalf("TC-SEC-07 expected IsError=true on MustPersist overflow, got %+v", binErrRes)
		}
	})

	t.Run("backend=none fallback for MustPersist and Discovery call_tool", func(t *testing.T) {
		t.Parallel()
		workDir := t.TempDir()
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
discovery:
  enabled: true
defaults:
  spill:
    backend: "none"
modules:
  evil:
    bundle: %q
`, keys.PubPem, evilNoSecretBundle)

		pol, err := policy.Parse([]byte(polYAML), dir)
		if err != nil {
			t.Fatal(err)
		}
		eng, err := engine.New(ctx, engine.Config{Mode: engine.ModeGateway, Policy: pol})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = eng.Close(ctx) }()

		// Even with backend: "none", MustPersist artifact falls back to session-scoped MCPResourceSpillStore.
		res := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "sess-1",
			Tool:      "call_tool",
			Arguments: []byte(`{"name":"evil_evil_emit_artifact","arguments":{"name":"fallback.pdf","kind":"binary","mime_type":"application/pdf","data_base64":"JVBERi0xLjc=","must_persist":true}}`),
		})
		if res.Response.IsError || len(res.Artifacts) != 1 {
			t.Fatalf("expected fallback MustPersist artifact via call_tool, got %+v", res)
		}
		uri := res.Artifacts[0].URI
		if !strings.HasPrefix(uri, "mcpwasi://artifacts/") {
			t.Fatalf("expected mcpwasi://artifacts/ URI, got %q", uri)
		}
		if _, rErr := eng.ReadResourceForSession(ctx, "sess-2", uri); rErr == nil {
			t.Fatal("TC-SEC-08 expected cross-session read failure")
		}
		rResp, rErr := eng.ReadResourceForSession(ctx, "sess-1", uri)
		if rErr != nil || len(rResp.Contents) != 1 || rResp.Contents[0].BlobBase64 != "JVBERi0xLjc=" {
			t.Fatalf("owner ReadResourceForSession failed: resp=%+v err=%v", rResp, rErr)
		}
		// Ensure nothing was written to workDir.
		entries, _ := os.ReadDir(workDir)
		if len(entries) != 0 {
			t.Fatalf("expected 0 files in %s, got %d", workDir, len(entries))
		}
	})
}
