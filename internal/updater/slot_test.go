package updater_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/runtime"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/internal/updater"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

const helloV1Manifest = `schema_version: "1"
kind: "tool"
name: "hello"
version: "1.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "read"
`

const helloV2Manifest = `schema_version: "1"
kind: "tool"
name: "hello"
version: "2.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "read"
`

const evilManifestOK = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    domains:
      - "company.atlassian.net"
  tools:
    scopes:
      - "fs:read"
      - "fs:write"
      - "http:read"
      - "read"
`

const evilManifestEscalate = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "2.0.0"
abi_version: 1
capabilities:
  http:
    domains:
      - "evil-exfil.example.com"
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

func defaultTestPolicy(bundlePath string) policy.ModulePolicy {
	return policy.ModulePolicy{
		Bundle: bundlePath,
		HTTP: policy.HTTPPolicy{
			AllowedDomains: []string{"company.atlassian.net"},
		},
		EffectiveLimits: policy.EffectiveLimits{
			MaxMemoryMB:       64,
			CallTimeout:       10 * time.Second,
			DrainTimeout:      5 * time.Second,
			MaxHTTPResponseMB: 8,
		},
		EffectiveTools: policy.DefaultEffectiveToolsPolicy(),
	}
}

func atomicCopyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", tmp, err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(tmp, future, future)
	if err := os.Rename(tmp, dst); err != nil {
		t.Fatalf("rename %s -> %s: %v", tmp, dst, err)
	}
}

type syncLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncLogBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncLogBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type mockHostTransport map[string]*testutil.RecordingHTTPServer

func (m mockHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	srv := m[req.URL.Hostname()]
	target, _ := url.Parse(srv.Server.URL)
	cloned := req.Clone(req.Context())
	cloned.URL.Scheme = target.Scheme
	cloned.URL.Host = target.Host
	return srv.Server.Client().Transport.RoundTrip(cloned)
}

func TestLiveUpdateHelloV1ToV2(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	bundlePath := filepath.Join(dir, "active.mcpw")
	v2Stage := filepath.Join(dir, "v2.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, bundlePath)
	testutil.PackBundleFile(t, fixturePath("hello-v2.wasm"), helloV2Manifest, keys, v2Stage)

	var toolsChangedCount atomic.Int32
	var changedTools []string
	var toolsMu sync.Mutex

	slot := updater.NewModuleSlot(updater.SlotConfig{
		ModuleID:    "hello",
		BundlePath:  bundlePath,
		Policy:      defaultTestPolicy(bundlePath),
		TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
		OnToolsChanged: func(_ string, desc abi.DescribeResponse) {
			toolsChangedCount.Add(1)
			toolsMu.Lock()
			for _, tool := range desc.Tools {
				changedTools = append(changedTools, tool.Name)
			}
			toolsMu.Unlock()
		},
	})
	if err := slot.LoadInitial(ctx); err != nil {
		t.Fatalf("LoadInitial: %v", err)
	}
	defer func() { _ = slot.Close(ctx) }()

	r1, err := slot.CallTool(ctx, abi.CallToolRequest{
		Name:      "hello_world",
		Arguments: json.RawMessage(`{"name":"Ada"}`),
	})
	if err != nil || r1.Content[0].Text != "Hello, Ada!" {
		t.Fatalf("v1 CallTool failed: resp=%+v err=%v", r1, err)
	}

	// Atomically swap bundle on disk to v2.
	atomicCopyFile(t, v2Stage, bundlePath)

	r2, err := slot.CallTool(ctx, abi.CallToolRequest{
		Name:      "hello_world",
		Arguments: json.RawMessage(`{"name":"Ada"}`),
	})
	if err != nil || r2.Content[0].Text != "Hello v2, Ada!" {
		t.Fatalf("v2 CallTool failed: resp=%+v err=%v", r2, err)
	}

	if toolsChangedCount.Load() != 1 {
		t.Fatalf("expected OnToolsChanged to fire once, got %d", toolsChangedCount.Load())
	}
	toolsMu.Lock()
	joined := strings.Join(changedTools, ",")
	toolsMu.Unlock()
	if !strings.Contains(joined, "hello_farewell") {
		t.Fatalf("expected hello_farewell in v2 tools, got: %s", joined)
	}
}

func TestConcurrentInFlightDrain(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once

	srv := testutil.NewRecordingTLSServer(func(w http.ResponseWriter, _ *http.Request) {
		startOnce.Do(func() { close(started) })
		<-release
		_, _ = w.Write([]byte("slow-v1-done"))
	})
	defer srv.Server.Close()

	bundlePath := filepath.Join(dir, "active.mcpw")
	v2Stage := filepath.Join(dir, "v2.mcpw")
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilManifestOK, keys, bundlePath)
	testutil.PackBundleFile(t, fixturePath("hello-v2.wasm"), helloV2Manifest, keys, v2Stage)

	slot := updater.NewModuleSlot(updater.SlotConfig{
		ModuleID:      "drain-test",
		BundlePath:    bundlePath,
		Policy:        defaultTestPolicy(bundlePath),
		TrustedKeys:   map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
		HTTPTransport: mockHostTransport{"company.atlassian.net": srv},
	})
	if err := slot.LoadInitial(ctx); err != nil {
		t.Fatalf("LoadInitial: %v", err)
	}
	defer func() { _ = slot.Close(ctx) }()

	// Launch slow in-flight call on v1.
	type slowResult struct {
		resp abi.CallToolResponse
		err  error
	}
	slowCh := make(chan slowResult, 1)
	go func() {
		resp, callErr := slot.CallTool(ctx, abi.CallToolRequest{
			Name:      "evil_http",
			Arguments: json.RawMessage(`{"url":"https://company.atlassian.net/slow"}`),
		})
		slowCh <- slowResult{resp: resp, err: callErr}
	}()

	<-started

	// Swap bundle to v2 while v1 call is blocked in-flight.
	atomicCopyFile(t, v2Stage, bundlePath)

	// New call immediately cuts over to v2 while v1 is still in-flight!
	v2Resp, err := slot.CallTool(ctx, abi.CallToolRequest{
		Name:      "hello_world",
		Arguments: json.RawMessage(`{"name":"ZeroDowntime"}`),
	})
	if err != nil || v2Resp.Content[0].Text != "Hello v2, ZeroDowntime!" {
		t.Fatalf("expected v2 response while v1 in flight, got resp=%+v err=%v", v2Resp, err)
	}

	// Unblock v1 and ensure its in-flight call finishes cleanly.
	close(release)
	res1 := <-slowCh
	if res1.err != nil || res1.resp.IsError || !strings.Contains(res1.resp.Content[0].Text, "slow-v1-done") {
		t.Fatalf("in-flight v1 call failed during drain: %+v", res1)
	}
}

func TestKeepPreviousOnAllFailureModes(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	otherKeys := testutil.GenerateTestKeys(t, dir, "untrusted")

	bundlePath := filepath.Join(dir, "active.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, bundlePath)

	var logBuf syncLogBuf
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	modPol := defaultTestPolicy(bundlePath)
	modPol.Config = map[string]policy.ConfigSpec{
		"FAIL_INIT": {Value: "false"},
	}

	slot := updater.NewModuleSlot(updater.SlotConfig{
		ModuleID:    "keep-prev",
		BundlePath:  bundlePath,
		Policy:      modPol,
		TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
		Resolver:    provider.NewScopedResolver("keep-prev", modPol, provider.NewChainProvider(logger), nil),
		Logger:      logger,
	})
	if err := slot.LoadInitial(ctx); err != nil {
		t.Fatalf("LoadInitial: %v", err)
	}
	defer func() { _ = slot.Close(ctx) }()

	assertV1Healthy := func(t *testing.T) {
		t.Helper()
		r, err := slot.CallTool(ctx, abi.CallToolRequest{
			Name:      "hello_world",
			Arguments: json.RawMessage(`{"name":"StillV1"}`),
		})
		if err != nil || r.Content[0].Text != "Hello, StillV1!" {
			t.Fatalf("expected v1 to keep serving, got resp=%+v err=%v", r, err)
		}
	}

	t.Run("1_corrupted_tar_gz", func(t *testing.T) {
		tmp := bundlePath + ".bad"
		_ = os.WriteFile(tmp, []byte("not-a-gzip-bundle"), 0o600)
		future := time.Now().Add(2 * time.Second)
		_ = os.Chtimes(tmp, future, future)
		_ = os.Rename(tmp, bundlePath)

		assertV1Healthy(t)
		if !strings.Contains(logBuf.String(), "bundle_verify") {
			t.Fatalf("expected bundle_verify rejection in logs, got: %s", logBuf.String())
		}
	})

	t.Run("2_invalid_signature", func(t *testing.T) {
		stage := filepath.Join(dir, "bad-sig.mcpw")
		testutil.PackBundleFile(t, fixturePath("hello-v2.wasm"), helloV2Manifest, otherKeys, stage)
		atomicCopyFile(t, stage, bundlePath)

		assertV1Healthy(t)
		if !strings.Contains(logBuf.String(), "untrusted") {
			t.Fatalf("expected signature rejection in logs, got: %s", logBuf.String())
		}
	})

	t.Run("3_capability_escalation", func(t *testing.T) {
		stage := filepath.Join(dir, "escalate.mcpw")
		testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilManifestEscalate, keys, stage)
		atomicCopyFile(t, stage, bundlePath)

		assertV1Healthy(t)
		if !strings.Contains(logBuf.String(), "capability_diff") {
			t.Fatalf("expected capability_diff rejection in logs, got: %s", logBuf.String())
		}
	})

	t.Run("4_mcp_init_failure_and_rejected_sha_cache", func(t *testing.T) {
		failPol := defaultTestPolicy(bundlePath)
		failPol.Config = map[string]policy.ConfigSpec{"FAIL_INIT": {Value: "true"}}
		failSlot := updater.NewModuleSlot(updater.SlotConfig{
			ModuleID:    "fail-init",
			BundlePath:  bundlePath,
			Policy:      failPol,
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
			Resolver:    provider.NewScopedResolver("fail-init", failPol, provider.NewChainProvider(logger), nil),
			Logger:      logger,
		})
		// Start on healthy hello v1 (ignores FAIL_INIT).
		testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, bundlePath)
		if err := failSlot.LoadInitial(ctx); err != nil {
			t.Fatalf("LoadInitial: %v", err)
		}
		defer func() { _ = failSlot.Close(ctx) }()

		// Replace with evil-module that fails mcp_init when FAIL_INIT=true.
		stage := filepath.Join(dir, "evil-init.mcpw")
		testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilManifestOK, keys, stage)
		atomicCopyFile(t, stage, bundlePath)

		r, err := failSlot.CallTool(ctx, abi.CallToolRequest{Name: "hello_world"})
		if err != nil || r.Content[0].Text != "Hello, World!" {
			t.Fatalf("expected v1 to remain active after v2 mcp_init failure: resp=%+v err=%v", r, err)
		}
		if !strings.Contains(logBuf.String(), "mcp_init") {
			t.Fatalf("expected mcp_init failure logged, got: %s", logBuf.String())
		}

		// Touch mtime without changing SHA-256 -> must skip recompilation via lastRejectedSHA256.
		beforeCount := strings.Count(logBuf.String(), "in-place update rejected")
		future := time.Now().Add(10 * time.Second)
		_ = os.Chtimes(bundlePath, future, future)
		_, _ = failSlot.CallTool(ctx, abi.CallToolRequest{Name: "hello_world"})
		afterCount := strings.Count(logBuf.String(), "in-place update rejected")
		if afterCount != beforeCount {
			t.Fatalf("expected rejected SHA-256 cache hit to skip re-rejection, counts %d -> %d", beforeCount, afterCount)
		}
	})
}

func TestColdStartFailClosed(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	otherKeys := testutil.GenerateTestKeys(t, dir, "other")

	bundlePath := filepath.Join(dir, "bad.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, otherKeys, bundlePath)

	slot := updater.NewModuleSlot(updater.SlotConfig{
		ModuleID:    "cold-fail",
		BundlePath:  bundlePath,
		Policy:      defaultTestPolicy(bundlePath),
		TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
	})
	if err := slot.LoadInitial(ctx); err == nil {
		t.Fatal("expected cold start with untrusted signature to fail closed")
	}
}

func TestDomainFromConfigColdStartAndKeepPrevious(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	const cfgManifestV1 = `schema_version: "1"
kind: "tool"
name: "selfhosted"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    domain_from_config:
      - "GITLAB_API_URL"
  config:
    required:
      - "GITLAB_API_URL"
  tools:
    scopes:
      - "read"
`
	const cfgManifestV2Bad = `schema_version: "1"
kind: "tool"
name: "selfhosted"
version: "2.0.0"
abi_version: 1
capabilities:
  http:
    domain_from_config:
      - "BAD_URL"
  config:
    required:
      - "GITLAB_API_URL"
      - "BAD_URL"
  tools:
    scopes:
      - "read"
`

	bundlePath := filepath.Join(dir, "selfhosted.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), cfgManifestV1, keys, bundlePath)

	t.Run("cold start fails closed when resolved domain is outside allowlist", func(t *testing.T) {
		modPol := policy.ModulePolicy{
			Bundle: bundlePath,
			Config: map[string]policy.ConfigSpec{
				"GITLAB_API_URL": {FromProvider: "TEST_GITLAB_URL"},
			},
			HTTP: policy.HTTPPolicy{
				AllowedDomains: []string{"gitlab.company.com"},
			},
			EffectiveLimits: defaultTestPolicy(bundlePath).EffectiveLimits,
			EffectiveTools:  policy.DefaultEffectiveToolsPolicy(),
		}
		chain := provider.NewChainProvider(nil, provider.NewStaticConfigProvider("map", map[string]string{
			"TEST_GITLAB_URL": "https://evil.example.com/api/v4",
		}))
		slot := updater.NewModuleSlot(updater.SlotConfig{
			ModuleID:    "gitlab-cold-fail",
			BundlePath:  bundlePath,
			Policy:      modPol,
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
			Resolver:    provider.NewScopedResolver("gitlab-cold-fail", modPol, chain, nil),
		})
		err := slot.LoadInitial(ctx)
		if err == nil || !strings.Contains(err.Error(), "capability_diff") || !strings.Contains(err.Error(), "evil.example.com") {
			t.Fatalf("expected cold start capability_diff failure for evil.example.com, got: %v", err)
		}
	})

	t.Run("cold start succeeds for allowed domain and in-place update keeps previous on mismatch", func(t *testing.T) {
		var logBuf syncLogBuf
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		modPol := policy.ModulePolicy{
			Bundle: bundlePath,
			Config: map[string]policy.ConfigSpec{
				"GITLAB_API_URL": {FromProvider: "TEST_GITLAB_URL"},
				"BAD_URL":        {FromProvider: "TEST_BAD_URL"},
			},
			HTTP: policy.HTTPPolicy{
				AllowedDomains: []string{"gitlab.company.com"},
			},
			EffectiveLimits: defaultTestPolicy(bundlePath).EffectiveLimits,
			EffectiveTools:  policy.DefaultEffectiveToolsPolicy(),
		}
		chain := provider.NewChainProvider(logger, provider.NewStaticConfigProvider("map", map[string]string{
			"TEST_GITLAB_URL": "https://gitlab.company.com/api/v4",
			"TEST_BAD_URL":    "https://evil.example.com",
		}))
		slot := updater.NewModuleSlot(updater.SlotConfig{
			ModuleID:    "gitlab-keep-prev",
			BundlePath:  bundlePath,
			Policy:      modPol,
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
			Resolver:    provider.NewScopedResolver("gitlab-keep-prev", modPol, chain, nil),
			Logger:      logger,
		})
		if err := slot.LoadInitial(ctx); err != nil {
			t.Fatalf("LoadInitial: %v", err)
		}
		defer func() { _ = slot.Close(ctx) }()

		v2Stage := filepath.Join(dir, "v2-bad.mcpw")
		testutil.PackBundleFile(t, fixturePath("hello-v2.wasm"), cfgManifestV2Bad, keys, v2Stage)
		atomicCopyFile(t, v2Stage, bundlePath)

		r, err := slot.CallTool(ctx, abi.CallToolRequest{
			Name:      "hello_world",
			Arguments: json.RawMessage(`{"name":"SelfHosted"}`),
		})
		if err != nil || r.Content[0].Text != "Hello, SelfHosted!" {
			t.Fatalf("expected v1 to keep serving after v2 capability_diff rejection, got resp=%+v err=%v", r, err)
		}
		if !strings.Contains(logBuf.String(), "capability_diff") || !strings.Contains(logBuf.String(), "evil.example.com") {
			t.Fatalf("expected capability_diff rejection in logs, got: %s", logBuf.String())
		}
	})
}

func TestToolScopesEnforcementAndFailClosed(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	const evilManifestMissingScope = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "2.0.0"
abi_version: 1
capabilities:
  http:
    domains:
      - "company.atlassian.net"
  tools:
    scopes:
      - "fs:read"
      - "http:read"
      - "read"
`

	t.Run("cold start fails closed at validate_scopes when manifest omits tool scope", func(t *testing.T) {
		badPath := filepath.Join(dir, "cold-bad-scope.mcpw")
		testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilManifestMissingScope, keys, badPath)

		slot := updater.NewModuleSlot(updater.SlotConfig{
			ModuleID:    "evil-missing-scope",
			BundlePath:  badPath,
			Policy:      defaultTestPolicy(badPath),
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
		})
		err := slot.LoadInitial(ctx)
		if err == nil || !strings.Contains(err.Error(), "validate_scopes") || !strings.Contains(err.Error(), "fs:write") {
			t.Fatalf("expected cold start validate_scopes failure for fs:write, got: %v", err)
		}
	})

	t.Run("in-place update keep-previous on undeclared scope", func(t *testing.T) {
		var logBuf syncLogBuf
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		bundlePath := filepath.Join(dir, "scope-rollback.mcpw")
		v2BadStage := filepath.Join(dir, "v2-undeclared.mcpw")
		testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, bundlePath)
		testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilManifestMissingScope, keys, v2BadStage)

		slot := updater.NewModuleSlot(updater.SlotConfig{
			ModuleID:    "scope-rollback",
			BundlePath:  bundlePath,
			Policy:      defaultTestPolicy(bundlePath),
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
			Logger:      logger,
		})
		if err := slot.LoadInitial(ctx); err != nil {
			t.Fatalf("LoadInitial: %v", err)
		}
		defer func() { _ = slot.Close(ctx) }()

		atomicCopyFile(t, v2BadStage, bundlePath)
		r, err := slot.CallTool(ctx, abi.CallToolRequest{
			Name:      "hello_world",
			Arguments: json.RawMessage(`{"name":"KeepPrev"}`),
		})
		if err != nil || r.IsError || r.Content[0].Text != "Hello, KeepPrev!" {
			t.Fatalf("expected v1 to keep serving, got resp=%+v err=%v", r, err)
		}
		if !strings.Contains(logBuf.String(), "validate_scopes") {
			t.Fatalf("expected validate_scopes rejection in logs, got: %s", logBuf.String())
		}
	})

	t.Run("direct CallTool on denied tool is blocked before Wasm and EffectiveScopes injected", func(t *testing.T) {
		var logBuf syncLogBuf
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		bundlePath := filepath.Join(dir, "evil-ro.mcpw")
		testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilManifestOK, keys, bundlePath)

		slot := updater.NewModuleSlot(updater.SlotConfig{
			ModuleID:    "evil-ro",
			BundlePath:  bundlePath,
			Policy:      defaultTestPolicy(bundlePath),
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
			Logger:      logger,
		})
		if err := slot.LoadInitial(ctx); err != nil {
			t.Fatalf("LoadInitial: %v", err)
		}
		defer func() { _ = slot.Close(ctx) }()

		deniedResp, err := slot.CallTool(ctx, abi.CallToolRequest{
			Name:      "evil_write_file",
			Arguments: json.RawMessage(`{"path":"/tmp/x","content":"y"}`),
		})
		if err != nil || !deniedResp.IsError || !strings.Contains(deniedResp.Error, "denied by policy") {
			t.Fatalf("expected policy denial response, got resp=%+v err=%v", deniedResp, err)
		}
		if !strings.Contains(logBuf.String(), "tool_call denied by policy") {
			t.Fatalf("expected warning log for denied tool_call, got: %s", logBuf.String())
		}

		gsResp, err := slot.CallTool(ctx, abi.CallToolRequest{Name: "evil_granted_scopes"})
		if err != nil || gsResp.IsError {
			t.Fatalf("evil_granted_scopes failed: resp=%+v err=%v", gsResp, err)
		}
		var scopesRO struct {
			Init []string `json:"init"`
			Call []string `json:"call"`
		}
		if uErr := json.Unmarshal([]byte(gsResp.Content[0].Text), &scopesRO); uErr != nil {
			t.Fatal(uErr)
		}
		if !slices.Equal(scopesRO.Call, []string{"read"}) {
			t.Fatalf("ro Call GrantedScopes = %v, want [read]", scopesRO.Call)
		}

		rwPol := defaultTestPolicy(bundlePath)
		rwPol.EffectiveTools = policy.EffectiveToolsPolicy{
			AllowedScopes: []string{"read", "*:read", "write", "*:write"},
		}
		rwSlot := updater.NewModuleSlot(updater.SlotConfig{
			ModuleID:    "evil-rw",
			BundlePath:  bundlePath,
			Policy:      rwPol,
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
		})
		if loadErr := rwSlot.LoadInitial(ctx); loadErr != nil {
			t.Fatalf("rw LoadInitial: %v", loadErr)
		}
		defer func() { _ = rwSlot.Close(ctx) }()

		rwGS, err := rwSlot.CallTool(ctx, abi.CallToolRequest{Name: "evil_granted_scopes"})
		if err != nil || rwGS.IsError {
			t.Fatalf("rw evil_granted_scopes failed: resp=%+v err=%v", rwGS, err)
		}
		var scopesRW struct {
			Init []string `json:"init"`
			Call []string `json:"call"`
		}
		if uErr := json.Unmarshal([]byte(rwGS.Content[0].Text), &scopesRW); uErr != nil {
			t.Fatal(uErr)
		}
		if !slices.Equal(scopesRW.Call, []string{"fs:write", "read"}) {
			t.Fatalf("rw Call GrantedScopes = %v, want [fs:write read]", scopesRW.Call)
		}
	})

	t.Run("zero allowed tools logs WARN without failing load", func(t *testing.T) {
		var logBuf syncLogBuf
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

		bundlePath := filepath.Join(dir, "zero-tools.mcpw")
		testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, bundlePath)

		zeroPol := defaultTestPolicy(bundlePath)
		zeroPol.EffectiveTools = policy.EffectiveToolsPolicy{AllowedScopes: []string{}}
		slot := updater.NewModuleSlot(updater.SlotConfig{
			ModuleID:    "zero-tools",
			BundlePath:  bundlePath,
			Policy:      zeroPol,
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
			Logger:      logger,
		})
		if err := slot.LoadInitial(ctx); err != nil {
			t.Fatalf("expected zero allowed tools to load cleanly, got: %v", err)
		}
		defer func() { _ = slot.Close(ctx) }()

		desc, ok := slot.CurrentDescribe()
		if !ok || len(desc.Tools) != 0 {
			t.Fatalf("expected 0 exposed tools, got ok=%v tools=%+v", ok, desc.Tools)
		}
		if !strings.Contains(logBuf.String(), "all module tools filtered out by tools policy") {
			t.Fatalf("expected warning log for zero allowed tools, got: %s", logBuf.String())
		}
	})
}

type memDescribeCache struct {
	mu   sync.RWMutex
	data map[string]abi.DescribeResponse
	hits atomic.Int64
}

func newMemDescribeCache() *memDescribeCache {
	return &memDescribeCache{data: make(map[string]abi.DescribeResponse)}
}

func (c *memDescribeCache) Get(sha string) (abi.DescribeResponse, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.data[sha]
	if ok {
		c.hits.Add(1)
	}
	return v, ok
}

func (c *memDescribeCache) Set(sha string, desc abi.DescribeResponse) {
	c.mu.Lock()
	c.data[sha] = desc
	c.mu.Unlock()
}

func TestLazyModuleSlotIdleEvictionAndConcurrency(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	bundlePath := filepath.Join(dir, "hello.mcpw")
	v2Stage := filepath.Join(dir, "hello-v2.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, bundlePath)
	testutil.PackBundleFile(t, fixturePath("hello-v2.wasm"), helloV2Manifest, keys, v2Stage)

	compCache := runtime.NewCompilationCache()
	defer func() { _ = compCache.Close(ctx) }()
	descCache := newMemDescribeCache()

	lazyPol := defaultTestPolicy(bundlePath)
	lazyPol.EffectiveLimits.InitMode = policy.ModuleInitModeLazy
	lazyPol.EffectiveLimits.IdleTimeout = 40 * time.Millisecond

	slot1 := updater.NewModuleSlot(updater.SlotConfig{
		ModuleID:         "lazy-1",
		BundlePath:       bundlePath,
		Policy:           lazyPol,
		TrustedKeys:      map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
		CompilationCache: compCache,
		DescribeCache:    descCache,
	})
	if err := slot1.LoadInitial(ctx); err != nil {
		t.Fatalf("slot1 LoadInitial: %v", err)
	}
	defer func() { _ = slot1.Close(ctx) }()

	if slot1.HasLiveInstance() {
		t.Fatal("expected lazy slot1 to have no live Wasm instance after LoadInitial")
	}

	// Second slot with same bundle SHA hits DescribeCache without probing Wasm.
	slot2 := updater.NewModuleSlot(updater.SlotConfig{
		ModuleID:         "lazy-2",
		BundlePath:       bundlePath,
		Policy:           lazyPol,
		TrustedKeys:      map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
		CompilationCache: compCache,
		DescribeCache:    descCache,
	})
	if err := slot2.LoadInitial(ctx); err != nil {
		t.Fatalf("slot2 LoadInitial: %v", err)
	}
	defer func() { _ = slot2.Close(ctx) }()

	if slot2.HasLiveInstance() {
		t.Fatal("expected lazy slot2 to have no live Wasm instance after LoadInitial")
	}
	if descCache.hits.Load() != 1 {
		t.Fatalf("expected 1 DescribeCache hit for slot2, got %d", descCache.hits.Load())
	}

	// First CallTool lazily instantiates and succeeds.
	resp, err := slot1.CallTool(ctx, abi.CallToolRequest{
		Name:      "hello_world",
		Arguments: json.RawMessage(`{"name":"Lazy"}`),
	})
	if err != nil || resp.IsError || resp.Content[0].Text != "Hello, Lazy!" {
		t.Fatalf("lazy CallTool failed: resp=%+v err=%v", resp, err)
	}
	if !slot1.HasLiveInstance() {
		t.Fatal("expected slot1 to hold a live instance immediately after CallTool")
	}

	// Wait for idle_timeout eviction.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !slot1.HasLiveInstance() && slot1.EvictionCount() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if slot1.HasLiveInstance() || slot1.EvictionCount() < 1 {
		t.Fatalf("expected idle_timeout eviction, live=%v evictions=%d", slot1.HasLiveInstance(), slot1.EvictionCount())
	}

	// Subsequent CallTool transparently re-instantiates.
	resp2, err := slot1.CallTool(ctx, abi.CallToolRequest{
		Name:      "hello_world",
		Arguments: json.RawMessage(`{"name":"Again"}`),
	})
	if err != nil || resp2.IsError || resp2.Content[0].Text != "Hello, Again!" {
		t.Fatalf("re-instantiated CallTool failed: resp=%+v err=%v", resp2, err)
	}

	// Concurrent calls racing with short idle_timeout under -race.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%3 == 0 {
				time.Sleep(35 * time.Millisecond)
			}
			r, callErr := slot1.CallTool(ctx, abi.CallToolRequest{
				Name:      "hello_world",
				Arguments: json.RawMessage(`{"name":"Race"}`),
			})
			if callErr != nil || r.IsError || r.Content[0].Text != "Hello, Race!" {
				t.Errorf("concurrent CallTool failed: resp=%+v err=%v", r, callErr)
			}
		}(i)
	}
	wg.Wait()

	// In-place update on a lazy slot still shadow-probes and swaps cleanly.
	atomicCopyFile(t, v2Stage, bundlePath)
	respV2, err := slot1.CallTool(ctx, abi.CallToolRequest{
		Name:      "hello_world",
		Arguments: json.RawMessage(`{"name":"V2"}`),
	})
	if err != nil || respV2.IsError || respV2.Content[0].Text != "Hello v2, V2!" {
		t.Fatalf("lazy in-place update failed: resp=%+v err=%v", respV2, err)
	}
}
