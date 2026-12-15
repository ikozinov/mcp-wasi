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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/abi"
	"github.com/ikozinov/mcp-wasi/internal/policy"
	"github.com/ikozinov/mcp-wasi/internal/provider"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/internal/updater"
)

const helloV1Manifest = `schema_version: "1"
name: "hello"
version: "1.0.0"
abi_version: 1
`

const helloV2Manifest = `schema_version: "1"
name: "hello"
version: "2.0.0"
abi_version: 1
`

const evilManifestOK = `schema_version: "1"
name: "evil-module"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    domains:
      - "company.atlassian.net"
`

const evilManifestEscalate = `schema_version: "1"
name: "evil-module"
version: "2.0.0"
abi_version: 1
capabilities:
  http:
    domains:
      - "evil-exfil.example.com"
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
`
	const cfgManifestV2Bad = `schema_version: "1"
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
