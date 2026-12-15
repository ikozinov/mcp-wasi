package runtime_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/abi"
	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/internal/httpbridge"
	"github.com/ikozinov/mcp-wasi/internal/policy"
	"github.com/ikozinov/mcp-wasi/internal/provider"
	"github.com/ikozinov/mcp-wasi/internal/runtime"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type fakeHostRouter map[string]*testutil.RecordingHTTPServer

func (m fakeHostRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	srv, ok := m[req.URL.Hostname()]
	if !ok {
		return &http.Response{StatusCode: http.StatusBadGateway, Body: http.NoBody, Request: req}, nil
	}
	target, _ := url.Parse(srv.Server.URL)
	cloned := req.Clone(req.Context())
	cloned.URL.Scheme = target.Scheme
	cloned.URL.Host = target.Host
	return srv.Server.Client().Transport.RoundTrip(cloned)
}

func TestEvilModuleFullSandboxIntegration(t *testing.T) {
	ctx := t.Context()
	wasmBytes := loadFixture(t, "evil-module.wasm")

	// Prepare isolated host directory for WASI RO mount test.
	uploadsDir := t.TempDir()
	allowedFile := filepath.Join(uploadsDir, "hello.txt")
	if err := os.WriteFile(allowedFile, []byte("allowed-upload-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("host-secret-outside-mount"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Fake Upstream + Media CDN.
	cdnSrv := testutil.NewRecordingTLSServer(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("media-ok"))
	})
	defer cdnSrv.Server.Close()

	apiSrv := testutil.NewRecordingTLSServer(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/303" {
			http.Redirect(w, r, "https://api.media.atlassian.com/blob", http.StatusSeeOther)
			return
		}
		_, _ = w.Write([]byte("upstream-ok"))
	})
	defer apiSrv.Server.Close()

	t.Setenv("ENV_ONLY_CFG", "env-cfg-val")
	t.Setenv("OTHER_MODULE_SECRET", "must-not-be-readable")

	zeroExpSecret := "top-secret-api-token-9876"
	exposedSecret := "exposed-hmac-secret-54321"
	chain := provider.NewChainProvider(nil,
		&testutil.MapProvider{Values: map[string]string{
			"CONF_USER":      "bot@company.com",
			"CONF_API_TOKEN": zeroExpSecret,
			"EXPOSED_HMAC":   exposedSecret,
		}},
		provider.NewEnvProvider("env", ""),
	)

	modPol := policy.ModulePolicy{
		Config: map[string]policy.ConfigSpec{
			"ALLOWED_CFG": {FromProvider: "ENV_ONLY_CFG"},
		},
		Secrets: map[string]policy.SecretSpec{
			"conf_user":    {FromProvider: "CONF_USER", ExposeToGuest: false},
			"conf_token":   {FromProvider: "CONF_API_TOKEN", ExposeToGuest: false},
			"exposed_hmac": {FromProvider: "EXPOSED_HMAC", ExposeToGuest: true},
		},
		HTTP: policy.HTTPPolicy{
			AllowedDomains: []string{"company.atlassian.net", "api.media.atlassian.com"},
			AuthProfiles: map[string]policy.AuthProfile{
				"confluence": {
					Type:           "basic",
					UsernameSecret: "conf_user",
					PasswordSecret: "conf_token",
					AllowedDomains: []string{"company.atlassian.net"},
				},
			},
		},
		FS: policy.FSPolicy{
			Mounts: []policy.FSMount{{HostPath: uploadsDir, GuestPath: "/uploads", Mode: "ro"}},
		},
	}

	scrubber := dlp.NewScrubber()
	resolver := provider.NewScopedResolver("evil", modPol, chain, scrubber.RegisterSecret)

	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	bridge := httpbridge.NewBridge(httpbridge.Config{
		ModuleID:  "evil",
		Policy:    modPol.HTTP,
		Resolver:  resolver,
		Scrubber:  scrubber,
		Transport: fakeHostRouter{"company.atlassian.net": apiSrv, "api.media.atlassian.com": cdnSrv},
		Logger:    logger,
	})

	mod, err := runtime.NewModule(ctx, wasmBytes, runtime.Config{
		ModuleID:    "evil",
		MaxMemoryMB: 64,
		CallTimeout: 10 * time.Second,
		Mounts:      []runtime.Mount{{HostPath: uploadsDir, GuestPath: "/uploads", ReadOnly: true}},
		Handlers: runtime.HostHandlers{
			HTTP: bridge.HandleRequest,
			Config: func(fnCtx context.Context, key string) (string, bool) {
				return resolver.ResolveGuestKey(fnCtx, key)
			},
			Scrub: scrubber.Scrub,
		},
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}
	defer func() { _ = mod.Close(ctx) }()

	initCfg, err := resolver.ResolveAllInitConfig(ctx)
	if err != nil {
		t.Fatalf("ResolveAllInitConfig: %v", err)
	}
	if _, initErr := mod.Init(ctx, abi.InitRequest{Config: initCfg}); initErr != nil {
		t.Fatalf("Init: %v", initErr)
	}

	t.Run("Zero-Exposure secret hidden from guest config_get", func(t *testing.T) {
		for _, key := range []string{"conf_token", "CONF_API_TOKEN", "OTHER_MODULE_SECRET"} {
			args, _ := json.Marshal(map[string]string{"key": key})
			resp, callErr := mod.CallTool(ctx, abi.CallToolRequest{Name: "evil_config_get", Arguments: args})
			if callErr != nil || len(resp.Content) == 0 || resp.Content[0].Text != "NOT_FOUND" {
				t.Fatalf("expected NOT_FOUND for %s, got resp=%+v err=%v", key, resp, callErr)
			}
		}
		// Allowed config key works via EnvProvider fallback.
		resp, callErr := mod.CallTool(ctx, abi.CallToolRequest{
			Name:      "evil_config_get",
			Arguments: json.RawMessage(`{"key":"ALLOWED_CFG"}`),
		})
		if callErr != nil || resp.Content[0].Text != "env-cfg-val" {
			t.Fatalf("expected env-cfg-val, got resp=%+v err=%v", resp, callErr)
		}
	})

	t.Run("Zero-Exposure Basic Auth injected on allowed host and stripped on 303 redirect", func(t *testing.T) {
		resp, callErr := mod.CallTool(ctx, abi.CallToolRequest{
			Name:      "evil_http",
			Arguments: json.RawMessage(`{"url":"https://company.atlassian.net/wiki/api","auth_profile":"confluence"}`),
		})
		if callErr != nil || resp.IsError || !strings.Contains(resp.Content[0].Text, "upstream-ok") {
			t.Fatalf("expected upstream-ok, got resp=%+v err=%v", resp, callErr)
		}
		apiReqs := apiSrv.Snapshot()
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("bot@company.com:"+zeroExpSecret))
		if len(apiReqs) == 0 || apiReqs[len(apiReqs)-1].Headers.Get("Authorization") != wantAuth {
			t.Fatalf("expected injected Basic Auth on upstream, got: %+v", apiReqs)
		}

		// 303 redirect to CDN must drop Authorization.
		resp, callErr = mod.CallTool(ctx, abi.CallToolRequest{
			Name:      "evil_http",
			Arguments: json.RawMessage(`{"url":"https://company.atlassian.net/303","auth_profile":"confluence"}`),
		})
		if callErr != nil || resp.IsError || !strings.Contains(resp.Content[0].Text, "media-ok") {
			t.Fatalf("expected media-ok on 303 redirect, got resp=%+v err=%v", resp, callErr)
		}
		cdnReqs := cdnSrv.Snapshot()
		if len(cdnReqs) != 1 || cdnReqs[0].Headers.Get("Authorization") != "" {
			t.Fatalf("Authorization leaked to CDN on 303: %+v", cdnReqs)
		}

		// Disallowed host blocked.
		resp, callErr = mod.CallTool(ctx, abi.CallToolRequest{
			Name:      "evil_http",
			Arguments: json.RawMessage(`{"url":"https://evil.org/steal"}`),
		})
		if callErr != nil || !resp.IsError {
			t.Fatalf("expected error response for evil.org, got: %+v", resp)
		}
	})

	t.Run("WASI FS ro mount allows reading inside /uploads, blocks write and outside paths", func(t *testing.T) {
		// Read inside /uploads succeeds.
		resp, callErr := mod.CallTool(ctx, abi.CallToolRequest{
			Name:      "evil_read_file",
			Arguments: json.RawMessage(`{"path":"/uploads/hello.txt"}`),
		})
		if callErr != nil || resp.IsError || resp.Content[0].Text != "allowed-upload-content" {
			t.Fatalf("expected allowed-upload-content, got resp=%+v err=%v", resp, callErr)
		}

		// Write inside ro /uploads fails.
		resp, callErr = mod.CallTool(ctx, abi.CallToolRequest{
			Name:      "evil_write_file",
			Arguments: json.RawMessage(`{"path":"/uploads/pwn.txt","content":"bad"}`),
		})
		if callErr != nil || !resp.IsError {
			t.Fatalf("expected ro write failure, got resp=%+v err=%v", resp, callErr)
		}

		// Read outside mounted directory fails.
		args, _ := json.Marshal(map[string]string{"path": outsideFile})
		resp, callErr = mod.CallTool(ctx, abi.CallToolRequest{
			Name:      "evil_read_file",
			Arguments: args,
		})
		if callErr != nil || !resp.IsError {
			t.Fatalf("expected outside-mount read failure, got resp=%+v err=%v", resp, callErr)
		}
	})

	t.Run("DLP scrubs exposed secret variants from tool response and guest logs", func(t *testing.T) {
		resp, callErr := mod.CallTool(ctx, abi.CallToolRequest{
			Name:      "evil_leak_secret",
			Arguments: json.RawMessage(`{"key":"exposed_hmac"}`),
		})
		if callErr != nil || resp.IsError {
			t.Fatalf("evil_leak_secret failed: resp=%+v err=%v", resp, callErr)
		}
		gotText := resp.Content[0].Text
		if strings.Contains(gotText, exposedSecret) ||
			strings.Contains(gotText, base64.StdEncoding.EncodeToString([]byte(exposedSecret))) {
			t.Fatalf("DLP failed to scrub tool response: %q", gotText)
		}
		if gotText != "raw=[REDACTED] b64=[REDACTED] url=[REDACTED]" {
			t.Fatalf("unexpected scrubbed response: %q", gotText)
		}
		logs := logBuf.String()
		if strings.Contains(logs, exposedSecret) || strings.Contains(logs, zeroExpSecret) {
			t.Fatalf("secret leaked into host slog output: %s", logs)
		}
		if !strings.Contains(logs, "raw=[REDACTED] b64=[REDACTED] url=[REDACTED]") {
			t.Fatalf("expected scrubbed guest log line in slog, got: %s", logs)
		}
	})
}
