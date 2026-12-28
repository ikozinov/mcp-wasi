package e2e_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/engine"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

type e2eStreamSummary struct {
	StatusCode        int    `json:"status_code"`
	ContentLength     int64  `json:"content_length"`
	Data              string `json:"data"`
	Chunks            int    `json:"chunks"`
	Timeouts          int    `json:"timeouts"`
	EOF               bool   `json:"eof"`
	LimitExceeded     bool   `json:"limit_exceeded"`
	Error             string `json:"error,omitempty"`
	Opened            int    `json:"opened,omitempty"`
	SupportsStreaming bool   `json:"supports_streaming"`
}

func newStreamingTestEngine(t *testing.T, authToken string) *engine.Engine {
	t.Helper()
	ctx := t.Context()
	repoRoot := embedRepoRoot(t)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "stream-e2e")

	bundlePath := filepath.Join(dir, "evil.mcpw")
	const manifest = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    allowed_domains:
      - "127.0.0.1"
      - "localhost"
  tools:
    scopes:
      - "fs:read"
      - "fs:write"
      - "http:read"
      - "read"
`
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "fixtures", "evil-module.wasm"), manifest, keys, bundlePath)

	rawPolicy := fmt.Sprintf(`version: "1"
trusted_keys:
  stream-e2e:
    algorithm: ed25519
    public_key_file: %q
defaults:
  tools:
    mode: "rw"
  call_timeout: "10s"
  max_http_response_mb: 1
modules:
  stream:
    bundle: %q
    secrets:
      api_token:
        from_provider: "STREAM_TOKEN"
    http:
      allowed_domains:
        - "127.0.0.1"
        - "localhost"
      allow_insecure_http: true
      auth_profiles:
        bearer_main:
          type: "bearer"
          token_secret: "api_token"
          allowed_domains:
            - "127.0.0.1"
`, keys.PubPem, bundlePath)

	pol, err := policy.ParseBytes([]byte(rawPolicy), dir, policy.LoadOptions{SkipMountHostCheck: true})
	if err != nil {
		t.Fatalf("ParseBytes policy: %v", err)
	}
	eng, err := engine.New(ctx, engine.Config{
		Mode:           engine.ModeSingle,
		SingleModuleID: "stream",
		Policy:         pol,
		ExtraProviders: []provider.Provider{
			provider.NewMapProvider("test-secrets", map[string]string{"STREAM_TOKEN": authToken}),
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close(context.WithoutCancel(ctx)) })
	return eng
}

func callStreamTool(t *testing.T, eng *engine.Engine, args map[string]any) (e2eStreamSummary, bool) {
	t.Helper()
	rawArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res := eng.CallTool(t.Context(), engine.CallRequest{
		SessionID: "stream-session",
		Tool:      "evil_http_stream",
		Arguments: rawArgs,
	})
	if len(res.Response.Content) == 0 {
		t.Fatalf("empty tool response: %+v", res.Response)
	}
	var sum e2eStreamSummary
	if uErr := json.Unmarshal([]byte(res.Response.Content[0].Text), &sum); uErr != nil {
		t.Fatalf("decode streamSummary (%q): %v", res.Response.Content[0].Text, uErr)
	}
	return sum, res.Response.IsError
}

func TestE2EHTTPStreaming(t *testing.T) {
	const secret = "e2e-stream-secret-token-999"
	eng := newStreamingTestEngine(t, secret)

	t.Run("TC-STREAM-E2E-01 SSE early close before EOF", func(t *testing.T) {
		canceled := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: event-1\n\n"))
			flusher.Flush()
			select {
			case <-r.Context().Done():
				canceled <- struct{}{}
			case <-time.After(5 * time.Second):
			}
		}))
		defer srv.Close()

		sum, isErr := callStreamTool(t, eng, map[string]any{
			"url":                srv.URL + "/sse",
			"headers_timeout_ms": 2000,
			"read_timeout_ms":    1000,
			"total_timeout_ms":   5000,
			"max_chunks":         1,
		})
		if isErr || !sum.SupportsStreaming || sum.ContentLength != -1 || sum.Data != "data: event-1\n\n" || sum.EOF {
			t.Fatalf("unexpected SSE early close summary: isErr=%v sum=%+v", isErr, sum)
		}
		select {
		case <-canceled:
		case <-time.After(2 * time.Second):
			t.Fatal("expected upstream request canceled after early Close")
		}
	})

	t.Run("TC-STREAM-E2E-02 soft read timeout resume and partial return", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher := w.(http.Flusher)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("alpha|"))
			flusher.Flush()
			select {
			case <-release:
				_, _ = w.Write([]byte("beta"))
				flusher.Flush()
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()

		go func() {
			time.Sleep(180 * time.Millisecond)
			close(release)
		}()

		sum, isErr := callStreamTool(t, eng, map[string]any{
			"url":                srv.URL + "/slow",
			"headers_timeout_ms": 2000,
			"read_timeout_ms":    80,
			"total_timeout_ms":   5000,
			"retry_on_timeout":   10,
			"use_wasmhttp":       true,
		})
		if isErr || !sum.EOF || sum.Timeouts < 1 || sum.Data != "alpha|beta" {
			t.Fatalf("expected resumed alpha|beta after soft timeout, got isErr=%v sum=%+v", isErr, sum)
		}

		// Graceful partial return without retries.
		hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher := w.(http.Flusher)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial-only"))
			flusher.Flush()
			<-r.Context().Done()
		}))
		defer hangSrv.Close()

		partial, pErr := callStreamTool(t, eng, map[string]any{
			"url":                     hangSrv.URL + "/hang",
			"headers_timeout_ms":      2000,
			"read_timeout_ms":         80,
			"total_timeout_ms":        5000,
			"retry_on_timeout":        0,
			"return_partial_on_error": true,
		})
		if pErr || partial.EOF || partial.Timeouts != 1 || partial.Data != "partial-only" {
			t.Fatalf("expected partial-only on soft timeout stop, got isErr=%v sum=%+v", pErr, partial)
		}
	})

	t.Run("TC-STREAM-E2E-03 abrupt TCP drop preserves received prefix", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("expected http.Hijacker")
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Errorf("Hijack: %v", err)
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\nbefore-drop")
			_ = rw.Flush()
			_ = conn.Close()
		}))
		defer srv.Close()

		sum, isErr := callStreamTool(t, eng, map[string]any{
			"url":                     srv.URL + "/drop",
			"return_partial_on_error": true,
		})
		if isErr || sum.EOF || sum.Error == "" || sum.Data != "before-drop" {
			t.Fatalf("expected before-drop + error, got isErr=%v sum=%+v", isErr, sum)
		}
	})

	t.Run("TC-STREAM-E2E-04 5xx, gzip, redirect strip, max_open=8, leak cleanup and taint recovery", func(t *testing.T) {
		// 5xx error body streaming.
		errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream-502-detail"))
		}))
		defer errSrv.Close()

		sum502, isErr := callStreamTool(t, eng, map[string]any{"url": errSrv.URL})
		if isErr || sum502.StatusCode != http.StatusBadGateway || !sum502.EOF || sum502.Data != "upstream-502-detail" {
			t.Fatalf("unexpected 502 stream: isErr=%v sum=%+v", isErr, sum502)
		}

		// gzip streaming.
		var gzBuf bytes.Buffer
		gzw := gzip.NewWriter(&gzBuf)
		_, _ = gzw.Write([]byte("gzip-streamed-payload"))
		_ = gzw.Close()
		gzSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzBuf.Bytes())
		}))
		defer gzSrv.Close()

		sumGZ, isErr := callStreamTool(t, eng, map[string]any{"url": gzSrv.URL})
		if isErr || !sumGZ.EOF || sumGZ.Data != "gzip-streamed-payload" {
			t.Fatalf("unexpected gzip stream: isErr=%v sum=%+v", isErr, sumGZ)
		}

		// Cross-host redirect strips Authorization (127.0.0.1 -> localhost).
		var mu sync.Mutex
		var redirectedAuth string
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			redirectedAuth = r.Header.Get("Authorization")
			mu.Unlock()
			_, _ = w.Write([]byte("redir-ok"))
		}))
		defer targetSrv.Close()
		localhostTarget := strings.Replace(targetSrv.URL, "127.0.0.1", "localhost", 1)

		redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+secret {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, localhostTarget+"/blob", http.StatusSeeOther)
		}))
		defer redirSrv.Close()

		sumRedir, isErr := callStreamTool(t, eng, map[string]any{
			"url":          redirSrv.URL + "/start",
			"auth_profile": "bearer_main",
		})
		if isErr || sumRedir.Data != "redir-ok" {
			t.Fatalf("unexpected redirect stream: isErr=%v sum=%+v", isErr, sumRedir)
		}
		mu.Lock()
		gotAuth := redirectedAuth
		mu.Unlock()
		if gotAuth != "" {
			t.Fatalf("Authorization leaked across redirect host: %q", gotAuth)
		}

		// max_open_http_streams = 8.
		openSum, isErr := callStreamTool(t, eng, map[string]any{
			"url":        errSrv.URL,
			"open_count": 9,
		})
		if isErr || openSum.Opened != 8 || !strings.Contains(openSum.Error, "max open HTTP streams exceeded") {
			t.Fatalf("expected 8 opened and 9th rejected, got isErr=%v sum=%+v", isErr, openSum)
		}

		// Leaked stream is auto-closed on tool return so subsequent open_count=8 succeeds.
		leakedCanceled := make(chan struct{}, 1)
		leakSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher := w.(http.Flusher)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("leak-chunk"))
			flusher.Flush()
			select {
			case <-r.Context().Done():
				leakedCanceled <- struct{}{}
			case <-time.After(5 * time.Second):
			}
		}))
		defer leakSrv.Close()

		leakSum, isErr := callStreamTool(t, eng, map[string]any{
			"url":         leakSrv.URL,
			"max_chunks":  1,
			"leak_stream": true,
		})
		if isErr || leakSum.Data != "leak-chunk" {
			t.Fatalf("unexpected leak test response: isErr=%v sum=%+v", isErr, leakSum)
		}
		select {
		case <-leakedCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("expected leaked HTTP stream auto-closed by host defer")
		}

		// Verify HostCapabilities.HTTPStreaming is advertised.
		capsRes := eng.CallTool(t.Context(), engine.CallRequest{
			SessionID: "stream-session",
			Tool:      "evil_host_caps",
		})
		if capsRes.Response.IsError || len(capsRes.Response.Content) == 0 {
			t.Fatalf("evil_host_caps failed: %+v", capsRes.Response)
		}
		if !strings.Contains(capsRes.Response.Content[0].Text, `"http_streaming":true`) {
			t.Fatalf("expected http_streaming:true in evil_host_caps, got %s", capsRes.Response.Content[0].Text)
		}
	})
}
