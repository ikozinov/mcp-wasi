package httpbridge_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/internal/httpbridge"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func readAllStream(t *testing.T, ctx context.Context, st *httpbridge.Stream, bufSize int) ([]byte, uint32, string) {
	t.Helper()
	var out []byte
	buf := make([]byte, bufSize)
	for {
		n, status, errMsg := st.Read(ctx, buf, 5*time.Second)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if status == abi.HTTPReadOK {
			continue
		}
		return out, status, errMsg
	}
}

func TestOpenStreamSSEAndSmallBuffer(t *testing.T) {
	ctx := t.Context()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("expected http.Flusher")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for _, ev := range []string{"data: one\n\n", "data: two\n\n", "data: three\n\n"} {
			_, _ = w.Write([]byte(ev))
			flusher.Flush()
		}
	}))
	defer srv.Close()

	bridge := httpbridge.NewBridge(httpbridge.Config{
		ModuleID: "sse",
		Policy: policy.HTTPPolicy{
			AllowedDomains:    []string{"127.0.0.1"},
			AllowInsecureHTTP: true,
		},
	})

	st, openResp := bridge.OpenStream(ctx, abi.HTTPRequest{
		Method: http.MethodGet,
		URL:    srv.URL + "/events",
	})
	if openResp.Error != "" || st == nil {
		t.Fatalf("OpenStream failed: %+v", openResp)
	}
	defer st.Close()

	if openResp.StatusCode != http.StatusOK || openResp.ContentLength != -1 {
		t.Fatalf("expected 200 and ContentLength=-1, got %+v", openResp)
	}

	got, status, errMsg := readAllStream(t, ctx, st, 7)
	if status != abi.HTTPReadEOF || errMsg != "" {
		t.Fatalf("expected EOF, got status=%d err=%q", status, errMsg)
	}
	want := "data: one\n\ndata: two\n\ndata: three\n\n"
	if string(got) != want {
		t.Fatalf("body = %q, want %q", string(got), want)
	}
}

func TestOpenStreamSoftReadTimeoutKeepsStreamAlive(t *testing.T) {
	ctx := t.Context()
	release := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("part1|"))
		flusher.Flush()
		select {
		case <-release:
			_, _ = w.Write([]byte("part2"))
			flusher.Flush()
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	bridge := httpbridge.NewBridge(httpbridge.Config{
		ModuleID: "slow",
		Policy: policy.HTTPPolicy{
			AllowedDomains:    []string{"127.0.0.1"},
			AllowInsecureHTTP: true,
		},
	})

	st, openResp := bridge.OpenStream(ctx, abi.HTTPRequest{
		Method:           http.MethodGet,
		URL:              srv.URL + "/slow",
		HeadersTimeoutMS: 2000,
		TotalTimeoutMS:   5000,
	})
	if openResp.Error != "" || st == nil {
		t.Fatalf("OpenStream failed: %+v", openResp)
	}
	defer st.Close()

	buf := make([]byte, 64)
	n, status, errMsg := st.Read(ctx, buf, time.Second)
	if status != abi.HTTPReadOK || string(buf[:n]) != "part1|" || errMsg != "" {
		t.Fatalf("first read: n=%d status=%d err=%q data=%q", n, status, errMsg, string(buf[:n]))
	}

	n, status, errMsg = st.Read(ctx, buf, 80*time.Millisecond)
	if status != abi.HTTPReadTimeout || n != 0 || errMsg != "" {
		t.Fatalf("expected non-destructive TIMEOUT, got n=%d status=%d err=%q", n, status, errMsg)
	}

	close(release)
	tail, tailStatus, tailErr := readAllStream(t, ctx, st, 64)
	if tailStatus != abi.HTTPReadEOF || tailErr != "" || string(tail) != "part2" {
		t.Fatalf("expected resumed part2+EOF, got status=%d err=%q data=%q", tailStatus, tailErr, string(tail))
	}
}

func TestOpenStreamHeadersAndTotalTimeouts(t *testing.T) {
	t.Run("headers_timeout_ms fires before headers", func(t *testing.T) {
		bridge := httpbridge.NewBridge(httpbridge.Config{
			ModuleID: "hdr-timeout",
			Policy:   policy.HTTPPolicy{AllowedDomains: []string{"api.example.com"}},
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				<-req.Context().Done()
				return nil, req.Context().Err()
			}),
		})
		st, openResp := bridge.OpenStream(t.Context(), abi.HTTPRequest{
			Method:           http.MethodGet,
			URL:              "https://api.example.com/slow-headers",
			HeadersTimeoutMS: 60,
		})
		if st != nil || !strings.Contains(openResp.Error, "headers timeout") {
			t.Fatalf("expected headers timeout error, got st=%v resp=%+v", st, openResp)
		}
	})

	t.Run("headers_timeout_ms stops after headers arrive", func(t *testing.T) {
		pr, pw := io.Pipe()
		go func() {
			time.Sleep(120 * time.Millisecond)
			_, _ = pw.Write([]byte("late-body"))
			_ = pw.Close()
		}()

		bridge := httpbridge.NewBridge(httpbridge.Config{
			ModuleID: "hdr-ok",
			Policy:   policy.HTTPPolicy{AllowedDomains: []string{"api.example.com"}},
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        http.Header{},
					Body:          pr,
					ContentLength: -1,
					Request:       req,
				}, nil
			}),
		})
		st, openResp := bridge.OpenStream(t.Context(), abi.HTTPRequest{
			Method:           http.MethodGet,
			URL:              "https://api.example.com/slow-body",
			HeadersTimeoutMS: 50,
			TotalTimeoutMS:   2000,
		})
		if openResp.Error != "" || st == nil {
			t.Fatalf("OpenStream failed: %+v", openResp)
		}
		defer st.Close()

		got, status, errMsg := readAllStream(t, t.Context(), st, 64)
		if status != abi.HTTPReadEOF || errMsg != "" || string(got) != "late-body" {
			t.Fatalf("expected late-body after headers_timeout elapsed, got status=%d err=%q data=%q", status, errMsg, string(got))
		}
	})

	t.Run("total_timeout_ms terminates hung body", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer func() { _ = pw.Close() }()

		var canceled atomic.Bool
		bridge := httpbridge.NewBridge(httpbridge.Config{
			ModuleID: "total-timeout",
			Policy:   policy.HTTPPolicy{AllowedDomains: []string{"api.example.com"}},
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				go func() {
					<-req.Context().Done()
					canceled.Store(true)
					_ = pw.CloseWithError(req.Context().Err())
				}()
				return &http.Response{
					StatusCode:    http.StatusOK,
					Body:          pr,
					ContentLength: -1,
					Request:       req,
				}, nil
			}),
		})
		st, openResp := bridge.OpenStream(t.Context(), abi.HTTPRequest{
			Method:         http.MethodGet,
			URL:            "https://api.example.com/hung",
			TotalTimeoutMS: 80,
		})
		if openResp.Error != "" || st == nil {
			t.Fatalf("OpenStream failed: %+v", openResp)
		}
		defer st.Close()

		buf := make([]byte, 32)
		_, status, _ := st.Read(t.Context(), buf, 2*time.Second)
		if status != abi.HTTPReadError {
			t.Fatalf("expected HTTPReadError on total timeout, got status=%d", status)
		}
		if !canceled.Load() {
			t.Fatal("expected stream context canceled on total_timeout_ms")
		}
	})
}

func TestOpenStreamErrorStatusDropLimitAndSecurity(t *testing.T) {
	ctx := t.Context()

	t.Run("4xx and 5xx open as readable streams", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("detailed-error-body"))
		}))
		defer srv.Close()

		bridge := httpbridge.NewBridge(httpbridge.Config{
			ModuleID: "err500",
			Policy:   policy.HTTPPolicy{AllowedDomains: []string{"127.0.0.1"}, AllowInsecureHTTP: true},
		})
		st, openResp := bridge.OpenStream(ctx, abi.HTTPRequest{Method: http.MethodGet, URL: srv.URL})
		if openResp.Error != "" || st == nil || openResp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("expected 500 open stream, got st=%v resp=%+v", st, openResp)
		}
		defer st.Close()

		got, status, _ := readAllStream(t, ctx, st, 64)
		if status != abi.HTTPReadEOF || string(got) != "detailed-error-body" {
			t.Fatalf("unexpected 500 body: status=%d data=%q", status, string(got))
		}
	})

	t.Run("mid-stream TCP drop preserves received prefix", func(t *testing.T) {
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
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial-prefix")
			_ = rw.Flush()
			_ = conn.Close()
		}))
		defer srv.Close()

		bridge := httpbridge.NewBridge(httpbridge.Config{
			ModuleID: "drop",
			Policy:   policy.HTTPPolicy{AllowedDomains: []string{"127.0.0.1"}, AllowInsecureHTTP: true},
		})
		st, openResp := bridge.OpenStream(ctx, abi.HTTPRequest{Method: http.MethodGet, URL: srv.URL})
		if openResp.Error != "" || st == nil {
			t.Fatalf("OpenStream failed: %+v", openResp)
		}
		defer st.Close()

		got, status, errMsg := readAllStream(t, ctx, st, 64)
		if status != abi.HTTPReadError || errMsg == "" {
			t.Fatalf("expected HTTPReadError on drop, got status=%d err=%q", status, errMsg)
		}
		if string(got) != "partial-prefix" {
			t.Fatalf("expected preserved partial-prefix, got %q", string(got))
		}
	})

	t.Run("max_http_response_mb delivers exact prefix before LIMIT_EXCEEDED", func(t *testing.T) {
		const oneMiB = 1024 * 1024
		payload := bytes.Repeat([]byte("A"), oneMiB+17)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		bridge := httpbridge.NewBridge(httpbridge.Config{
			ModuleID:      "limit",
			Policy:        policy.HTTPPolicy{AllowedDomains: []string{"127.0.0.1"}, AllowInsecureHTTP: true},
			MaxResponseMB: 1,
		})
		st, openResp := bridge.OpenStream(ctx, abi.HTTPRequest{Method: http.MethodGet, URL: srv.URL})
		if openResp.Error != "" || st == nil {
			t.Fatalf("OpenStream failed: %+v", openResp)
		}
		defer st.Close()

		got, status, errMsg := readAllStream(t, ctx, st, 64*1024)
		if status != abi.HTTPReadLimitExceeded || !strings.Contains(errMsg, "max_http_response_mb") {
			t.Fatalf("expected LIMIT_EXCEEDED, got status=%d err=%q", status, errMsg)
		}
		if len(got) != oneMiB {
			t.Fatalf("expected exact 1 MiB prefix, got %d bytes", len(got))
		}
	})

	t.Run("gzip zip-bomb capped at decompressed max_http_response_mb", func(t *testing.T) {
		var gzBuf bytes.Buffer
		gzw := gzip.NewWriter(&gzBuf)
		_, _ = gzw.Write(bytes.Repeat([]byte("Z"), 1024*1024+100))
		_ = gzw.Close()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzBuf.Bytes())
		}))
		defer srv.Close()

		bridge := httpbridge.NewBridge(httpbridge.Config{
			ModuleID:      "gz-limit",
			Policy:        policy.HTTPPolicy{AllowedDomains: []string{"127.0.0.1"}, AllowInsecureHTTP: true},
			MaxResponseMB: 1,
		})
		st, openResp := bridge.OpenStream(ctx, abi.HTTPRequest{Method: http.MethodGet, URL: srv.URL})
		if openResp.Error != "" || st == nil {
			t.Fatalf("OpenStream failed: %+v", openResp)
		}
		defer st.Close()

		got, status, _ := readAllStream(t, ctx, st, 64*1024)
		if status != abi.HTTPReadLimitExceeded || len(got) != 1024*1024 {
			t.Fatalf("expected decompressed cap at 1 MiB + LIMIT_EXCEEDED, got len=%d status=%d", len(got), status)
		}
	})

	t.Run("redirect strips auth and DLP scrubs stream errors", func(t *testing.T) {
		secret := "ultra-secret-stream-token-42"
		scrubber := dlp.NewScrubber()
		scrubber.RegisterSecret(secret)

		cdnSrv := testutil.NewRecordingTLSServer(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("cdn-ok"))
		})
		defer cdnSrv.Server.Close()

		apiSrv := testutil.NewRecordingTLSServer(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://api.media.atlassian.com/blob", http.StatusSeeOther)
		})
		defer apiSrv.Server.Close()

		chain := provider.NewChainProvider(nil, &testutil.MapProvider{Values: map[string]string{"TOK": secret}})
		modPol := policy.ModulePolicy{
			Secrets: map[string]policy.SecretSpec{"tok": {FromProvider: "TOK"}},
			HTTP: policy.HTTPPolicy{
				AllowedDomains: []string{"company.atlassian.net", "api.media.atlassian.com"},
				AuthProfiles: map[string]policy.AuthProfile{
					"api": {Type: "bearer", TokenSecret: "tok", AllowedDomains: []string{"company.atlassian.net"}},
				},
			},
		}
		resolver := provider.NewScopedResolver("s", modPol, chain, scrubber.RegisterSecret)

		bridge := httpbridge.NewBridge(httpbridge.Config{
			ModuleID:  "s",
			Policy:    modPol.HTTP,
			Resolver:  resolver,
			Scrubber:  scrubber,
			Transport: hostMapTransport{"company.atlassian.net": apiSrv, "api.media.atlassian.com": cdnSrv},
		})
		st, openResp := bridge.OpenStream(ctx, abi.HTTPRequest{
			Method:      http.MethodGet,
			URL:         "https://company.atlassian.net/redir",
			AuthProfile: "api",
		})
		if openResp.Error != "" || st == nil {
			t.Fatalf("redirect OpenStream failed: %+v", openResp)
		}
		defer st.Close()
		if got := cdnSrv.Snapshot()[0].Headers.Get("Authorization"); got != "" {
			t.Fatalf("Authorization leaked on redirect: %q", got)
		}

		// DLP scrubs secret from mid-stream error.
		errBridge := httpbridge.NewBridge(httpbridge.Config{
			ModuleID: "dlp-err",
			Policy:   policy.HTTPPolicy{AllowedDomains: []string{"api.example.com"}},
			Scrubber: scrubber,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					Body:          io.NopCloser(errReader{err: errors.New("boom token=" + secret)}),
					ContentLength: -1,
					Request:       req,
				}, nil
			}),
		})
		errSt, errOpen := errBridge.OpenStream(ctx, abi.HTTPRequest{Method: http.MethodGet, URL: "https://api.example.com/fail"})
		if errOpen.Error != "" || errSt == nil {
			t.Fatalf("OpenStream failed: %+v", errOpen)
		}
		defer errSt.Close()
		_, stCode, errMsg := errSt.Read(ctx, make([]byte, 128), time.Second)
		if stCode != abi.HTTPReadError || strings.Contains(errMsg, secret) {
			t.Fatalf("expected scrubbed HTTPReadError, got status=%d msg=%q", stCode, errMsg)
		}
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
