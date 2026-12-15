package httpbridge_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/abi"
	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/internal/httpbridge"
	"github.com/ikozinov/mcp-wasi/internal/policy"
	"github.com/ikozinov/mcp-wasi/internal/provider"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

type hostMapTransport map[string]*testutil.RecordingHTTPServer

func (m hostMapTransport) RoundTrip(req *http.Request) (*http.Response, error) {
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

func TestBridgeZeroExposureAndRedirectSafety(t *testing.T) {
	ctx := t.Context()

	cdnSrv := testutil.NewRecordingTLSServer(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("cdn-payload"))
	})
	defer cdnSrv.Server.Close()

	apiSrv := testutil.NewRecordingTLSServer(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-cdn":
			http.Redirect(w, r, "https://api.media.atlassian.com/file.png", http.StatusSeeOther)
		case "/redirect-evil":
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("api-ok"))
		}
	})
	defer apiSrv.Server.Close()

	chain := provider.NewChainProvider(nil, &testutil.MapProvider{
		Values: map[string]string{
			"CONF_USER":  "alice@company.com",
			"CONF_TOKEN": "super-secret-api-token-999",
		},
	})
	scrubber := dlp.NewScrubber()
	modPol := policy.ModulePolicy{
		Secrets: map[string]policy.SecretSpec{
			"user":  {FromProvider: "CONF_USER"},
			"token": {FromProvider: "CONF_TOKEN"},
		},
		HTTP: policy.HTTPPolicy{
			AllowedDomains: []string{"*.atlassian.net", "api.media.atlassian.com"},
			AuthProfiles: map[string]policy.AuthProfile{
				"confluence": {
					Type:           "basic",
					UsernameSecret: "user",
					PasswordSecret: "token",
					AllowedDomains: []string{"company.atlassian.net"},
				},
			},
		},
	}
	resolver := provider.NewScopedResolver("confl", modPol, chain, scrubber.RegisterSecret)

	bridge := httpbridge.NewBridge(httpbridge.Config{
		ModuleID:  "confl",
		Policy:    modPol.HTTP,
		Resolver:  resolver,
		Scrubber:  scrubber,
		Transport: hostMapTransport{"company.atlassian.net": apiSrv, "api.media.atlassian.com": cdnSrv},
	})

	t.Run("injects Basic Auth on allowed auth_profile domain", func(t *testing.T) {
		resp := bridge.HandleRequest(ctx, abi.HTTPRequest{
			Method:      http.MethodGet,
			URL:         "https://company.atlassian.net/wiki/rest/api/content",
			AuthProfile: "confluence",
		})
		if resp.Error != "" || resp.StatusCode != http.StatusOK {
			t.Fatalf("unexpected error/status: %+v", resp)
		}
		reqs := apiSrv.Snapshot()
		if len(reqs) == 0 {
			t.Fatal("expected request to reach apiSrv")
		}
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice@company.com:super-secret-api-token-999"))
		if got := reqs[len(reqs)-1].Headers.Get("Authorization"); got != wantAuth {
			t.Fatalf("Authorization = %q, want %q", got, wantAuth)
		}
	})

	t.Run("strips Authorization on 303 redirect to second allowed host", func(t *testing.T) {
		resp := bridge.HandleRequest(ctx, abi.HTTPRequest{
			Method:      http.MethodGet,
			URL:         "https://company.atlassian.net/redirect-cdn",
			AuthProfile: "confluence",
		})
		if resp.Error != "" || resp.StatusCode != http.StatusOK {
			t.Fatalf("unexpected redirect response: %+v", resp)
		}
		cdnReqs := cdnSrv.Snapshot()
		if len(cdnReqs) != 1 {
			t.Fatalf("expected 1 CDN request, got %d", len(cdnReqs))
		}
		if got := cdnReqs[0].Headers.Get("Authorization"); got != "" {
			t.Fatalf("Authorization leaked to redirect host: %q", got)
		}
	})

	t.Run("blocks redirect to unauthorized domain", func(t *testing.T) {
		resp := bridge.HandleRequest(ctx, abi.HTTPRequest{
			Method:      http.MethodGet,
			URL:         "https://company.atlassian.net/redirect-evil",
			AuthProfile: "confluence",
		})
		if resp.Error == "" || !strings.Contains(resp.Error, "evil.example.com") {
			t.Fatalf("expected redirect block error, got: %+v", resp)
		}
	})

	t.Run("blocks guest manual Authorization when auth_profile is active", func(t *testing.T) {
		resp := bridge.HandleRequest(ctx, abi.HTTPRequest{
			Method:      http.MethodGet,
			URL:         "https://company.atlassian.net/test",
			AuthProfile: "confluence",
			Headers:     map[string][]string{"Authorization": {"Bearer forged"}},
		})
		if resp.Error == "" || !strings.Contains(resp.Error, "cannot set Authorization") {
			t.Fatalf("expected forged Authorization error, got: %+v", resp)
		}
	})

	t.Run("blocks insecure http scheme by default", func(t *testing.T) {
		resp := bridge.HandleRequest(ctx, abi.HTTPRequest{
			Method: http.MethodGet,
			URL:    "http://company.atlassian.net/test",
		})
		if resp.Error == "" || !strings.Contains(resp.Error, "allow_insecure_http") {
			t.Fatalf("expected insecure http error, got: %+v", resp)
		}
	})

	t.Run("blocks non-allowlisted domain", func(t *testing.T) {
		resp := bridge.HandleRequest(ctx, abi.HTTPRequest{
			Method: http.MethodGet,
			URL:    "https://evil.com/exfil",
		})
		if resp.Error == "" || !strings.Contains(resp.Error, "not in http.allowed_domains") {
			t.Fatalf("expected allowlist error, got: %+v", resp)
		}
	})
}

func TestBridgeResponseLimit(t *testing.T) {
	srv := testutil.NewRecordingTLSServer(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 2*1024*1024)) // 2 MiB
	})
	defer srv.Server.Close()

	bridge := httpbridge.NewBridge(httpbridge.Config{
		ModuleID:      "limit",
		Policy:        policy.HTTPPolicy{AllowedDomains: []string{"company.atlassian.net"}},
		MaxResponseMB: 1,
		Transport:     hostMapTransport{"company.atlassian.net": srv},
	})
	resp := bridge.HandleRequest(context.Background(), abi.HTTPRequest{
		Method: http.MethodGet,
		URL:    "https://company.atlassian.net/big",
	})
	if resp.Error == "" || !strings.Contains(resp.Error, "exceeds max_http_response_mb") {
		t.Fatalf("expected response size limit error, got: %+v", resp)
	}
}
