package httpbridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

const (
	maxRedirects                   = 5
	defaultMaxResponseBytes  int64 = 32 * 1024 * 1024
	defaultHTTPBridgeTimeout       = 60 * time.Second
)

// Config configures a host-side HTTP Bridge for a single module.
type Config struct {
	ModuleID      string
	Policy        policy.HTTPPolicy
	Resolver      *provider.ScopedResolver
	Scrubber      *dlp.Scrubber
	MaxResponseMB uint32
	Transport     http.RoundTripper
	Logger        *slog.Logger
}

// Bridge validates guest HTTP requests against policy, injects Zero-Exposure auth,
// guards redirects, and enforces response size limits.
type Bridge struct {
	moduleID         string
	policy           policy.HTTPPolicy
	resolver         *provider.ScopedResolver
	scrubber         *dlp.Scrubber
	maxResponseBytes int64
	transport        http.RoundTripper
	logger           *slog.Logger
}

// NewBridge creates a Bridge from Config.
func NewBridge(cfg Config) *Bridge {
	maxBytes := defaultMaxResponseBytes
	if cfg.MaxResponseMB > 0 {
		maxBytes = int64(cfg.MaxResponseMB) * 1024 * 1024
	}
	transport := cfg.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Bridge{
		moduleID:         cfg.ModuleID,
		policy:           cfg.Policy,
		resolver:         cfg.Resolver,
		scrubber:         cfg.Scrubber,
		maxResponseBytes: maxBytes,
		transport:        transport,
		logger:           logger,
	}
}

// HandleRequest validates and executes an ABI HTTPRequest.
func (b *Bridge) HandleRequest(ctx context.Context, req abi.HTTPRequest) abi.HTTPResponse {
	resp, err := b.do(ctx, req)
	if err != nil {
		return abi.HTTPResponse{Error: b.scrubError(err.Error())}
	}
	return resp
}

func (b *Bridge) scrubError(msg string) string {
	if b.scrubber != nil {
		return b.scrubber.Scrub(msg)
	}
	return msg
}

func (b *Bridge) prepareRequest(ctx context.Context, req abi.HTTPRequest) (*http.Request, *url.URL, string, error) {
	parsedURL, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil {
		return nil, nil, "", fmt.Errorf("invalid URL: %w", err)
	}
	if err = b.validateTargetURL(parsedURL); err != nil {
		b.logger.WarnContext(ctx, "http_request blocked by policy",
			"module", b.moduleID,
			"host", parsedURL.Hostname(),
			"reason", err.Error(),
		)
		return nil, nil, "", err
	}

	var bodyBytes []byte
	if req.BodyBase64 != "" {
		bodyBytes, err = base64.StdEncoding.DecodeString(req.BodyBase64)
		if err != nil {
			return nil, nil, "", fmt.Errorf("decode request body_base64: %w", err)
		}
	}

	method := strings.TrimSpace(req.Method)
	if method == "" {
		method = http.MethodGet
	}

	httpReq, err := http.NewRequestWithContext(ctx, method, parsedURL.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, nil, "", fmt.Errorf("build http request: %w", err)
	}
	for k, vs := range req.Headers {
		for _, v := range vs {
			httpReq.Header.Add(k, v)
		}
	}

	injectedHeader, err := b.applyAuthProfile(ctx, httpReq, parsedURL.Hostname(), req.AuthProfile)
	if err != nil {
		return nil, nil, "", err
	}
	return httpReq, parsedURL, injectedHeader, nil
}

func (b *Bridge) do(ctx context.Context, req abi.HTTPRequest) (abi.HTTPResponse, error) {
	httpReq, parsedURL, injectedHeader, err := b.prepareRequest(ctx, req)
	if err != nil {
		return abi.HTTPResponse{}, err
	}

	timeout := defaultHTTPBridgeTimeout
	if req.TimeoutMS > 0 {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}

	client := &http.Client{
		Transport: b.transport,
		Timeout:   timeout,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			return b.checkRedirect(ctx, nextReq, via, parsedURL.Host, injectedHeader)
		},
	}

	resp, err := client.Do(httpReq) //nolint:gosec // G704: URL is strictly validated against policy allowlist above
	if err != nil {
		return abi.HTTPResponse{}, fmt.Errorf("http request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, b.maxResponseBytes+1))
	if err != nil {
		return abi.HTTPResponse{}, fmt.Errorf("read http response body: %w", err)
	}
	if int64(len(respBody)) > b.maxResponseBytes {
		return abi.HTTPResponse{}, fmt.Errorf("http response exceeds max_http_response_mb (%d bytes)", b.maxResponseBytes)
	}

	var respB64 string
	if len(respBody) > 0 {
		respB64 = base64.StdEncoding.EncodeToString(respBody)
	}
	return abi.HTTPResponse{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header.Clone(),
		BodyBase64: respB64,
	}, nil
}

func (b *Bridge) validateTargetURL(u *url.URL) error {
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !b.policy.AllowInsecureHTTP {
			return errors.New("http scheme denied by policy (allow_insecure_http is false)")
		}
	default:
		return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("URL host is required")
	}
	if !policy.DomainAllowed(b.policy.AllowedDomains, host) {
		return fmt.Errorf("domain %q is not in http.allowed_domains", host)
	}
	return nil
}

func (b *Bridge) applyAuthProfile(
	ctx context.Context,
	httpReq *http.Request,
	host string,
	profileName string,
) (string, error) {
	if profileName == "" {
		return "", nil
	}
	prof, ok := b.policy.AuthProfiles[profileName]
	if !ok {
		return "", fmt.Errorf("auth_profile %q is not declared in policy", profileName)
	}
	if !policy.DomainAllowed(prof.AllowedDomains, host) {
		return "", fmt.Errorf("domain %q is not allowed for auth_profile %q", host, profileName)
	}
	if b.resolver == nil {
		return "", errors.New("secret resolver is not configured")
	}

	headerName := "Authorization"
	if prof.Type == "header" {
		headerName = prof.HeaderName
	}
	if httpReq.Header.Get(headerName) != "" {
		return "", fmt.Errorf("guest cannot set %s header when auth_profile %q is active", headerName, profileName)
	}

	switch prof.Type {
	case "basic":
		user, err := b.resolver.ResolveSecret(ctx, prof.UsernameSecret)
		if err != nil {
			return "", err
		}
		pass, err := b.resolver.ResolveSecret(ctx, prof.PasswordSecret)
		if err != nil {
			return "", err
		}
		httpReq.SetBasicAuth(user, pass)
	case "bearer":
		token, err := b.resolver.ResolveSecret(ctx, prof.TokenSecret)
		if err != nil {
			return "", err
		}
		httpReq.Header.Set("Authorization", "Bearer "+token)
	case "header":
		token, err := b.resolver.ResolveSecret(ctx, prof.TokenSecret)
		if err != nil {
			return "", err
		}
		httpReq.Header.Set(prof.HeaderName, token)
	default:
		return "", fmt.Errorf("unsupported auth_profile type %q", prof.Type)
	}
	return headerName, nil
}

func (b *Bridge) checkRedirect(
	ctx context.Context,
	nextReq *http.Request,
	via []*http.Request,
	initialHost string,
	injectedHeader string,
) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if err := b.validateTargetURL(nextReq.URL); err != nil {
		b.logger.WarnContext(ctx, "http redirect blocked by policy",
			"module", b.moduleID,
			"target_host", nextReq.URL.Hostname(),
			"reason", err.Error(),
		)
		return err
	}
	if !strings.EqualFold(nextReq.URL.Host, initialHost) {
		nextReq.Header.Del("Authorization")
		if injectedHeader != "" {
			nextReq.Header.Del(injectedHeader)
		}
	}
	return nil
}
