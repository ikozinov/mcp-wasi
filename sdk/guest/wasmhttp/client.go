// Package wasmhttp provides an http.RoundTripper and *http.Client backed by mcpwasi.http_request.
package wasmhttp

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/abi"
	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

// Option configures a wasmhttp Client or Transport.
type Option func(*Transport)

// WithAuthProfile sets the host auth_profile name attached to outgoing requests.
func WithAuthProfile(profile string) Option {
	return func(t *Transport) {
		t.AuthProfile = profile
	}
}

// WithTimeout configures the HTTP request timeout forwarded to the host bridge.
func WithTimeout(d time.Duration) Option {
	return func(t *Transport) {
		t.Timeout = d
	}
}

// Transport implements http.RoundTripper over guest.DoHTTP.
type Transport struct {
	AuthProfile string
	Timeout     time.Duration
}

// NewTransport constructs a Transport with the given options.
func NewTransport(opts ...Option) *Transport {
	t := &Transport{
		Timeout: 30 * time.Second,
	}
	for _, opt := range opts {
		opt(t)
	}
	return t
}

// NewClient constructs an *http.Client using the wasmhttp Transport.
func NewClient(opts ...Option) *http.Client {
	t := NewTransport(opts...)
	return &http.Client{
		Transport: t,
		Timeout:   t.Timeout,
	}
}

// RoundTrip executes a single HTTP transaction via the host HTTP bridge.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("nil request or URL")
	}

	var bodyB64 string
	if req.Body != nil {
		rawBody, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(rawBody) > 0 {
			bodyB64 = base64.StdEncoding.EncodeToString(rawBody)
		}
	}

	timeout := t.Timeout
	if deadline, ok := req.Context().Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && (timeout == 0 || rem < timeout) {
			timeout = rem
		}
	}

	abiReq := abi.HTTPRequest{
		Method:      req.Method,
		URL:         req.URL.String(),
		Headers:     req.Header.Clone(),
		BodyBase64:  bodyB64,
		AuthProfile: t.AuthProfile,
		TimeoutMS:   timeout.Milliseconds(),
	}

	abiResp, err := guest.DoHTTP(abiReq)
	if err != nil {
		return nil, err
	}

	var respBody []byte
	if abiResp.BodyBase64 != "" {
		respBody, err = base64.StdEncoding.DecodeString(abiResp.BodyBase64)
		if err != nil {
			return nil, err
		}
	}

	headers := make(http.Header, len(abiResp.Headers))
	for k, vs := range abiResp.Headers {
		for _, v := range vs {
			headers.Add(k, v)
		}
	}

	return &http.Response{
		StatusCode:    abiResp.StatusCode,
		Status:        http.StatusText(abiResp.StatusCode),
		Header:        headers,
		Body:          io.NopCloser(bytes.NewReader(respBody)),
		ContentLength: int64(len(respBody)),
		Request:       req,
	}, nil
}
