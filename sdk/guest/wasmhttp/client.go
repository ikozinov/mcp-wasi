// Package wasmhttp provides an http.RoundTripper and *http.Client backed by mcpwasi.http_request.
package wasmhttp

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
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

// WithTimeout configures the legacy HTTP request timeout forwarded to the host bridge.
func WithTimeout(d time.Duration) Option {
	return func(t *Transport) {
		t.Timeout = d
	}
}

// WithHeadersTimeout configures the timeout waiting for response headers (TTFB).
func WithHeadersTimeout(d time.Duration) Option {
	return func(t *Transport) {
		t.HeadersTimeout = d
	}
}

// WithReadTimeout configures the soft, non-destructive idle timeout for each body Read call.
func WithReadTimeout(d time.Duration) Option {
	return func(t *Transport) {
		t.ReadTimeout = d
	}
}

// WithTotalTimeout configures the total lifetime timeout for the HTTP request and response stream.
func WithTotalTimeout(d time.Duration) Option {
	return func(t *Transport) {
		t.TotalTimeout = d
	}
}

type streamBody interface {
	io.ReadCloser
	ReadWithTimeout(p []byte, d time.Duration) (int, error)
	SetReadDeadline(t time.Time) error
	SetReadTimeout(d time.Duration)
}

type openedStream struct {
	statusCode    int
	headers       map[string][]string
	contentLength int64
	body          streamBody
}

// Transport implements http.RoundTripper over guest.OpenHTTP (when advertised by the host)
// with automatic fallback to buffered guest.DoHTTP.
type Transport struct {
	AuthProfile    string
	Timeout        time.Duration
	HeadersTimeout time.Duration
	ReadTimeout    time.Duration
	TotalTimeout   time.Duration

	supportsStreamingFn func() bool
	openHTTPFn          func(abi.HTTPRequest) (openedStream, error)
	doHTTPFn            func(abi.HTTPRequest) (abi.HTTPResponse, error)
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
// When explicit streaming timeout options are set, http.Client.Timeout is bound only
// to TotalTimeout so long-lived response streams are not prematurely aborted.
func NewClient(opts ...Option) *http.Client {
	t := NewTransport(opts...)
	clientTimeout := t.Timeout
	if t.HeadersTimeout > 0 || t.ReadTimeout > 0 || t.TotalTimeout > 0 {
		clientTimeout = t.TotalTimeout
	}
	return &http.Client{
		Transport: t,
		Timeout:   clientTimeout,
	}
}

func (t *Transport) supportsStreaming() bool {
	if t.supportsStreamingFn != nil {
		return t.supportsStreamingFn()
	}
	return guest.SupportsHTTPStreaming()
}

func (t *Transport) openHTTP(req abi.HTTPRequest) (openedStream, error) {
	if t.openHTTPFn != nil {
		return t.openHTTPFn(req)
	}
	st, err := guest.OpenHTTP(req)
	if err != nil {
		return openedStream{}, err
	}
	return openedStream{
		statusCode:    st.StatusCode,
		headers:       st.Headers,
		contentLength: st.ContentLength,
		body:          st,
	}, nil
}

func (t *Transport) doHTTP(req abi.HTTPRequest) (abi.HTTPResponse, error) {
	if t.doHTTPFn != nil {
		return t.doHTTPFn(req)
	}
	return guest.DoHTTP(req)
}

func copyHeaders(src map[string][]string) http.Header {
	headers := make(http.Header, len(src))
	for k, vs := range src {
		for _, v := range vs {
			headers.Add(k, v)
		}
	}
	return headers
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

	if t.supportsStreaming() {
		return t.roundTripStreaming(req, bodyB64)
	}
	return t.roundTripBuffered(req, bodyB64)
}

func clampTimeoutToDeadline(current, remaining time.Duration) time.Duration {
	if remaining <= 0 {
		return current
	}
	if current == 0 || remaining < current {
		return remaining
	}
	return current
}

func (t *Transport) roundTripStreaming(req *http.Request, bodyB64 string) (*http.Response, error) {
	headersTimeout := t.HeadersTimeout
	if headersTimeout <= 0 {
		headersTimeout = t.Timeout
	}
	totalTimeout := t.TotalTimeout
	if deadline, ok := req.Context().Deadline(); ok {
		rem := time.Until(deadline)
		totalTimeout = clampTimeoutToDeadline(totalTimeout, rem)
		headersTimeout = clampTimeoutToDeadline(headersTimeout, rem)
	}

	abiReq := abi.HTTPRequest{
		Method:           req.Method,
		URL:              req.URL.String(),
		Headers:          req.Header.Clone(),
		BodyBase64:       bodyB64,
		AuthProfile:      t.AuthProfile,
		TimeoutMS:        headersTimeout.Milliseconds(),
		HeadersTimeoutMS: headersTimeout.Milliseconds(),
		TotalTimeoutMS:   totalTimeout.Milliseconds(),
	}

	opened, err := t.openHTTP(abiReq)
	if err != nil {
		return nil, err
	}
	if t.ReadTimeout > 0 {
		opened.body.SetReadTimeout(t.ReadTimeout)
	}
	return &http.Response{
		StatusCode:    opened.statusCode,
		Status:        http.StatusText(opened.statusCode),
		Header:        copyHeaders(opened.headers),
		Body:          opened.body,
		ContentLength: opened.contentLength,
		Request:       req,
	}, nil
}

func (t *Transport) roundTripBuffered(req *http.Request, bodyB64 string) (*http.Response, error) {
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

	abiResp, err := t.doHTTP(abiReq)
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

	return &http.Response{
		StatusCode:    abiResp.StatusCode,
		Status:        http.StatusText(abiResp.StatusCode),
		Header:        copyHeaders(abiResp.Headers),
		Body:          io.NopCloser(bytes.NewReader(respBody)),
		ContentLength: int64(len(respBody)),
		Request:       req,
	}, nil
}
