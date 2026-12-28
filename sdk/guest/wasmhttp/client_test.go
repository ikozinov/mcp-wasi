package wasmhttp

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

type fakeStreamBody struct {
	data        io.ReadCloser
	readTimeout time.Duration
	closed      bool
}

func (f *fakeStreamBody) Read(p []byte) (int, error) { return f.data.Read(p) }
func (f *fakeStreamBody) ReadWithTimeout(p []byte, _ time.Duration) (int, error) {
	return f.data.Read(p)
}
func (f *fakeStreamBody) SetReadDeadline(_ time.Time) error { return nil }
func (f *fakeStreamBody) SetReadTimeout(d time.Duration)    { f.readTimeout = d }
func (f *fakeStreamBody) Close() error                      { f.closed = true; return f.data.Close() }

func TestTransportAutomaticStreamingAndFallback(t *testing.T) {
	t.Run("uses OpenHTTP when streaming supported and preserves content length", func(t *testing.T) {
		for _, cl := range []int64{-1, 0} {
			body := &fakeStreamBody{data: io.NopCloser(strings.NewReader("stream-data"))}
			var gotReq abi.HTTPRequest
			var doCalled bool

			tr := NewTransport(
				WithHeadersTimeout(2*time.Second),
				WithReadTimeout(500*time.Millisecond),
				WithTotalTimeout(10*time.Second),
			)
			tr.supportsStreamingFn = func() bool { return true }
			tr.openHTTPFn = func(req abi.HTTPRequest) (openedStream, error) {
				gotReq = req
				return openedStream{
					statusCode:    http.StatusOK,
					headers:       map[string][]string{"Content-Type": {"text/event-stream"}},
					contentLength: cl,
					body:          body,
				}, nil
			}
			tr.doHTTPFn = func(_ abi.HTTPRequest) (abi.HTTPResponse, error) {
				doCalled = true
				return abi.HTTPResponse{}, nil
			}

			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example.com/events", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip cl=%d: %v", cl, err)
			}
			if doCalled {
				t.Fatal("expected OpenHTTP, not DoHTTP")
			}
			if resp.ContentLength != cl {
				t.Fatalf("ContentLength=%d, want %d", resp.ContentLength, cl)
			}
			if gotReq.HeadersTimeoutMS != 2000 || gotReq.TotalTimeoutMS != 10000 {
				t.Fatalf("unexpected timeouts: %+v", gotReq)
			}
			if body.readTimeout != 500*time.Millisecond {
				t.Fatalf("expected ReadTimeout=500ms, got %v", body.readTimeout)
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(raw) != "stream-data" || !body.closed {
				t.Fatalf("unexpected body=%q closed=%v", string(raw), body.closed)
			}
		}
	})

	t.Run("falls back to DoHTTP when streaming not supported", func(t *testing.T) {
		var openCalled bool
		tr := NewTransport(WithTimeout(4 * time.Second))
		tr.supportsStreamingFn = func() bool { return false }
		tr.openHTTPFn = func(_ abi.HTTPRequest) (openedStream, error) {
			openCalled = true
			return openedStream{}, nil
		}
		tr.doHTTPFn = func(_ abi.HTTPRequest) (abi.HTTPResponse, error) {
			return abi.HTTPResponse{
				StatusCode: http.StatusOK,
				BodyBase64: base64.StdEncoding.EncodeToString([]byte("buffered-ok")),
			}, nil
		}

		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example.com/old", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		defer resp.Body.Close()
		if openCalled {
			t.Fatal("expected fallback to DoHTTP")
		}
		raw, _ := io.ReadAll(resp.Body)
		if string(raw) != "buffered-ok" {
			t.Fatalf("body = %q, want buffered-ok", string(raw))
		}
	})

	t.Run("NewClient avoids legacy Timeout when streaming options are set", func(t *testing.T) {
		c1 := NewClient(WithHeadersTimeout(time.Second), WithReadTimeout(time.Second))
		if c1.Timeout != 0 {
			t.Fatalf("expected Client.Timeout=0 without TotalTimeout, got %v", c1.Timeout)
		}
		c2 := NewClient(WithHeadersTimeout(time.Second), WithTotalTimeout(7*time.Second))
		if c2.Timeout != 7*time.Second {
			t.Fatalf("expected Client.Timeout=7s with TotalTimeout, got %v", c2.Timeout)
		}
		c3 := NewClient(WithTimeout(3 * time.Second))
		if c3.Timeout != 3*time.Second {
			t.Fatalf("expected legacy Client.Timeout=3s, got %v", c3.Timeout)
		}
	})
}
