package guest

import (
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"time"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

type readTimeoutError struct{}

func (readTimeoutError) Error() string   { return "http stream read timeout" }
func (readTimeoutError) Timeout() bool   { return true }
func (readTimeoutError) Temporary() bool { return true }

// ErrReadTimeout is returned by HTTPStream.Read / ReadWithTimeout when a soft
// per-read idle timeout elapses. The stream remains open and readable afterwards.
var ErrReadTimeout error = readTimeoutError{}

// ErrResponseLimitExceeded is returned when an HTTP response body exceeds the
// host's configured max_http_response_mb limit (after delivering the exact prefix).
var ErrResponseLimitExceeded = errors.New("http response limit exceeded")

var (
	openHTTPFn  = rawHTTPOpen
	readHTTPFn  = rawHTTPRead
	closeHTTPFn = rawHTTPClose
)

// HTTPStream represents an open streaming HTTP response body backed by
// mcpwasi.http_open / http_read / http_close.
type HTTPStream struct {
	StatusCode    int
	Headers       map[string][]string
	ContentLength int64

	id           uint32
	mu           sync.Mutex
	closed       bool
	eof          bool
	readTimeout  time.Duration
	readDeadline time.Time
}

// OpenHTTP sends an HTTPRequest via mcpwasi.http_open and returns a streaming response
// once headers arrive. HTTP 4xx/5xx responses return a valid HTTPStream with StatusCode set.
func OpenHTTP(req abi.HTTPRequest) (*HTTPStream, error) {
	resp, err := openHTTPFn(req)
	if err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	if resp.StreamID == 0 {
		return nil, errors.New("host returned empty HTTP stream ID")
	}
	return &HTTPStream{
		StatusCode:    resp.StatusCode,
		Headers:       resp.Headers,
		ContentLength: resp.ContentLength,
		id:            resp.StreamID,
	}, nil
}

// SetReadTimeout sets the default soft per-read idle timeout used by Read.
// A zero or negative duration disables the per-read timeout.
func (s *HTTPStream) SetReadTimeout(d time.Duration) {
	s.mu.Lock()
	s.readTimeout = d
	s.mu.Unlock()
}

// SetReadDeadline sets an absolute deadline for subsequent Read calls.
// A zero time clears the deadline.
func (s *HTTPStream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.mu.Unlock()
	return nil
}

// Read reads raw response bytes using the configured read deadline or default read timeout.
func (s *HTTPStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	deadline := s.readDeadline
	timeout := s.readTimeout
	s.mu.Unlock()

	if !deadline.IsZero() {
		rem := time.Until(deadline)
		if rem <= 0 {
			return 0, ErrReadTimeout
		}
		if timeout <= 0 || rem < timeout {
			timeout = rem
		}
	}
	return s.ReadWithTimeout(p, timeout)
}

// ReadWithTimeout reads raw response bytes with a soft, non-destructive idle timeout.
// On timeout it returns (0, ErrReadTimeout) and keeps the stream open so callers may
// continue waiting or call Close to return a partial result.
func (s *HTTPStream) ReadWithTimeout(p []byte, d time.Duration) (int, error) {
	s.mu.Lock()
	if s.eof {
		s.mu.Unlock()
		return 0, io.EOF
	}
	if s.closed {
		s.mu.Unlock()
		return 0, errors.New("http stream closed")
	}
	id := s.id
	s.mu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}

	status, n := readHTTPFn(id, p, durationToTimeoutMS(d))
	count := min(int(n), len(p))

	switch status {
	case abi.HTTPReadOK:
		return count, nil
	case abi.HTTPReadEOF:
		s.markEOFAndClose()
		return count, io.EOF
	case abi.HTTPReadTimeout:
		return 0, ErrReadTimeout
	case abi.HTTPReadLimitExceeded:
		s.markClosed()
		if count > 0 {
			return 0, fmt.Errorf("%w: %s", ErrResponseLimitExceeded, string(p[:count]))
		}
		return 0, ErrResponseLimitExceeded
	default:
		s.markClosed()
		if count > 0 {
			return 0, errors.New(string(p[:count]))
		}
		return 0, errors.New("http stream read failed")
	}
}

func (s *HTTPStream) markEOFAndClose() {
	s.mu.Lock()
	alreadyClosed := s.closed
	s.eof = true
	s.closed = true
	id := s.id
	s.mu.Unlock()
	if !alreadyClosed && id != 0 {
		closeHTTPFn(id)
	}
}

func (s *HTTPStream) markClosed() {
	s.mu.Lock()
	alreadyClosed := s.closed
	s.closed = true
	id := s.id
	s.mu.Unlock()
	if !alreadyClosed && id != 0 {
		closeHTTPFn(id)
	}
}

// Close idempotently releases the underlying host HTTP stream.
func (s *HTTPStream) Close() error {
	s.markClosed()
	return nil
}

func durationToTimeoutMS(d time.Duration) uint32 {
	if d <= 0 {
		return 0
	}
	if d < time.Millisecond {
		return 1
	}
	ms := d.Milliseconds()
	if ms > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(ms) //nolint:gosec // G115: clamped to [1, math.MaxUint32] above
}
