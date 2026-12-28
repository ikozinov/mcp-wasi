package httpbridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

const streamChunkSize = 64 * 1024

type streamChunk struct {
	data []byte
	err  error
}

// Stream wraps an open upstream HTTP response body behind a single-goroutine,
// 64 KiB bounded backpressure pump with soft per-read timeouts.
type Stream struct {
	cancel    context.CancelFunc
	body      io.ReadCloser
	maxBytes  int64
	scrubber  *dlp.Scrubber
	chunkCh   chan streamChunk
	doneCh    chan struct{}
	pumpDone  chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool

	mu         sync.Mutex
	pending    []byte
	pendingEOF bool
	pendingErr error
	limitHit   bool
	delivered  int64
}

// OpenStream validates req against policy, injects Zero-Exposure auth, executes the
// request, and waits only for response headers (not body).
// HTTP 4xx and 5xx responses return a live Stream so guests can read error bodies incrementally.
func (b *Bridge) OpenStream(ctx context.Context, req abi.HTTPRequest) (*Stream, abi.HTTPOpenResponse) {
	streamCtx, streamCancel := newStreamContext(ctx, req.TotalTimeoutMS)

	httpReq, parsedURL, injectedHeader, err := b.prepareRequest(streamCtx, req)
	if err != nil {
		streamCancel()
		return nil, abi.HTTPOpenResponse{Error: b.scrubError(err.Error())}
	}

	headersTimeout := resolveHeadersTimeout(req)
	var headersTimedOut atomic.Bool
	hdrTimer := time.AfterFunc(headersTimeout, func() {
		headersTimedOut.Store(true)
		streamCancel()
	})

	client := &http.Client{
		Transport: b.transport,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			return b.checkRedirect(streamCtx, nextReq, via, parsedURL.Host, injectedHeader)
		},
	}

	resp, err := client.Do(httpReq) //nolint:gosec,bodyclose // G704: URL validated against policy allowlist; body closed by Stream.Close
	stopped := hdrTimer.Stop()
	if err != nil {
		streamCancel()
		if headersTimedOut.Load() {
			return nil, abi.HTTPOpenResponse{Error: b.scrubError("http headers timeout: " + err.Error())}
		}
		return nil, abi.HTTPOpenResponse{Error: b.scrubError(fmt.Sprintf("http request failed: %v", err))}
	}
	if !stopped && headersTimedOut.Load() {
		_ = resp.Body.Close()
		streamCancel()
		return nil, abi.HTTPOpenResponse{Error: "http headers timeout"}
	}

	st := newStream(streamCtx, streamCancel, resp.Body, b.maxResponseBytes, b.scrubber)
	return st, abi.HTTPOpenResponse{
		StatusCode:    resp.StatusCode,
		Headers:       resp.Header.Clone(),
		ContentLength: resp.ContentLength,
	}
}

func newStreamContext(parent context.Context, totalTimeoutMS int64) (context.Context, context.CancelFunc) {
	if totalTimeoutMS > 0 {
		return context.WithTimeout(parent, time.Duration(totalTimeoutMS)*time.Millisecond) //nolint:gosec // G118: cancel returned to caller and invoked on error or Stream.Close
	}
	return context.WithCancel(parent) //nolint:gosec // G118: cancel returned to caller and invoked on error or Stream.Close
}

func resolveHeadersTimeout(req abi.HTTPRequest) time.Duration {
	switch {
	case req.HeadersTimeoutMS > 0:
		return time.Duration(req.HeadersTimeoutMS) * time.Millisecond
	case req.TimeoutMS > 0:
		return time.Duration(req.TimeoutMS) * time.Millisecond
	default:
		return defaultHTTPBridgeTimeout
	}
}

func newStream(
	_ context.Context,
	cancel context.CancelFunc,
	body io.ReadCloser,
	maxBytes int64,
	scrubber *dlp.Scrubber,
) *Stream {
	s := &Stream{
		cancel:   cancel,
		body:     body,
		maxBytes: maxBytes,
		scrubber: scrubber,
		chunkCh:  make(chan streamChunk),
		doneCh:   make(chan struct{}),
		pumpDone: make(chan struct{}),
	}
	go s.runPump()
	return s
}

func (s *Stream) runPump() {
	defer close(s.pumpDone)
	buf := make([]byte, streamChunkSize)
	for {
		n, err := s.body.Read(buf)
		if n == 0 && err == nil {
			continue
		}
		var data []byte
		if n > 0 {
			data = make([]byte, n)
			copy(data, buf[:n])
		}
		select {
		case s.chunkCh <- streamChunk{data: data, err: err}:
		case <-s.doneCh:
			return
		}
		if err != nil {
			return
		}
	}
}

func (s *Stream) scrub(msg string) string {
	if s.scrubber != nil {
		return s.scrubber.Scrub(msg)
	}
	return msg
}

func (s *Stream) limitError() string {
	return s.scrub(fmt.Sprintf("http response exceeds max_http_response_mb (%d bytes)", s.maxBytes))
}

// Read pulls raw response bytes into dst with a soft, non-destructive per-read idle timeout.
// When timeout elapses before any bytes arrive, Read returns (0, abi.HTTPReadTimeout, "") and
// leaves the upstream stream open so the caller can wait again or close gracefully.
func (s *Stream) Read(ctx context.Context, dst []byte, timeout time.Duration) (int, uint32, string) {
	if len(dst) == 0 {
		return 0, abi.HTTPReadOK, ""
	}
	if s.closed.Load() {
		return 0, abi.HTTPReadError, "http stream is closed"
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if n, status, msg, handled := s.drainBufferedLocked(dst); handled {
		return n, status, msg
	}

	chunk, status, msg, ok := s.recvChunk(ctx, timeout)
	if !ok {
		return 0, status, msg
	}
	s.pending = chunk.data
	if errors.Is(chunk.err, io.EOF) {
		s.pendingEOF = true
	} else if chunk.err != nil {
		s.pendingErr = chunk.err
	}

	n, status, msg, _ := s.drainBufferedLocked(dst)
	return n, status, msg
}

func (s *Stream) drainBufferedLocked(dst []byte) (int, uint32, string, bool) {
	if len(s.pending) > 0 {
		return s.copyPendingLocked(dst)
	}
	if s.limitHit {
		s.Close()
		return 0, abi.HTTPReadLimitExceeded, s.limitError(), true
	}
	if s.pendingEOF {
		s.Close()
		return 0, abi.HTTPReadEOF, "", true
	}
	if s.pendingErr != nil {
		errMsg := s.scrub(s.pendingErr.Error())
		s.Close()
		return 0, abi.HTTPReadError, errMsg, true
	}
	return 0, 0, "", false
}

func (s *Stream) copyPendingLocked(dst []byte) (int, uint32, string, bool) {
	remaining := s.maxBytes - s.delivered
	if remaining <= 0 {
		s.Close()
		return 0, abi.HTTPReadLimitExceeded, s.limitError(), true
	}
	take := min(int64(len(dst)), int64(len(s.pending)), remaining)
	n := copy(dst, s.pending[:take])
	s.pending = s.pending[n:]
	s.delivered += int64(n)

	if len(s.pending) > 0 && s.delivered >= s.maxBytes {
		s.limitHit = true
		return n, abi.HTTPReadOK, "", true
	}
	if len(s.pending) == 0 && s.pendingEOF {
		s.Close()
		return n, abi.HTTPReadEOF, "", true
	}
	return n, abi.HTTPReadOK, "", true
}

func (s *Stream) recvChunk(ctx context.Context, timeout time.Duration) (streamChunk, uint32, string, bool) {
	var timerCh <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		timerCh = timer.C
	}

	select {
	case chunk := <-s.chunkCh:
		return chunk, 0, "", true
	case <-timerCh:
		return streamChunk{}, abi.HTTPReadTimeout, "", false
	case <-ctx.Done():
		s.Close()
		return streamChunk{}, abi.HTTPReadError, s.scrub(ctx.Err().Error()), false
	case <-s.doneCh:
		return streamChunk{}, abi.HTTPReadError, "http stream is closed", false
	}
}

// Close idempotently cancels the stream context, closes the response body, and joins the pump goroutine.
func (s *Stream) Close() {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.doneCh)
		s.cancel()
		_ = s.body.Close()
		<-s.pumpDone
	})
}
