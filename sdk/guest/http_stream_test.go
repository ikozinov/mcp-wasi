package guest

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

func TestHTTPStreamReadTimeoutResumeAndClose(t *testing.T) {
	origOpen, origRead, origClose := openHTTPFn, readHTTPFn, closeHTTPFn
	t.Cleanup(func() {
		openHTTPFn, readHTTPFn, closeHTTPFn = origOpen, origRead, origClose
	})

	var closedCalls int
	step := 0
	var gotTimeouts []uint32

	openHTTPFn = func(_ abi.HTTPRequest) (abi.HTTPOpenResponse, error) {
		return abi.HTTPOpenResponse{
			StreamID:      42,
			StatusCode:    200,
			Headers:       map[string][]string{"Content-Type": {"text/event-stream"}},
			ContentLength: -1,
		}, nil
	}
	readHTTPFn = func(id uint32, dst []byte, timeoutMS uint32) (uint32, uint32) {
		if id != 42 {
			t.Fatalf("unexpected stream id %d", id)
		}
		gotTimeouts = append(gotTimeouts, timeoutMS)
		step++
		switch step {
		case 1:
			return abi.HTTPReadOK, uint32(copy(dst, "hello "))
		case 2:
			return abi.HTTPReadTimeout, 0
		case 3:
			return abi.HTTPReadEOF, uint32(copy(dst, "world"))
		default:
			t.Fatalf("unexpected read step %d", step)
			return abi.HTTPReadError, 0
		}
	}
	closeHTTPFn = func(id uint32) {
		if id == 42 {
			closedCalls++
		}
	}

	st, err := OpenHTTP(abi.HTTPRequest{Method: "GET", URL: "https://example.com/events"})
	if err != nil {
		t.Fatalf("OpenHTTP: %v", err)
	}
	if st.StatusCode != 200 || st.ContentLength != -1 {
		t.Fatalf("unexpected stream meta: %+v", st)
	}

	buf := make([]byte, 32)
	n, err := st.ReadWithTimeout(buf, 500*time.Microsecond)
	if err != nil || string(buf[:n]) != "hello " {
		t.Fatalf("read 1: n=%d err=%v data=%q", n, err, string(buf[:n]))
	}

	n, err = st.ReadWithTimeout(buf, 100*time.Millisecond)
	if n != 0 || !errors.Is(err, ErrReadTimeout) {
		t.Fatalf("read 2: expected ErrReadTimeout, got n=%d err=%v", n, err)
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected ErrReadTimeout to satisfy net.Error with Timeout()=true, got %T %v", err, err)
	}
	if closedCalls != 0 {
		t.Fatalf("expected stream to remain open after ErrReadTimeout, closedCalls=%d", closedCalls)
	}

	n, err = st.ReadWithTimeout(buf, time.Second)
	if !errors.Is(err, io.EOF) || string(buf[:n]) != "world" {
		t.Fatalf("read 3: expected world+EOF, got n=%d err=%v data=%q", n, err, string(buf[:n]))
	}
	if closedCalls != 1 {
		t.Fatalf("expected close called once on EOF, got %d", closedCalls)
	}
	// Idempotent Close & subsequent Read returns io.EOF.
	if cErr := st.Close(); cErr != nil {
		t.Fatalf("Close: %v", cErr)
	}
	if closedCalls != 1 {
		t.Fatalf("expected idempotent Close, got closedCalls=%d", closedCalls)
	}
	if n, err = st.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("post-EOF read: n=%d err=%v", n, err)
	}
	// Sub-ms clamps to 1ms, 100ms stays 100, 1s stays 1000.
	if gotTimeouts[0] != 1 || gotTimeouts[1] != 100 || gotTimeouts[2] != 1000 {
		t.Fatalf("unexpected timeouts: %v", gotTimeouts)
	}
}

func TestHTTPStreamDeadlineAndLimitExceeded(t *testing.T) {
	origOpen, origRead, origClose := openHTTPFn, readHTTPFn, closeHTTPFn
	t.Cleanup(func() {
		openHTTPFn, readHTTPFn, closeHTTPFn = origOpen, origRead, origClose
	})

	openHTTPFn = func(_ abi.HTTPRequest) (abi.HTTPOpenResponse, error) {
		return abi.HTTPOpenResponse{StreamID: 7, StatusCode: 200, ContentLength: 100}, nil
	}
	readHTTPFn = func(_ uint32, dst []byte, _ uint32) (uint32, uint32) {
		return abi.HTTPReadLimitExceeded, uint32(copy(dst, "limit hit"))
	}
	closeHTTPFn = func(_ uint32) {}

	st, err := OpenHTTP(abi.HTTPRequest{Method: "GET", URL: "https://example.com/big"})
	if err != nil {
		t.Fatalf("OpenHTTP: %v", err)
	}
	_ = st.SetReadDeadline(time.Now().Add(-time.Second))
	if _, err = st.Read(make([]byte, 16)); !errors.Is(err, ErrReadTimeout) {
		t.Fatalf("expected immediate ErrReadTimeout for expired deadline, got %v", err)
	}

	_ = st.SetReadDeadline(time.Time{})
	_, err = st.Read(make([]byte, 64))
	if !errors.Is(err, ErrResponseLimitExceeded) {
		t.Fatalf("expected ErrResponseLimitExceeded, got %v", err)
	}
}

func TestSupportsHTTPStreaming(t *testing.T) {
	srv := NewServer("stream-test", "1.0.0")
	var insideCall bool
	srv.AddTool(ToolSpec{Name: "check", Scopes: []string{"read"}}, func(req CallRequest) CallToolResponse {
		insideCall = SupportsHTTPStreaming() && req.SupportsHTTPStreaming()
		return TextResult("ok")
	})
	prev, _ := GetDefault()
	SetDefault(srv)
	t.Cleanup(func() { SetDefault(prev) })

	srv.Init(abi.InitRequest{HostCapabilities: &abi.HostCapabilities{HTTPStreaming: false}})
	if SupportsHTTPStreaming() {
		t.Fatal("expected SupportsHTTPStreaming()=false")
	}

	srv.CallTool(abi.CallToolRequest{
		Name:             "check",
		HostCapabilities: &abi.HostCapabilities{HTTPStreaming: true},
	})
	if !insideCall {
		t.Fatal("expected per-call HTTPStreaming=true inside CallTool")
	}
	if SupportsHTTPStreaming() {
		t.Fatal("expected activeCaps cleared after CallTool")
	}
}
