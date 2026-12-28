package runtime

import (
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ikozinov/mcp-wasi/internal/httpbridge"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

type blockingRT struct{}

func (rt blockingRT) RoundTrip(req *http.Request) (*http.Response, error) {
	pr, pw := io.Pipe()
	go func() {
		<-req.Context().Done()
		_ = pw.CloseWithError(req.Context().Err())
	}()
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{},
		Body:          pr,
		ContentLength: -1,
		Request:       req,
	}, nil
}

func TestHTTPStreamStoreLimitAndCloseAll(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()
	store := newHTTPStreamStore()
	bridge := httpbridge.NewBridge(httpbridge.Config{
		ModuleID:  "limit",
		Policy:    policy.HTTPPolicy{AllowedDomains: []string{"api.example.com"}},
		Transport: blockingRT{},
	})

	for i := range maxOpenHTTPStreams {
		if !store.HasCapacity() {
			t.Fatalf("expected capacity before stream %d", i+1)
		}
		st, resp := bridge.OpenStream(t.Context(), abi.HTTPRequest{
			Method: http.MethodGet,
			URL:    "https://api.example.com/s",
		})
		if resp.Error != "" || st == nil {
			t.Fatalf("OpenStream %d failed: %+v", i+1, resp)
		}
		id, ok := store.Put(st)
		if !ok || id == 0 {
			st.Close()
			t.Fatalf("Put %d failed: id=%d ok=%v", i+1, id, ok)
		}
	}

	if store.HasCapacity() {
		t.Fatalf("expected store full at %d streams", maxOpenHTTPStreams)
	}
	extra, resp := bridge.OpenStream(t.Context(), abi.HTTPRequest{
		Method: http.MethodGet,
		URL:    "https://api.example.com/extra",
	})
	if resp.Error != "" || extra == nil {
		t.Fatalf("OpenStream extra failed: %+v", resp)
	}
	if _, ok := store.Put(extra); ok {
		extra.Close()
		t.Fatal("expected Put to reject 9th concurrent stream")
	}
	extra.Close()

	store.CloseAll()
	if store.Count() != 0 {
		t.Fatalf("expected 0 open streams after CloseAll, got %d", store.Count())
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutines leaked: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestTruncateUTF8(t *testing.T) {
	t.Parallel()

	s := "ошибка: тест"
	for maxLen := range len(s) + 2 {
		got := truncateUTF8(s, maxLen)
		if len(got) > maxLen {
			t.Fatalf("maxLen=%d: got len %d", maxLen, len(got))
		}
		if !utf8.Valid(got) {
			t.Fatalf("maxLen=%d: invalid UTF-8 %q", maxLen, got)
		}
	}
	if !strings.HasPrefix(s, string(truncateUTF8(s, 7))) {
		t.Fatal("expected prefix preserved")
	}
}
