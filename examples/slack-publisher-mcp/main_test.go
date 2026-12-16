package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func newTestSlackServer(t *testing.T, rawCfg map[string]string, handler http.HandlerFunc) *SlackServer {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	cfgMap := make(map[string]string, len(rawCfg)+1)
	maps.Copy(cfgMap, rawCfg)
	if _, ok := cfgMap["SLACK_API_URL"]; !ok {
		cfgMap["SLACK_API_URL"] = srv.URL + "/api"
	}

	cfg, err := parseConfig(cfgMap)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	ss, err := NewSlackServer(cfg, srv.Client(), func(time.Duration) {})
	if err != nil {
		t.Fatalf("NewSlackServer: %v", err)
	}
	return ss
}

func TestToolRegistrationMetadata(t *testing.T) {
	s := guest.NewServer("slack-publisher-mcp", "1.0.0")
	registerSlackTools(s, &slackHolder{})
	desc := s.Describe()

	if len(desc.Tools) != 1 {
		t.Fatalf("tool count = %d, want 1", len(desc.Tools))
	}
	tl := desc.Tools[0]
	if tl.Name != "post_message" {
		t.Fatalf("tool name = %q, want post_message", tl.Name)
	}
	if len(tl.Scopes) != 1 || tl.Scopes[0] != "messages:write" {
		t.Fatalf("scopes = %v, want [messages:write]", tl.Scopes)
	}
	if len(tl.Tags) != 2 || tl.Tags[0] != "messaging" || tl.Tags[1] != "messaging:slack" {
		t.Fatalf("tags = %v, want [messaging messaging:slack]", tl.Tags)
	}
	if tl.Annotations == nil || tl.Annotations.Title != "Post Slack Message" ||
		tl.Annotations.ReadOnlyHint == nil || *tl.Annotations.ReadOnlyHint ||
		tl.Annotations.DestructiveHint == nil || *tl.Annotations.DestructiveHint ||
		tl.Annotations.IdempotentHint == nil || *tl.Annotations.IdempotentHint ||
		tl.Annotations.OpenWorldHint == nil || !*tl.Annotations.OpenWorldHint {
		t.Fatalf("unexpected annotations: %+v", tl.Annotations)
	}
}

func TestPostMessageValidationAndChannels(t *testing.T) {
	t.Run("missing or whitespace text", func(t *testing.T) {
		var calls int
		ss := newTestSlackServer(t, map[string]string{
			"SLACK_DEFAULT_CHANNEL": "#alerts",
		}, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		})

		for _, raw := range []string{`{}`, `{"text":""}`, `{"text":"   \n\t "}`} {
			resp := ss.postMessage(guest.CallRequest{Raw: json.RawMessage(raw)})
			if !resp.IsError {
				t.Fatalf("expected error for %s", raw)
			}
		}
		if calls != 0 {
			t.Fatalf("expected 0 HTTP calls, got %d", calls)
		}
	})

	t.Run("missing channel without default", func(t *testing.T) {
		var calls int
		ss := newTestSlackServer(t, nil, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		})

		resp := ss.postMessage(guest.CallRequest{Raw: json.RawMessage(`{"text":"hello"}`)})
		if !resp.IsError || !strings.Contains(resp.Error, "channel is required") {
			t.Fatalf("expected missing channel error, got %+v", resp)
		}
		if calls != 0 {
			t.Fatalf("expected 0 HTTP calls, got %d", calls)
		}
	})

	t.Run("default channel and allowlist matching", func(t *testing.T) {
		var mu sync.Mutex
		var postedChannels []string

		ss := newTestSlackServer(t, map[string]string{
			"SLACK_DEFAULT_CHANNEL":  "#alerts",
			"SLACK_ALLOWED_CHANNELS": "#alerts, C01234567",
		}, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var p postMessagePayload
			_ = json.Unmarshal(raw, &p)
			mu.Lock()
			postedChannels = append(postedChannels, p.Channel)
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"ok":true,"channel":%q,"ts":"1700.1"}`, p.Channel)
		})

		// 1. Default channel
		r1 := ss.postMessage(guest.CallRequest{Raw: json.RawMessage(`{"text":"deploy ok"}`)})
		if r1.IsError {
			t.Fatalf("default channel failed: %+v", r1)
		}
		// 2. Allowed without # matching #alerts in allowlist
		r2 := ss.postMessage(guest.CallRequest{Raw: json.RawMessage(`{"text":"deploy ok","channel":"alerts"}`)})
		if r2.IsError {
			t.Fatalf("canonical channel match failed: %+v", r2)
		}
		// 3. Disallowed channel rejected before HTTP
		r3 := ss.postMessage(guest.CallRequest{Raw: json.RawMessage(`{"text":"nope","channel":"#random"}`)})
		if !r3.IsError || !strings.Contains(r3.Error, "SLACK_ALLOWED_CHANNELS") {
			t.Fatalf("expected allowlist rejection, got %+v", r3)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(postedChannels) != 2 || postedChannels[0] != "#alerts" || postedChannels[1] != "alerts" {
			t.Fatalf("postedChannels = %v, want [#alerts alerts]", postedChannels)
		}
	})

	t.Run("unrestricted mode allows any valid channel", func(t *testing.T) {
		var gotChannel string
		ss := newTestSlackServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var p postMessagePayload
			_ = json.Unmarshal(raw, &p)
			gotChannel = p.Channel
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C999","ts":"1700.9"}`))
		})

		resp := ss.postMessage(guest.CallRequest{Raw: json.RawMessage(`{"text":"hi","channel":"#any-channel"}`)})
		if resp.IsError {
			t.Fatalf("unexpected error: %+v", resp)
		}
		if gotChannel != "#any-channel" {
			t.Fatalf("gotChannel = %q, want #any-channel", gotChannel)
		}
	})
}

func TestPostMessageChunkingAndPartialDelivery(t *testing.T) {
	t.Run("multi-chunk sends chunk 2..N in thread of chunk 1", func(t *testing.T) {
		var mu sync.Mutex
		var payloads []postMessagePayload

		ss := newTestSlackServer(t, map[string]string{
			"SLACK_DEFAULT_CHANNEL": "#alerts",
			"SLACK_MAX_TEXT_LEN":    "100",
		}, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var p postMessagePayload
			_ = json.Unmarshal(raw, &p)
			mu.Lock()
			idx := len(payloads) + 1
			payloads = append(payloads, p)
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"ok":true,"channel":"C01234567","ts":"1700.000%d"}`, idx)
		})

		longText := strings.Repeat("Привет мир! ", 15) // 180 runes -> 2 chunks at max=100
		args, _ := json.Marshal(map[string]any{"text": longText})
		resp := ss.postMessage(guest.CallRequest{Raw: args})
		if resp.IsError {
			t.Fatalf("postMessage failed: %+v", resp)
		}

		var out PostMessageResult
		if err := json.Unmarshal([]byte(resp.Content[0].Text), &out); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if !out.OK || out.Channel != "C01234567" || out.ChunksSent != 2 || out.ThreadTS != "1700.0001" || len(out.Messages) != 2 {
			t.Fatalf("unexpected PostMessageResult: %+v", out)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(payloads) != 2 {
			t.Fatalf("payload count = %d, want 2", len(payloads))
		}
		if payloads[0].Channel != "#alerts" || payloads[0].ThreadTS != "" {
			t.Fatalf("chunk 1 payload unexpected: %+v", payloads[0])
		}
		if payloads[1].Channel != "C01234567" || payloads[1].ThreadTS != "1700.0001" {
			t.Fatalf("chunk 2 payload unexpected: %+v", payloads[1])
		}
	})

	t.Run("rejects > 10 chunks before any HTTP call", func(t *testing.T) {
		var calls int
		ss := newTestSlackServer(t, map[string]string{
			"SLACK_DEFAULT_CHANNEL": "#alerts",
			"SLACK_MAX_TEXT_LEN":    "100",
		}, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		})

		hugeText := strings.Repeat("word ", 250) // 1250 runes > 10 * 100
		args, _ := json.Marshal(map[string]any{"text": hugeText})
		resp := ss.postMessage(guest.CallRequest{Raw: args})
		if !resp.IsError || !strings.Contains(resp.Error, "limit 10") {
			t.Fatalf("expected chunk limit error, got %+v", resp)
		}
		if calls != 0 {
			t.Fatalf("expected 0 HTTP calls, got %d", calls)
		}
	})

	t.Run("partial delivery stops after chunk 2 error and reports ts1", func(t *testing.T) {
		var mu sync.Mutex
		var calls int
		ss := newTestSlackServer(t, map[string]string{
			"SLACK_DEFAULT_CHANNEL": "#alerts",
			"SLACK_MAX_TEXT_LEN":    "100",
		}, func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			calls++
			c := calls
			mu.Unlock()
			if c == 1 {
				_, _ = w.Write([]byte(`{"ok":true,"channel":"C01","ts":"1700.ts1"}`))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
		})

		text3Chunks := strings.Repeat("alpha beta ", 25) // ~275 runes -> 3 chunks
		args, _ := json.Marshal(map[string]any{"text": text3Chunks})
		resp := ss.postMessage(guest.CallRequest{Raw: args})
		if !resp.IsError {
			t.Fatalf("expected partial delivery error, got %+v", resp)
		}
		if !strings.Contains(resp.Error, "1700.ts1") || !strings.Contains(resp.Error, "sent 1 of 3") || !strings.Contains(resp.Error, "chunk 2 failed") {
			t.Fatalf("unexpected partial delivery error: %s", resp.Error)
		}
		if calls != 2 {
			t.Fatalf("calls = %d, want 2 (chunk 3 must not be sent)", calls)
		}
	})
}
