package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestNormalizeAPIURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "standard api url", raw: "https://slack.com/api", want: "https://slack.com/api"},
		{name: "root url gets /api", raw: "https://slack.com", want: "https://slack.com/api"},
		{name: "root url trailing slash", raw: "https://slack.com/", want: "https://slack.com/api"},
		{name: "bare hostname", raw: "slack.com", want: "https://slack.com/api"},
		{name: "custom proxy path", raw: "https://proxy.corp/slack/api/", want: "https://proxy.corp/slack/api"},
		{name: "http loopback", raw: "http://127.0.0.1:8080/api", want: "http://127.0.0.1:8080/api"},
		{name: "uppercase scheme", raw: "HTTPS://slack.com/api", want: "https://slack.com/api"},
		{name: "empty", raw: "   ", wantErr: true},
		{name: "userinfo rejected", raw: "https://user:pass@slack.com/api", wantErr: true},
		{name: "query rejected", raw: "https://slack.com/api?foo=1", wantErr: true},
		{name: "fragment rejected", raw: "https://slack.com/api#frag", wantErr: true},
		{name: "ftp scheme rejected", raw: "ftp://slack.com/api", wantErr: true},
		{name: "missing host", raw: "https:///api", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeAPIURL(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("normalizeAPIURL(%q) = %q, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeAPIURL(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("normalizeAPIURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestNormalizeChannelAndAllowlist(t *testing.T) {
	t.Run("valid channels", func(t *testing.T) {
		cases := []struct {
			raw           string
			wantDisplay   string
			wantCanonical string
		}{
			{raw: "C01234567", wantDisplay: "C01234567", wantCanonical: "C01234567"},
			{raw: " #alerts ", wantDisplay: "#alerts", wantCanonical: "alerts"},
			{raw: "alerts", wantDisplay: "alerts", wantCanonical: "alerts"},
		}
		for _, tc := range cases {
			disp, canon, err := normalizeChannel(tc.raw)
			if err != nil {
				t.Fatalf("normalizeChannel(%q) error: %v", tc.raw, err)
			}
			if disp != tc.wantDisplay || canon != tc.wantCanonical {
				t.Fatalf("normalizeChannel(%q) = (%q, %q), want (%q, %q)", tc.raw, disp, canon, tc.wantDisplay, tc.wantCanonical)
			}
		}
	})

	t.Run("invalid channels", func(t *testing.T) {
		tooLong := strings.Repeat("a", maxChannelRunes+1)
		invalid := []string{"", "   ", "#", "bad channel", "bad\nchannel", "a,b", tooLong}
		for _, raw := range invalid {
			if disp, canon, err := normalizeChannel(raw); err == nil {
				t.Fatalf("normalizeChannel(%q) = (%q, %q), want error", raw, disp, canon)
			}
		}
	})

	t.Run("parseAllowedChannels", func(t *testing.T) {
		nilSet, err := parseAllowedChannels("   ")
		if err != nil || nilSet != nil {
			t.Fatalf("empty allowlist = (%v, %v), want (nil, nil)", nilSet, err)
		}

		set, err := parseAllowedChannels("C01234567, #alerts, dev-ops")
		if err != nil {
			t.Fatalf("parseAllowedChannels unexpected err: %v", err)
		}
		if len(set) != 3 {
			t.Fatalf("allowlist size = %d, want 3", len(set))
		}
		for _, want := range []string{"C01234567", "alerts", "dev-ops"} {
			if _, ok := set[want]; !ok {
				t.Fatalf("missing canonical %q in allowlist %v", want, set)
			}
		}

		for _, bad := range []string{",,,", "C01, bad chan", "C01, #"} {
			if _, err := parseAllowedChannels(bad); err == nil {
				t.Fatalf("parseAllowedChannels(%q) expected error", bad)
			}
		}
	})
}

func TestParseConfig(t *testing.T) {
	t.Run("defaults and valid config", func(t *testing.T) {
		cfg, err := parseConfig(map[string]string{
			"SLACK_API_URL":          "https://slack.com/api",
			"SLACK_DEFAULT_CHANNEL":  "#alerts",
			"SLACK_ALLOWED_CHANNELS": "alerts, C01234567",
		})
		if err != nil {
			t.Fatalf("parseConfig unexpected error: %v", err)
		}
		if cfg.MaxTextLen != defaultMaxTextLen {
			t.Fatalf("MaxTextLen = %d, want %d", cfg.MaxTextLen, defaultMaxTextLen)
		}
		if cfg.DefaultChannel != "#alerts" {
			t.Fatalf("DefaultChannel = %q, want #alerts", cfg.DefaultChannel)
		}
	})

	t.Run("custom max text len boundaries", func(t *testing.T) {
		for _, val := range []string{"100", "500", "40000"} {
			if _, err := parseConfig(map[string]string{
				"SLACK_API_URL":      "https://slack.com/api",
				"SLACK_MAX_TEXT_LEN": val,
			}); err != nil {
				t.Fatalf("SLACK_MAX_TEXT_LEN=%s unexpected error: %v", val, err)
			}
		}
		for _, bad := range []string{"99", "40001", "abc", "-10"} {
			if _, err := parseConfig(map[string]string{
				"SLACK_API_URL":      "https://slack.com/api",
				"SLACK_MAX_TEXT_LEN": bad,
			}); err == nil {
				t.Fatalf("SLACK_MAX_TEXT_LEN=%s expected error", bad)
			}
		}
	})

	t.Run("default channel must be in allowlist", func(t *testing.T) {
		_, err := parseConfig(map[string]string{
			"SLACK_API_URL":          "https://slack.com/api",
			"SLACK_DEFAULT_CHANNEL":  "#random",
			"SLACK_ALLOWED_CHANNELS": "#alerts, C01234567",
		})
		if err == nil || !strings.Contains(err.Error(), "SLACK_DEFAULT_CHANNEL") {
			t.Fatalf("expected conflict error, got %v", err)
		}
	})
}

func TestSplitMessage(t *testing.T) {
	assertInvariants := func(t *testing.T, chunks []string, maxRunes int) {
		t.Helper()
		for i, c := range chunks {
			if c == "" {
				t.Fatalf("chunk %d is empty", i)
			}
			if !utf8.ValidString(c) {
				t.Fatalf("chunk %d is invalid UTF-8: %q", i, c)
			}
			if cnt := utf8.RuneCountInString(c); cnt > maxRunes {
				t.Fatalf("chunk %d has %d runes > maxRunes %d: %q", i, cnt, maxRunes, c)
			}
		}
	}

	t.Run("short text unchanged with CRLF normalized", func(t *testing.T) {
		chunks := splitMessage("line1\r\n  line2", 100)
		if len(chunks) != 1 || chunks[0] != "line1\n  line2" {
			t.Fatalf("unexpected chunks: %#v", chunks)
		}
		assertInvariants(t, chunks, 100)
	})

	t.Run("prefers newline in second half of window", func(t *testing.T) {
		text := "first paragraph line\nsecond paragraph that continues for a bit longer"
		chunks := splitMessage(text, 30)
		assertInvariants(t, chunks, 30)
		if len(chunks) < 2 || chunks[0] != "first paragraph line" {
			t.Fatalf("expected split at newline, got %#v", chunks)
		}
	})

	t.Run("word boundary split with cyrillic and emoji", func(t *testing.T) {
		text := "Привет 🚀 мир! " + strings.Repeat("Слово🔥 ", 25)
		chunks := splitMessage(text, 40)
		assertInvariants(t, chunks, 40)
		if len(chunks) < 2 {
			t.Fatalf("expected multiple chunks, got %#v", chunks)
		}
		for _, c := range chunks {
			if strings.HasPrefix(c, " ") || strings.HasSuffix(c, " ") {
				t.Fatalf("chunk has untrimmed edge whitespace: %q", c)
			}
		}
		joined := strings.Join(chunks, " ")
		if !strings.Contains(joined, "Слово🔥") {
			t.Fatalf("word was broken across chunks: %#v", chunks)
		}
	})

	t.Run("hard split on unbroken long word is UTF-8 safe", func(t *testing.T) {
		longWord := strings.Repeat("🚀я", 35) // 70 runes, multi-byte UTF-8, no spaces
		chunks := splitMessage(longWord, 25)
		assertInvariants(t, chunks, 25)
		if len(chunks) != 3 {
			t.Fatalf("expected 3 chunks, got %d (%#v)", len(chunks), chunks)
		}
		if strings.Join(chunks, "") != longWord {
			t.Fatalf("hard split lost runes: got %q, want %q", strings.Join(chunks, ""), longWord)
		}
	})
}

func TestSlackHTTPClientAnd429Retry(t *testing.T) {
	t.Run("single chunk success without Authorization header", func(t *testing.T) {
		var sawAuth bool
		var gotPayload postMessagePayload

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/chat.postMessage" {
				t.Fatalf("unexpected path %s", r.URL.Path)
			}
			if r.Header.Get("Authorization") != "" {
				sawAuth = true
			}
			if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
				t.Fatalf("unexpected Content-Type: %s", ct)
			}
			if ua := r.Header.Get("User-Agent"); ua != userAgent {
				t.Fatalf("unexpected User-Agent: %s", ua)
			}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &gotPayload)
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C01","ts":"1700.1"}`))
		}))
		defer srv.Close()

		ss, err := NewSlackServer(Config{APIURL: srv.URL + "/api"}, srv.Client(), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ss.postSingleChunk(context.Background(), "#alerts", "hello", "")
		if err != nil {
			t.Fatalf("postSingleChunk failed: %v", err)
		}
		if sawAuth {
			t.Fatal("guest must not set Authorization header")
		}
		if gotPayload.Channel != "#alerts" || gotPayload.Text != "hello" || gotPayload.ThreadTS != "" {
			t.Fatalf("unexpected payload: %+v", gotPayload)
		}
		if resp.TS != "1700.1" || resp.Channel != "C01" {
			t.Fatalf("unexpected resp: %+v", resp)
		}
	})

	t.Run("429 with Retry-After succeeds after retry", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "2")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C01","ts":"1700.2"}`))
		}))
		defer srv.Close()

		var sleeps []time.Duration
		ss, err := NewSlackServer(Config{APIURL: srv.URL + "/api"}, srv.Client(), func(d time.Duration) {
			sleeps = append(sleeps, d)
		})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ss.postSingleChunk(context.Background(), "C01", "hi", "")
		if err != nil {
			t.Fatalf("expected success after retry, got %v", err)
		}
		if resp.TS != "1700.2" {
			t.Fatalf("unexpected ts %q", resp.TS)
		}
		if len(sleeps) != 1 || sleeps[0] != 2*time.Second {
			t.Fatalf("sleeps = %v, want [2s]", sleeps)
		}
	})

	t.Run("429 without Retry-After falls back to 1s", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C01","ts":"1700.3"}`))
		}))
		defer srv.Close()

		var sleeps []time.Duration
		ss, err := NewSlackServer(Config{APIURL: srv.URL + "/api"}, srv.Client(), func(d time.Duration) {
			sleeps = append(sleeps, d)
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ss.postSingleChunk(context.Background(), "C01", "hi", ""); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(sleeps) != 1 || sleeps[0] != defaultRetryAfter {
			t.Fatalf("sleeps = %v, want [1s]", sleeps)
		}
	})

	t.Run("429 Retry-After exceeding 15s fails immediately without sleep", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		var sleeps []time.Duration
		ss, err := NewSlackServer(Config{APIURL: srv.URL + "/api"}, srv.Client(), func(d time.Duration) {
			sleeps = append(sleeps, d)
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ss.postSingleChunk(context.Background(), "C01", "hi", "")
		if err == nil || !strings.Contains(err.Error(), "exceeds max wait") {
			t.Fatalf("expected max wait error, got %v", err)
		}
		if len(sleeps) != 0 {
			t.Fatalf("expected 0 sleeps, got %v", sleeps)
		}
	})

	t.Run("3 consecutive 429 fail after 2 retries", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		var sleeps []time.Duration
		ss, err := NewSlackServer(Config{APIURL: srv.URL + "/api"}, srv.Client(), func(d time.Duration) {
			sleeps = append(sleeps, d)
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ss.postSingleChunk(context.Background(), "C01", "hi", "")
		if err == nil || !strings.Contains(err.Error(), "rate limited after retries") {
			t.Fatalf("expected retry exhaustion error, got %v", err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("attempts = %d, want 3", attempts.Load())
		}
		if len(sleeps) != 2 {
			t.Fatalf("sleeps = %v, want 2 sleeps", sleeps)
		}
	})

	t.Run("200 ok=false and 401 and 500 fail fast without retry", func(t *testing.T) {
		cases := []struct {
			name     string
			status   int
			body     string
			wantSub  string
			wantHint string
		}{
			{
				name:     "slack business error",
				status:   http.StatusOK,
				body:     `{"ok":false,"error":"not_in_channel"}`,
				wantSub:  "not_in_channel",
				wantHint: "invite the bot",
			},
			{
				name:    "http 401",
				status:  http.StatusUnauthorized,
				body:    `{"ok":false,"error":"invalid_auth"}`,
				wantSub: "HTTP 401",
			},
			{
				name:    "http 500",
				status:  http.StatusInternalServerError,
				body:    `{"error":"internal_error"}`,
				wantSub: "HTTP 500",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var attempts atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					attempts.Add(1)
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				ss, err := NewSlackServer(Config{APIURL: srv.URL + "/api"}, srv.Client(), func(time.Duration) {
					t.Fatal("unexpected sleep on non-429 error")
				})
				if err != nil {
					t.Fatal(err)
				}
				_, err = ss.postSingleChunk(context.Background(), "C01", "hi", "")
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("expected %q in error, got %v", tc.wantSub, err)
				}
				if tc.wantHint != "" && !strings.Contains(err.Error(), tc.wantHint) {
					t.Fatalf("expected hint %q in error, got %v", tc.wantHint, err)
				}
				if attempts.Load() != 1 {
					t.Fatalf("attempts = %d, want 1", attempts.Load())
				}
			})
		}
	})
}
