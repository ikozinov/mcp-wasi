package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

type recordedSlackRequest struct {
	Method        string
	Path          string
	Authorization string
	Channel       string
	Text          string
	ThreadTS      string
}

type fakeSlackServer struct {
	srv      *httptest.Server
	mu       sync.Mutex
	requests []recordedSlackRequest
	nextSeq  int
	rate429s int
}

func startFakeSlack(t *testing.T, expectedToken string) *fakeSlackServer {
	t.Helper()
	f := &fakeSlackServer{}

	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		var payload struct {
			Channel  string `json:"channel"`
			Text     string `json:"text"`
			ThreadTS string `json:"thread_ts"`
		}
		_ = json.Unmarshal(rawBody, &payload)

		authVal := r.Header.Get("Authorization")

		f.mu.Lock()
		f.requests = append(f.requests, recordedSlackRequest{
			Method:        r.Method,
			Path:          r.URL.Path,
			Authorization: authVal,
			Channel:       payload.Channel,
			Text:          payload.Text,
			ThreadTS:      payload.ThreadTS,
		})
		should429 := f.rate429s > 0
		if should429 {
			f.rate429s--
		}
		f.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if authVal != "Bearer "+expectedToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/chat.postMessage" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"ok":false,"error":"unknown_method"}`))
			return
		}
		if should429 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"ok":false,"error":"ratelimited"}`))
			return
		}

		f.mu.Lock()
		f.nextSeq++
		ts := fmt.Sprintf("1700000000.%06d", f.nextSeq*100)
		f.mu.Unlock()

		resolvedChannel := payload.Channel
		if resolvedChannel == "#alerts" || resolvedChannel == "alerts" {
			resolvedChannel = "C01234567"
		}
		_, _ = fmt.Fprintf(w, `{"ok":true,"channel":%q,"ts":%q}`, resolvedChannel, ts)
	}))

	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSlackServer) armRateLimits(n int) {
	f.mu.Lock()
	f.rate429s = n
	f.mu.Unlock()
}

func (f *fakeSlackServer) snapshotRequests() []recordedSlackRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedSlackRequest, len(f.requests))
	copy(out, f.requests)
	return out
}

func (f *fakeSlackServer) resetRequests() {
	f.mu.Lock()
	f.requests = nil
	f.mu.Unlock()
}

func productionSlackManifest(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "examples", "slack-publisher-mcp", "manifest.yaml")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read production manifest %s: %v", p, err)
	}
	return string(raw)
}

func writeSlackPolicy(t *testing.T, dir, pubPem, bundlePath string) string {
	t.Helper()
	polPath := filepath.Join(dir, "policy.yaml")
	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
providers:
  - type: env
    name: host-env
defaults:
  max_memory_mb: 128
  call_timeout: "30s"
  drain_timeout: "5s"
  max_http_response_mb: 4
  tools:
    mode: "ro"
modules:
  slack:
    bundle: %q
    enabled: true
    tool_prefix: "slack_"
    tags:
      - "messaging"
      - "messaging:slack"
    tools:
      allowed_scopes:
        - "messages:write"
    config:
      SLACK_API_URL:
        from_provider: "E2E_SLACK_API_URL"
      SLACK_DEFAULT_CHANNEL:
        from_provider: "E2E_SLACK_DEFAULT_CHANNEL"
        optional: true
      SLACK_ALLOWED_CHANNELS:
        from_provider: "E2E_SLACK_ALLOWED_CHANNELS"
        optional: true
      SLACK_MAX_TEXT_LEN:
        from_provider: "E2E_SLACK_MAX_TEXT_LEN"
        value: "100"
        optional: true
    secrets:
      slack_bot_token:
        from_provider: "E2E_SLACK_BOT_TOKEN"
        expose_to_guest: false
    http:
      allow_insecure_http: true
      allowed_domains:
        - "127.0.0.1"
      auth_profiles:
        slack:
          type: "bearer"
          token_secret: "slack_bot_token"
          allowed_domains:
            - "127.0.0.1"
    limits:
      max_memory_mb: 64
      call_timeout: "45s"
      max_http_response_mb: 4

  slack_unrestricted:
    bundle: %q
    enabled: false
    tools:
      allowed_scopes:
        - "messages:write"
    config:
      SLACK_API_URL:
        from_provider: "E2E_SLACK_API_URL"
    secrets:
      slack_bot_token:
        from_provider: "E2E_SLACK_BOT_TOKEN"
        expose_to_guest: false
    http:
      allow_insecure_http: true
      allowed_domains:
        - "127.0.0.1"
      auth_profiles:
        slack:
          type: "bearer"
          token_secret: "slack_bot_token"
          allowed_domains:
            - "127.0.0.1"
    limits:
      max_memory_mb: 64
      call_timeout: "45s"

  slack_ro:
    bundle: %q
    enabled: false
    config:
      SLACK_API_URL:
        from_provider: "E2E_SLACK_API_URL"
    secrets:
      slack_bot_token:
        from_provider: "E2E_SLACK_BOT_TOKEN"
        expose_to_guest: false
    http:
      allow_insecure_http: true
      allowed_domains:
        - "127.0.0.1"
      auth_profiles:
        slack:
          type: "bearer"
          token_secret: "slack_bot_token"
          allowed_domains:
            - "127.0.0.1"
    limits:
      max_memory_mb: 64
      call_timeout: "45s"
`, pubPem, bundlePath, bundlePath, bundlePath)
	if err := os.WriteFile(polPath, []byte(polYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return polPath
}

func assertPostMessageAnnotations(t *testing.T, tl mcp.Tool) {
	t.Helper()
	if tl.Annotations.Title != "Post Slack Message" ||
		tl.Annotations.ReadOnlyHint == nil || *tl.Annotations.ReadOnlyHint ||
		tl.Annotations.DestructiveHint == nil || *tl.Annotations.DestructiveHint ||
		tl.Annotations.IdempotentHint == nil || *tl.Annotations.IdempotentHint ||
		tl.Annotations.OpenWorldHint == nil || !*tl.Annotations.OpenWorldHint {
		t.Fatalf("unexpected post_message annotations: %+v", tl.Annotations)
	}
}

func startStdioSlackClient(ctx context.Context, t *testing.T, env []string, args ...string) *client.Client {
	t.Helper()
	c, err := client.NewStdioMCPClient(binPath(t), env, args...)
	if err != nil {
		t.Fatalf("NewStdioMCPClient: %v", err)
	}
	if startErr := c.Start(ctx); startErr != nil {
		_ = c.Close()
		t.Fatal(startErr)
	}
	if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
			ClientInfo:      mcp.Implementation{Name: "e2e-slack", Version: "1.0.0"},
		},
	}); initErr != nil {
		_ = c.Close()
		t.Fatal(initErr)
	}
	return c
}

func TestE2ESlackRunStdio(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	const botToken = "xoxb-e2e-zero-exposure-secret"
	fake := startFakeSlack(t, botToken)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	bundlePath := filepath.Join(dir, "slack-publisher-mcp.mcpw")
	testutil.PackBundleFile(t, distWasmPath(t, "slack-publisher-mcp.wasm"), productionSlackManifest(t), keys, bundlePath)
	polPath := writeSlackPolicy(t, dir, keys.PubPem, bundlePath)

	baseEnv := []string{
		"E2E_SLACK_API_URL=" + fake.srv.URL + "/api",
		"E2E_SLACK_BOT_TOKEN=" + botToken,
		"E2E_SLACK_DEFAULT_CHANNEL=#alerts",
		"E2E_SLACK_ALLOWED_CHANNELS=#alerts, C01234567",
		"E2E_SLACK_MAX_TEXT_LEN=100",
	}

	t.Run("zero-exposure bearer auth, channels, chunking, and 429 retry", func(t *testing.T) {
		fake.resetRequests()
		c := startStdioSlackClient(ctx, t, baseEnv, "run", "--policy", polPath, "--module", "slack")
		defer c.Close()

		listRes, err := c.ListTools(ctx, mcp.ListToolsRequest{})
		if err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		if len(listRes.Tools) != 1 || listRes.Tools[0].Name != "slack_post_message" {
			t.Fatalf("unexpected tools: %+v", listRes.Tools)
		}
		assertPostMessageAnnotations(t, listRes.Tools[0])

		// 1. Default channel (no channel arg)
		defRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "slack_post_message",
				Arguments: map[string]any{"text": "Deployment succeeded"},
			},
		})
		if err != nil || defRes.IsError {
			t.Fatalf("default channel call failed: res=%+v err=%v", defRes, err)
		}
		defTxt := defRes.Content[0].(mcp.TextContent).Text
		if strings.Contains(defTxt, botToken) {
			t.Fatalf("bot token leaked in response: %s", defTxt)
		}

		// 2. Allowed channel via canonical match (alerts matches #alerts)
		allowRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "slack_post_message",
				Arguments: map[string]any{"text": "Canonical channel ok", "channel": "alerts"},
			},
		})
		if err != nil || allowRes.IsError {
			t.Fatalf("allowed channel call failed: res=%+v err=%v", allowRes, err)
		}

		// 3. Disallowed channel rejected with zero outgoing HTTP requests
		beforeDisallowed := len(fake.snapshotRequests())
		denyRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "slack_post_message",
				Arguments: map[string]any{"text": "blocked", "channel": "#random"},
			},
		})
		if err != nil || !denyRes.IsError || !strings.Contains(denyRes.Content[0].(mcp.TextContent).Text, "SLACK_ALLOWED_CHANNELS") {
			t.Fatalf("expected allowlist error, got res=%+v err=%v", denyRes, err)
		}
		if afterDisallowed := len(fake.snapshotRequests()); afterDisallowed != beforeDisallowed {
			t.Fatalf("expected 0 HTTP requests for disallowed channel (%d -> %d)", beforeDisallowed, afterDisallowed)
		}

		// 4. Long Cyrillic + ASCII message (> 100 runes) splits into 2 chunks with thread_ts == first.ts
		longMsg := strings.Repeat("Релиз сервисов успешно завершён без ошибок! ", 4)
		beforeChunk := len(fake.snapshotRequests())
		chunkRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "slack_post_message",
				Arguments: map[string]any{"text": longMsg},
			},
		})
		if err != nil || chunkRes.IsError {
			t.Fatalf("chunked post failed: res=%+v err=%v", chunkRes, err)
		}
		var chunkOut struct {
			OK         bool   `json:"ok"`
			Channel    string `json:"channel"`
			ChunksSent int    `json:"chunks_sent"`
			ThreadTS   string `json:"thread_ts"`
			Messages   []struct {
				TS string `json:"ts"`
			} `json:"messages"`
		}
		if uErr := json.Unmarshal([]byte(chunkRes.Content[0].(mcp.TextContent).Text), &chunkOut); uErr != nil {
			t.Fatalf("unmarshal chunk result: %v", uErr)
		}
		if !chunkOut.OK || chunkOut.ChunksSent != 2 || len(chunkOut.Messages) != 2 || chunkOut.ThreadTS != chunkOut.Messages[0].TS {
			t.Fatalf("unexpected chunk output: %+v", chunkOut)
		}
		chunkReqs := fake.snapshotRequests()[beforeChunk:]
		if len(chunkReqs) != 2 {
			t.Fatalf("expected 2 chunk HTTP requests, got %d", len(chunkReqs))
		}
		if chunkReqs[0].ThreadTS != "" || chunkReqs[1].ThreadTS != chunkOut.Messages[0].TS {
			t.Fatalf("unexpected chunk thread_ts sequence: req0=%+v req1=%+v", chunkReqs[0], chunkReqs[1])
		}

		// 5. 429 Retry-After: 1 -> succeeds on second attempt
		fake.armRateLimits(1)
		retryRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "slack_post_message",
				Arguments: map[string]any{"text": "after rate limit"},
			},
		})
		if err != nil || retryRes.IsError {
			t.Fatalf("expected 429 retry to succeed, got res=%+v err=%v", retryRes, err)
		}

		allReqs := fake.snapshotRequests()
		if len(allReqs) < 6 {
			t.Fatalf("expected >= 6 HTTP requests, got %d", len(allReqs))
		}
		for i, rr := range allReqs {
			if rr.Method != http.MethodPost || rr.Path != "/api/chat.postMessage" || rr.Authorization != "Bearer "+botToken {
				t.Fatalf("request %d had unexpected method/path/auth: %+v", i, rr)
			}
		}

		if stderrR, ok := client.GetStderr(c); ok {
			buf := make([]byte, 8192)
			n, _ := stderrR.Read(buf)
			if strings.Contains(string(buf[:n]), botToken) {
				t.Fatalf("bot token leaked into stderr: %s", string(buf[:n]))
			}
		}
	})

	t.Run("unrestricted mode without SLACK_ALLOWED_CHANNELS allows arbitrary channel", func(t *testing.T) {
		fake.resetRequests()
		c := startStdioSlackClient(ctx, t, baseEnv, "run", "--policy", polPath, "--module", "slack_unrestricted")
		defer c.Close()

		res, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "post_message",
				Arguments: map[string]any{"text": "hello unrestricted", "channel": "#arbitrary-channel"},
			},
		})
		if err != nil || res.IsError {
			t.Fatalf("unrestricted post failed: res=%+v err=%v", res, err)
		}
		reqs := fake.snapshotRequests()
		if len(reqs) != 1 || reqs[0].Channel != "#arbitrary-channel" {
			t.Fatalf("unexpected requests: %+v", reqs)
		}
	})

	t.Run("tool scopes ro default and CLI --read-only block post_message", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			args     []string
			toolName string
		}{
			{
				name:     "ro default without allowed_scopes",
				args:     []string{"run", "--policy", polPath, "--module", "slack_ro"},
				toolName: "post_message",
			},
			{
				name:     "allowed_scopes overridden by --read-only",
				args:     []string{"run", "--policy", polPath, "--module", "slack", "--read-only"},
				toolName: "slack_post_message",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fake.resetRequests()
				c := startStdioSlackClient(ctx, t, baseEnv, tc.args...)
				defer c.Close()

				listRes, err := c.ListTools(ctx, mcp.ListToolsRequest{})
				if err != nil {
					t.Fatalf("ListTools: %v", err)
				}
				if len(listRes.Tools) != 0 {
					t.Fatalf("expected 0 tools in RO mode, got %+v", listRes.Tools)
				}
				if _, callErr := c.CallTool(ctx, mcp.CallToolRequest{
					Params: mcp.CallToolParams{
						Name:      tc.toolName,
						Arguments: map[string]any{"text": "should be blocked", "channel": "#alerts"},
					},
				}); callErr == nil {
					t.Fatalf("expected CallTool(%s) to be rejected in RO mode", tc.toolName)
				}
				if got := len(fake.snapshotRequests()); got != 0 {
					t.Fatalf("expected 0 HTTP requests in RO mode, got %d", got)
				}
			})
		}
	})

	t.Run("domain_from_config fails closed before running wasm", func(t *testing.T) {
		fake.resetRequests()
		cmd := exec.CommandContext(ctx, binPath(t), "run", "--policy", polPath, "--module", "slack")
		cmd.Env = append(os.Environ(),
			"E2E_SLACK_API_URL=https://evil.example.com/api",
			"E2E_SLACK_BOT_TOKEN="+botToken,
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit when SLACK_API_URL is outside allowed_domains, output=%s", string(out))
		}
		if !strings.Contains(string(out), "capability_diff") || !strings.Contains(string(out), "evil.example.com") {
			t.Fatalf("expected capability_diff rejection in output, got: %s", string(out))
		}
		if gotReqs := fake.snapshotRequests(); len(gotReqs) != 0 {
			t.Fatalf("expected zero HTTP requests before Wasm rejection, got %d", len(gotReqs))
		}
	})
}

func TestE2ESlackServeGatewayHTTP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	const botToken = "xoxb-gateway-secret-999"
	fake := startFakeSlack(t, botToken)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	bundlePath := filepath.Join(dir, "slack-publisher-mcp.mcpw")
	testutil.PackBundleFile(t, distWasmPath(t, "slack-publisher-mcp.wasm"), productionSlackManifest(t), keys, bundlePath)
	polPath := writeSlackPolicy(t, dir, keys.PubPem, bundlePath)

	cmd := exec.CommandContext(ctx, binPath(t), "serve",
		"--policy", polPath,
		"--transport", "http",
		"--addr", "127.0.0.1:0",
		"--endpoint", "/mcp",
	)
	cmd.Env = append(os.Environ(),
		"E2E_SLACK_API_URL="+fake.srv.URL+"/api",
		"E2E_SLACK_BOT_TOKEN="+botToken,
		"E2E_SLACK_DEFAULT_CHANNEL=#alerts",
		"E2E_SLACK_ALLOWED_CHANNELS=#alerts",
	)

	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if startErr := cmd.Start(); startErr != nil {
		t.Fatalf("start serve: %v", startErr)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	go func() { _, _ = io.Copy(io.Discard, stdoutPipe) }()

	var stderrMu sync.Mutex
	var stderrBuf bytes.Buffer
	addrCh := make(chan string, 1)
	addrRe := regexp.MustCompile(`addr=(127\.0\.0\.1:\d+)`)
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		for sc.Scan() {
			line := sc.Text()
			stderrMu.Lock()
			stderrBuf.WriteString(line)
			stderrBuf.WriteByte('\n')
			stderrMu.Unlock()
			if m := addrRe.FindStringSubmatch(line); len(m) == 2 {
				select {
				case addrCh <- m[1]:
				default:
				}
			}
		}
	}()

	var listenAddr string
	select {
	case listenAddr = <-addrCh:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for Gateway HTTP address")
	}

	c, err := client.NewStreamableHttpClient("http://" + listenAddr + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if startErr := c.Start(ctx); startErr != nil {
		t.Fatal(startErr)
	}
	if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
			ClientInfo:      mcp.Implementation{Name: "e2e-gw-slack", Version: "1.0.0"},
		},
	}); initErr != nil {
		t.Fatal(initErr)
	}

	listRes, err := c.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var found *mcp.Tool
	for i := range listRes.Tools {
		if listRes.Tools[i].Name == "slack_post_message" {
			found = &listRes.Tools[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("expected slack_post_message in Gateway tools, got %+v", listRes.Tools)
	}
	assertPostMessageAnnotations(t, *found)

	res, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "slack_post_message",
			Arguments: map[string]any{"text": "Gateway alert"},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("slack_post_message failed: res=%+v err=%v", res, err)
	}
	txt := res.Content[0].(mcp.TextContent).Text
	if strings.Contains(txt, botToken) || !strings.Contains(txt, `"chunks_sent": 1`) {
		t.Fatalf("unexpected Gateway response: %s", txt)
	}

	reqs := fake.snapshotRequests()
	if len(reqs) != 1 || reqs[0].Authorization != "Bearer "+botToken || reqs[0].Channel != "#alerts" {
		t.Fatalf("unexpected Gateway HTTP requests: %+v", reqs)
	}

	stderrMu.Lock()
	stderrLogs := stderrBuf.String()
	stderrMu.Unlock()
	if strings.Contains(stderrLogs, botToken) {
		t.Fatalf("bot token leaked into Gateway stderr logs: %s", stderrLogs)
	}
}
