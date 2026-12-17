package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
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

func TestDiscoveryProxyGatewayE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	repoRoot := embedRepoRoot(t)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "disc-e2e")

	helloBundle := filepath.Join(dir, "hello.mcpw")
	gitlabBundle := filepath.Join(dir, "gitlab-mcp.mcpw")
	snowflakeBundle := filepath.Join(dir, "snowflake-mcp.mcpw")
	slackBundle := filepath.Join(dir, "slack-publisher-mcp.mcpw")

	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "hello.wasm"), readExampleManifest(t, repoRoot, "hello"), keys, helloBundle)
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "gitlab-mcp.wasm"), readExampleManifest(t, repoRoot, "gitlab-mcp"), keys, gitlabBundle)
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "snowflake-mcp.wasm"), readExampleManifest(t, repoRoot, "snowflake-mcp"), keys, snowflakeBundle)
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "slack-publisher-mcp.wasm"), readExampleManifest(t, repoRoot, "slack-publisher-mcp"), keys, slackBundle)

	const expectedPAT = "glpat-e2e-discovery-secret"
	fakeGL := startFakeGitLab(t, expectedPAT, "header")
	defer fakeGL.srv.Close()

	polPath := filepath.Join(dir, "policy.yaml")
	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  disc-e2e:
    algorithm: ed25519
    public_key_file: %q
providers:
  - type: env
    name: host-env
discovery:
  enabled: true
  pinned_tools:
    - "hello_*"
  default_limit: 5
  max_limit: 20
defaults:
  max_memory_mb: 128
  call_timeout: "30s"
  drain_timeout: "5s"
  max_http_response_mb: 16
  tools:
    mode: "ro"
modules:
  hello:
    bundle: %q
    enabled: true
  gitlab:
    bundle: %q
    enabled: true
    tool_prefix: "gitlab_"
    tags: ["git", "code"]
    keywords: ["мердж", "дифф"]
    config:
      GITLAB_API_URL:
        from_provider: "E2E_DISC_GITLAB_URL"
    secrets:
      gitlab_pat:
        from_provider: "E2E_DISC_GITLAB_PAT"
        expose_to_guest: false
    http:
      allow_insecure_http: true
      allowed_domains: ["127.0.0.1"]
      auth_profiles:
        gitlab:
          type: "header"
          header_name: "PRIVATE-TOKEN"
          token_secret: "gitlab_pat"
          allowed_domains: ["127.0.0.1"]
  snowflake:
    bundle: %q
    enabled: true
    tool_prefix: "snowflake_"
    config:
      SNOWFLAKE_ACCOUNT:
        value: "org-acct"
      SNOWFLAKE_USER:
        value: "bot"
    secrets:
      sf_pat:
        from_provider: "E2E_DISC_SF_PAT"
        expose_to_guest: false
    http:
      allowed_domains: ["org-acct.snowflakecomputing.com"]
      auth_profiles:
        snowflake:
          type: "bearer"
          token_secret: "sf_pat"
          allowed_domains: ["org-acct.snowflakecomputing.com"]
  slack:
    bundle: %q
    enabled: true
    tool_prefix: "slack_"
    tools:
      allowed_scopes: ["messages:write"]
    config:
      SLACK_API_URL:
        value: "https://slack.com/api"
    secrets:
      slack_bot_token:
        from_provider: "E2E_DISC_SLACK_TOK"
        expose_to_guest: false
    http:
      allowed_domains: ["slack.com"]
      auth_profiles:
        slack:
          type: "bearer"
          token_secret: "slack_bot_token"
          allowed_domains: ["slack.com"]
`, keys.PubPem, helloBundle, gitlabBundle, snowflakeBundle, slackBundle)

	if err := os.WriteFile(polPath, []byte(polYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	addr := startDiscoveryServeE2E(t, ctx, polPath, []string{
		"E2E_DISC_GITLAB_URL=" + fakeGL.srv.URL,
		"E2E_DISC_GITLAB_PAT=" + expectedPAT,
		"E2E_DISC_SF_PAT=sf-unused",
		"E2E_DISC_SLACK_TOK=xoxb-unused",
	}, 45*time.Second)
	mcpURL := "http://" + addr + "/mcp"

	c, err := client.NewStreamableHttpClient(mcpURL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if sErr := c.Start(ctx); sErr != nil {
		t.Fatal(sErr)
	}
	if _, iErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
			ClientInfo:      mcp.Implementation{Name: "discovery-e2e", Version: "1.0.0"},
		},
	}); iErr != nil {
		t.Fatal(iErr)
	}

	// 1. tools/list returns ONLY hello_hello_world + search_tools + call_tool.
	listed, err := c.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var toolNames []string
	var searchDesc string
	for _, tool := range listed.Tools {
		toolNames = append(toolNames, tool.Name)
		if tool.Name == "search_tools" {
			searchDesc = tool.Description
		}
	}
	if len(toolNames) != 3 {
		t.Fatalf("expected exactly 3 exposed tools in proxy mode, got %d: %v", len(toolNames), toolNames)
	}
	for _, sub := range []string{"gitlab (", "snowflake (", "slack ("} {
		if !strings.Contains(searchDesc, sub) {
			t.Fatalf("expected %q in search_tools description summary, got: %q", sub, searchDesc)
		}
	}

	// 2. search_tools with Cyrillic keyword "мердж" discovers gitlab tools with full input_schema.
	searchRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "search_tools",
			Arguments: map[string]any{"query": "мердж"},
		},
	})
	if err != nil || searchRes.IsError {
		t.Fatalf("search_tools failed: res=%+v err=%v", searchRes, err)
	}
	var parsed struct {
		TotalCatalog int `json:"total_catalog"`
		Matches      []struct {
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"input_schema"`
		} `json:"matches"`
	}
	if uErr := json.Unmarshal([]byte(firstTextBlock(searchRes)), &parsed); uErr != nil {
		t.Fatal(uErr)
	}
	if parsed.TotalCatalog < 8 || len(parsed.Matches) == 0 {
		t.Fatalf("unexpected search_tools result: %+v", parsed)
	}
	foundMR := false
	for _, m := range parsed.Matches {
		if m.Name == "gitlab_get_merge_request" && len(m.InputSchema) > 2 {
			foundMR = true
			break
		}
	}
	if !foundMR {
		t.Fatalf("expected gitlab_get_merge_request with input_schema in search results, got: %+v", parsed.Matches)
	}

	// 3. call_tool invokes gitlab_get_merge_request against Fake GitLab with Zero-Exposure PRIVATE-TOKEN.
	callRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "call_tool",
			Arguments: map[string]any{
				"name": "gitlab_get_merge_request",
				"arguments": map[string]any{
					"project_id":        "42",
					"merge_request_iid": 7,
				},
			},
		},
	})
	if err != nil || callRes.IsError {
		t.Fatalf("call_tool(gitlab_get_merge_request) failed: res=%+v err=%v", callRes, err)
	}
	txt := firstTextBlock(callRes)
	if !strings.Contains(txt, "Implement domain_from_config") {
		t.Fatalf("unexpected gitlab MR response: %q", txt)
	}
	reqs := fakeGL.snapshotRequests()
	if len(reqs) != 1 || !reqs[0].HasPrivateToken || reqs[0].PrivateToken != expectedPAT {
		t.Fatalf("expected Zero-Exposure PRIVATE-TOKEN header on Fake GitLab, got: %+v", reqs)
	}
}

func startDiscoveryServeE2E(t *testing.T, ctx context.Context, policyPath string, extraEnv []string, waitTimeout time.Duration) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, binPath(t), "serve", "--policy", policyPath, "--transport", "http", "--addr", "127.0.0.1:0", "--endpoint", "/mcp")
	cmd.Env = append(os.Environ(), extraEnv...)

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

	var stderrMu sync.Mutex
	var stderrBuf bytes.Buffer
	addrCh := make(chan string, 1)
	addrRe := regexp.MustCompile(`addr=(127\.0\.0\.1:\d+)`)
	go func() { _, _ = io.Copy(io.Discard, stdoutPipe) }()
	go scanServeAddr(stderrPipe, addrRe, &stderrMu, &stderrBuf, addrCh)

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	select {
	case addr := <-addrCh:
		return addr
	case <-time.After(waitTimeout):
		stderrMu.Lock()
		logs := stderrBuf.String()
		stderrMu.Unlock()
		t.Fatalf("timed out waiting for HTTP address; stderr=%s", logs)
		return ""
	}
}

func scanServeAddr(r io.Reader, addrRe *regexp.Regexp, mu *sync.Mutex, buf *bytes.Buffer, addrCh chan<- string) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		mu.Lock()
		buf.WriteString(line + "\n")
		mu.Unlock()
		m := addrRe.FindStringSubmatch(line)
		if len(m) != 2 {
			continue
		}
		select {
		case addrCh <- m[1]:
		default:
		}
	}
}

func readExampleManifest(t *testing.T, repoRoot, exampleName string) string {
	t.Helper()
	p := filepath.Join(repoRoot, "examples", exampleName, "manifest.yaml")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read manifest %s: %v", p, err)
	}
	return string(raw)
}

func firstTextBlock(r *mcp.CallToolResult) string {
	if r == nil || len(r.Content) == 0 {
		return ""
	}
	if tc, ok := r.Content[0].(mcp.TextContent); ok {
		return tc.Text
	}
	return ""
}
