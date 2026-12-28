package e2e_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

func TestE2EConflAndJiraToolScopesModes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	fake := startFakeAtlassian(t)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	conflBundle := filepath.Join(dir, "confl-mcp.mcpw")
	jiraBundle := filepath.Join(dir, "jira-mcp.mcpw")
	testutil.PackBundleFile(t, distWasmPath(t, "confl-mcp.wasm"), conflTestManifestV1, keys, conflBundle)
	testutil.PackBundleFile(t, distWasmPath(t, "jira-mcp.wasm"), jiraTestManifest, keys, jiraBundle)

	polPath := filepath.Join(dir, "scopes-policy.yaml")
	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
providers:
  - type: env
    name: host-env
modules:
  confl_ro:
    bundle: %q
    config:
      CONFLUENCE_URL:
        from_provider: "E2E_CONFLUENCE_URL"
    secrets:
      confluence_user:
        from_provider: "E2E_CONFLUENCE_USER"
      confluence_token:
        from_provider: "E2E_CONFLUENCE_TOKEN"
    http:
      allow_insecure_http: true
      allowed_domains: ["127.0.0.1"]
      auth_profiles:
        confluence:
          type: basic
          username_secret: confluence_user
          password_secret: confluence_token
          allowed_domains: ["127.0.0.1"]
  confl_rw:
    bundle: %q
    tools:
      mode: "rw"
    config:
      CONFLUENCE_URL:
        from_provider: "E2E_CONFLUENCE_URL"
    secrets:
      confluence_user:
        from_provider: "E2E_CONFLUENCE_USER"
      confluence_token:
        from_provider: "E2E_CONFLUENCE_TOKEN"
    http:
      allow_insecure_http: true
      allowed_domains: ["127.0.0.1"]
      auth_profiles:
        confluence:
          type: basic
          username_secret: confluence_user
          password_secret: confluence_token
          allowed_domains: ["127.0.0.1"]
  confl_full:
    bundle: %q
    tools:
      mode: "full"
    config:
      CONFLUENCE_URL:
        from_provider: "E2E_CONFLUENCE_URL"
    secrets:
      confluence_user:
        from_provider: "E2E_CONFLUENCE_USER"
      confluence_token:
        from_provider: "E2E_CONFLUENCE_TOKEN"
    http:
      allow_insecure_http: true
      allowed_domains: ["127.0.0.1"]
      auth_profiles:
        confluence:
          type: basic
          username_secret: confluence_user
          password_secret: confluence_token
          allowed_domains: ["127.0.0.1"]
  confl_comments:
    bundle: %q
    tools:
      allowed_scopes: ["*:read", "comments:write"]
    config:
      CONFLUENCE_URL:
        from_provider: "E2E_CONFLUENCE_URL"
    secrets:
      confluence_user:
        from_provider: "E2E_CONFLUENCE_USER"
      confluence_token:
        from_provider: "E2E_CONFLUENCE_TOKEN"
    http:
      allow_insecure_http: true
      allowed_domains: ["127.0.0.1"]
      auth_profiles:
        confluence:
          type: basic
          username_secret: confluence_user
          password_secret: confluence_token
          allowed_domains: ["127.0.0.1"]
  jira_ro:
    bundle: %q
    config:
      JIRA_HOST:
        from_provider: "E2E_JIRA_HOST"
    secrets:
      jira_email:
        from_provider: "E2E_JIRA_EMAIL"
      jira_token:
        from_provider: "E2E_JIRA_TOKEN"
    http:
      allow_insecure_http: true
      allowed_domains: ["127.0.0.1", "localhost"]
      auth_profiles:
        jira:
          type: basic
          username_secret: jira_email
          password_secret: jira_token
          allowed_domains: ["127.0.0.1"]
  jira_rw:
    bundle: %q
    tools:
      mode: "rw"
    config:
      JIRA_HOST:
        from_provider: "E2E_JIRA_HOST"
    secrets:
      jira_email:
        from_provider: "E2E_JIRA_EMAIL"
      jira_token:
        from_provider: "E2E_JIRA_TOKEN"
    http:
      allow_insecure_http: true
      allowed_domains: ["127.0.0.1", "localhost"]
      auth_profiles:
        jira:
          type: basic
          username_secret: jira_email
          password_secret: jira_token
          allowed_domains: ["127.0.0.1"]
`, keys.PubPem, conflBundle, conflBundle, conflBundle, conflBundle, jiraBundle, jiraBundle)
	if err := os.WriteFile(polPath, []byte(polYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"E2E_CONFLUENCE_URL=" + fake.confl.URL + "/wiki",
		"E2E_CONFLUENCE_USER=confl-bot@company.test",
		"E2E_CONFLUENCE_TOKEN=confl-secret-xyz",
		"E2E_JIRA_HOST=" + fake.jira.URL,
		"E2E_JIRA_EMAIL=jira-bot@company.test",
		"E2E_JIRA_TOKEN=jira-secret-abc",
	}

	listTools := func(t *testing.T, modID string) (map[string]mcp.Tool, *client.Client) {
		t.Helper()
		c, err := client.NewStdioMCPClient(binPath(t), env, "run", "--policy", polPath, "--module", modID)
		if err != nil {
			t.Fatalf("NewStdioMCPClient(%s): %v", modID, err)
		}
		if startErr := c.Start(ctx); startErr != nil {
			t.Fatal(startErr)
		}
		if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "e2e", Version: "1"}},
		}); initErr != nil {
			t.Fatal(initErr)
		}
		res, err := c.ListTools(ctx, mcp.ListToolsRequest{})
		if err != nil {
			t.Fatalf("ListTools(%s): %v", modID, err)
		}
		out := make(map[string]mcp.Tool, len(res.Tools))
		for _, tool := range res.Tools {
			out[tool.Name] = tool
		}
		return out, c
	}

	t.Run("confl-mcp ro default exposes 11 read tools and blocks direct write call", func(t *testing.T) {
		tools, c := listTools(t, "confl_ro")
		defer c.Close()

		if len(tools) != 11 {
			t.Fatalf("confl_ro tool count = %d, want 11", len(tools))
		}
		for name, tool := range tools {
			if tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint {
				t.Fatalf("expected %s to have readOnlyHint=true", name)
			}
		}
		if _, hasComment := tools["confluence_add_comment"]; hasComment {
			t.Fatal("confluence_add_comment must be hidden in ro")
		}
		if _, hasDel := tools["confluence_delete_attachment"]; hasDel {
			t.Fatal("confluence_delete_attachment must be hidden in ro")
		}
		if _, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "confluence_add_comment", Arguments: map[string]any{"page_id": "101", "body": "hi"}},
		}); err == nil {
			t.Fatal("expected direct tools/call to hidden confluence_add_comment to be rejected")
		}
	})

	t.Run("confl-mcp rw exposes 16 tools and hides delete", func(t *testing.T) {
		tools, c := listTools(t, "confl_rw")
		defer c.Close()

		if len(tools) != 16 {
			t.Fatalf("confl_rw tool count = %d, want 16", len(tools))
		}
		if _, ok := tools["confluence_add_comment"]; !ok {
			t.Fatal("expected confluence_add_comment in rw")
		}
		if _, ok := tools["confluence_delete_attachment"]; ok {
			t.Fatal("confluence_delete_attachment must stay hidden in rw")
		}
	})

	t.Run("confl-mcp full exposes all 17 tools with destructiveHint on delete", func(t *testing.T) {
		tools, c := listTools(t, "confl_full")
		defer c.Close()

		if len(tools) != 17 {
			t.Fatalf("confl_full tool count = %d, want 17", len(tools))
		}
		delTool, ok := tools["confluence_delete_attachment"]
		if !ok {
			t.Fatal("expected confluence_delete_attachment in full")
		}
		if delTool.Annotations.DestructiveHint == nil || !*delTool.Annotations.DestructiveHint ||
			delTool.Annotations.ReadOnlyHint == nil || *delTool.Annotations.ReadOnlyHint {
			t.Fatalf("unexpected delete annotations: %+v", delTool.Annotations)
		}
	})

	t.Run("confl-mcp granular comments:write exposes 14 tools", func(t *testing.T) {
		tools, c := listTools(t, "confl_comments")
		defer c.Close()

		if len(tools) != 14 {
			t.Fatalf("confl_comments tool count = %d, want 14", len(tools))
		}
		if _, ok := tools["confluence_add_comment"]; !ok {
			t.Fatal("expected confluence_add_comment in confl_comments")
		}
		if _, ok := tools["confluence_upload_attachment"]; ok {
			t.Fatal("expected confluence_upload_attachment hidden when only comments:write allowed")
		}
		if _, ok := tools["confluence_delete_attachment"]; ok {
			t.Fatal("expected confluence_delete_attachment hidden")
		}
	})

	t.Run("jira-mcp ro hides create_issue and rw exposes it with IdempotentHint=false", func(t *testing.T) {
		roTools, cRO := listTools(t, "jira_ro")
		cRO.Close()
		if len(roTools) != 7 {
			t.Fatalf("jira_ro tool count = %d, want 7", len(roTools))
		}
		if _, ok := roTools["get_comments"]; !ok {
			t.Fatal("expected get_comments in ro")
		}
		if _, ok := roTools["create_issue"]; ok {
			t.Fatal("create_issue must be hidden in ro")
		}

		rwTools, cRW := listTools(t, "jira_rw")
		defer cRW.Close()
		if len(rwTools) != 8 {
			t.Fatalf("jira_rw tool count = %d, want 8", len(rwTools))
		}
		createTool, ok := rwTools["create_issue"]
		if !ok {
			t.Fatal("expected create_issue in rw")
		}
		if createTool.Annotations.ReadOnlyHint == nil || *createTool.Annotations.ReadOnlyHint ||
			createTool.Annotations.IdempotentHint == nil || *createTool.Annotations.IdempotentHint {
			t.Fatalf("unexpected create_issue annotations: %+v", createTool.Annotations)
		}
	})
}

func TestE2EUndeclaredScopeFailClosedAndKeepPrevious(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	const evilMissingScopeMan = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "2.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "fs:read"
      - "http:read"
      - "read"
`
	bundlePath := filepath.Join(dir, "live.mcpw")
	badStage := filepath.Join(dir, "bad.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, bundlePath)
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilMissingScopeMan, keys, badStage)

	badPolPath := filepath.Join(dir, "bad-policy.yaml")
	badPolYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  bad:
    bundle: %q
`, keys.PubPem, badStage)
	if err := os.WriteFile(badPolPath, []byte(badPolYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Cold start fails closed when manifest omits a scope declared by a tool.
	cmd := exec.CommandContext(ctx, binPath(t), "run", "--policy", badPolPath, "--module", "bad")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("expected cold start with undeclared scope to fail closed, output:\n%s", string(out))
	}

	// 2. Active session keeps serving v1 when v2 introduces an undeclared scope.
	livePolPath := filepath.Join(dir, "live-policy.yaml")
	livePolYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  mod:
    bundle: %q
`, keys.PubPem, bundlePath)
	if err := os.WriteFile(livePolPath, []byte(livePolYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := client.NewStdioMCPClient(binPath(t), nil, "run", "--policy", livePolPath, "--module", "mod")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if startErr := c.Start(ctx); startErr != nil {
		t.Fatal(startErr)
	}
	if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "e2e", Version: "1"}},
	}); initErr != nil {
		t.Fatal(initErr)
	}

	atomicReplace(t, badStage, bundlePath)
	res, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{Name: "hello_world", Arguments: map[string]any{"name": "Safe"}},
	})
	if err != nil || res.IsError {
		t.Fatalf("expected v1 to keep serving after rejected v2 scope check, res=%+v err=%v", res, err)
	}
	if txt := res.Content[0].(mcp.TextContent).Text; txt != "Hello, Safe!" {
		t.Fatalf("unexpected v1 response: %q", txt)
	}
}
