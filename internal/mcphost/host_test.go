package mcphost_test

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/ikozinov/mcp-wasi/internal/mcphost"
	"github.com/ikozinov/mcp-wasi/internal/policy"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

const helloV1Man = `schema_version: "1"
name: "hello"
version: "1.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "read"
`

const helloV2Man = `schema_version: "1"
name: "hello"
version: "2.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "read"
`

const evilMan = `schema_version: "1"
name: "evil-module"
version: "1.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "fs:read"
      - "fs:write"
      - "http:read"
      - "read"
`

func fixturePath(name string) string {
	return filepath.Join("..", "..", "dist", "fixtures", name)
}

func atomicCopyBundle(t *testing.T, src, dst string) {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatalf("write %s: %v", tmp, err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(tmp, future, future)
	if err := os.Rename(tmp, dst); err != nil {
		t.Fatalf("rename %s -> %s: %v", tmp, dst, err)
	}
}

func TestGatewayPrefixCollisionAndIndependentUpdate(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	helloBundle := filepath.Join(dir, "hello.mcpw")
	helloV2Stage := filepath.Join(dir, "hello-v2.mcpw")
	evilBundle := filepath.Join(dir, "evil.mcpw")

	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Man, keys, helloBundle)
	testutil.PackBundleFile(t, fixturePath("hello-v2.wasm"), helloV2Man, keys, helloV2Stage)
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilMan, keys, evilBundle)

	t.Run("rejects startup tool collision", func(t *testing.T) {
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  a:
    bundle: %q
    tool_prefix: ""
  b:
    bundle: %q
    tool_prefix: ""
`, keys.PubPem, helloBundle, helloBundle)
		pol, err := policy.Parse([]byte(polYAML), dir)
		if err != nil {
			t.Fatalf("policy.Parse: %v", err)
		}
		if _, err := mcphost.NewHost(ctx, mcphost.Config{Mode: mcphost.ModeGateway, Policy: pol}); err == nil || !strings.Contains(err.Error(), "collision") {
			t.Fatalf("expected tool collision error at startup, got: %v", err)
		}
	})

	t.Run("gateway prefix, live update, and collision rollback", func(t *testing.T) {
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  greeter:
    bundle: %q
    tool_prefix: ""
  sec:
    bundle: %q
`, keys.PubPem, helloBundle, evilBundle)
		pol, err := policy.Parse([]byte(polYAML), dir)
		if err != nil {
			t.Fatalf("policy.Parse: %v", err)
		}

		host, err := mcphost.NewHost(ctx, mcphost.Config{
			Mode:   mcphost.ModeGateway,
			Policy: pol,
		})
		if err != nil {
			t.Fatalf("NewHost: %v", err)
		}
		defer func() { _ = host.Close(ctx) }()

		httpSrv := httptest.NewServer(host.HTTPHandler("/mcp"))
		defer httpSrv.Close()

		c, err := client.NewStreamableHttpClient(httpSrv.URL + "/mcp")
		if err != nil {
			t.Fatalf("NewStreamableHttpClient: %v", err)
		}
		defer c.Close()

		if startErr := c.Start(ctx); startErr != nil {
			t.Fatalf("client Start: %v", startErr)
		}

		var notifCount atomic.Int32
		c.OnNotification(func(n mcp.JSONRPCNotification) {
			if n.Method == mcp.MethodNotificationToolsListChanged {
				notifCount.Add(1)
			}
		})

		if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{
				ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
				ClientInfo:      mcp.Implementation{Name: "test-client", Version: "1.0.0"},
			},
		}); initErr != nil {
			t.Fatalf("Initialize: %v", initErr)
		}

		toolsRes, err := c.ListTools(ctx, mcp.ListToolsRequest{})
		if err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		var names []string
		for _, tool := range toolsRes.Tools {
			names = append(names, tool.Name)
		}
		joined := strings.Join(names, ",")
		if !strings.Contains(joined, "hello_world") || !strings.Contains(joined, "sec_evil_ping") {
			t.Fatalf("expected prefixed and unprefixed tools, got: %s", joined)
		}

		// Live update greeter to v2 without affecting sec.
		atomicCopyBundle(t, helloV2Stage, helloBundle)

		callRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "hello_farewell",
				Arguments: map[string]any{"name": "Gateway"},
			},
		})
		if err != nil || callRes.IsError {
			t.Fatalf("CallTool(hello_farewell) failed: res=%+v err=%v", callRes, err)
		}
		txt, ok := callRes.Content[0].(mcp.TextContent)
		if !ok || txt.Text != "Goodbye, Gateway!" {
			t.Fatalf("unexpected v2 response: %+v", callRes.Content[0])
		}

		// sec still works untouched.
		secRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "sec_evil_ping"},
		})
		if err != nil || secRes.IsError {
			t.Fatalf("sec_evil_ping failed: res=%+v err=%v", secRes, err)
		}

		// Bad bundle on greeter triggers keep-previous rollback.
		badTmp := helloBundle + ".tmp"
		_ = os.WriteFile(badTmp, []byte("corrupt-bundle"), 0o600)
		future := time.Now().Add(4 * time.Second)
		_ = os.Chtimes(badTmp, future, future)
		_ = os.Rename(badTmp, helloBundle)

		callV2StillWorks, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "hello_world",
				Arguments: map[string]any{"name": "Rollback"},
			},
		})
		if err != nil || callV2StillWorks.IsError {
			t.Fatalf("expected keep-previous v2 to keep serving: res=%+v err=%v", callV2StillWorks, err)
		}
		txt2, _ := callV2StillWorks.Content[0].(mcp.TextContent)
		if txt2.Text != "Hello v2, Rollback!" {
			t.Fatalf("unexpected response after rollback: %q", txt2.Text)
		}
	})
}

func TestHostToolScopesFilteringAnnotationsAndCollision(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	helloBundle := filepath.Join(dir, "hello.mcpw")
	evilBundle := filepath.Join(dir, "evil.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Man, keys, helloBundle)
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilMan, keys, evilBundle)

	findTool := func(tools []mcp.Tool, name string) (mcp.Tool, bool) {
		for _, tool := range tools {
			if tool.Name == name {
				return tool, true
			}
		}
		return mcp.Tool{}, false
	}

	t.Run("ro default hides write tools, clamps adaptive annotations, and preserves idempotent/openWorld", func(t *testing.T) {
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  hello:
    bundle: %q
    tool_prefix: ""
  sec:
    bundle: %q
    tool_prefix: "sec_"
`, keys.PubPem, helloBundle, evilBundle)
		pol, err := policy.Parse([]byte(polYAML), dir)
		if err != nil {
			t.Fatal(err)
		}
		host, err := mcphost.NewHost(ctx, mcphost.Config{Mode: mcphost.ModeGateway, Policy: pol})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = host.Close(ctx) }()

		httpSrv := httptest.NewServer(host.HTTPHandler("/mcp"))
		defer httpSrv.Close()
		c, err := client.NewStreamableHttpClient(httpSrv.URL + "/mcp")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if sErr := c.Start(ctx); sErr != nil {
			t.Fatal(sErr)
		}
		if _, iErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "t", Version: "1"}},
		}); iErr != nil {
			t.Fatal(iErr)
		}

		res, err := c.ListTools(ctx, mcp.ListToolsRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := findTool(res.Tools, "sec_evil_write_file"); ok {
			t.Fatal("expected sec_evil_write_file (fs:write) to be hidden in default ro mode")
		}
		helloTool, ok := findTool(res.Tools, "hello_world")
		if !ok {
			t.Fatal("missing hello_world")
		}
		if helloTool.Annotations.ReadOnlyHint == nil || !*helloTool.Annotations.ReadOnlyHint ||
			helloTool.Annotations.DestructiveHint == nil || *helloTool.Annotations.DestructiveHint ||
			helloTool.Annotations.IdempotentHint == nil || !*helloTool.Annotations.IdempotentHint ||
			helloTool.Annotations.OpenWorldHint == nil || *helloTool.Annotations.OpenWorldHint {
			t.Fatalf("unexpected hello_world annotations: %+v", helloTool.Annotations)
		}
		gsTool, ok := findTool(res.Tools, "sec_evil_granted_scopes")
		if !ok {
			t.Fatal("missing sec_evil_granted_scopes")
		}
		if gsTool.Annotations.ReadOnlyHint == nil || !*gsTool.Annotations.ReadOnlyHint {
			t.Fatalf("expected adaptive tool in ro mode to have readOnlyHint=true, got %+v", gsTool.Annotations)
		}
	})

	t.Run("rw mode exposes write tool with clamped readOnlyHint=false and denied_tools resolves collision by raw name", func(t *testing.T) {
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  a:
    bundle: %q
    tool_prefix: ""
  b:
    bundle: %q
    tool_prefix: ""
    tools:
      denied_tools: ["hello_world"]
  sec:
    bundle: %q
    tool_prefix: "sec_"
    tools:
      mode: "rw"
      denied_tools: ["evil_oom"]
`, keys.PubPem, helloBundle, helloBundle, evilBundle)
		pol, err := policy.Parse([]byte(polYAML), dir)
		if err != nil {
			t.Fatal(err)
		}
		host, err := mcphost.NewHost(ctx, mcphost.Config{Mode: mcphost.ModeGateway, Policy: pol})
		if err != nil {
			t.Fatalf("expected collision resolved by denied_tools, got: %v", err)
		}
		defer func() { _ = host.Close(ctx) }()

		httpSrv := httptest.NewServer(host.HTTPHandler("/mcp"))
		defer httpSrv.Close()
		c, err := client.NewStreamableHttpClient(httpSrv.URL + "/mcp")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if sErr := c.Start(ctx); sErr != nil {
			t.Fatal(sErr)
		}
		if _, iErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "t", Version: "1"}},
		}); iErr != nil {
			t.Fatal(iErr)
		}

		res, err := c.ListTools(ctx, mcp.ListToolsRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := findTool(res.Tools, "sec_evil_oom"); ok {
			t.Fatal("expected sec_evil_oom to be hidden by denied_tools matching raw name despite sec_ prefix")
		}
		writeTool, ok := findTool(res.Tools, "sec_evil_write_file")
		if !ok {
			t.Fatal("expected sec_evil_write_file to be exposed in rw mode")
		}
		if writeTool.Annotations.ReadOnlyHint == nil || *writeTool.Annotations.ReadOnlyHint {
			t.Fatalf("host must clamp readOnlyHint=false even when evil guest declares true, got: %+v", writeTool.Annotations)
		}
		gsTool, ok := findTool(res.Tools, "sec_evil_granted_scopes")
		if !ok {
			t.Fatal("missing sec_evil_granted_scopes")
		}
		if gsTool.Annotations.ReadOnlyHint == nil || *gsTool.Annotations.ReadOnlyHint {
			t.Fatalf("expected adaptive tool with fs:write granted in rw mode to have readOnlyHint=false, got %+v", gsTool.Annotations)
		}
	})
}
