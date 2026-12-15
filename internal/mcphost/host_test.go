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
`

const helloV2Man = `schema_version: "1"
name: "hello"
version: "2.0.0"
abi_version: 1
`

const evilMan = `schema_version: "1"
name: "evil-module"
version: "1.0.0"
abi_version: 1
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
