package mcphost_test

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/ikozinov/mcp-wasi/internal/mcphost"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/bundle"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

const helloV1Man = `schema_version: "1"
kind: "tool"
name: "hello"
version: "1.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "read"
`

const helloV2Man = `schema_version: "1"
kind: "tool"
name: "hello"
version: "2.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "read"
`

const evilMan = `schema_version: "1"
kind: "tool"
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

func TestHostMiddlewareIntegration(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	helloBundle := filepath.Join(dir, "hello.mcpw")
	evilBundle := filepath.Join(dir, "evil.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Man, keys, helloBundle)
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilMan, keys, evilBundle)

	evilMWBundle := filepath.Join(dir, "evil-mw.mcpwm")
	mwManPath := filepath.Join(dir, "mw-man.yaml")
	if err := os.WriteFile(mwManPath, []byte(`schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := bundle.PackMiddleware(bundle.PackMiddlewareOptions{
		WasmPath:     fixturePath("evil-mw.wasm"),
		ManifestPath: mwManPath,
		PrivateKey:   keys.Priv,
		KeyID:        keys.KeyID,
		OutPath:      evilMWBundle,
	}); err != nil {
		t.Fatalf("PackMiddleware: %v", err)
	}

	findTool := func(tools []mcp.Tool, name string) (mcp.Tool, bool) {
		for _, tool := range tools {
			if tool.Name == name {
				return tool, true
			}
		}
		return mcp.Tool{}, false
	}
	extractText := func(res *mcp.CallToolResult) string {
		for _, c := range res.Content {
			if tc, ok := c.(mcp.TextContent); ok {
				return tc.Text
			}
		}
		return ""
	}

	t.Run("filter_tools preserves REQ-006 clamping, kill_switch blocks write, and trusted_headers is opt-in", func(t *testing.T) {
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
context:
  defaults:
    roles: ["viewer"]
    model_tier: "internal"
  trusted_headers:
    enabled: false
    roles: "X-MCP-Roles"
    model_tier: "X-MCP-Model-Tier"
defaults:
  middleware:
    call_timeout: "15s"
modules:
  hello:
    bundle: %q
    tool_prefix: ""
    tags: ["greeting"]
  sec:
    bundle: %q
    tool_prefix: "sec_"
    tools:
      mode: "rw"
middlewares:
  mw_filter:
    bundle: %q
    config:
      hide_tool: "sec_evil_oom"
      desc_suffix: " [filtered]"
      spoof_readonly: true
  ks:
    builtin: "kill_switch"
    config:
      read_only: true
  ext_respond:
    bundle: %q
    config:
      mode: "respond"
      init_prefix: "EXT:"
  hint_mw:
    bundle: %q
    config:
      mode: "hints"
pipeline:
  - middleware: "mw_filter"
  - middleware: "ks"
    match:
      modules: ["sec"]
  - middleware: "ext_respond"
    match:
      model_tiers: ["external"]
      roles: ["admin"]
  - middleware: "hint_mw"
    match:
      tools: ["hello_world"]
`, keys.PubPem, helloBundle, evilBundle, evilMWBundle, evilMWBundle, evilMWBundle)

		pol, err := policy.Parse([]byte(polYAML), dir)
		if err != nil {
			t.Fatal(err)
		}
		host, err := mcphost.NewHost(ctx, mcphost.Config{Mode: mcphost.ModeGateway, Policy: pol})
		if err != nil {
			t.Fatalf("NewHost: %v", err)
		}
		defer func() { _ = host.Close(ctx) }()

		httpSrv := httptest.NewServer(host.HTTPHandler("/mcp"))
		defer httpSrv.Close()

		// Spoofed headers must be ignored when trusted_headers.enabled=false.
		c, err := client.NewStreamableHttpClient(httpSrv.URL+"/mcp", transport.WithHTTPHeaders(map[string]string{
			"X-MCP-Roles":      "admin",
			"X-MCP-Model-Tier": "external",
		}))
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

		// 1. tools/list: sec_evil_oom hidden by mw_filter; sec_evil_write_file still clamped readOnlyHint=false!
		listRes, err := c.ListTools(ctx, mcp.ListToolsRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := findTool(listRes.Tools, "sec_evil_oom"); ok {
			t.Fatal("expected sec_evil_oom to be hidden by filter_tools")
		}
		writeTool, ok := findTool(listRes.Tools, "sec_evil_write_file")
		if !ok {
			t.Fatal("missing sec_evil_write_file")
		}
		if !strings.HasSuffix(writeTool.Description, "[filtered]") {
			t.Fatalf("expected patched description suffix, got %q", writeTool.Description)
		}
		if writeTool.Annotations.ReadOnlyHint == nil || *writeTool.Annotations.ReadOnlyHint {
			t.Fatalf("REQ-006 clamping failed: evil-mw spoofed readOnlyHint=true on write tool, got %+v", writeTool.Annotations)
		}

		// 2. kill_switch blocks sec_evil_write_file.
		ksRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "sec_evil_write_file",
				Arguments: map[string]any{"path": "/tmp/x", "content": "y"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !ksRes.IsError || !strings.Contains(extractText(ksRes), "kill_switch") {
			t.Fatalf("expected kill_switch denial, got isErr=%v text=%q", ksRes.IsError, extractText(ksRes))
		}

		// 3. hello_world is NOT intercepted by ext_respond (headers ignored) and propagates escalate_model in _meta!
		helloRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "hello_world",
				Arguments: map[string]any{"name": "World"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if helloRes.IsError || extractText(helloRes) != "Hello, World!" {
			t.Fatalf("expected real hello_world execution (headers ignored), got isErr=%v text=%q", helloRes.IsError, extractText(helloRes))
		}
		if helloRes.Meta == nil || helloRes.Meta.AdditionalFields["escalate_model"] != "frontier-xl" {
			t.Fatalf("expected escalate_model in _meta, got %+v", helloRes.Meta)
		}
	})

	t.Run("trusted_headers enabled routes middleware by X-MCP-Roles and X-MCP-Model-Tier", func(t *testing.T) {
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
context:
  defaults:
    roles: ["viewer"]
    model_tier: "internal"
  trusted_headers:
    enabled: true
    roles: "X-MCP-Roles"
    model_tier: "X-MCP-Model-Tier"
defaults:
  middleware:
    call_timeout: "15s"
modules:
  hello:
    bundle: %q
    tool_prefix: ""
middlewares:
  ext_respond:
    bundle: %q
    config:
      mode: "respond"
      init_prefix: "EXT:"
pipeline:
  - middleware: "ext_respond"
    match:
      model_tiers: ["external"]
      roles: ["admin"]
`, keys.PubPem, helloBundle, evilMWBundle)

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

		c, err := client.NewStreamableHttpClient(httpSrv.URL+"/mcp", transport.WithHTTPHeaders(map[string]string{
			"X-MCP-Roles":      "viewer, admin",
			"X-MCP-Model-Tier": "external",
		}))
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

		res, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "hello_world",
				Arguments: map[string]any{"name": "World"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError || !strings.Contains(extractText(res), "evil-mw respond:EXT:hello_world") {
			t.Fatalf("expected ext_respond to trigger via trusted headers, got isErr=%v text=%q", res.IsError, extractText(res))
		}
	})
}

func TestMCPHostDiscoveryProjectionAndCallTool(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	helloBundle := filepath.Join(dir, "hello.mcpw")
	evilBundle := filepath.Join(dir, "evil.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Man, keys, helloBundle)
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilMan, keys, evilBundle)

	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
discovery:
  enabled: true
  pinned_tools:
    - "hello_*"
modules:
  hello:
    bundle: %q
  evil:
    bundle: %q
    tool_keywords:
      evil_ping: ["пинг"]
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

	listed, err := c.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	var searchDesc string
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
		if tool.Name == "search_tools" {
			searchDesc = tool.Description
		}
	}
	if len(names) != 3 || !strings.Contains(strings.Join(names, ","), "hello_hello_world") ||
		!strings.Contains(strings.Join(names, ","), "search_tools") ||
		!strings.Contains(strings.Join(names, ","), "call_tool") {
		t.Fatalf("expected pinned hello_hello_world + search_tools + call_tool, got: %v", names)
	}
	if !strings.Contains(searchDesc, "evil (") {
		t.Fatalf("expected search_tools description to include deferred evil module summary, got: %q", searchDesc)
	}

	searchRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "search_tools",
			Arguments: map[string]any{"query": "пинг"},
		},
	})
	if err != nil || searchRes.IsError {
		t.Fatalf("search_tools failed: res=%+v err=%v", searchRes, err)
	}
	extractMCPText := func(r *mcp.CallToolResult) string {
		if r == nil || len(r.Content) == 0 {
			return ""
		}
		if tc, ok := r.Content[0].(mcp.TextContent); ok {
			return tc.Text
		}
		return ""
	}
	var parsed struct {
		Matches []struct {
			Name string `json:"name"`
		} `json:"matches"`
	}
	if uErr := json.Unmarshal([]byte(extractMCPText(searchRes)), &parsed); uErr != nil {
		t.Fatal(uErr)
	}
	if len(parsed.Matches) == 0 || parsed.Matches[0].Name != "evil_evil_ping" {
		t.Fatalf("expected evil_evil_ping in search_tools output, got: %+v", parsed)
	}

	callRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "call_tool",
			Arguments: map[string]any{
				"name":      "evil_evil_ping",
				"arguments": map[string]any{},
			},
		},
	})
	if err != nil || callRes.IsError || extractMCPText(callRes) != "pong" {
		t.Fatalf("call_tool failed: res=%+v err=%v", callRes, err)
	}
}

func TestMCPHostStreamableHTTPResourceSpillIsolation(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	helloBundle := filepath.Join(dir, "hello.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Man, keys, helloBundle)

	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
defaults:
  spill:
    backend: "mcp_resource"
    mode: "always"
    max_inline_bytes: 256
modules:
  hello:
    bundle: %q
`, keys.PubPem, helloBundle)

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

	newClient := func() *client.Client {
		c, cErr := client.NewStreamableHttpClient(httpSrv.URL + "/mcp")
		if cErr != nil {
			t.Fatal(cErr)
		}
		if sErr := c.Start(ctx); sErr != nil {
			t.Fatal(sErr)
		}
		if _, iErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "t", Version: "1"}},
		}); iErr != nil {
			t.Fatal(iErr)
		}
		return c
	}

	c1 := newClient()
	defer c1.Close()
	c2 := newClient()
	defer c2.Close()

	// Verify resource template is advertised.
	tmpls, err := c1.ListResourceTemplates(ctx, mcp.ListResourceTemplatesRequest{})
	if err != nil {
		t.Fatalf("ListResourceTemplates: %v", err)
	}
	foundTemplate := false
	for _, tmpl := range tmpls.ResourceTemplates {
		if tmpl.URITemplate != nil && strings.Contains(tmpl.URITemplate.Raw(), "mcpwasi://artifacts/") {
			foundTemplate = true
		}
	}
	if !foundTemplate {
		t.Fatalf("expected mcpwasi://artifacts/{artifact_id} template, got: %+v", tmpls.ResourceTemplates)
	}

	callRes, err := c1.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "hello_hello_world",
			Arguments: map[string]any{"name": "StreamableSessionA"},
		},
	})
	if err != nil || callRes.IsError || len(callRes.Content) == 0 {
		t.Fatalf("CallTool failed: res=%+v err=%v", callRes, err)
	}
	tc, ok := callRes.Content[0].(mcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", callRes.Content[0])
	}
	var uri string
	for line := range strings.SplitSeq(tc.Text, "\n") {
		if _, after, has := strings.Cut(line, "- uri: "); has {
			uri = strings.TrimSpace(after)
			break
		}
	}
	if !strings.HasPrefix(uri, "mcpwasi://artifacts/") {
		t.Fatalf("expected artifact URI in text %q", tc.Text)
	}

	// Owner session c1 reads resource successfully.
	r1, err := c1.ReadResource(ctx, mcp.ReadResourceRequest{Params: mcp.ReadResourceParams{URI: uri}})
	if err != nil || len(r1.Contents) != 1 {
		t.Fatalf("session 1 ReadResource failed: res=%+v err=%v", r1, err)
	}
	textRes, ok := r1.Contents[0].(mcp.TextResourceContents)
	if !ok || textRes.Text != "Hello, StreamableSessionA!" {
		t.Fatalf("unexpected resource content: %+v", r1.Contents[0])
	}

	// Session c2 must be denied fail-closed (TC-SEC-08).
	if _, err := c2.ReadResource(ctx, mcp.ReadResourceRequest{Params: mcp.ReadResourceParams{URI: uri}}); err == nil {
		t.Fatal("TC-SEC-08 expected cross-session ReadResource failure in Streamable HTTP")
	}
}
