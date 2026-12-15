package e2e_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

const helloV1Manifest = `schema_version: "1"
kind: "tool"
name: "hello"
version: "1.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "read"
`

const helloV2Manifest = `schema_version: "1"
kind: "tool"
name: "hello"
version: "2.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "read"
`

const evilManifest = `schema_version: "1"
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

func binPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "bin", "mcp-wasi")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("missing host binary %s (run `task build-host` first): %v", p, err)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func fixturePath(name string) string {
	return filepath.Join("..", "..", "dist", "fixtures", name)
}

func atomicReplace(t *testing.T, src, dst string) {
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

func TestE2ERunStdioLiveUpdateAndStdoutPurity(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	bundlePath := filepath.Join(dir, "hello.mcpw")
	v2Stage := filepath.Join(dir, "hello-v2.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, bundlePath)
	testutil.PackBundleFile(t, fixturePath("hello-v2.wasm"), helloV2Manifest, keys, v2Stage)

	policyPath := filepath.Join(dir, "policy.yaml")
	policyYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  hello:
    bundle: %q
`, keys.PubPem, bundlePath)
	if err := os.WriteFile(policyPath, []byte(policyYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := client.NewStdioMCPClient(binPath(t), nil, "run", "--policy", policyPath, "--module", "hello")
	if err != nil {
		t.Fatalf("NewStdioMCPClient: %v", err)
	}
	defer c.Close()

	if startErr := c.Start(ctx); startErr != nil {
		t.Fatalf("stdio client Start: %v", startErr)
	}

	var listChanged atomic.Int32
	notifCh := make(chan string, 4)
	c.OnNotification(func(n mcp.JSONRPCNotification) {
		if n.Method == mcp.MethodNotificationToolsListChanged {
			listChanged.Add(1)
			select {
			case notifCh <- n.Method:
			default:
			}
		}
	})

	if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
			ClientInfo:      mcp.Implementation{Name: "e2e-stdio", Version: "1.0.0"},
		},
	}); initErr != nil {
		t.Fatalf("Initialize: %v", initErr)
	}

	// Verify v1 call.
	r1, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "hello_world",
			Arguments: map[string]any{"name": "Stdio"},
		},
	})
	if err != nil || r1.IsError {
		t.Fatalf("v1 CallTool failed: res=%+v err=%v", r1, err)
	}
	if txt := r1.Content[0].(mcp.TextContent).Text; txt != "Hello, Stdio!" {
		t.Fatalf("v1 response = %q, want Hello, Stdio!", txt)
	}

	// Live swap to v2.
	atomicReplace(t, v2Stage, bundlePath)

	r2, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "hello_world",
			Arguments: map[string]any{"name": "Stdio"},
		},
	})
	if err != nil || r2.IsError {
		t.Fatalf("v2 CallTool failed: res=%+v err=%v", r2, err)
	}
	if txt := r2.Content[0].(mcp.TextContent).Text; txt != "Hello v2, Stdio!" {
		t.Fatalf("v2 response = %q, want Hello v2, Stdio!", txt)
	}

	select {
	case <-notifCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for notifications/tools/list_changed over stdio")
	}

	listRes, err := c.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil {
		t.Fatalf("ListTools after update: %v", err)
	}
	if len(listRes.Tools) != 2 {
		t.Fatalf("expected 2 tools after v2 update, got %d", len(listRes.Tools))
	}

	// Confirm host logs went strictly to stderr (and did not break stdout JSON-RPC).
	if stderrR, ok := client.GetStderr(c); ok {
		buf := make([]byte, 4096)
		n, _ := stderrR.Read(buf)
		if !strings.Contains(string(buf[:n]), "loaded initial module revision") {
			t.Fatalf("expected slog output on stderr, got: %q", string(buf[:n]))
		}
	}
}

func TestE2EServeStreamableHTTPGateway(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	helloBundle := filepath.Join(dir, "hello.mcpw")
	v2Stage := filepath.Join(dir, "hello-v2.mcpw")
	evilBundle := filepath.Join(dir, "evil.mcpw")

	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, helloBundle)
	testutil.PackBundleFile(t, fixturePath("hello-v2.wasm"), helloV2Manifest, keys, v2Stage)
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilManifest, keys, evilBundle)

	policyPath := filepath.Join(dir, "policy.yaml")
	policyYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  greeter:
    bundle: %q
  sec:
    bundle: %q
`, keys.PubPem, helloBundle, evilBundle)
	if err := os.WriteFile(policyPath, []byte(policyYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(ctx, binPath(t), "serve",
		"--policy", policyPath,
		"--transport", "http",
		"--addr", "127.0.0.1:0",
		"--endpoint", "/mcp",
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

	go func() {
		_, _ = io.Copy(io.Discard, stdoutPipe)
	}()

	addrCh := make(chan string, 1)
	addrRe := regexp.MustCompile(`addr=(127\.0\.0\.1:\d+)`)
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		for sc.Scan() {
			line := sc.Text()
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
		t.Fatal("timed out waiting for serve HTTP listen address on stderr")
	}

	c, err := client.NewStreamableHttpClient("http://" + listenAddr + "/mcp")
	if err != nil {
		t.Fatalf("NewStreamableHttpClient: %v", err)
	}
	defer c.Close()

	if startErr := c.Start(ctx); startErr != nil {
		t.Fatalf("client Start: %v", startErr)
	}
	if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
			ClientInfo:      mcp.Implementation{Name: "e2e-http", Version: "1.0.0"},
		},
	}); initErr != nil {
		t.Fatalf("Initialize: %v", initErr)
	}

	res, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "greeter_hello_world",
			Arguments: map[string]any{"name": "HTTP"},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("greeter_hello_world failed: res=%+v err=%v", res, err)
	}
	if txt := res.Content[0].(mcp.TextContent).Text; txt != "Hello, HTTP!" {
		t.Fatalf("unexpected HTTP response: %q", txt)
	}

	// Independent update of greeter to v2 while sec remains active.
	atomicReplace(t, v2Stage, helloBundle)

	res2, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "greeter_hello_farewell",
			Arguments: map[string]any{"name": "HTTP"},
		},
	})
	if err != nil || res2.IsError {
		t.Fatalf("greeter_hello_farewell failed: res=%+v err=%v", res2, err)
	}
	if txt := res2.Content[0].(mcp.TextContent).Text; txt != "Goodbye, HTTP!" {
		t.Fatalf("unexpected v2 HTTP response: %q", txt)
	}

	// Keep-previous rollback on bad bundle.
	badTmp := helloBundle + ".tmp"
	_ = os.WriteFile(badTmp, []byte("invalid-zip"), 0o600)
	future := time.Now().Add(4 * time.Second)
	_ = os.Chtimes(badTmp, future, future)
	_ = os.Rename(badTmp, helloBundle)

	resStillV2, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "greeter_hello_world",
			Arguments: map[string]any{"name": "StillV2"},
		},
	})
	if err != nil || resStillV2.IsError {
		t.Fatalf("keep-previous failed: res=%+v err=%v", resStillV2, err)
	}
	if txt := resStillV2.Content[0].(mcp.TextContent).Text; txt != "Hello v2, StillV2!" {
		t.Fatalf("unexpected response after keep-previous: %q", txt)
	}
}
