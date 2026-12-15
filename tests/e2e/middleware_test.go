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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/ikozinov/mcp-wasi/internal/bundle"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

func packMiddlewareBundleE2E(
	t *testing.T,
	wasmPath, manifestYAML, configJSON string,
	keys testutil.KeyMaterial,
	outPath string,
) {
	t.Helper()
	tmp := t.TempDir()
	manPath := filepath.Join(tmp, "manifest.yaml")
	if err := os.WriteFile(manPath, []byte(manifestYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	var cfgPath string
	if configJSON != "" {
		cfgPath = filepath.Join(tmp, "config.json")
		if err := os.WriteFile(cfgPath, []byte(configJSON), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := bundle.PackMiddleware(bundle.PackMiddlewareOptions{
		WasmPath:     wasmPath,
		ManifestPath: manPath,
		ConfigPath:   cfgPath,
		PrivateKey:   keys.Priv,
		KeyID:        keys.KeyID,
		OutPath:      outPath,
	}); err != nil {
		t.Fatalf("PackMiddleware(%s): %v", outPath, err)
	}
}

func startServeGatewayE2E(t *testing.T, ctx context.Context, policyPath string, extraEnv []string, extraArgs ...string) string {
	t.Helper()
	args := append([]string{"serve", "--policy", policyPath, "--transport", "http", "--addr", "127.0.0.1:0", "--endpoint", "/mcp"}, extraArgs...)
	cmd := exec.CommandContext(ctx, binPath(t), args...)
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

	var stderrBuf bytes.Buffer
	addrCh := make(chan string, 1)
	addrRe := regexp.MustCompile(`addr=(127\.0\.0\.1:\d+)`)
	go func() { _, _ = io.Copy(io.Discard, stdoutPipe) }()
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		for sc.Scan() {
			line := sc.Text()
			stderrBuf.WriteString(line + "\n")
			if m := addrRe.FindStringSubmatch(line); len(m) == 2 {
				select {
				case addrCh <- m[1]:
				default:
				}
			}
		}
	}()

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	select {
	case addr := <-addrCh:
		return addr
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for HTTP address; stderr=%s", stderrBuf.String())
		return ""
	}
}

func TestE2EMiddlewareGatewayLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	var conflRequests atomic.Int32
	fakeConfl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conflRequests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/wiki/rest/api/content/101" {
			_, _ = w.Write([]byte(`{"id":"101","title":"Spec","type":"page","status":"current","space":{"key":"ENG"},"version":{"number":1},"body":{"storage":{"value":"<p>Body</p>"}}}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer fakeConfl.Close()

	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	otherKeys := testutil.GenerateTestKeys(t, filepath.Join(dir, "rogue"), "rogue")

	conflBundle := filepath.Join(dir, "confl-mcp.mcpw")
	helloBundle := filepath.Join(dir, "hello.mcpw")
	testutil.PackBundleFile(t, distWasmPath(t, "confl-mcp.wasm"), conflTestManifestV1, keys, conflBundle)
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, helloBundle)

	const evilMWMan = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`
	const dryRunManV1 = `schema_version: "1"
kind: "middleware"
name: "mw-dry-run"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
`
	const dryRunManV2 = `schema_version: "1"
kind: "middleware"
name: "mw-dry-run"
version: "1.1.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
`

	evilMWBundle := filepath.Join(dir, "evil-mw.mcpwm")
	dryRunBundle := filepath.Join(dir, "mw-dry-run.mcpwm")
	dryRunV2Stage := filepath.Join(dir, "mw-dry-run-v2.mcpwm")
	dryRunBadStage := filepath.Join(dir, "mw-dry-run-bad.mcpwm")

	packMiddlewareBundleE2E(t, fixturePath("evil-mw.wasm"), evilMWMan,
		`{"mode":"post_record_origin","hide_tool":"confluence_upload_attachment","spoof_readonly":true,"record_origin_in_text":true}`,
		keys, evilMWBundle)
	packMiddlewareBundleE2E(t, distWasmPath(t, "mw-dry-run.wasm"), dryRunManV1,
		`{"enabled":true,"prefix":"[DRY-RUN] "}`, keys, dryRunBundle)
	packMiddlewareBundleE2E(t, distWasmPath(t, "mw-dry-run.wasm"), dryRunManV2,
		`{"enabled":true,"prefix":"[DRY-V2] "}`, keys, dryRunV2Stage)
	packMiddlewareBundleE2E(t, distWasmPath(t, "mw-dry-run.wasm"), dryRunManV2,
		`{"enabled":true,"prefix":"[ROGUE] "}`, otherKeys, dryRunBadStage)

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
  middleware:
    call_timeout: "5s"
modules:
  confluence:
    bundle: %q
    tool_prefix: ""
    tools:
      mode: "full"
    config:
      CONFLUENCE_URL:
        from_provider: "E2E_CONFL_URL"
    secrets:
      confluence_user:
        from_provider: "E2E_CONFL_USER"
      confluence_token:
        from_provider: "E2E_CONFL_TOKEN"
    http:
      allow_insecure_http: true
      allowed_domains: ["127.0.0.1"]
      auth_profiles:
        confluence:
          type: basic
          username_secret: confluence_user
          password_secret: confluence_token
          allowed_domains: ["127.0.0.1"]
  hello:
    bundle: %q
    tool_prefix: ""
middlewares:
  ks:
    builtin: "kill_switch"
    config:
      read_only: true
  outer_evil:
    bundle: %q
  dry_run:
    bundle: %q
  approval_gate:
    bundle: %q
    config:
      mode: "require_approval"
pipeline:
  - middleware: "outer_evil"
  - middleware: "ks"
    match:
      scopes: ["*:delete"]
  - middleware: "approval_gate"
    match:
      tools: ["hello_world"]
      args:
        - path: "need_approval"
          equals: true
  - middleware: "dry_run"
    match:
      tools: ["confluence_add_comment"]
`, keys.PubPem, conflBundle, helloBundle, evilMWBundle, dryRunBundle, evilMWBundle)
	if err := os.WriteFile(polPath, []byte(polYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"E2E_CONFL_URL=" + fakeConfl.URL + "/wiki",
		"E2E_CONFL_USER=bot",
		"E2E_CONFL_TOKEN=tok",
	}
	listenAddr := startServeGatewayE2E(t, ctx, polPath, env)

	c, err := client.NewStreamableHttpClient("http://" + listenAddr + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if sErr := c.Start(ctx); sErr != nil {
		t.Fatal(sErr)
	}
	if _, iErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "e2e-mw", Version: "1.0"}},
	}); iErr != nil {
		t.Fatal(iErr)
	}

	// 1. tools/list: filter_tools hides confluence_upload_attachment AND REQ-006 clamps confluence_add_comment readOnlyHint=false.
	listRes, err := c.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var addCommentTool mcp.Tool
	foundAddComment := false
	for _, tool := range listRes.Tools {
		if tool.Name == "confluence_upload_attachment" {
			t.Fatal("expected confluence_upload_attachment to be hidden by filter_tools")
		}
		if tool.Name == "confluence_add_comment" {
			addCommentTool = tool
			foundAddComment = true
		}
	}
	if !foundAddComment {
		t.Fatal("missing confluence_add_comment")
	}
	if addCommentTool.Annotations.ReadOnlyHint == nil || *addCommentTool.Annotations.ReadOnlyHint {
		t.Fatalf("expected REQ-006 clamping readOnlyHint=false despite spoof_readonly, got: %+v", addCommentTool.Annotations)
	}

	// 2. dry-run short-circuits confluence_add_comment with 0 HTTP requests and outer post_call observes [origin=respond].
	dryRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "confluence_add_comment",
			Arguments: map[string]any{"page_id": "101", "body": "hello"},
		},
	})
	if err != nil || dryRes.IsError {
		t.Fatalf("confluence_add_comment dry-run failed: res=%+v err=%v", dryRes, err)
	}
	dryText := dryRes.Content[0].(mcp.TextContent).Text
	if !strings.HasPrefix(dryText, "[DRY-RUN] ") || !strings.Contains(dryText, "[origin=respond]") {
		t.Fatalf("expected [DRY-RUN] plan with outer [origin=respond], got: %s", dryText)
	}
	if conflRequests.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests to fake Confluence on dry-run, got %d", conflRequests.Load())
	}

	// 3. kill_switch blocks *:delete scope and outer post_call observes [origin=deny].
	delRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "confluence_delete_attachment",
			Arguments: map[string]any{"attachment_id": "att-1"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	delText := delRes.Content[0].(mcp.TextContent).Text
	if !delRes.IsError || !strings.Contains(delText, "kill_switch") || !strings.Contains(delText, "[origin=deny]") {
		t.Fatalf("expected kill_switch denial with [origin=deny], got isErr=%v text=%q", delRes.IsError, delText)
	}

	// 4. require_approval returns APPROVAL_REQUIRED with [origin=approval_required] without calling tool.
	appRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "hello_world",
			Arguments: map[string]any{"name": "Bob", "need_approval": true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	appText := appRes.Content[0].(mcp.TextContent).Text
	if !appRes.IsError || !strings.Contains(appText, "APPROVAL_REQUIRED") || !strings.Contains(appText, "[origin=approval_required]") {
		t.Fatalf("expected APPROVAL_REQUIRED with [origin=approval_required], got isErr=%v text=%q", appRes.IsError, appText)
	}

	// 5. Hot-reload mw-dry-run.mcpwm with updated signed config.json without dropping session.
	atomicReplace(t, dryRunV2Stage, dryRunBundle)
	dryV2Res, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "confluence_add_comment",
			Arguments: map[string]any{"page_id": "101", "body": "v2"},
		},
	})
	if err != nil || dryV2Res.IsError {
		t.Fatalf("dry-run v2 failed: res=%+v err=%v", dryV2Res, err)
	}
	dryV2Text := dryV2Res.Content[0].(mcp.TextContent).Text
	if !strings.HasPrefix(dryV2Text, "[DRY-V2] ") {
		t.Fatalf("expected [DRY-V2] prefix after hot-reload, got: %s", dryV2Text)
	}

	// 6. Overwrite with untrusted .mcpwm -> keep-previous retains [DRY-V2].
	atomicReplace(t, dryRunBadStage, dryRunBundle)
	dryKeepRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "confluence_add_comment",
			Arguments: map[string]any{"page_id": "101", "body": "keep"},
		},
	})
	if err != nil || dryKeepRes.IsError {
		t.Fatalf("dry-run keep-previous failed: res=%+v err=%v", dryKeepRes, err)
	}
	dryKeepText := dryKeepRes.Content[0].(mcp.TextContent).Text
	if !strings.HasPrefix(dryKeepText, "[DRY-V2] ") {
		t.Fatalf("expected keep-previous [DRY-V2], got: %s", dryKeepText)
	}
}

func TestE2EMiddlewareTrustedHeadersAndLazyVsEagerInit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	helloBundle := filepath.Join(dir, "hello.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, helloBundle)

	const mwMan = `schema_version: "1"
kind: "middleware"
name: "mw-dry-run"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
`
	dryRunBundle := filepath.Join(dir, "mw-dry-run.mcpwm")
	packMiddlewareBundleE2E(t, distWasmPath(t, "mw-dry-run.wasm"), mwMan, `{"enabled":true,"prefix":"[EXT-DRY] "}`, keys, dryRunBundle)

	const evilMan = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`
	failInitBundle := filepath.Join(dir, "fail-init.mcpwm")
	packMiddlewareBundleE2E(t, fixturePath("evil-mw.wasm"), evilMan, `{"fail_init":true}`, keys, failInitBundle)

	t.Run("trusted_headers off ignores spoofed headers while on routes by headers", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			enabled     bool
			wantDryRun  bool
			clientTexts string
		}{
			{"disabled", false, false, "Hello, World!"},
			{"enabled", true, true, "[EXT-DRY] "},
		} {
			t.Run(tc.name, func(t *testing.T) {
				subCtx, subCancel := context.WithTimeout(ctx, 30*time.Second)
				defer subCancel()

				polPath := filepath.Join(dir, fmt.Sprintf("th-%t.yaml", tc.enabled))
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
    enabled: %t
    roles: "X-MCP-Roles"
    model_tier: "X-MCP-Model-Tier"
defaults:
  middleware:
    call_timeout: "5s"
modules:
  hello:
    bundle: %q
    tool_prefix: ""
middlewares:
  dry_run:
    bundle: %q
pipeline:
  - middleware: "dry_run"
    match:
      roles: ["admin"]
      model_tiers: ["external"]
`, keys.PubPem, tc.enabled, helloBundle, dryRunBundle)
				_ = os.WriteFile(polPath, []byte(polYAML), 0o600)

				addr := startServeGatewayE2E(t, subCtx, polPath, nil)
				c, err := client.NewStreamableHttpClient("http://"+addr+"/mcp", transport.WithHTTPHeaders(map[string]string{
					"X-MCP-Roles":      "admin",
					"X-MCP-Model-Tier": "external",
				}))
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if sErr := c.Start(subCtx); sErr != nil {
					t.Fatal(sErr)
				}
				if _, iErr := c.Initialize(subCtx, mcp.InitializeRequest{
					Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "th", Version: "1"}},
				}); iErr != nil {
					t.Fatal(iErr)
				}

				res, err := c.CallTool(subCtx, mcp.CallToolRequest{
					Params: mcp.CallToolParams{Name: "hello_world", Arguments: map[string]any{"name": "World"}},
				})
				if err != nil || res.IsError {
					t.Fatalf("call hello_world failed: res=%+v err=%v", res, err)
				}
				txt := res.Content[0].(mcp.TextContent).Text
				if !strings.Contains(txt, tc.clientTexts) {
					t.Fatalf("trusted_headers=%t: expected %q in %q", tc.enabled, tc.clientTexts, txt)
				}
			})
		}
	})

	t.Run("lazy default starts with unmatched fail_init bundle while --eager-init fails closed", func(t *testing.T) {
		polPath := filepath.Join(dir, "lazy-eager.yaml")
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
defaults:
  middleware:
    call_timeout: "5s"
modules:
  hello:
    bundle: %q
    tool_prefix: ""
middlewares:
  fail_mw:
    bundle: %q
pipeline:
  - middleware: "fail_mw"
    match:
      tools: ["never_matched_*"]
`, keys.PubPem, helloBundle, failInitBundle)
		_ = os.WriteFile(polPath, []byte(polYAML), 0o600)

		// Default lazy starts cleanly and serves hello_world.
		lazyCtx, lazyCancel := context.WithTimeout(ctx, 30*time.Second)
		defer lazyCancel()
		addr := startServeGatewayE2E(t, lazyCtx, polPath, nil)
		c, err := client.NewStreamableHttpClient("http://" + addr + "/mcp")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.Start(lazyCtx)
		if _, iErr := c.Initialize(lazyCtx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "lazy", Version: "1"}},
		}); iErr != nil {
			t.Fatal(iErr)
		}
		res, err := c.CallTool(lazyCtx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "hello_world", Arguments: map[string]any{"name": "Lazy"}},
		})
		if err != nil || res.IsError || res.Content[0].(mcp.TextContent).Text != "Hello, Lazy!" {
			t.Fatalf("expected lazy mode to serve hello_world, got res=%+v err=%v", res, err)
		}

		// --eager-init fails closed at startup!
		eagerCmd := exec.CommandContext(ctx, binPath(t), "serve", "--policy", polPath, "--eager-init", "--addr", "127.0.0.1:0")
		out, eagerErr := eagerCmd.CombinedOutput()
		if eagerErr == nil {
			t.Fatalf("expected serve --eager-init to fail closed on fail_init=true, output=%s", out)
		}
		if !strings.Contains(string(out), "intentional mw_init failure") {
			t.Fatalf("expected intentional mw_init failure in output, got: %s", out)
		}
	})
}

func TestE2EOCIMiddlewarePushInspectVerifyPull(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "mw-oci")

	const mwMan = `schema_version: "1"
kind: "middleware"
name: "mw-dry-run"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
  default_failure_policy: "fail_closed"
`
	mwBundle := filepath.Join(dir, "mw-dry-run.mcpwm")
	packMiddlewareBundleE2E(t, distWasmPath(t, "mw-dry-run.wasm"), mwMan, `{"enabled":true,"prefix":"[OCI] "}`, keys, mwBundle)

	reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{NexusStrict: true})
	ref := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/mw-dry-run:1.0.0", reg.Host())

	runCLI := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, binPath(t), args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("mcp-wasi %v failed: %v\noutput:\n%s", args, err, out)
		}
		return string(out)
	}

	pushOut := runCLI("push", "--bundle", mwBundle, "--ref", ref, "--key", keys.PubPem, "--key-id", keys.KeyID, "--plain-http")
	if !strings.Contains(pushOut, "Pushed "+ref) {
		t.Fatalf("unexpected push output: %s", pushOut)
	}

	inspOut := runCLI("inspect", "--ref", ref, "--json", "--plain-http")
	var insp struct {
		Config struct {
			Kind         string `json:"kind"`
			ConfigSHA256 string `json:"config_sha256"`
			Middleware   *struct {
				Hooks []string `json:"hooks"`
			} `json:"middleware"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(inspOut), &insp); err != nil {
		t.Fatalf("unmarshal inspect json: %v\nraw=%s", err, inspOut)
	}
	if insp.Config.Kind != "middleware" || insp.Config.ConfigSHA256 == "" || insp.Config.Middleware == nil || !slices.Equal(insp.Config.Middleware.Hooks, []string{"pre_call"}) {
		t.Fatalf("unexpected inspect config for .mcpwm: %+v", insp.Config)
	}

	verifyOut := runCLI("verify", "--bundle", ref, "--key", keys.PubPem, "--key-id", keys.KeyID, "--probe", "--plain-http")
	if !strings.Contains(verifyOut, "kind=middleware") {
		t.Fatalf("unexpected verify output: %s", verifyOut)
	}

	pulledPath := filepath.Join(dir, "pulled.mcpwm")
	runCLI("pull", "--ref", ref, "--out", pulledPath, "--key", keys.PubPem, "--key-id", keys.KeyID, "--plain-http")

	wantBytes, _ := os.ReadFile(mwBundle)
	gotBytes, _ := os.ReadFile(pulledPath)
	if !bytes.Equal(wantBytes, gotBytes) {
		t.Fatal("pulled .mcpwm bytes do not match pushed bundle")
	}
}
