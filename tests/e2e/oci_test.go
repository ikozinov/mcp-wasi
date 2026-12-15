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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

func runCLI(t *testing.T, ctx context.Context, bin string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("command %s %v failed: %v\noutput:\n%s", bin, args, err, string(out))
	}
	return string(out)
}

func TestE2EOCILifecycleAndLiveInPlaceUpdate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	bin := binPath(t)
	dir := t.TempDir()
	keysDir := filepath.Join(dir, "keys")
	rogueKeysDir := filepath.Join(dir, "rogue-keys")

	// 1. Generate trusted ("dev") and untrusted ("rogue") Ed25519 keys via CLI.
	runCLI(t, ctx, bin, "keygen", "--out-dir", keysDir, "--key-id", "dev")
	runCLI(t, ctx, bin, "keygen", "--out-dir", rogueKeysDir, "--key-id", "rogue")

	v1Manifest := filepath.Join(dir, "v1-manifest.yaml")
	v2Manifest := filepath.Join(dir, "v2-manifest.yaml")
	v3RogueManifest := filepath.Join(dir, "v3-manifest.yaml")
	if err := os.WriteFile(v1Manifest, []byte(helloV1Manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v2Manifest, []byte(helloV2Manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	v3Man := strings.Replace(helloV2Manifest, "2.0.0", "3.0.0", 1)
	if err := os.WriteFile(v3RogueManifest, []byte(v3Man), 0o600); err != nil {
		t.Fatal(err)
	}

	v1Local := filepath.Join(dir, "hello-v1.mcpw")
	v2Local := filepath.Join(dir, "hello-v2.mcpw")
	v3RogueLocal := filepath.Join(dir, "hello-v3-rogue.mcpw")

	runCLI(t, ctx, bin, "pack", "--wasm", fixturePath("hello.wasm"), "--manifest", v1Manifest,
		"--key", filepath.Join(keysDir, "dev.key"), "--key-id", "dev", "--out", v1Local)
	runCLI(t, ctx, bin, "pack", "--wasm", fixturePath("hello-v2.wasm"), "--manifest", v2Manifest,
		"--key", filepath.Join(keysDir, "dev.key"), "--key-id", "dev", "--out", v2Local)
	runCLI(t, ctx, bin, "pack", "--wasm", fixturePath("hello-v2.wasm"), "--manifest", v3RogueManifest,
		"--key", filepath.Join(rogueKeysDir, "rogue.key"), "--key-id", "rogue", "--out", v3RogueLocal)

	liveBundlePath := filepath.Join(dir, "live", "hello.mcpw")
	policyPath := filepath.Join(dir, "policy.yaml")
	policyYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  hello:
    bundle: %q
`, filepath.Join(keysDir, "dev.pub"), liveBundlePath)
	if err := os.WriteFile(policyPath, []byte(policyYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Start Fake OCI Registry in Nexus-strict mode.
	reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
		NexusStrict: true,
		AuthMode:    "none",
	})
	refV1 := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/hello:1.0.0", reg.Host())
	refV2 := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/hello:2.0.0", reg.Host())
	refV3Rogue := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/hello:3.0.0-rogue", reg.Host())

	// 2. Push v1 and v2 with --policy.
	runCLI(t, ctx, bin, "push", "--bundle", v1Local, "--ref", refV1, "--policy", policyPath, "--module", "hello", "--plain-http")
	runCLI(t, ctx, bin, "push", "--bundle", v2Local, "--ref", refV2, "--policy", policyPath, "--module", "hello", "--plain-http")

	// 3. Inspect --json on v1 and ensure layer was NOT downloaded.
	inspectHuman := runCLI(t, ctx, bin, "inspect", "--ref", refV1, "--plain-http")
	if !strings.Contains(inspectHuman, "tools.scopes:") || !strings.Contains(inspectHuman, "[read]") {
		t.Fatalf("expected tools.scopes in inspect output, got:\n%s", inspectHuman)
	}
	inspectOut := runCLI(t, ctx, bin, "inspect", "--ref", refV1, "--json", "--plain-http")
	var inspectDoc struct {
		ManifestDigest string `json:"manifest_digest"`
		LayerDigest    string `json:"layer_digest"`
		Config         struct {
			Name       string `json:"name"`
			Version    string `json:"version"`
			WasmSHA256 string `json:"wasm_sha256"`
			Signature  struct {
				KeyID string `json:"key_id"`
			} `json:"signature"`
			Capabilities struct {
				Tools struct {
					Scopes []string `json:"scopes"`
				} `json:"tools"`
			} `json:"capabilities"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(inspectOut), &inspectDoc); err != nil {
		t.Fatalf("unmarshal inspect --json: %v\nraw=%s", err, inspectOut)
	}
	if inspectDoc.Config.Name != "hello" || inspectDoc.Config.Version != "1.0.0" || inspectDoc.Config.Signature.KeyID != "dev" {
		t.Fatalf("unexpected inspect metadata: %+v", inspectDoc)
	}
	if !slices.Equal(inspectDoc.Config.Capabilities.Tools.Scopes, []string{"read"}) {
		t.Fatalf("unexpected inspect tools.scopes: %v", inspectDoc.Config.Capabilities.Tools.Scopes)
	}
	if inspectDoc.ManifestDigest == "" || inspectDoc.LayerDigest == "" || inspectDoc.Config.WasmSHA256 == "" {
		t.Fatalf("expected non-empty digests in inspect output: %+v", inspectDoc)
	}
	if gets := reg.BlobGetCount(inspectDoc.LayerDigest); gets != 0 {
		t.Fatalf("expected 0 layer GETs during inspect, got %d", gets)
	}

	// 4. Remote verify --bundle oci://...
	verifyOut := runCLI(t, ctx, bin, "verify", "--bundle", refV1, "--policy", policyPath, "--module", "hello", "--plain-http")
	if !strings.Contains(verifyOut, "Verified "+refV1) {
		t.Fatalf("unexpected verify output: %s", verifyOut)
	}

	// 5. Pull v1 with --policy into liveBundlePath and confirm exact byte identity.
	runCLI(t, ctx, bin, "pull", "--ref", refV1, "--out", liveBundlePath, "--policy", policyPath, "--module", "hello", "--plain-http")
	wantV1, _ := os.ReadFile(v1Local)
	gotV1, _ := os.ReadFile(liveBundlePath)
	if !bytes.Equal(wantV1, gotV1) {
		t.Fatal("pulled v1 bundle bytes differ from original")
	}

	// 6. Start `mcp-wasi serve` on liveBundlePath over Streamable HTTP.
	cmd := exec.CommandContext(ctx, bin, "serve",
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
	go func() { _, _ = io.Copy(io.Discard, stdoutPipe) }()

	addrCh := make(chan string, 1)
	addrRe := regexp.MustCompile(`addr=(127\.0\.0\.1:\d+)`)
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		for sc.Scan() {
			if m := addrRe.FindStringSubmatch(sc.Text()); len(m) == 2 {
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
		t.Fatal("timed out waiting for serve HTTP listen address")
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
			ClientInfo:      mcp.Implementation{Name: "e2e-oci", Version: "1.0.0"},
		},
	}); initErr != nil {
		t.Fatalf("Initialize: %v", initErr)
	}

	resV1, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "hello_hello_world",
			Arguments: map[string]any{"name": "OCI"},
		},
	})
	if err != nil || resV1.IsError {
		t.Fatalf("v1 CallTool failed: res=%+v err=%v", resV1, err)
	}
	if txt := resV1.Content[0].(mcp.TextContent).Text; txt != "Hello, OCI!" {
		t.Fatalf("v1 response = %q, want Hello, OCI!", txt)
	}

	// 7. Pull v2 into the SAME liveBundlePath -> seamless in-place update without restarting serve.
	runCLI(t, ctx, bin, "pull", "--ref", refV2, "--out", liveBundlePath, "--policy", policyPath, "--module", "hello", "--plain-http")

	resV2, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "hello_hello_world",
			Arguments: map[string]any{"name": "OCI"},
		},
	})
	if err != nil || resV2.IsError {
		t.Fatalf("v2 CallTool failed: res=%+v err=%v", resV2, err)
	}
	if txt := resV2.Content[0].(mcp.TextContent).Text; txt != "Hello v2, OCI!" {
		t.Fatalf("v2 response = %q, want Hello v2, OCI!", txt)
	}
	resFarewell, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "hello_hello_farewell",
			Arguments: map[string]any{"name": "OCI"},
		},
	})
	if err != nil || resFarewell.IsError {
		t.Fatalf("v2 farewell CallTool failed: res=%+v err=%v", resFarewell, err)
	}
	if txt := resFarewell.Content[0].(mcp.TextContent).Text; txt != "Goodbye, OCI!" {
		t.Fatalf("v2 farewell response = %q, want Goodbye, OCI!", txt)
	}

	// 8. Negative scenario: untrusted rogue bundle pushed -> pull --policy rejects it before write,
	//    leaving liveBundlePath (v2) intact and serve healthy.
	runCLI(t, ctx, bin, "push", "--bundle", v3RogueLocal, "--ref", refV3Rogue, "--plain-http")
	rogueCmd := exec.CommandContext(ctx, bin, "pull", "--ref", refV3Rogue, "--out", liveBundlePath,
		"--policy", policyPath, "--module", "hello", "--plain-http")
	if rogueOut, rogueErr := rogueCmd.CombinedOutput(); rogueErr == nil {
		t.Fatalf("expected pull --policy of rogue bundle to fail, output:\n%s", string(rogueOut))
	}

	wantV2, _ := os.ReadFile(v2Local)
	gotAfterRogue, _ := os.ReadFile(liveBundlePath)
	if !bytes.Equal(wantV2, gotAfterRogue) {
		t.Fatal("liveBundlePath was altered after rejected rogue pull")
	}

	resStillV2, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "hello_hello_world",
			Arguments: map[string]any{"name": "StillV2"},
		},
	})
	if err != nil || resStillV2.IsError {
		t.Fatalf("CallTool after rejected rogue pull failed: res=%+v err=%v", resStillV2, err)
	}
	if txt := resStillV2.Content[0].(mcp.TextContent).Text; txt != "Hello v2, StillV2!" {
		t.Fatalf("response after rejected rogue pull = %q, want Hello v2, StillV2!", txt)
	}
}
