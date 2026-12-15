package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

func TestCLIKeygenPackVerifyCycle(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	keysDir := filepath.Join(tmp, "keys")
	outBundle := filepath.Join(tmp, "dist", "hello.mcpw")
	wasmPath := filepath.Join("..", "..", "dist", "fixtures", "hello.wasm")
	manifestPath := filepath.Join("..", "..", "examples", "hello", "manifest.yaml")

	var out, errOut bytes.Buffer
	if err := execute(ctx, []string{"keygen", "--out-dir", keysDir, "--key-id", "ci-key"}, nil, &out, &errOut); err != nil {
		t.Fatalf("keygen failed: %v", err)
	}

	out.Reset()
	if err := execute(ctx, []string{
		"pack",
		"--wasm", wasmPath,
		"--manifest", manifestPath,
		"--key", filepath.Join(keysDir, "ci-key.key"),
		"--key-id", "ci-key",
		"--out", outBundle,
	}, nil, &out, &errOut); err != nil {
		t.Fatalf("pack failed: %v", err)
	}
	if !strings.Contains(out.String(), "Packed ") {
		t.Fatalf("unexpected pack output: %s", out.String())
	}

	policyPath := filepath.Join(tmp, "policy.yaml")
	policyYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  ci-key:
    algorithm: "ed25519"
    public_key_file: %q
`, filepath.Join(keysDir, "ci-key.pub"))
	if err := os.WriteFile(policyPath, []byte(policyYAML), 0o600); err != nil {
		t.Fatalf("write policy.yaml: %v", err)
	}

	out.Reset()
	if err := execute(ctx, []string{
		"verify",
		"--bundle", outBundle,
		"--policy", policyPath,
	}, nil, &out, &errOut); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if !strings.Contains(out.String(), "Verified ") {
		t.Fatalf("unexpected verify output: %s", out.String())
	}
}

func TestCLIOCIPushInspectVerifyPull(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	keys := testutil.GenerateTestKeys(t, tmp, "ci-key")
	rogueKeys := testutil.GenerateTestKeys(t, filepath.Join(tmp, "rogue"), "rogue-key")

	srcBundle := filepath.Join(tmp, "hello.mcpw")
	rogueBundle := filepath.Join(tmp, "rogue.mcpw")
	wasmPath := filepath.Join("..", "..", "dist", "fixtures", "hello.wasm")
	manifestPath := filepath.Join("..", "..", "examples", "hello", "manifest.yaml")
	rawMan, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	testutil.PackBundleFile(t, wasmPath, string(rawMan), keys, srcBundle)
	testutil.PackBundleFile(t, wasmPath, string(rawMan), rogueKeys, rogueBundle)

	policyPath := filepath.Join(tmp, "policy.yaml")
	policyYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  ci-key:
    algorithm: "ed25519"
    public_key_file: %q
modules:
  hello:
    bundle: %q
`, keys.PubPem, filepath.Join(tmp, "pulled.mcpw"))
	if wErr := os.WriteFile(policyPath, []byte(policyYAML), 0o600); wErr != nil {
		t.Fatal(wErr)
	}

	reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
		NexusStrict: true,
		AuthMode:    "bearer",
		Username:    "ci-bot",
		Password:    "token-123",
	})
	ref := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/hello:1.0.0", reg.Host())

	// 1. Push using --password-stdin.
	var out, errOut bytes.Buffer
	if pErr := execute(ctx, []string{
		"push",
		"--bundle", srcBundle,
		"--ref", ref,
		"--policy", policyPath,
		"--module", "hello",
		"--source", "https://github.com/ikozinov/mcp-wasi",
		"--annotation", "org.opencontainers.image.vendor=ikozinov",
		"--username", "ci-bot",
		"--password-stdin",
		"--plain-http",
	}, strings.NewReader("token-123\n"), &out, &errOut); pErr != nil {
		t.Fatalf("push failed: %v", pErr)
	}
	if !strings.Contains(out.String(), "Pushed "+ref) {
		t.Fatalf("unexpected push output: %s", out.String())
	}

	// 2. Inspect text and --json using env credentials.
	t.Setenv("MCP_WASI_REGISTRY_USERNAME", "ci-bot")
	t.Setenv("MCP_WASI_REGISTRY_PASSWORD", "token-123")

	out.Reset()
	if iErr := execute(ctx, []string{
		"inspect",
		"--ref", ref,
		"--plain-http",
	}, nil, &out, &errOut); iErr != nil {
		t.Fatalf("inspect text failed: %v", iErr)
	}
	if !strings.Contains(out.String(), "unverified metadata") || !strings.Contains(out.String(), "key_id=ci-key") {
		t.Fatalf("unexpected inspect text output: %s", out.String())
	}

	out.Reset()
	if iErr := execute(ctx, []string{
		"inspect",
		"--ref", ref,
		"--json",
		"--plain-http",
	}, nil, &out, &errOut); iErr != nil {
		t.Fatalf("inspect json failed: %v", iErr)
	}
	var inspectJSON struct {
		ManifestDigest string `json:"manifest_digest"`
		LayerDigest    string `json:"layer_digest"`
		Config         struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"config"`
	}
	if jErr := json.Unmarshal(out.Bytes(), &inspectJSON); jErr != nil {
		t.Fatalf("unmarshal inspect json: %v\nraw=%s", jErr, out.String())
	}
	if inspectJSON.Config.Name != "hello" || inspectJSON.Config.Version != "1.0.0" {
		t.Fatalf("unexpected inspect json config: %+v", inspectJSON.Config)
	}

	// 3. Remote verify --bundle oci://...
	out.Reset()
	if vErr := execute(ctx, []string{
		"verify",
		"--bundle", ref,
		"--policy", policyPath,
		"--module", "hello",
		"--plain-http",
	}, nil, &out, &errOut); vErr != nil {
		t.Fatalf("verify oci:// failed: %v", vErr)
	}
	if !strings.Contains(out.String(), "Verified "+ref) {
		t.Fatalf("unexpected verify output: %s", out.String())
	}

	// 4. Pull with --policy and verify byte identity.
	pulledPath := filepath.Join(tmp, "pulled.mcpw")
	out.Reset()
	if pullErr := execute(ctx, []string{
		"pull",
		"--ref", ref,
		"--out", pulledPath,
		"--policy", policyPath,
		"--module", "hello",
		"--plain-http",
	}, nil, &out, &errOut); pullErr != nil {
		t.Fatalf("pull failed: %v", pullErr)
	}
	if !strings.Contains(out.String(), "verified=true") {
		t.Fatalf("expected verified=true in pull output: %s", out.String())
	}
	wantBytes, _ := os.ReadFile(srcBundle)
	gotBytes, _ := os.ReadFile(pulledPath)
	if !bytes.Equal(wantBytes, gotBytes) {
		t.Fatal("pulled file bytes do not match pushed bundle")
	}

	// 5. Pull untrusted bundle with --policy fails and preserves existing --out file.
	rogueRef := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/hello:rogue", reg.Host())
	if pErr := execute(ctx, []string{
		"push",
		"--bundle", rogueBundle,
		"--ref", rogueRef,
		"--plain-http",
	}, nil, &out, &errOut); pErr != nil {
		t.Fatalf("push rogue failed: %v", pErr)
	}

	if pullErr := execute(ctx, []string{
		"pull",
		"--ref", rogueRef,
		"--out", pulledPath,
		"--policy", policyPath,
		"--module", "hello",
		"--plain-http",
	}, nil, &out, &errOut); pullErr == nil {
		t.Fatal("expected pull --policy of untrusted bundle to fail")
	}
	afterBytes, _ := os.ReadFile(pulledPath)
	if !bytes.Equal(wantBytes, afterBytes) {
		t.Fatal("existing --out file was modified after failed pull --policy")
	}

	// 6. Pull bundle signed by trusted key that requests undeclared capability (Capability Diff failure) preserves --out.
	capDiffMan := `schema_version: "1"
name: "hello"
version: "1.0.1"
abi_version: 1
capabilities:
  http:
    domains:
      - "evil.example.com"
`
	capDiffBundle := filepath.Join(tmp, "capdiff.mcpw")
	testutil.PackBundleFile(t, wasmPath, capDiffMan, keys, capDiffBundle)
	capDiffRef := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/hello:capdiff", reg.Host())
	if pErr := execute(ctx, []string{
		"push",
		"--bundle", capDiffBundle,
		"--ref", capDiffRef,
		"--plain-http",
	}, nil, &out, &errOut); pErr != nil {
		t.Fatalf("push capdiff failed: %v", pErr)
	}
	if pullErr := execute(ctx, []string{
		"pull",
		"--ref", capDiffRef,
		"--out", pulledPath,
		"--policy", policyPath,
		"--module", "hello",
		"--plain-http",
	}, nil, &out, &errOut); pullErr == nil {
		t.Fatal("expected pull --policy with undeclared HTTP domain to fail Capability Diff")
	}
	afterCapBytes, _ := os.ReadFile(pulledPath)
	if !bytes.Equal(wantBytes, afterCapBytes) {
		t.Fatal("existing --out file was modified after Capability Diff failure")
	}
}
