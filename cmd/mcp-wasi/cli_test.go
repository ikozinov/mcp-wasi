package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/policy"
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
	if !strings.Contains(out.String(), "unverified metadata") || !strings.Contains(out.String(), "key_id=ci-key") || !strings.Contains(out.String(), "tools.scopes:") || !strings.Contains(out.String(), "[read]") {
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
			Name         string `json:"name"`
			Version      string `json:"version"`
			Capabilities struct {
				Tools struct {
					Scopes []string `json:"scopes"`
				} `json:"tools"`
			} `json:"capabilities"`
		} `json:"config"`
	}
	if jErr := json.Unmarshal(out.Bytes(), &inspectJSON); jErr != nil {
		t.Fatalf("unmarshal inspect json: %v\nraw=%s", jErr, out.String())
	}
	if inspectJSON.Config.Name != "hello" || inspectJSON.Config.Version != "1.0.0" {
		t.Fatalf("unexpected inspect json config: %+v", inspectJSON.Config)
	}
	if !slices.Equal(inspectJSON.Config.Capabilities.Tools.Scopes, []string{"read"}) {
		t.Fatalf("unexpected inspect json tools.scopes: %v", inspectJSON.Config.Capabilities.Tools.Scopes)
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
kind: "tool"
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

func TestCLIPackVerifyAndInspectMiddleware(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	keys := testutil.GenerateTestKeys(t, tmp, "mw-ci")

	mwWasmPath := filepath.Join(tmp, "mw.wasm")
	if err := os.WriteFile(mwWasmPath, buildMinimalMWWasmForCLI(), 0o600); err != nil {
		t.Fatal(err)
	}
	mwManPath := filepath.Join(tmp, "manifest.yaml")
	if err := os.WriteFile(mwManPath, []byte(`schema_version: "1"
kind: "middleware"
name: "mw-cli-test"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
  default_failure_policy: "fail_closed"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	mwCfgPath := filepath.Join(tmp, "config.json")
	if err := os.WriteFile(mwCfgPath, []byte(`{"enabled":true,"prefix":"[CLI] "}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mwOut := filepath.Join(tmp, "mw-cli-test.mcpwm")

	var out, errOut bytes.Buffer
	if err := execute(ctx, []string{
		"pack",
		"--kind", "middleware",
		"--wasm", mwWasmPath,
		"--manifest", mwManPath,
		"--config", mwCfgPath,
		"--key", keys.PrivPem,
		"--key-id", keys.KeyID,
		"--out", mwOut,
	}, nil, &out, &errOut); err != nil {
		t.Fatalf("pack --kind middleware failed: %v", err)
	}
	if !strings.Contains(out.String(), "kind=middleware") {
		t.Fatalf("expected kind=middleware in pack output, got: %s", out.String())
	}

	// Reject --config when --kind tool.
	if err := execute(ctx, []string{
		"pack",
		"--kind", "tool",
		"--wasm", mwWasmPath,
		"--manifest", mwManPath,
		"--config", mwCfgPath,
		"--key", keys.PrivPem,
		"--out", filepath.Join(tmp, "bad.mcpw"),
	}, nil, &out, &errOut); err == nil {
		t.Fatal("expected --config with --kind tool to fail")
	}

	out.Reset()
	if err := execute(ctx, []string{
		"verify",
		"--bundle", mwOut,
		"--key", keys.PubPem,
		"--key-id", keys.KeyID,
	}, nil, &out, &errOut); err != nil {
		t.Fatalf("verify .mcpwm failed: %v", err)
	}
	if !strings.Contains(out.String(), "kind=middleware") {
		t.Fatalf("expected kind=middleware in verify output, got: %s", out.String())
	}

	reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{NexusStrict: true})
	ref := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/mw-cli-test:1.0.0", reg.Host())
	out.Reset()
	if err := execute(ctx, []string{
		"push",
		"--bundle", mwOut,
		"--ref", ref,
		"--key", keys.PubPem,
		"--key-id", keys.KeyID,
		"--plain-http",
	}, nil, &out, &errOut); err != nil {
		t.Fatalf("push .mcpwm failed: %v", err)
	}

	out.Reset()
	if err := execute(ctx, []string{
		"inspect",
		"--ref", ref,
		"--plain-http",
	}, nil, &out, &errOut); err != nil {
		t.Fatalf("inspect .mcpwm failed: %v", err)
	}
	for _, want := range []string{"Kind:            middleware", "ConfigSHA256:", "Middleware:      hooks=[pre_call]"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("expected %q in inspect output:\n%s", want, out.String())
		}
	}

	// Probe real evil-mw.wasm with good and fail_init configs.
	evilWasm := filepath.Join("..", "..", "dist", "fixtures", "evil-mw.wasm")
	evilManPath := filepath.Join(tmp, "evil-mw-man.yaml")
	if err := os.WriteFile(evilManPath, []byte(`schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	goodEvilOut := filepath.Join(tmp, "evil-good.mcpwm")
	out.Reset()
	if err := execute(ctx, []string{
		"pack", "--kind", "middleware",
		"--wasm", evilWasm, "--manifest", evilManPath,
		"--key", keys.PrivPem, "--key-id", keys.KeyID, "--out", goodEvilOut,
	}, nil, &out, &errOut); err != nil {
		t.Fatalf("pack evil-mw good: %v", err)
	}
	out.Reset()
	if err := execute(ctx, []string{
		"verify", "--bundle", goodEvilOut, "--key", keys.PubPem, "--key-id", keys.KeyID, "--probe",
	}, nil, &out, &errOut); err != nil {
		t.Fatalf("verify --probe good evil-mw failed: %v", err)
	}

	failCfg := filepath.Join(tmp, "fail-cfg.json")
	_ = os.WriteFile(failCfg, []byte(`{"fail_init":true}`), 0o600)
	failEvilOut := filepath.Join(tmp, "evil-fail.mcpwm")
	if err := execute(ctx, []string{
		"pack", "--kind", "middleware",
		"--wasm", evilWasm, "--manifest", evilManPath, "--config", failCfg,
		"--key", keys.PrivPem, "--key-id", keys.KeyID, "--out", failEvilOut,
	}, nil, &out, &errOut); err != nil {
		t.Fatalf("pack evil-mw fail: %v", err)
	}
	if err := execute(ctx, []string{
		"verify", "--bundle", failEvilOut, "--key", keys.PubPem, "--key-id", keys.KeyID, "--probe",
	}, nil, &out, &errOut); err == nil || !strings.Contains(err.Error(), "probe failed") {
		t.Fatalf("expected verify --probe to fail on fail_init=true, got: %v", err)
	}
}

func buildMinimalMWWasmForCLI() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	writeULEB := func(b *bytes.Buffer, v uint32) {
		for {
			c := byte(v & 0x7f)
			v >>= 7
			if v != 0 {
				c |= 0x80
			}
			b.WriteByte(c)
			if v == 0 {
				break
			}
		}
	}
	writeSec := func(id byte, payload []byte) {
		buf.WriteByte(id)
		writeULEB(&buf, uint32(len(payload)))
		buf.Write(payload)
	}
	writeStr := func(b *bytes.Buffer, s string) {
		writeULEB(b, uint32(len(s)))
		b.WriteString(s)
	}

	var typeSec bytes.Buffer
	writeULEB(&typeSec, 6)
	typeSec.Write([]byte{0x60, 0x00, 0x00})
	typeSec.Write([]byte{0x60, 0x01, 0x7f, 0x01, 0x7f})
	typeSec.Write([]byte{0x60, 0x02, 0x7f, 0x7f, 0x00})
	typeSec.Write([]byte{0x60, 0x00, 0x01, 0x7f})
	typeSec.Write([]byte{0x60, 0x00, 0x01, 0x7e})
	typeSec.Write([]byte{0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e})
	writeSec(1, typeSec.Bytes())

	funcTypes := []uint32{0, 1, 2, 3, 4, 5, 5}
	var fnSec bytes.Buffer
	writeULEB(&fnSec, uint32(len(funcTypes)))
	for _, ft := range funcTypes {
		writeULEB(&fnSec, ft)
	}
	writeSec(3, fnSec.Bytes())
	writeSec(5, []byte{0x01, 0x00, 0x01})

	exps := []struct {
		name string
		kind byte
		idx  uint32
	}{
		{"memory", 0x02, 0},
		{"_initialize", 0x00, 0},
		{"mcp_alloc", 0x00, 1},
		{"mcp_dealloc", 0x00, 2},
		{"mw_abi_version", 0x00, 3},
		{"mw_describe", 0x00, 4},
		{"mw_init", 0x00, 5},
		{"mw_pre_call", 0x00, 6},
	}
	var expSec bytes.Buffer
	writeULEB(&expSec, uint32(len(exps)))
	for _, e := range exps {
		writeStr(&expSec, e.name)
		expSec.WriteByte(e.kind)
		writeULEB(&expSec, e.idx)
	}
	writeSec(7, expSec.Bytes())

	var codeSec bytes.Buffer
	writeULEB(&codeSec, uint32(len(funcTypes)))
	for _, ft := range funcTypes {
		var body bytes.Buffer
		body.WriteByte(0x00)
		switch ft {
		case 1, 3:
			body.Write([]byte{0x41, 0x00})
		case 4, 5:
			body.Write([]byte{0x42, 0x00})
		}
		body.WriteByte(0x0b)
		writeULEB(&codeSec, uint32(body.Len()))
		codeSec.Write(body.Bytes())
	}
	writeSec(10, codeSec.Bytes())
	return buf.Bytes()
}

func TestCLIRunAndServeReadOnlyFlag(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	keys := testutil.GenerateTestKeys(t, tmp, "ci-key")

	evilBundle := filepath.Join(tmp, "evil.mcpw")
	evilMan := `schema_version: "1"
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
	testutil.PackBundleFile(t, filepath.Join("..", "..", "dist", "fixtures", "evil-module.wasm"), evilMan, keys, evilBundle)

	policyPath := filepath.Join(tmp, "policy.yaml")
	policyYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  ci-key:
    algorithm: ed25519
    public_key_file: %q
modules:
  evil:
    bundle: %q
    tools:
      mode: "rw"
`, keys.PubPem, evilBundle)
	if err := os.WriteFile(policyPath, []byte(policyYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify Policy.Load + ApplyReadOnlyOverride works end-to-end and CLI accepts --read-only flag
	// on run and serve (stdio EOF terminates cleanly).
	pol, err := policy.Load(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !pol.Modules["evil"].EffectiveTools.ScopeAllowed("fs:write") {
		t.Fatal("expected fs:write allowed before ApplyReadOnlyOverride")
	}

	var out, errOut bytes.Buffer
	if runErr := execute(ctx, []string{"run", "--policy", policyPath, "--module", "evil", "--read-only"}, strings.NewReader(""), &out, &errOut); runErr != nil {
		t.Fatalf("run --read-only failed: %v\nstderr=%s", runErr, errOut.String())
	}
	if !strings.Contains(errOut.String(), "read-only override enabled for all modules") {
		t.Fatalf("expected read-only override log on run stderr, got: %s", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if serveErr := execute(ctx, []string{"serve", "--policy", policyPath, "--transport", "stdio", "--read-only"}, strings.NewReader(""), &out, &errOut); serveErr != nil {
		t.Fatalf("serve --read-only failed: %v\nstderr=%s", serveErr, errOut.String())
	}
	if !strings.Contains(errOut.String(), "read-only override enabled for all modules") {
		t.Fatalf("expected read-only override log on serve stderr, got: %s", errOut.String())
	}
}
