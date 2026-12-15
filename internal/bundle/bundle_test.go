package bundle_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/bundle"
)

func packHelloBundle(t *testing.T) (bundleBytes []byte, pub ed25519.PublicKey, priv ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	privPath, pubPath, err := bundle.GenerateKeyPair(dir, "test-key")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	priv, err = bundle.LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}
	pub, err = bundle.LoadPublicKeyFile(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKeyFile: %v", err)
	}

	outPath := filepath.Join(dir, "hello.mcpw")
	wasmPath := filepath.Join("..", "..", "dist", "fixtures", "hello.wasm")
	manifestPath := filepath.Join("..", "..", "examples", "hello", "manifest.yaml")

	if _, packErr := bundle.Pack(bundle.PackOptions{
		WasmPath:     wasmPath,
		ManifestPath: manifestPath,
		PrivateKey:   priv,
		KeyID:        "test-key",
		OutPath:      outPath,
	}); packErr != nil {
		t.Fatalf("Pack: %v", packErr)
	}
	bundleBytes, err = os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", outPath, err)
	}
	return bundleBytes, pub, priv
}

func extractTarMap(t *testing.T, gzBytes []byte) map[string][]byte {
	t.Helper()
	gzr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	out := make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		var b bytes.Buffer
		_, _ = b.ReadFrom(tr)
		out[hdr.Name] = b.Bytes()
	}
	return out
}

func buildCustomTarGz(t *testing.T, entries []struct {
	name     string
	data     []byte
	typeflag byte
	linkname string
},
) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Typeflag: tf,
			Name:     e.name,
			Size:     int64(len(e.data)),
			Mode:     0o644,
			Linkname: e.linkname,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader(%s): %v", e.name, err)
		}
		if len(e.data) > 0 {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatalf("Write(%s): %v", e.name, err)
			}
		}
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func TestOpenAndVerifySecurity(t *testing.T) {
	validBytes, pub, _ := packHelloBundle(t)
	trusted := map[string]ed25519.PublicKey{"test-key": pub}

	t.Run("valid hello bundle passes", func(t *testing.T) {
		b, err := bundle.OpenAndVerify(validBytes, trusted)
		if err != nil {
			t.Fatalf("OpenAndVerify failed: %v", err)
		}
		if b.Manifest.Name != "hello" || b.Manifest.Version != "1.0.0" {
			t.Fatalf("unexpected manifest: %+v", b.Manifest)
		}
		if len(b.WasmBytes) == 0 || b.BundleSHA256 == "" {
			t.Fatal("expected non-empty wasm bytes and bundle sha256")
		}
	})

	files := extractTarMap(t, validBytes)

	t.Run("tampered 1 byte in module.wasm fails sha256", func(t *testing.T) {
		badWasm := bytes.Clone(files["module.wasm"])
		badWasm[len(badWasm)-1] ^= 0xff
		raw := buildCustomTarGz(t, []struct {
			name     string
			data     []byte
			typeflag byte
			linkname string
		}{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: files["manifest.sig"]},
			{name: "module.wasm", data: badWasm},
		})
		_, err := bundle.OpenAndVerify(raw, trusted)
		if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Fatalf("expected sha256 mismatch, got: %v", err)
		}
	})

	t.Run("tampered 1 byte in manifest.yaml fails ed25519", func(t *testing.T) {
		badMan := bytes.Replace(files["manifest.yaml"], []byte("1.0.0"), []byte("1.0.1"), 1)
		raw := buildCustomTarGz(t, []struct {
			name     string
			data     []byte
			typeflag byte
			linkname string
		}{
			{name: "manifest.yaml", data: badMan},
			{name: "manifest.sig", data: files["manifest.sig"]},
			{name: "module.wasm", data: files["module.wasm"]},
		})
		_, err := bundle.OpenAndVerify(raw, trusted)
		if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
			t.Fatalf("expected signature verification failure, got: %v", err)
		}
	})

	t.Run("unknown key_id fails", func(t *testing.T) {
		_, err := bundle.OpenAndVerify(validBytes, map[string]ed25519.PublicKey{"other-key": pub})
		if err == nil || !strings.Contains(err.Error(), "unknown key_id") {
			t.Fatalf("expected unknown key_id error, got: %v", err)
		}
	})

	t.Run("extra file rejected", func(t *testing.T) {
		raw := buildCustomTarGz(t, []struct {
			name     string
			data     []byte
			typeflag byte
			linkname string
		}{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: files["manifest.sig"]},
			{name: "module.wasm", data: files["module.wasm"]},
			{name: "extra.txt", data: []byte("sneaky")},
		})
		if _, err := bundle.OpenAndVerify(raw, trusted); err == nil {
			t.Fatal("expected extra file to be rejected")
		}
	})

	t.Run("path traversal rejected", func(t *testing.T) {
		raw := buildCustomTarGz(t, []struct {
			name     string
			data     []byte
			typeflag byte
			linkname string
		}{
			{name: "../manifest.yaml", data: files["manifest.yaml"]},
		})
		if _, err := bundle.OpenAndVerify(raw, trusted); err == nil {
			t.Fatal("expected path traversal entry to be rejected")
		}
	})

	t.Run("symlink rejected", func(t *testing.T) {
		raw := buildCustomTarGz(t, []struct {
			name     string
			data     []byte
			typeflag byte
			linkname string
		}{
			{name: "manifest.yaml", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
		})
		if _, err := bundle.OpenAndVerify(raw, trusted); err == nil {
			t.Fatal("expected symlink entry to be rejected")
		}
	})

	t.Run("tar bomb > 64 MiB rejected", func(t *testing.T) {
		huge := make([]byte, bundle.MaxUncompressedBytes+1024)
		raw := buildCustomTarGz(t, []struct {
			name     string
			data     []byte
			typeflag byte
			linkname string
		}{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: files["manifest.sig"]},
			{name: "module.wasm", data: huge},
		})
		_, err := bundle.OpenAndVerify(raw, trusted)
		if err == nil || !strings.Contains(err.Error(), "exceeds uncompressed limit") {
			t.Fatalf("expected uncompressed limit error, got: %v", err)
		}
	})
}

func TestInspectUnverified(t *testing.T) {
	validBytes, _, _ := packHelloBundle(t)
	files := extractTarMap(t, validBytes)

	type tarEntry = struct {
		name     string
		data     []byte
		typeflag byte
		linkname string
	}

	t.Run("valid bundle returns metadata and sha256", func(t *testing.T) {
		b, err := bundle.InspectUnverified(validBytes)
		if err != nil {
			t.Fatalf("InspectUnverified: %v", err)
		}
		if b.Manifest.Name != "hello" || b.Manifest.Version != "1.0.0" {
			t.Fatalf("unexpected manifest: %+v", b.Manifest)
		}
		if b.Signature.KeyID != "test-key" || b.Signature.Algorithm != bundle.SupportedAlgorithm {
			t.Fatalf("unexpected signature: %+v", b.Signature)
		}
		if b.BundleSHA256 == "" || len(b.WasmBytes) == 0 {
			t.Fatal("expected non-empty BundleSHA256 and WasmBytes")
		}
	})

	t.Run("empty bytes rejected", func(t *testing.T) {
		if _, err := bundle.InspectUnverified(nil); err == nil {
			t.Fatal("expected error for empty bundle")
		}
	})

	t.Run("tampered wasm fails sha256", func(t *testing.T) {
		badWasm := bytes.Clone(files["module.wasm"])
		badWasm[len(badWasm)-1] ^= 0xff
		raw := buildCustomTarGz(t, []tarEntry{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: files["manifest.sig"]},
			{name: "module.wasm", data: badWasm},
		})
		if _, err := bundle.InspectUnverified(raw); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Fatalf("expected sha256 mismatch, got: %v", err)
		}
	})

	t.Run("unsupported signature algorithm rejected", func(t *testing.T) {
		badSig := []byte("key_id: test-key\nalgorithm: rsa\nsignature_base64: AAAA\n")
		raw := buildCustomTarGz(t, []tarEntry{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: badSig},
			{name: "module.wasm", data: files["module.wasm"]},
		})
		if _, err := bundle.InspectUnverified(raw); err == nil || !strings.Contains(err.Error(), "unsupported signature algorithm") {
			t.Fatalf("expected unsupported algorithm error, got: %v", err)
		}
	})

	t.Run("empty key_id rejected", func(t *testing.T) {
		badSig := bytes.Replace(files["manifest.sig"], []byte("test-key"), []byte(" "), 1)
		raw := buildCustomTarGz(t, []tarEntry{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: badSig},
			{name: "module.wasm", data: files["module.wasm"]},
		})
		if _, err := bundle.InspectUnverified(raw); err == nil || !strings.Contains(err.Error(), "key_id is required") {
			t.Fatalf("expected key_id required error, got: %v", err)
		}
	})

	t.Run("invalid base64 signature rejected", func(t *testing.T) {
		badSig := []byte("key_id: test-key\nalgorithm: ed25519\nsignature_base64: \"!!!not-base64!!!\"\n")
		raw := buildCustomTarGz(t, []tarEntry{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: badSig},
			{name: "module.wasm", data: files["module.wasm"]},
		})
		if _, err := bundle.InspectUnverified(raw); err == nil || !strings.Contains(err.Error(), "decode signature_base64") {
			t.Fatalf("expected decode error, got: %v", err)
		}
	})

	t.Run("wrong signature length rejected", func(t *testing.T) {
		badSig := []byte("key_id: test-key\nalgorithm: ed25519\nsignature_base64: c2hvcnQ=\n")
		raw := buildCustomTarGz(t, []tarEntry{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: badSig},
			{name: "module.wasm", data: files["module.wasm"]},
		})
		if _, err := bundle.InspectUnverified(raw); err == nil || !strings.Contains(err.Error(), "invalid ed25519 signature length") {
			t.Fatalf("expected invalid signature length error, got: %v", err)
		}
	})

	t.Run("extra file and traversal rejected", func(t *testing.T) {
		rawExtra := buildCustomTarGz(t, []tarEntry{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: files["manifest.sig"]},
			{name: "module.wasm", data: files["module.wasm"]},
			{name: "extra.txt", data: []byte("sneaky")},
		})
		if _, err := bundle.InspectUnverified(rawExtra); err == nil {
			t.Fatal("expected extra file error")
		}
		rawTraversal := buildCustomTarGz(t, []tarEntry{
			{name: "../manifest.yaml", data: files["manifest.yaml"]},
		})
		if _, err := bundle.InspectUnverified(rawTraversal); err == nil {
			t.Fatal("expected path traversal error")
		}
	})

	t.Run("symlink and tar bomb rejected", func(t *testing.T) {
		rawSymlink := buildCustomTarGz(t, []tarEntry{
			{name: "manifest.yaml", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
		})
		if _, err := bundle.InspectUnverified(rawSymlink); err == nil {
			t.Fatal("expected symlink error")
		}
		huge := make([]byte, bundle.MaxUncompressedBytes+1024)
		rawBomb := buildCustomTarGz(t, []tarEntry{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: files["manifest.sig"]},
			{name: "module.wasm", data: huge},
		})
		if _, err := bundle.InspectUnverified(rawBomb); err == nil || !strings.Contains(err.Error(), "exceeds uncompressed limit") {
			t.Fatalf("expected uncompressed limit error, got: %v", err)
		}
	})
}

func TestWriteAtomic(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "nested", "bundles")
	outPath := filepath.Join(targetDir, "hello.mcpw")

	if err := bundle.WriteAtomic(outPath, []byte("v1-payload")); err != nil {
		t.Fatalf("WriteAtomic v1: %v", err)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("Stat(%s): %v", outPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file permissions = %o, want 0600", perm)
	}
	got, err := os.ReadFile(outPath)
	if err != nil || string(got) != "v1-payload" {
		t.Fatalf("ReadFile = %q (%v), want v1-payload", string(got), err)
	}

	if wErr := bundle.WriteAtomic(outPath, []byte("v2-payload-longer")); wErr != nil {
		t.Fatalf("WriteAtomic v2: %v", wErr)
	}
	got2, err := os.ReadFile(outPath)
	if err != nil || string(got2) != "v2-payload-longer" {
		t.Fatalf("ReadFile v2 = %q (%v), want v2-payload-longer", string(got2), err)
	}

	entries, err := os.ReadDir(targetDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".mcpw-") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}

	// Failure case: target is an existing directory -> rename fails and cleans up temp file.
	dirTarget := filepath.Join(dir, "as-dir")
	if mkErr := os.MkdirAll(dirTarget, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	if wErr := bundle.WriteAtomic(dirTarget, []byte("should-fail")); wErr == nil {
		t.Fatal("expected WriteAtomic over directory to fail")
	}
	rootEntries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rootEntries {
		if strings.HasPrefix(e.Name(), ".mcpw-") {
			t.Fatalf("leftover temp file after error: %s", e.Name())
		}
	}

	if err := bundle.WriteAtomic("   ", []byte("x")); err == nil {
		t.Fatal("expected empty outPath error")
	}
}

func TestManifestToolScopesValidation(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath, err := bundle.GenerateKeyPair(dir, "k")
	if err != nil {
		t.Fatal(err)
	}
	priv, err := bundle.LoadPrivateKey(privPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := bundle.LoadPublicKeyFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}

	wasmPath := filepath.Join("..", "..", "dist", "fixtures", "hello.wasm")
	packWithManifest := func(t *testing.T, manYAML string) ([]byte, error) {
		t.Helper()
		manPath := filepath.Join(t.TempDir(), "manifest.yaml")
		outPath := filepath.Join(t.TempDir(), "out.mcpw")
		if wErr := os.WriteFile(manPath, []byte(manYAML), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		_, packErr := bundle.Pack(bundle.PackOptions{
			WasmPath:     wasmPath,
			ManifestPath: manPath,
			PrivateKey:   priv,
			KeyID:        "k",
			OutPath:      outPath,
		})
		if packErr != nil {
			return nil, packErr
		}
		return os.ReadFile(outPath)
	}

	t.Run("accepts valid sorted tool scopes", func(t *testing.T) {
		raw, packErr := packWithManifest(t, `schema_version: "1"
kind: "tool"
name: "test"
version: "1.0.0"
abi_version: 1
capabilities:
  tools:
    scopes:
      - "pages:read"
      - "read"
`)
		if packErr != nil {
			t.Fatalf("unexpected Pack error: %v", packErr)
		}
		b, vErr := bundle.OpenAndVerify(raw, map[string]ed25519.PublicKey{"k": pub})
		if vErr != nil {
			t.Fatalf("unexpected OpenAndVerify error: %v", vErr)
		}
		if len(b.Manifest.Capabilities.Tools.Scopes) != 2 {
			t.Fatalf("unexpected scopes: %v", b.Manifest.Capabilities.Tools.Scopes)
		}
		insp, iErr := bundle.InspectUnverified(raw)
		if iErr != nil || len(insp.Manifest.Capabilities.Tools.Scopes) != 2 {
			t.Fatalf("unexpected InspectUnverified: %v, scopes=%v", iErr, insp.Manifest.Capabilities.Tools.Scopes)
		}
	})

	invalidCases := []struct {
		name    string
		scopes  string
		wantSub string
	}{
		{"wildcard", `      - "*:read"`, "invalid manifest capabilities.tools.scopes"},
		{"uppercase", `      - "Pages:read"`, "invalid manifest capabilities.tools.scopes"},
		{"spaces", `      - "pages read"`, "invalid manifest capabilities.tools.scopes"},
		{"duplicate", "      - \"read\"\n      - \"read\"", "duplicate manifest capabilities.tools.scopes"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			man := "schema_version: \"1\"\nkind: \"tool\"\nname: \"test\"\nversion: \"1.0.0\"\nabi_version: 1\ncapabilities:\n  tools:\n    scopes:\n" + tc.scopes + "\n"
			if _, packErr := packWithManifest(t, man); packErr == nil || !strings.Contains(packErr.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSub, packErr)
			}
		})
	}
}

func TestMandatoryManifestKindAndMiddlewareBundle(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	privPath, pubPath, err := bundle.GenerateKeyPair(dir, "mw-key")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	priv, err := bundle.LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}
	pub, err := bundle.LoadPublicKeyFile(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKeyFile: %v", err)
	}
	trusted := map[string]ed25519.PublicKey{"mw-key": pub}

	wasmPath := filepath.Join(dir, "dummy.wasm")
	if wErr := os.WriteFile(wasmPath, []byte("\x00asm\x01\x00\x00\x00"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}

	t.Run("tool Pack rejects empty kind and middleware kind", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			man  string
		}{
			{"empty kind", "schema_version: \"1\"\nname: \"t\"\nversion: \"1.0.0\"\nabi_version: 1\n"},
			{"middleware kind", "schema_version: \"1\"\nkind: \"middleware\"\nname: \"t\"\nversion: \"1.0.0\"\nabi_version: 1\n"},
		} {
			manPath := filepath.Join(dir, tc.name+".yaml")
			_ = os.WriteFile(manPath, []byte(tc.man), 0o600)
			if _, pErr := bundle.Pack(bundle.PackOptions{
				WasmPath:     wasmPath,
				ManifestPath: manPath,
				PrivateKey:   priv,
				KeyID:        "mw-key",
				OutPath:      filepath.Join(dir, tc.name+".mcpw"),
			}); pErr == nil {
				t.Fatalf("%s: expected Pack to reject", tc.name)
			}
		}
	})

	mwManPath := filepath.Join(dir, "mw-manifest.yaml")
	mwMan := `schema_version: "1"
kind: "middleware"
name: "mw-dry-run"
version: "1.0.0"
abi_version: 1
middleware:
  hooks:
    - "pre_call"
    - "post_call"
  default_failure_policy: "fail_closed"
capabilities:
  resources:
    recommended_memory_mb: 64
`
	if wErr := os.WriteFile(mwManPath, []byte(mwMan), 0o600); wErr != nil {
		t.Fatal(wErr)
	}

	t.Run("pack and verify .mcpwm without config.json", func(t *testing.T) {
		outPath := filepath.Join(dir, "no-cfg.mcpwm")
		m, pErr := bundle.PackMiddleware(bundle.PackMiddlewareOptions{
			WasmPath:     wasmPath,
			ManifestPath: mwManPath,
			PrivateKey:   priv,
			KeyID:        "mw-key",
			OutPath:      outPath,
		})
		if pErr != nil {
			t.Fatalf("PackMiddleware: %v", pErr)
		}
		if m.ConfigSHA256 != "" {
			t.Fatalf("expected empty ConfigSHA256, got %q", m.ConfigSHA256)
		}
		raw, rErr := os.ReadFile(outPath)
		if rErr != nil {
			t.Fatal(rErr)
		}
		b, vErr := bundle.OpenAndVerifyMiddleware(raw, trusted)
		if vErr != nil {
			t.Fatalf("OpenAndVerifyMiddleware: %v", vErr)
		}
		if len(b.ConfigJSON) != 0 {
			t.Fatalf("expected empty ConfigJSON, got %s", b.ConfigJSON)
		}
		// Reject loading .mcpwm as .mcpw tool bundle.
		if _, toolErr := bundle.OpenAndVerify(raw, trusted); toolErr == nil {
			t.Fatal("expected OpenAndVerify (.mcpw) to reject .mcpwm archive")
		}
		if _, anyErr := bundle.OpenAndVerifyAny(raw, trusted); anyErr != nil {
			t.Fatalf("OpenAndVerifyAny: %v", anyErr)
		}
	})

	t.Run("pack and verify .mcpwm with signed config.json and tamper detection", func(t *testing.T) {
		cfgPath := filepath.Join(dir, "config.json")
		if wErr := os.WriteFile(cfgPath, []byte(`{"enabled":true,"prefix":"[DRY] "}`), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		outPath := filepath.Join(dir, "with-cfg.mcpwm")
		m, pErr := bundle.PackMiddleware(bundle.PackMiddlewareOptions{
			WasmPath:     wasmPath,
			ManifestPath: mwManPath,
			ConfigPath:   cfgPath,
			PrivateKey:   priv,
			KeyID:        "mw-key",
			OutPath:      outPath,
		})
		if pErr != nil {
			t.Fatalf("PackMiddleware: %v", pErr)
		}
		if m.ConfigSHA256 == "" {
			t.Fatal("expected non-empty ConfigSHA256")
		}
		raw, _ := os.ReadFile(outPath)
		b, vErr := bundle.OpenAndVerifyMiddleware(raw, trusted)
		if vErr != nil {
			t.Fatalf("OpenAndVerifyMiddleware: %v", vErr)
		}
		if string(b.ConfigJSON) != `{"enabled":true,"prefix":"[DRY] "}` {
			t.Fatalf("unexpected ConfigJSON: %s", b.ConfigJSON)
		}

		// Tamper config.json inside the tar while keeping original signed manifest.yaml + manifest.sig.
		files := extractTarMap(t, raw)
		tampered := buildCustomTarGz(t, []struct {
			name     string
			data     []byte
			typeflag byte
			linkname string
		}{
			{name: "manifest.yaml", data: files["manifest.yaml"]},
			{name: "manifest.sig", data: files["manifest.sig"]},
			{name: "module.wasm", data: files["module.wasm"]},
			{name: "config.json", data: []byte(`{"enabled":false}`)},
		})
		if _, tErr := bundle.OpenAndVerifyMiddleware(tampered, trusted); tErr == nil || !strings.Contains(tErr.Error(), "config.json sha256 mismatch") {
			t.Fatalf("expected config.json sha256 mismatch, got: %v", tErr)
		}
	})

	t.Run("rejects .mcpw loaded as .mcpwm and rejects Zero I/O violations", func(t *testing.T) {
		toolRaw, toolPub, _ := packHelloBundle(t)
		if _, err := bundle.OpenAndVerifyMiddleware(toolRaw, map[string]ed25519.PublicKey{"test-key": toolPub}); err == nil {
			t.Fatal("expected OpenAndVerifyMiddleware to reject .mcpw tool bundle")
		}

		for _, tc := range []struct {
			name string
			caps string
		}{
			{"http domains", "  http:\n    domains: [\"example.com\"]\n"},
			{"secrets", "  secrets:\n    expose_to_guest: [\"KEY\"]\n"},
			{"fs mounts", "  fs:\n    mounts:\n      - guest_path: \"/tmp\"\n        mode: \"ro\"\n"},
			{"tools scopes", "  tools:\n    scopes: [\"read\"]\n"},
		} {
			badManPath := filepath.Join(dir, "bad-cap-"+tc.name+".yaml")
			badMan := "schema_version: \"1\"\nkind: \"middleware\"\nname: \"mw\"\nversion: \"1.0.0\"\nabi_version: 1\nmiddleware:\n  hooks: [\"pre_call\"]\ncapabilities:\n" + tc.caps
			_ = os.WriteFile(badManPath, []byte(badMan), 0o600)
			if _, pErr := bundle.PackMiddleware(bundle.PackMiddlewareOptions{
				WasmPath:     wasmPath,
				ManifestPath: badManPath,
				PrivateKey:   priv,
				KeyID:        "mw-key",
				OutPath:      filepath.Join(dir, "bad-"+tc.name+".mcpwm"),
			}); pErr == nil {
				t.Fatalf("%s: expected Zero I/O rejection", tc.name)
			}
		}
	})
}
