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
			man := "schema_version: \"1\"\nname: \"test\"\nversion: \"1.0.0\"\nabi_version: 1\ncapabilities:\n  tools:\n    scopes:\n" + tc.scopes + "\n"
			if _, packErr := packWithManifest(t, man); packErr == nil || !strings.Contains(packErr.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSub, packErr)
			}
		})
	}
}
