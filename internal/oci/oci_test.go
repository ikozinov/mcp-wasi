package oci_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/ikozinov/mcp-wasi/internal/bundle"
	"github.com/ikozinov/mcp-wasi/internal/oci"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

func packTestHelloBundle(t *testing.T) ([]byte, *bundle.Bundle) {
	t.Helper()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "local-dev")
	outPath := filepath.Join(dir, "hello.mcpw")
	wasmPath := filepath.Join("..", "..", "dist", "fixtures", "hello.wasm")
	manifestPath := filepath.Join("..", "..", "examples", "hello", "manifest.yaml")
	rawMan, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	testutil.PackBundleFile(t, wasmPath, string(rawMan), keys, outPath)
	rawBundle, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	b, err := bundle.InspectUnverified(rawBundle)
	if err != nil {
		t.Fatalf("InspectUnverified: %v", err)
	}
	return rawBundle, b
}

func sha256DigestStr(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestParseRef(t *testing.T) {
	t.Parallel()
	if !oci.IsOCIRef("oci://ghcr.io/ikozinov/mcp-wasi/hello:1.0.0") {
		t.Fatal("expected IsOCIRef true")
	}
	if oci.IsOCIRef("./dist/hello.mcpw") {
		t.Fatal("expected IsOCIRef false for local file")
	}

	ref, err := oci.ParseRef("oci://ghcr.io/ikozinov/mcp-wasi/hello:1.0.0", true)
	if err != nil {
		t.Fatalf("ParseRef tag push: %v", err)
	}
	if ref.Registry != "ghcr.io" || ref.Repository != "ikozinov/mcp-wasi/hello" || ref.Reference != "1.0.0" {
		t.Fatalf("unexpected parsed ref: %+v", ref)
	}

	// Digest-only rejected for push (requireTag=true), accepted for pull/inspect (requireTag=false).
	dgstRef := "oci://ghcr.io/ikozinov/mcp-wasi/hello@sha256:" + strings.Repeat("a", 64)
	if _, err := oci.ParseRef(dgstRef, true); err == nil {
		t.Fatal("expected ParseRef(requireTag=true) to reject digest ref")
	}
	if _, err := oci.ParseRef(dgstRef, false); err != nil {
		t.Fatalf("expected ParseRef(requireTag=false) to accept digest ref: %v", err)
	}

	// Tagless ref rejected.
	if _, err := oci.ParseRef("oci://ghcr.io/ikozinov/mcp-wasi/hello", false); err == nil {
		t.Fatal("expected tagless ref to be rejected")
	}

	// Combined tag@digest rejected for push, accepted for pull.
	comboRef := "oci://ghcr.io/ikozinov/mcp-wasi/hello:1.0.0@sha256:" + strings.Repeat("b", 64)
	if _, err := oci.ParseRef(comboRef, true); err == nil {
		t.Fatal("expected combined tag@digest to be rejected for push")
	}
	if _, err := oci.ParseRef(comboRef, false); err != nil {
		t.Fatalf("expected combined tag@digest to be accepted for pull: %v", err)
	}
}

func TestPushInspectPullLifecycleNexusStrict(t *testing.T) {
	ctx := t.Context()
	rawBundle, expectedBundle := packTestHelloBundle(t)

	reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
		NexusStrict: true,
		AuthMode:    "none",
	})
	client, err := oci.NewClient(oci.ClientOptions{PlainHTTP: true})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	refTag := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/hello:1.0.0", reg.Host())
	pushRes, err := client.Push(ctx, oci.PushOptions{
		Ref:         refTag,
		BundleBytes: rawBundle,
		Source:      "https://github.com/ikozinov/mcp-wasi",
		Description: "Hello MCP test bundle",
		Annotations: map[string]string{"org.opencontainers.image.vendor": "ikozinov"},
	})
	if err != nil {
		t.Fatalf("Push: %v", err)
	}

	wantLayerDigest := "sha256:" + expectedBundle.BundleSHA256
	if pushRes.LayerDigest != wantLayerDigest {
		t.Fatalf("LayerDigest = %s, want %s (byte identity invariant)", pushRes.LayerDigest, wantLayerDigest)
	}
	if pushRes.Name != "hello" || pushRes.Version != "1.0.0" || pushRes.KeyID != "local-dev" {
		t.Fatalf("unexpected pushRes: %+v", pushRes)
	}

	// Idempotent repeat push with identical options should succeed with the same manifest digest.
	pushRes2, err := client.Push(ctx, oci.PushOptions{
		Ref:         refTag,
		BundleBytes: rawBundle,
		Source:      "https://github.com/ikozinov/mcp-wasi",
		Description: "Hello MCP test bundle",
		Annotations: map[string]string{"org.opencontainers.image.vendor": "ikozinov"},
	})
	if err != nil {
		t.Fatalf("repeat Push: %v", err)
	}
	if pushRes2.LayerDigest != pushRes.LayerDigest || pushRes2.ManifestDigest != pushRes.ManifestDigest {
		t.Fatalf("repeat Push digest mismatch: got (%s, %s), want (%s, %s)",
			pushRes2.ManifestDigest, pushRes2.LayerDigest, pushRes.ManifestDigest, pushRes.LayerDigest)
	}

	// Inspect MUST NOT download the .mcpw layer.
	getsBeforeInspect := reg.BlobGetCount(pushRes.LayerDigest)
	inspectRes, err := client.Inspect(ctx, refTag)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if got := reg.BlobGetCount(pushRes.LayerDigest); got != getsBeforeInspect {
		t.Fatalf("Inspect downloaded bundle layer! gets before=%d after=%d", getsBeforeInspect, got)
	}
	if inspectRes.Config.Name != "hello" || inspectRes.Config.Version != "1.0.0" || inspectRes.Config.Signature.KeyID != "local-dev" {
		t.Fatalf("unexpected inspect config: %+v", inspectRes.Config)
	}
	if inspectRes.ManifestDigest != pushRes.ManifestDigest {
		t.Fatalf("inspect ManifestDigest = %s, want %s", inspectRes.ManifestDigest, pushRes.ManifestDigest)
	}
	if inspectRes.Annotations["io.mcpw.key.id"] != "local-dev" {
		t.Fatalf("missing io.mcpw.key.id annotation: %+v", inspectRes.Annotations)
	}
	if !slices.Equal(inspectRes.Config.Capabilities.Tools.Scopes, expectedBundle.Manifest.Capabilities.Tools.Scopes) {
		t.Fatalf("inspect tools.scopes = %v, want %v", inspectRes.Config.Capabilities.Tools.Scopes, expectedBundle.Manifest.Capabilities.Tools.Scopes)
	}

	// Pull by :tag.
	pullTag, err := client.Pull(ctx, refTag)
	if err != nil {
		t.Fatalf("Pull by tag: %v", err)
	}
	if !bytes.Equal(pullTag.BundleBytes, rawBundle) {
		t.Fatal("pulled bundle bytes differ from original")
	}

	// Pull by @sha256:... immutable digest.
	refDigest := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/hello@%s", reg.Host(), pushRes.ManifestDigest)
	pullDigest, err := client.Pull(ctx, refDigest)
	if err != nil {
		t.Fatalf("Pull by digest: %v", err)
	}
	if !bytes.Equal(pullDigest.BundleBytes, rawBundle) {
		t.Fatal("pulled-by-digest bundle bytes differ from original")
	}
}

func TestClientAuthAndTLS(t *testing.T) {
	ctx := t.Context()
	rawBundle, _ := packTestHelloBundle(t)

	t.Run("basic auth", func(t *testing.T) {
		reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
			NexusStrict: true,
			AuthMode:    "basic",
			Username:    "alice",
			Password:    "secret-basic",
		})
		ref := fmt.Sprintf("oci://%s/team/hello:1.0.0", reg.Host())

		unauthClient, err := oci.NewClient(oci.ClientOptions{PlainHTTP: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, pushErr := unauthClient.Push(ctx, oci.PushOptions{Ref: ref, BundleBytes: rawBundle}); pushErr == nil || !strings.Contains(pushErr.Error(), "401 unauthorized") {
			t.Fatalf("expected 401 unauthorized error, got: %v", pushErr)
		}

		authClient, err := oci.NewClient(oci.ClientOptions{
			Username:  "alice",
			Password:  "secret-basic",
			PlainHTTP: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := authClient.Push(ctx, oci.PushOptions{Ref: ref, BundleBytes: rawBundle}); err != nil {
			t.Fatalf("basic auth Push: %v", err)
		}
	})

	t.Run("bearer token exchange", func(t *testing.T) {
		reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
			NexusStrict: true,
			AuthMode:    "bearer",
			Username:    "ikozinov",
			Password:    "ghp_bearer_secret",
		})
		ref := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/hello:1.0.0", reg.Host())

		authClient, err := oci.NewClient(oci.ClientOptions{
			Username:  "ikozinov",
			Password:  "ghp_bearer_secret",
			PlainHTTP: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, pushErr := authClient.Push(ctx, oci.PushOptions{Ref: ref, BundleBytes: rawBundle}); pushErr != nil {
			t.Fatalf("bearer Push: %v", pushErr)
		}
		if _, pullErr := authClient.Pull(ctx, ref); pullErr != nil {
			t.Fatalf("bearer Pull: %v", pullErr)
		}
	})

	t.Run("docker config json store", func(t *testing.T) {
		reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
			NexusStrict: true,
			AuthMode:    "bearer",
			Username:    "dockeruser",
			Password:    "dockerpass",
		})
		dockerCfgDir := t.TempDir()
		dockerCfgPath := filepath.Join(dockerCfgDir, "config.json")
		cfgDoc := map[string]any{
			"auths": map[string]any{
				reg.Host(): map[string]string{
					"auth": testutil.DockerBasicAuthValue("dockeruser", "dockerpass"),
				},
			},
		}
		rawCfg, _ := json.Marshal(cfgDoc)
		if err := os.WriteFile(dockerCfgPath, rawCfg, 0o600); err != nil {
			t.Fatal(err)
		}

		client, err := oci.NewClient(oci.ClientOptions{
			DockerConfigPath: dockerCfgPath,
			PlainHTTP:        true,
		})
		if err != nil {
			t.Fatal(err)
		}
		ref := fmt.Sprintf("oci://%s/org/hello:1.0.0", reg.Host())
		if _, err := client.Push(ctx, oci.PushOptions{Ref: ref, BundleBytes: rawBundle}); err != nil {
			t.Fatalf("docker config Push: %v", err)
		}
	})

	t.Run("custom TLS CA file", func(t *testing.T) {
		reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
			UseTLS:      true,
			NexusStrict: true,
			AuthMode:    "none",
		})
		caPath := reg.WriteCACertPEM(t, t.TempDir())
		ref := fmt.Sprintf("oci://%s/corp/hello:1.0.0", reg.Host())

		noCAClient, err := oci.NewClient(oci.ClientOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, pushErr := noCAClient.Push(ctx, oci.PushOptions{Ref: ref, BundleBytes: rawBundle}); pushErr == nil {
			t.Fatal("expected TLS verification failure without custom CA")
		}

		caClient, err := oci.NewClient(oci.ClientOptions{CAFile: caPath})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := caClient.Push(ctx, oci.PushOptions{Ref: ref, BundleBytes: rawBundle}); err != nil {
			t.Fatalf("Push with custom CA: %v", err)
		}
		if _, err := caClient.Pull(ctx, ref); err != nil {
			t.Fatalf("Pull with custom CA: %v", err)
		}
	})
}

func TestOCISecurityAndNegativeCases(t *testing.T) {
	ctx := t.Context()
	rawBundle, expectedBundle := packTestHelloBundle(t)

	reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
		NexusStrict: true,
		AuthMode:    "none",
	})

	t.Run("password without username rejected", func(t *testing.T) {
		if _, err := oci.NewClient(oci.ClientOptions{Password: "secret"}); err == nil {
			t.Fatal("expected error when password set without username")
		}
	})

	client, err := oci.NewClient(oci.ClientOptions{PlainHTTP: true})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("plain HTTP rejected when PlainHTTP is false", func(t *testing.T) {
		httpsOnlyClient, cErr := oci.NewClient(oci.ClientOptions{PlainHTTP: false})
		if cErr != nil {
			t.Fatal(cErr)
		}
		ref := fmt.Sprintf("oci://%s/org/hello:1.0.0", reg.Host())
		if _, pErr := httpsOnlyClient.Push(ctx, oci.PushOptions{Ref: ref, BundleBytes: rawBundle}); pErr == nil {
			t.Fatal("expected error against plain HTTP server when PlainHTTP is false")
		}
	})

	t.Run("reserved io.mcpw annotation overwrite rejected", func(t *testing.T) {
		ref := fmt.Sprintf("oci://%s/org/hello:1.0.0", reg.Host())
		_, pErr := client.Push(ctx, oci.PushOptions{
			Ref:         ref,
			BundleBytes: rawBundle,
			Annotations: map[string]string{"io.mcpw.key.id": "spoofed"},
		})
		if pErr == nil || !strings.Contains(pErr.Error(), "reserved") {
			t.Fatalf("expected reserved annotation error, got: %v", pErr)
		}
	})

	t.Run("docker container image rejected before downloading layer", func(t *testing.T) {
		dockerCfg := []byte(`{"architecture":"amd64"}`)
		cfgDigest := sha256DigestStr(dockerCfg)
		reg.PutRawBlob(cfgDigest, dockerCfg)

		hugeFakeLayer := []byte("not-a-bundle-layer")
		layerDigest := sha256DigestStr(hugeFakeLayer)
		reg.PutRawBlob(layerDigest, hugeFakeLayer)

		man := ocispec.Manifest{
			SchemaVersion: 2,
			MediaType:     ocispec.MediaTypeImageManifest,
			Config: ocispec.Descriptor{
				MediaType: "application/vnd.docker.container.image.v1+json",
				Digest:    digest.Digest(cfgDigest),
				Size:      int64(len(dockerCfg)),
			},
			Layers: []ocispec.Descriptor{
				{
					MediaType: "application/vnd.docker.image.rootfs.diff.tar.gzip",
					Digest:    digest.Digest(layerDigest),
					Size:      int64(len(hugeFakeLayer)),
				},
			},
		}
		rawMan, _ := json.Marshal(man)
		reg.PutRawManifest("library/ubuntu", "latest", ocispec.MediaTypeImageManifest, rawMan)

		ref := fmt.Sprintf("oci://%s/library/ubuntu:latest", reg.Host())
		if _, iErr := client.Inspect(ctx, ref); iErr == nil || !strings.Contains(iErr.Error(), "unsupported oci config mediaType") {
			t.Fatalf("expected unsupported config mediaType on Inspect, got: %v", iErr)
		}
		if _, pErr := client.Pull(ctx, ref); pErr == nil || !strings.Contains(pErr.Error(), "unsupported oci config mediaType") {
			t.Fatalf("expected unsupported config mediaType on Pull, got: %v", pErr)
		}
		if gets := reg.BlobGetCount(layerDigest); gets != 0 {
			t.Fatalf("Docker layer must NOT be downloaded, got %d GETs", gets)
		}
	})

	t.Run("oversized layer rejected before download", func(t *testing.T) {
		cfg := oci.ArtifactConfig{
			SchemaVersion: "1",
			Kind:          bundle.KindTool,
			Name:          "hello",
			Version:       "1.0.0",
			ABIVersion:    1,
			WasmSHA256:    expectedBundle.Manifest.WasmSHA256,
			BuiltAt:       expectedBundle.Manifest.BuiltAt,
			Signature:     oci.ArtifactSignature{KeyID: "local-dev", Algorithm: "ed25519"},
		}
		cfgBytes, _ := json.Marshal(cfg)
		cfgDigest := sha256DigestStr(cfgBytes)
		reg.PutRawBlob(cfgDigest, cfgBytes)

		layerDigest := sha256DigestStr(rawBundle)
		man := ocispec.Manifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeManifest,
			Config: ocispec.Descriptor{
				MediaType: oci.MediaTypeConfig,
				Digest:    digest.Digest(cfgDigest),
				Size:      int64(len(cfgBytes)),
			},
			Layers: []ocispec.Descriptor{
				{
					MediaType: oci.MediaTypeBundleLayer,
					Digest:    digest.Digest(layerDigest),
					Size:      oci.MaxBundleArchiveBytes + 1,
				},
			},
		}
		rawMan, _ := json.Marshal(man)
		reg.PutRawManifest("corp/huge", "1.0.0", oci.MediaTypeManifest, rawMan)

		before := reg.BlobGetCount(layerDigest)
		ref := fmt.Sprintf("oci://%s/corp/huge:1.0.0", reg.Host())
		if _, pErr := client.Pull(ctx, ref); pErr == nil || !strings.Contains(pErr.Error(), "out of bounds") {
			t.Fatalf("expected size out of bounds error, got: %v", pErr)
		}
		if reg.BlobGetCount(layerDigest) != before {
			t.Fatal("oversized layer should not be downloaded")
		}
	})

	t.Run("corrupted layer bytes fail digest check", func(t *testing.T) {
		ref := fmt.Sprintf("oci://%s/corp/tampered-layer:1.0.0", reg.Host())
		pushRes, pErr := client.Push(ctx, oci.PushOptions{Ref: ref, BundleBytes: rawBundle})
		if pErr != nil {
			t.Fatal(pErr)
		}
		corrupt := bytes.Clone(rawBundle)
		corrupt[len(corrupt)-1] ^= 0xff
		reg.SetCorruptBlob(pushRes.LayerDigest, corrupt)

		if _, pullErr := client.Pull(ctx, ref); pullErr == nil || !strings.Contains(pullErr.Error(), "digest mismatch") {
			t.Fatalf("expected digest mismatch error, got: %v", pullErr)
		}
	})

	t.Run("mismatched ArtifactConfig and inner manifest rejected", func(t *testing.T) {
		mismatchReg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
			NexusStrict: true,
			AuthMode:    "none",
		})
		cfg := oci.ArtifactConfig{
			SchemaVersion: "1",
			Kind:          bundle.KindTool,
			Name:          "hello",
			Version:       "9.9.9", // does not match inner 1.0.0
			ABIVersion:    1,
			WasmSHA256:    expectedBundle.Manifest.WasmSHA256,
			BuiltAt:       expectedBundle.Manifest.BuiltAt,
			Signature:     oci.ArtifactSignature{KeyID: "local-dev", Algorithm: "ed25519"},
		}
		cfgBytes, _ := json.Marshal(cfg)
		cfgDigest := sha256DigestStr(cfgBytes)
		mismatchReg.PutRawBlob(cfgDigest, cfgBytes)

		layerDigest := sha256DigestStr(rawBundle)
		mismatchReg.PutRawBlob(layerDigest, rawBundle)

		man := ocispec.Manifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeManifest,
			Config: ocispec.Descriptor{
				MediaType: oci.MediaTypeConfig,
				Digest:    digest.Digest(cfgDigest),
				Size:      int64(len(cfgBytes)),
			},
			Layers: []ocispec.Descriptor{
				{
					MediaType: oci.MediaTypeBundleLayer,
					Digest:    digest.Digest(layerDigest),
					Size:      int64(len(rawBundle)),
				},
			},
		}
		rawMan, _ := json.Marshal(man)
		mismatchReg.PutRawManifest("corp/mismatch", "1.0.0", oci.MediaTypeManifest, rawMan)

		ref := fmt.Sprintf("oci://%s/corp/mismatch:1.0.0", mismatchReg.Host())
		if _, pullErr := client.Pull(ctx, ref); pullErr == nil || !strings.Contains(pullErr.Error(), "oci config metadata mismatch with inner manifest") {
			t.Fatalf("expected config consistency mismatch error, got: %v", pullErr)
		}
	})

	t.Run("mismatched tools.scopes in ArtifactConfig rejected", func(t *testing.T) {
		tamperReg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
			NexusStrict: true,
			AuthMode:    "none",
		})
		cfg := oci.ArtifactConfig{
			SchemaVersion: expectedBundle.Manifest.SchemaVersion,
			Kind:          bundle.KindTool,
			Name:          expectedBundle.Manifest.Name,
			Version:       expectedBundle.Manifest.Version,
			ABIVersion:    expectedBundle.Manifest.ABIVersion,
			WasmSHA256:    expectedBundle.Manifest.WasmSHA256,
			BuiltAt:       expectedBundle.Manifest.BuiltAt,
			Signature:     oci.ArtifactSignature{KeyID: expectedBundle.Signature.KeyID, Algorithm: expectedBundle.Signature.Algorithm},
			Capabilities: oci.ArtifactCapabilities{
				Tools: oci.ArtifactToolsCapability{
					Scopes: []string{"read", "write"},
				},
			},
		}
		cfgBytes, _ := json.Marshal(cfg)
		cfgDigest := sha256DigestStr(cfgBytes)
		tamperReg.PutRawBlob(cfgDigest, cfgBytes)

		layerDigest := sha256DigestStr(rawBundle)
		tamperReg.PutRawBlob(layerDigest, rawBundle)

		man := ocispec.Manifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeManifest,
			Config: ocispec.Descriptor{
				MediaType: oci.MediaTypeConfig,
				Digest:    digest.Digest(cfgDigest),
				Size:      int64(len(cfgBytes)),
			},
			Layers: []ocispec.Descriptor{
				{
					MediaType: oci.MediaTypeBundleLayer,
					Digest:    digest.Digest(layerDigest),
					Size:      int64(len(rawBundle)),
				},
			},
		}
		rawMan, _ := json.Marshal(man)
		tamperReg.PutRawManifest("corp/tamper-scopes", "1.0.0", oci.MediaTypeManifest, rawMan)

		ref := fmt.Sprintf("oci://%s/corp/tamper-scopes:1.0.0", tamperReg.Host())
		if _, pullErr := client.Pull(ctx, ref); pullErr == nil || !strings.Contains(pullErr.Error(), "tools.scopes") {
			t.Fatalf("expected tools.scopes mismatch error on Pull, got: %v", pullErr)
		}
	})
}

func buildValidMiddlewareWasmForOCI() []byte {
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
	typeSec.Write([]byte{0x60, 0x00, 0x00})                   // 0: ()->()
	typeSec.Write([]byte{0x60, 0x01, 0x7f, 0x01, 0x7f})       // 1: (i32)->(i32)
	typeSec.Write([]byte{0x60, 0x02, 0x7f, 0x7f, 0x00})       // 2: (i32,i32)->()
	typeSec.Write([]byte{0x60, 0x00, 0x01, 0x7f})             // 3: ()->(i32)
	typeSec.Write([]byte{0x60, 0x00, 0x01, 0x7e})             // 4: ()->(i64)
	typeSec.Write([]byte{0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e}) // 5: (i32,i32)->(i64)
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

func TestOCIMiddlewareBundleLifecycle(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "mw-dev")

	wasmPath := filepath.Join(dir, "mw.wasm")
	if err := os.WriteFile(wasmPath, buildValidMiddlewareWasmForOCI(), 0o600); err != nil {
		t.Fatal(err)
	}
	manPath := filepath.Join(dir, "manifest.yaml")
	if err := os.WriteFile(manPath, []byte(`schema_version: "1"
kind: "middleware"
name: "mw-dry-run"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
  default_failure_policy: "fail_closed"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"enabled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mwPath := filepath.Join(dir, "mw-dry-run.mcpwm")
	packedMan, err := bundle.PackMiddleware(bundle.PackMiddlewareOptions{
		WasmPath:     wasmPath,
		ManifestPath: manPath,
		ConfigPath:   cfgPath,
		PrivateKey:   keys.Priv,
		KeyID:        keys.KeyID,
		OutPath:      mwPath,
	})
	if err != nil {
		t.Fatalf("PackMiddleware: %v", err)
	}
	rawMW, err := os.ReadFile(mwPath)
	if err != nil {
		t.Fatal(err)
	}

	reg := testutil.NewFakeOCIRegistry(t, testutil.FakeOCIRegistryOptions{
		NexusStrict: true,
		AuthMode:    "none",
	})
	client, err := oci.NewClient(oci.ClientOptions{PlainHTTP: true})
	if err != nil {
		t.Fatal(err)
	}

	ref := fmt.Sprintf("oci://%s/ikozinov/mcp-wasi/mw-dry-run:1.0.0", reg.Host())
	pushRes, err := client.Push(ctx, oci.PushOptions{Ref: ref, BundleBytes: rawMW})
	if err != nil {
		t.Fatalf("Push .mcpwm: %v", err)
	}
	if pushRes.Name != "mw-dry-run" || pushRes.Version != "1.0.0" {
		t.Fatalf("unexpected pushRes: %+v", pushRes)
	}

	inspRes, err := client.Inspect(ctx, ref)
	if err != nil {
		t.Fatalf("Inspect .mcpwm: %v", err)
	}
	if inspRes.Config.Kind != bundle.KindMiddleware || inspRes.Config.ConfigSHA256 != packedMan.ConfigSHA256 {
		t.Fatalf("unexpected inspect config: %+v", inspRes.Config)
	}
	if inspRes.Config.Middleware == nil || !slices.Equal(inspRes.Config.Middleware.Hooks, []string{"pre_call"}) {
		t.Fatalf("unexpected middleware meta in inspect: %+v", inspRes.Config.Middleware)
	}

	pullRes, err := client.Pull(ctx, ref)
	if err != nil {
		t.Fatalf("Pull .mcpwm: %v", err)
	}
	if pullRes.Bundle.Manifest.Kind != bundle.KindMiddleware || string(pullRes.Bundle.ConfigJSON) != `{"enabled":true}` {
		t.Fatalf("unexpected pulled .mcpwm bundle: kind=%q cfg=%s", pullRes.Bundle.Manifest.Kind, pullRes.Bundle.ConfigJSON)
	}

	t.Run("rejects tampered config_sha256 in OCI config", func(t *testing.T) {
		badCfg := inspRes.Config
		badCfg.ConfigSHA256 = strings.Repeat("0", 64)
		badCfgBytes, _ := json.Marshal(badCfg)
		badCfgDigest := sha256DigestStr(badCfgBytes)
		reg.PutRawBlob(badCfgDigest, badCfgBytes)

		layerDigest := sha256DigestStr(rawMW)
		man := ocispec.Manifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeManifest,
			Config: ocispec.Descriptor{
				MediaType: oci.MediaTypeMiddlewareConfig,
				Digest:    digest.Digest(badCfgDigest),
				Size:      int64(len(badCfgBytes)),
			},
			Layers: []ocispec.Descriptor{
				{
					MediaType: oci.MediaTypeMiddlewareLayer,
					Digest:    digest.Digest(layerDigest),
					Size:      int64(len(rawMW)),
				},
			},
		}
		rawMan, _ := json.Marshal(man)
		reg.PutRawManifest("corp/bad-mw-cfg", "1.0.0", oci.MediaTypeManifest, rawMan)

		badRef := fmt.Sprintf("oci://%s/corp/bad-mw-cfg:1.0.0", reg.Host())
		if _, pErr := client.Pull(ctx, badRef); pErr == nil || !strings.Contains(pErr.Error(), "config_sha256") {
			t.Fatalf("expected config_sha256 mismatch error, got: %v", pErr)
		}
	})

	t.Run("rejects mixed vnd.mcpwm config and vnd.mcpw layer media types", func(t *testing.T) {
		cfgBytes, _ := json.Marshal(inspRes.Config)
		cfgDigest := sha256DigestStr(cfgBytes)
		layerDigest := sha256DigestStr(rawMW)
		man := ocispec.Manifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeManifest,
			Config: ocispec.Descriptor{
				MediaType: oci.MediaTypeMiddlewareConfig,
				Digest:    digest.Digest(cfgDigest),
				Size:      int64(len(cfgBytes)),
			},
			Layers: []ocispec.Descriptor{
				{
					MediaType: oci.MediaTypeBundleLayer, // wrong!
					Digest:    digest.Digest(layerDigest),
					Size:      int64(len(rawMW)),
				},
			},
		}
		rawMan, _ := json.Marshal(man)
		reg.PutRawManifest("corp/mixed-mt", "1.0.0", oci.MediaTypeManifest, rawMan)

		mixedRef := fmt.Sprintf("oci://%s/corp/mixed-mt:1.0.0", reg.Host())
		if _, iErr := client.Inspect(ctx, mixedRef); iErr == nil || !strings.Contains(iErr.Error(), "unsupported oci layer mediaType") {
			t.Fatalf("expected mixed media type rejection, got: %v", iErr)
		}
	})
}
