package middleware_test

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/abi"
	"github.com/ikozinov/mcp-wasi/internal/bundle"
	"github.com/ikozinov/mcp-wasi/internal/middleware"
	"github.com/ikozinov/mcp-wasi/internal/policy"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

func packMiddlewareFile(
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

func atomicCopy(t *testing.T, src, dst string) {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := bundle.WriteAtomic(dst, raw); err != nil {
		t.Fatal(err)
	}
}

func TestMiddlewareSlotColdStartAndHotSwap(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "mw-dev")
	otherKeys := testutil.GenerateTestKeys(t, filepath.Join(dir, "rogue"), "rogue")
	wasmPath := filepath.Join("..", "..", "dist", "fixtures", "evil-mw.wasm")

	const mwManifestV1 = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`
	const mwManifestV2 = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "2.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`

	t.Run("lazy cold start skips mw_init while eager cold start fails closed on mw_init error", func(t *testing.T) {
		failPath := filepath.Join(dir, "fail-init.mcpwm")
		packMiddlewareFile(t, wasmPath, mwManifestV1, `{"fail_init":true}`, keys, failPath)

		lazyLim := basePoolLimits()
		lazyLim.InitMode = policy.MiddlewareInitModeLazy
		lazyLim.MinWarm = 0
		lazySlot := middleware.NewMiddlewareSlot(middleware.SlotConfig{
			InstanceID:  "lazy-fail",
			BundlePath:  failPath,
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
			Limits:      lazyLim,
		})
		if err := lazySlot.LoadInitial(ctx); err != nil {
			t.Fatalf("expected lazy LoadInitial to succeed without mw_init, got: %v", err)
		}
		if st, ok := lazySlot.PoolStats(); !ok || st.Created != 0 {
			t.Fatalf("expected 0 created instances on lazy LoadInitial, got %+v ok=%v", st, ok)
		}
		_ = lazySlot.Close(ctx)

		eagerLim := lazyLim
		eagerLim.InitMode = policy.MiddlewareInitModeEager
		eagerSlot := middleware.NewMiddlewareSlot(middleware.SlotConfig{
			InstanceID:  "eager-fail",
			BundlePath:  failPath,
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
			Limits:      eagerLim,
		})
		if err := eagerSlot.LoadInitial(ctx); err == nil || !strings.Contains(err.Error(), "mw_warmup") {
			t.Fatalf("expected eager LoadInitial to fail closed at mw_warmup, got: %v", err)
		}
	})

	t.Run("static pre-flight cold start fails closed on untrusted signature even in lazy mode", func(t *testing.T) {
		roguePath := filepath.Join(dir, "rogue.mcpwm")
		packMiddlewareFile(t, wasmPath, mwManifestV1, `{"mode":"passthrough"}`, otherKeys, roguePath)

		slot := middleware.NewMiddlewareSlot(middleware.SlotConfig{
			InstanceID:  "rogue-slot",
			BundlePath:  roguePath,
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
			Limits:      basePoolLimits(),
		})
		if err := slot.LoadInitial(ctx); err == nil || !strings.Contains(err.Error(), "bundle_verify") {
			t.Fatalf("expected untrusted cold start failure, got: %v", err)
		}
	})

	t.Run("hot swap v1 -> v2 updates config and fingerprint, keep-previous rolls back bad v2", func(t *testing.T) {
		livePath := filepath.Join(dir, "live.mcpwm")
		packMiddlewareFile(t, wasmPath, mwManifestV1, `{"mode":"respond","init_prefix":"V1:"}`, keys, livePath)

		slot := middleware.NewMiddlewareSlot(middleware.SlotConfig{
			InstanceID:  "hot-mw",
			BundlePath:  livePath,
			TrustedKeys: map[string]ed25519.PublicKey{keys.KeyID: keys.Pub},
			Limits:      basePoolLimits(),
		})
		if err := slot.LoadInitial(ctx); err != nil {
			t.Fatalf("LoadInitial: %v", err)
		}
		defer func() { _ = slot.Close(ctx) }()

		fp1 := slot.Fingerprint()
		v1, err := slot.PreCall(ctx, abi.MWCallEnvelope{Tool: "ping"})
		if err != nil || v1.MutatedContent[0].Text != "evil-mw respond:V1:ping" {
			t.Fatalf("unexpected v1 PreCall: v=%+v err=%v", v1, err)
		}

		// Hot-swap to v2 with updated signed config.json.
		v2Stage := filepath.Join(dir, "v2.mcpwm")
		packMiddlewareFile(t, wasmPath, mwManifestV2, `{"mode":"respond","init_prefix":"V2:"}`, keys, v2Stage)
		time.Sleep(15 * time.Millisecond)
		atomicCopy(t, v2Stage, livePath)

		if _, err = slot.EnsureLatest(ctx); err != nil {
			t.Fatalf("EnsureLatest v2: %v", err)
		}
		fp2 := slot.Fingerprint()
		if fp2 == "" || fp2 == fp1 {
			t.Fatalf("expected Fingerprint to change on config.json update (%s == %s)", fp2, fp1)
		}
		v2, err := slot.PreCall(ctx, abi.MWCallEnvelope{Tool: "ping"})
		if err != nil || v2.MutatedContent[0].Text != "evil-mw respond:V2:ping" {
			t.Fatalf("unexpected v2 PreCall: v=%+v err=%v", v2, err)
		}

		// Overwrite with v3 that fails mw_init -> keep-previous retains v2!
		v3BadStage := filepath.Join(dir, "v3-bad.mcpwm")
		packMiddlewareFile(t, wasmPath, mwManifestV2, `{"fail_init":true}`, keys, v3BadStage)
		time.Sleep(15 * time.Millisecond)
		atomicCopy(t, v3BadStage, livePath)

		changed, err := slot.EnsureLatest(ctx)
		if err != nil || changed {
			t.Fatalf("expected keep-previous with changed=false err=nil, got changed=%v err=%v", changed, err)
		}
		if slot.Fingerprint() != fp2 {
			t.Fatal("expected fingerprint to remain v2 after keep-previous rollback")
		}
		vAfterBad, err := slot.PreCall(ctx, abi.MWCallEnvelope{Tool: "ping"})
		if err != nil || vAfterBad.MutatedContent[0].Text != "evil-mw respond:V2:ping" {
			t.Fatalf("expected v2 to keep serving after bad update, got v=%+v err=%v", vAfterBad, err)
		}

		// Re-calling EnsureLatest on the same rejected SHA256 is a fast no-op.
		if _, err := slot.EnsureLatest(ctx); err != nil {
			t.Fatalf("EnsureLatest cached reject: %v", err)
		}
	})
}
