package engine_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/bundle"
	"github.com/ikozinov/mcp-wasi/pkg/engine"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

func TestEngineDynamicInspectRegisterHotSwapAndRemove(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	otherKeys := testutil.GenerateTestKeys(t, dir, "rogue")

	helloV1Path := filepath.Join(dir, "hello.mcpw")
	helloV2Path := filepath.Join(dir, "hello-v2.mcpw")
	evilStagePath := filepath.Join(dir, "evil.mcpw")
	badSigPath := filepath.Join(dir, "bad-sig.mcpw")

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
	const evilEscalatedMan = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    domains:
      - "api.escalated.example"
  fs:
    mounts:
      - guest_path: "/work"
        mode: "rw"
  tools:
    scopes:
      - "fs:read"
      - "fs:write"
      - "http:read"
      - "read"
`
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloManifestYAML, keys, helloV1Path)
	testutil.PackBundleFile(t, fixturePath("hello-v2.wasm"), helloV2Man, keys, helloV2Path)
	testutil.PackBundleFile(t, fixturePath("evil-module.wasm"), evilEscalatedMan, keys, evilStagePath)
	testutil.PackBundleFile(t, fixturePath("hello-v2.wasm"), helloV2Man, otherKeys, badSigPath)

	const evilMWMan = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`
	mwV1Path := filepath.Join(dir, "mw-v1.mcpwm")
	mwV2Path := filepath.Join(dir, "mw-v2.mcpwm")
	packMiddlewareFile(t, fixturePath("evil-mw.wasm"), evilMWMan, `{"mode":"passthrough"}`, keys, mwV1Path)
	packMiddlewareFile(t, fixturePath("evil-mw.wasm"), evilMWMan, `{"mode":"deny"}`, keys, mwV2Path)

	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
modules:
  hello:
    bundle: %q
middlewares:
  gate:
    bundle: %q
pipeline:
  - middleware: "gate"
    match:
      modules: ["hello"]
`, keys.PubPem, helloV1Path, mwV1Path)

	pol, err := policy.ParseBytes([]byte(polYAML), dir, policy.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(ctx, engine.Config{
		Mode:   engine.ModeGateway,
		Policy: pol,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Close(ctx) }()

	var catalogEvents atomic.Int32
	eng.OnCatalogChanged(func() {
		catalogEvents.Add(1)
	})

	// 1. InspectBundleBytes on valid tool, escalated tool, middleware, and untrusted signature.
	evilBytes, err := os.ReadFile(evilStagePath)
	if err != nil {
		t.Fatal(err)
	}
	insp, err := eng.InspectBundleBytes(ctx, evilBytes, "new_mod")
	if err != nil {
		t.Fatalf("InspectBundleBytes(evil): %v", err)
	}
	if insp.Kind != bundle.KindTool || insp.KeyID != "dev" || !insp.CapabilityDiff.HasEscalations {
		t.Fatalf("unexpected inspection result: %+v", insp)
	}
	if !slices.Equal(insp.CapabilityDiff.AddedHTTPDomains, []string{"api.escalated.example"}) {
		t.Fatalf("unexpected AddedHTTPDomains: %v", insp.CapabilityDiff.AddedHTTPDomains)
	}

	mwV2Bytes, err := os.ReadFile(mwV2Path)
	if err != nil {
		t.Fatal(err)
	}
	mwInsp, err := eng.InspectBundleBytes(ctx, mwV2Bytes, "")
	if err != nil {
		t.Fatalf("InspectBundleBytes(mw): %v", err)
	}
	if mwInsp.Kind != bundle.KindMiddleware {
		t.Fatalf("expected KindMiddleware, got %q", mwInsp.Kind)
	}

	badBytes, err := os.ReadFile(badSigPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, inspErr := eng.InspectBundleBytes(ctx, badBytes, "hello"); inspErr == nil {
		t.Fatal("expected InspectBundleBytes to reject untrusted signature")
	}

	// 2. RegisterModule dynamically adds a new module and fires OnCatalogChanged.
	dynBundlePath := filepath.Join(dir, "dyn.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloManifestYAML, keys, dynBundlePath)
	if regErr := eng.RegisterModule(ctx, "dyn", policy.ModulePolicy{
		Bundle: dynBundlePath,
	}); regErr != nil {
		t.Fatalf("RegisterModule: %v", regErr)
	}
	if catalogEvents.Load() < 1 {
		t.Fatal("expected OnCatalogChanged after RegisterModule")
	}

	dynRes := eng.CallTool(ctx, engine.CallRequest{
		Tool:      "dyn_hello_world",
		Arguments: json.RawMessage(`{"name":"Dynamic"}`),
	})
	if dynRes.Response.IsError || dynRes.Response.Content[0].Text != "Hello, Dynamic!" {
		t.Fatalf("unexpected dyn_hello_world result: %+v", dynRes)
	}

	// Collision check rejects RegisterModule with colliding tool prefix without mutating catalog.
	emptyPrefix := ""
	if colErr := eng.RegisterModule(ctx, "colliding", policy.ModulePolicy{
		Bundle:     dynBundlePath,
		ToolPrefix: &emptyPrefix,
	}); colErr == nil {
		t.Log("note: emptyPrefix didn't collide because hello has hello_hello_world and dyn has dyn_hello_world")
	} else {
		t.Fatalf("unexpected error: %v", colErr)
	}
	if dupErr := eng.RegisterModule(ctx, "colliding2", policy.ModulePolicy{
		Bundle:     dynBundlePath,
		ToolPrefix: &emptyPrefix,
	}); dupErr == nil || !strings.Contains(dupErr.Error(), "collision") {
		t.Fatalf("expected collision error on colliding2, got: %v", dupErr)
	}

	// 3. HotSwapModuleBytes: v1 -> v2 clean swap, escalation denial + approved escalation, bad sig keep-previous.
	v2Bytes, err := os.ReadFile(helloV2Path)
	if err != nil {
		t.Fatal(err)
	}
	if swapErr := eng.HotSwapModuleBytes(ctx, "hello", v2Bytes, nil); swapErr != nil {
		t.Fatalf("HotSwapModuleBytes hello->v2: %v", swapErr)
	}
	v2Res := eng.CallTool(ctx, engine.CallRequest{
		Tool:      "hello_hello_world",
		Arguments: json.RawMessage(`{"name":"Hot"}`),
	})
	if v2Res.Response.IsError || v2Res.Response.Content[0].Text != "Hello v2, Hot!" {
		t.Fatalf("expected v2 response after hot-swap, got: %+v", v2Res)
	}

	// Untrusted signature fails and keeps v2 active.
	if badSwapErr := eng.HotSwapModuleBytes(ctx, "hello", badBytes, nil); badSwapErr == nil {
		t.Fatal("expected HotSwapModuleBytes to reject untrusted signature")
	}
	stillV2 := eng.CallTool(ctx, engine.CallRequest{
		Tool:      "hello_hello_world",
		Arguments: json.RawMessage(`{"name":"Keep"}`),
	})
	if stillV2.Response.IsError || stillV2.Response.Content[0].Text != "Hello v2, Keep!" {
		t.Fatalf("expected keep-previous v2 after bad hot-swap, got: %+v", stillV2)
	}

	// Escalation rejected without updatedPolicy, succeeds once explicit updatedPolicy is passed.
	if escErr := eng.HotSwapModuleBytes(ctx, "dyn", evilBytes, nil); escErr == nil || !strings.Contains(escErr.Error(), "capability_diff") {
		t.Fatalf("expected capability_diff rejection without updatedPolicy, got: %v", escErr)
	}
	wsDir := filepath.Join(dir, "dyn-work")
	if mkErr := os.MkdirAll(wsDir, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	if writeErr := os.WriteFile(filepath.Join(wsDir, "note.txt"), []byte("dyn-ok"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	updatedPol := policy.ModulePolicy{
		HTTP: policy.HTTPPolicy{
			AllowedDomains: []string{"api.escalated.example"},
		},
		FS: policy.FSPolicy{
			Mounts: []policy.FSMount{{HostPath: wsDir, GuestPath: "/work", Mode: "rw"}},
		},
		Tools: policy.ToolsPolicy{Mode: policy.ToolsModeRW},
	}
	if okEscErr := eng.HotSwapModuleBytes(ctx, "dyn", evilBytes, &updatedPol); okEscErr != nil {
		t.Fatalf("HotSwapModuleBytes with approved updatedPolicy failed: %v", okEscErr)
	}
	readDyn := eng.CallTool(ctx, engine.CallRequest{
		Tool:      "dyn_evil_read_file",
		Arguments: json.RawMessage(`{"path":"/work/note.txt"}`),
	})
	if readDyn.Response.IsError || readDyn.Response.Content[0].Text != "dyn-ok" {
		t.Fatalf("expected dyn_evil_read_file to succeed after approved policy escalation, got: %+v", readDyn)
	}

	// 4. HotSwapMiddlewareBytes swaps gate from passthrough to deny and rolls back on bad sig.
	if badMWErr := eng.HotSwapMiddlewareBytes(ctx, "gate", badBytes); badMWErr == nil {
		t.Fatal("expected HotSwapMiddlewareBytes to reject untrusted signature")
	}
	if mwSwapErr := eng.HotSwapMiddlewareBytes(ctx, "gate", mwV2Bytes); mwSwapErr != nil {
		t.Fatalf("HotSwapMiddlewareBytes: %v", mwSwapErr)
	}
	deniedByNewMW := eng.CallTool(ctx, engine.CallRequest{
		Tool:      "hello_hello_world",
		Arguments: json.RawMessage(`{"name":"Blocked"}`),
	})
	if !deniedByNewMW.Response.IsError || deniedByNewMW.CallOrigin != abi.MWOriginDeny {
		t.Fatalf("expected new middleware to deny hello call, got: %+v", deniedByNewMW)
	}

	// 5. RemoveModule under concurrent CallTool load drains cleanly and removes tools.
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			_ = eng.CallTool(ctx, engine.CallRequest{
				Tool:      "dyn_evil_ping",
				Arguments: json.RawMessage(`{}`),
			})
		})
	}
	if rmErr := eng.RemoveModule(ctx, "dyn"); rmErr != nil {
		t.Fatalf("RemoveModule(dyn): %v", rmErr)
	}
	wg.Wait()

	afterRemove := eng.CallTool(ctx, engine.CallRequest{
		Tool:      "dyn_evil_ping",
		Arguments: json.RawMessage(`{}`),
	})
	if !afterRemove.Response.IsError || !strings.Contains(afterRemove.Response.Error, "unknown tool") {
		t.Fatalf("expected unknown tool after RemoveModule, got: %+v", afterRemove)
	}
}
