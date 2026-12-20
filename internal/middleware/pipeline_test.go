package middleware_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/middleware"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	pkgmw "github.com/ikozinov/mcp-wasi/pkg/middleware"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

type recordingAuditSink struct {
	mu     sync.Mutex
	events []pkgmw.AuditEvent
}

func (r *recordingAuditSink) Record(_ context.Context, ev pkgmw.AuditEvent) {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
}

func (r *recordingAuditSink) snapshot() []pkgmw.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

type fakeApprovalHandler struct {
	approve bool
	code    string
	msg     string
	calls   []pkgmw.ApprovalRequest
}

func (f *fakeApprovalHandler) RequestApproval(_ context.Context, req pkgmw.ApprovalRequest) (pkgmw.ApprovalDecision, error) {
	f.calls = append(f.calls, req)
	return pkgmw.ApprovalDecision{
		Approved: f.approve,
		Code:     f.code,
		Message:  f.msg,
	}, nil
}

type memCache struct {
	mu   sync.Mutex
	data map[string]abi.CallToolResponse
	sets int
	hits int
}

func newMemCache() *memCache {
	return &memCache{data: make(map[string]abi.CallToolResponse)}
}

func (m *memCache) Get(_ context.Context, key string) (abi.CallToolResponse, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	if ok {
		m.hits++
	}
	return v, ok
}

func (m *memCache) Set(_ context.Context, key string, resp abi.CallToolResponse, _ int) {
	m.mu.Lock()
	m.data[key] = resp
	m.sets++
	m.mu.Unlock()
}

type fakeSpillStore struct {
	calls int
}

func (f *fakeSpillStore) Spill(_ context.Context, req pkgmw.SpillRequest) (abi.CallToolResponse, error) {
	f.calls++
	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{Type: "text", Text: "spilled:" + req.CallID}},
	}, nil
}

func parseTestPolicy(t *testing.T, pubPath, body string) *policy.Policy {
	t.Helper()
	full := "version: \"1\"\ntrusted_keys:\n  mw-dev:\n    algorithm: ed25519\n    public_key_file: " +
		jsonString(pubPath) + "\n" + body
	pol, err := policy.Parse([]byte(full), filepath.Dir(pubPath))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	return pol
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestBuiltinKillSwitch(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "mw-dev")

	pol := parseTestPolicy(t, keys.PubPem, `
middlewares:
  ks:
    builtin: "kill_switch"
    config:
      read_only: true
      message: "maintenance ro mode"
pipeline:
  - middleware: "ks"
`)
	audit := &recordingAuditSink{}
	eng, err := middleware.NewEngine(ctx, middleware.EngineConfig{
		Policy:    pol,
		AuditSink: audit,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer func() { _ = eng.Close(ctx) }()

	// Write call is denied without hitting target invoker.
	invoked := false
	res := eng.ExecuteCall(ctx, middleware.CallRequest{
		SessionID:       "s1",
		ModuleID:        "confl",
		Tool:            "confl_add_comment",
		RawTool:         "add_comment",
		EffectiveScopes: []string{"comments:write"},
	}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
		invoked = true
		return abi.CallToolResponse{}, nil
	})
	if invoked {
		t.Fatal("target tool must not be invoked when kill_switch denies")
	}
	if !res.Response.IsError || res.CallOrigin != abi.MWOriginDeny || !strings.Contains(res.Response.Error, "maintenance ro mode") {
		t.Fatalf("unexpected kill_switch deny result: %+v", res)
	}

	// Read-only call passes through.
	resRead := eng.ExecuteCall(ctx, middleware.CallRequest{
		SessionID:       "s1",
		ModuleID:        "confl",
		Tool:            "confl_get_page",
		RawTool:         "get_page",
		EffectiveScopes: []string{"pages:read"},
	}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
		return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "page-ok"}}}, nil
	})
	if resRead.Response.IsError || resRead.CallOrigin != abi.MWOriginTool || resRead.Response.Content[0].Text != "page-ok" {
		t.Fatalf("unexpected read result: %+v", resRead)
	}
}

func TestOnionPipelineOrderingDynamicMatchUnwindAndHooks(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "mw-dev")
	wasmPath := filepath.Join("..", "..", "dist", "fixtures", "evil-mw.wasm")
	const mwMan = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`
	evilBundle := filepath.Join(dir, "evil-mw.mcpwm")
	packMiddlewareFile(t, wasmPath, mwMan, `{"mode":"passthrough"}`, keys, evilBundle)

	t.Run("dynamic match.args sees mutated_args and outer post_call unwinds all pre_call outcomes", func(t *testing.T) {
		pol := parseTestPolicy(t, keys.PubPem, `
defaults:
  middleware:
    call_timeout: "5s"
middlewares:
  outer_audit:
    bundle: `+jsonString(evilBundle)+`
    config:
      mode: "post_record_origin"
      record_origin_in_text: true
  mutator:
    bundle: `+jsonString(evilBundle)+`
    config:
      mode: "mutate_args"
      init_prefix: "mut-"
  inner_gate:
    bundle: `+jsonString(evilBundle)+`
    limits:
      min_warm: 1
      call_timeout: "400ms"
pipeline:
  - middleware: "outer_audit"
    instance_id: "outer"
  - middleware: "mutator"
    instance_id: "mut"
    match:
      tools: ["ping"]
  - middleware: "inner_gate"
    instance_id: "inner"
    match:
      args:
        - path: "injected"
          equals: "mut-ok"
`)
		audit := &recordingAuditSink{}
		eng, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:    pol,
			AuditSink: audit,
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		defer func() { _ = eng.Close(ctx) }()

		// 1. Dynamic match + normal tool execution -> post_call sees origin="tool".
		resTool := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s1",
			ModuleID:        "hello",
			Tool:            "ping",
			RawTool:         "ping",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"q":"hello"}`),
		}, func(_ context.Context, finalArgs json.RawMessage) (abi.CallToolResponse, error) {
			var m map[string]any
			_ = json.Unmarshal(finalArgs, &m)
			if m["injected"] != "mut-ok" {
				t.Fatalf("expected mutated arg injected=mut-ok, got %s", finalArgs)
			}
			return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "pong"}}}, nil
		})
		if resTool.CallOrigin != abi.MWOriginTool || !strings.Contains(resTool.Response.Content[0].Text, "[origin=tool]") {
			t.Fatalf("unexpected tool origin unwind: %+v", resTool)
		}

		// 2. Inner respond short-circuits -> outer post_call unwinds with origin="respond".
		// Note: mutator only matches tool="ping"; for tool="direct" outer enters, inner matches injected?
		// Pass injected="mut-ok" directly and __evil_mode="respond" for inner.
		resResp := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s1",
			ModuleID:        "hello",
			Tool:            "direct",
			RawTool:         "direct",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"injected":"mut-ok","__evil_mode":"respond"}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			t.Fatal("invoker must not run on respond")
			return abi.CallToolResponse{}, nil
		})
		if resResp.CallOrigin != abi.MWOriginRespond || !strings.Contains(resResp.Response.Content[0].Text, "[origin=respond]") {
			t.Fatalf("expected outer post_call unwind on respond, got: %+v", resResp)
		}

		// 3. Inner deny -> outer post_call unwinds with origin="deny".
		resDeny := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s1",
			ModuleID:        "hello",
			Tool:            "direct",
			RawTool:         "direct",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"injected":"mut-ok","__evil_mode":"deny"}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			t.Fatal("invoker must not run on deny")
			return abi.CallToolResponse{}, nil
		})
		if !resDeny.Response.IsError || resDeny.CallOrigin != abi.MWOriginDeny || !strings.Contains(resDeny.Response.Content[0].Text, "[origin=deny]") {
			t.Fatalf("expected outer post_call unwind on deny, got: %+v", resDeny)
		}

		// 4. Inner require_approval with FailClosedApprovalHandler -> APPROVAL_REQUIRED + origin="approval_required".
		resApp := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s1",
			ModuleID:        "hello",
			Tool:            "direct",
			RawTool:         "direct",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"injected":"mut-ok","__evil_mode":"require_approval"}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			t.Fatal("invoker must not run when approval required")
			return abi.CallToolResponse{}, nil
		})
		if !resApp.Response.IsError || resApp.CallOrigin != abi.MWOriginApprovalRequired || !strings.Contains(resApp.Response.Content[0].Text, "APPROVAL_REQUIRED") || !strings.Contains(resApp.Response.Content[0].Text, "[origin=approval_required]") {
			t.Fatalf("unexpected approval_required unwind: %+v", resApp)
		}

		// 5. Inner mw_error (infinite_loop timeout) -> outer post_call unwinds with origin="mw_error".
		resErr := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s1",
			ModuleID:        "hello",
			Tool:            "direct",
			RawTool:         "direct",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"injected":"mut-ok","__evil_mode":"infinite_loop"}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			t.Fatal("invoker must not run on mw_error")
			return abi.CallToolResponse{}, nil
		})
		if !resErr.Response.IsError || resErr.CallOrigin != abi.MWOriginMWError || !strings.Contains(resErr.Response.Content[0].Text, "[origin=mw_error]") {
			t.Fatalf("unexpected mw_error unwind: %+v", resErr)
		}

		// Check recorded audit events have recorded_origin tags from outer post_call.
		evs := audit.snapshot()
		var seenOrigins []string
		for _, ev := range evs {
			if ev.EventType == "tool_call" {
				seenOrigins = append(seenOrigins, ev.CallOrigin)
			}
		}
		wantOrigins := []string{"tool", "respond", "deny", "approval_required", "mw_error"}
		if !slices.Equal(seenOrigins, wantOrigins) {
			t.Fatalf("recorded CallOrigins = %v, want %v", seenOrigins, wantOrigins)
		}
	})

	t.Run("stateless HTTP empty sessionID uses ephemeral state and taints are monotonic", func(t *testing.T) {
		pol := parseTestPolicy(t, keys.PubPem, `
defaults:
  middleware:
    call_timeout: "5s"
middlewares:
  mw:
    bundle: `+jsonString(evilBundle)+`
    failure_policy: "fail_open"
pipeline:
  - middleware: "mw"
    instance_id: "stateful"
`)
		eng, err := middleware.NewEngine(ctx, middleware.EngineConfig{Policy: pol})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		defer func() { _ = eng.Close(ctx) }()

		audit := &recordingAuditSink{}
		_ = audit
		// Ephemeral calls with SessionID="" must NOT share counter state.
		for range 2 {
			r := eng.ExecuteCall(ctx, middleware.CallRequest{
				SessionID:       "",
				ModuleID:        "m",
				Tool:            "t",
				RawTool:         "t",
				EffectiveScopes: []string{"read"},
				Args:            json.RawMessage(`{"__evil_mode":"state_counter"}`),
			}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
				return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "ok"}}}, nil
			})
			if r.Response.IsError {
				t.Fatalf("unexpected error: %+v", r)
			}
		}

		// Stateful session accumulates monotonic taints, and CleanupSession clears them.
		eng2, _ := middleware.NewEngine(ctx, middleware.EngineConfig{Policy: pol, AuditSink: audit})
		defer func() { _ = eng2.Close(ctx) }()
		eng2.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "sess-a",
			ModuleID:        "m",
			Tool:            "t",
			RawTool:         "t",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"__evil_mode":"add_taint","__taint":"pii"}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			return abi.CallToolResponse{}, nil
		})
		eng2.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "sess-a",
			ModuleID:        "m",
			Tool:            "t",
			RawTool:         "t",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"__evil_mode":"add_taint","__taint":"confidential"}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			return abi.CallToolResponse{}, nil
		})
		evs := audit.snapshot()
		if len(evs) < 2 || !slices.Equal(evs[1].Taints, []string{"confidential", "pii"}) {
			t.Fatalf("expected monotonic taints [confidential pii], got %+v", evs)
		}
		eng2.CleanupSession("sess-a")
	})

	t.Run("post_call forbids require_approval and failure_policy controls filter_tools and hints/cache", func(t *testing.T) {
		liveBundle := filepath.Join(dir, "live-cache.mcpwm")
		packMiddlewareFile(t, wasmPath, mwMan, `{"mode":"hints"}`, keys, liveBundle)

		pol := parseTestPolicy(t, keys.PubPem, `
defaults:
  middleware:
    call_timeout: "5s"
middlewares:
  mw:
    bundle: `+jsonString(liveBundle)+`
    failure_policy: "fail_closed"
pipeline:
  - middleware: "mw"
    instance_id: "m1"
`)
		cache := newMemCache()
		spill := &fakeSpillStore{}
		app := &fakeApprovalHandler{approve: true}
		audit := &recordingAuditSink{}
		eng, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:              pol,
			ApprovalHandler:     app,
			AuditSink:           audit,
			ResponseCache:       cache,
			WorkspaceSpillStore: spill,
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		defer func() { _ = eng.Close(ctx) }()

		// 1. Hints trigger cache.Set, spill.Spill, and EscalateModel.
		invocations := 0
		res1 := eng.ExecuteCall(ctx, middleware.CallRequest{
			CallID:          "c-hint",
			SessionID:       "s1",
			ModuleID:        "m",
			Tool:            "t",
			RawTool:         "t",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"q":1}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invocations++
			return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "big"}}}, nil
		})
		if invocations != 1 || cache.sets != 1 || spill.calls != 1 || res1.EscalateModel != "frontier-xl" || res1.Response.Content[0].Text != "spilled:c-hint" {
			t.Fatalf("unexpected hints outcome: inv=%d sets=%d spill=%d res=%+v", invocations, cache.sets, spill.calls, res1)
		}

		// 2. Second identical call hits ResponseCache.
		res2 := eng.ExecuteCall(ctx, middleware.CallRequest{
			CallID:          "c-hit",
			SessionID:       "s1",
			ModuleID:        "m",
			Tool:            "t",
			RawTool:         "t",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"q":1}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invocations++
			return abi.CallToolResponse{}, nil
		})
		if invocations != 1 || cache.hits != 1 || res2.CallOrigin != abi.MWOriginRespond {
			t.Fatalf("expected cache hit without invoking tool, inv=%d hits=%d res=%+v", invocations, cache.hits, res2)
		}

		// 3. Hot-swap .mcpwm config invalidates cache key automatically via Fingerprint.
		v2Stage := filepath.Join(dir, "live-v2.mcpwm")
		packMiddlewareFile(t, wasmPath, mwMan, `{"mode":"hints","audit_tag":"v2"}`, keys, v2Stage)
		time.Sleep(15 * time.Millisecond)
		atomicCopy(t, v2Stage, liveBundle)

		_ = eng.ExecuteCall(ctx, middleware.CallRequest{
			CallID:          "c-v2",
			SessionID:       "s1",
			ModuleID:        "m",
			Tool:            "t",
			RawTool:         "t",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"q":1}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invocations++
			return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "fresh"}}}, nil
		})
		if invocations != 2 {
			t.Fatalf("expected cache miss after middleware fingerprint change, invocations=%d", invocations)
		}

		// 4. require_approval in post_call is rejected as contract violation (fail_closed).
		resBadPost := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s1",
			ModuleID:        "m",
			Tool:            "t",
			RawTool:         "t",
			EffectiveScopes: []string{"read"},
			Args:            json.RawMessage(`{"__evil_mode":"passthrough","__evil_post_mode":"post_invalid_approval"}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "ok"}}}, nil
		})
		if !resBadPost.Response.IsError || !strings.Contains(resBadPost.Response.Error, "require_approval is forbidden in post_call") {
			t.Fatalf("expected post_call require_approval contract rejection, got: %+v", resBadPost)
		}

		// 5. FilterTools hides matched tools when fail_closed middleware errors.
		failBundle := filepath.Join(dir, "fail-filter.mcpwm")
		packMiddlewareFile(t, wasmPath, mwMan, `{"fail_init":true}`, keys, failBundle)
		polFail := parseTestPolicy(t, keys.PubPem, `
middlewares:
  bad_f:
    bundle: `+jsonString(failBundle)+`
    failure_policy: "fail_closed"
pipeline:
  - middleware: "bad_f"
    match:
      modules: ["m1"]
`)
		engFail, err := middleware.NewEngine(ctx, middleware.EngineConfig{Policy: polFail})
		if err != nil {
			t.Fatalf("NewEngine fail filter: %v", err)
		}
		defer func() { _ = engFail.Close(ctx) }()
		filtered := engFail.FilterTools(ctx, "s1", abi.MWCallMeta{}, []abi.MWExposedTool{
			{Name: "m1_secret", ModuleID: "m1", RawName: "secret", EffectiveScopes: []string{"read"}},
			{Name: "m2_public", ModuleID: "m2", RawName: "public", EffectiveScopes: []string{"read"}},
		})
		if len(filtered) != 1 || filtered[0].Name != "m2_public" {
			t.Fatalf("expected fail_closed filter_tools error to hide matched m1_secret, got %+v", filtered)
		}

		// Suppress unused os import warning check if needed.
		_ = os.ErrNotExist
	})

	t.Run("PreCallMiddlewares attestation forwards signed names and excludes failed fail_open steps", func(t *testing.T) {
		goodBundle := filepath.Join(dir, "attest-good.mcpwm")
		badBundle := filepath.Join(dir, "attest-bad.mcpwm")
		packMiddlewareFile(t, wasmPath, mwMan, `{"mode":"passthrough"}`, keys, goodBundle)
		packMiddlewareFile(t, wasmPath, mwMan, `{"fail_init":true}`, keys, badBundle)

		pol := parseTestPolicy(t, keys.PubPem, `
middlewares:
  ks:
    builtin: "kill_switch"
    failure_policy: "fail_closed"
  good_evil:
    bundle: `+jsonString(goodBundle)+`
    failure_policy: "fail_closed"
  flaky_evil:
    bundle: `+jsonString(badBundle)+`
    failure_policy: "fail_open"
pipeline:
  - middleware: "ks"
    instance_id: "ks_step"
  - middleware: "good_evil"
    instance_id: "good_step"
  - middleware: "flaky_evil"
    instance_id: "flaky_step"
`)
		eng, err := middleware.NewEngine(ctx, middleware.EngineConfig{Policy: pol})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		defer func() { _ = eng.Close(ctx) }()

		var seen []abi.AppliedMiddleware
		res := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s-attest",
			ModuleID:        "snowflake",
			Tool:            "snowflake_execute_query",
			RawTool:         "execute_query",
			EffectiveScopes: []string{"query:read"},
			Args:            json.RawMessage(`{"sql":"SELECT 1"}`),
		}, func(callCtx context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			seen = middleware.PreCallMiddlewaresFromContext(callCtx)
			return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "ok"}}}, nil
		})
		if res.Response.IsError {
			t.Fatalf("unexpected error: %+v", res)
		}
		if len(seen) != 2 {
			t.Fatalf("expected exactly 2 applied pre_call middlewares (excluding failed fail_open), got: %+v", seen)
		}
		if seen[0].Name != "builtin:kill_switch" || seen[0].InstanceID != "ks_step" || seen[0].FailurePolicy != "fail_closed" {
			t.Fatalf("unexpected first AppliedMiddleware: %+v", seen[0])
		}
		if seen[1].Name != "evil-mw" || seen[1].InstanceID != "good_step" || seen[1].FailurePolicy != "fail_closed" {
			t.Fatalf("unexpected second AppliedMiddleware: %+v", seen[1])
		}
	})
}

type modeApprovalHandler struct {
	mu    sync.Mutex
	mode  pkgmw.ApprovalMode
	by    string
	calls []pkgmw.ApprovalRequest
}

func (h *modeApprovalHandler) RequestApproval(_ context.Context, req pkgmw.ApprovalRequest) (pkgmw.ApprovalDecision, error) {
	h.mu.Lock()
	h.calls = append(h.calls, req)
	mode := h.mode
	by := h.by
	h.mu.Unlock()
	return pkgmw.ApprovalDecision{
		Mode:       mode,
		ApprovedBy: by,
	}, nil
}

func TestAsyncHITLRestartSafeDryRunAndAntiTamper(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "mw-dev")
	wasmPath := filepath.Join("..", "..", "dist", "fixtures", "evil-mw.wasm")
	const mwMan = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`

	outerBundle := filepath.Join(dir, "outer.mcpwm")
	gateBundle := filepath.Join(dir, "gate.mcpwm")
	gateChangedBundle := filepath.Join(dir, "gate-changed.mcpwm")
	packMiddlewareFile(t, wasmPath, mwMan, `{"mode":"post_record_origin","record_origin_in_text":true}`, keys, outerBundle)
	packMiddlewareFile(t, wasmPath, mwMan, `{"mode":"require_approval"}`, keys, gateBundle)
	packMiddlewareFile(t, wasmPath, mwMan, `{"mode":"require_approval","audit_tag":"v2"}`, keys, gateChangedBundle)

	buildPolicy := func(killSwitchRO bool, gatePath string, secondGate bool) *policy.Policy {
		extraStep := ""
		if secondGate {
			extraStep = `
  - middleware: "gate"
    instance_id: "gate_2"`
		}
		roStr := "false"
		if killSwitchRO {
			roStr = "true"
		}
		return parseTestPolicy(t, keys.PubPem, `
middlewares:
  ks:
    builtin: "kill_switch"
    config:
      read_only: `+roStr+`
  outer:
    bundle: `+jsonString(outerBundle)+`
  gate:
    bundle: `+jsonString(gatePath)+`
pipeline:
  - middleware: "ks"
    instance_id: "ks_step"
  - middleware: "outer"
    instance_id: "outer_step"
  - middleware: "gate"
    instance_id: "gate_1"`+extraStep)
	}

	t.Run("defer unwinds post_call, survives JSON restart, and resumes with approve or dry_run", func(t *testing.T) {
		pol1 := buildPolicy(false, gateBundle, false)
		audit1 := &recordingAuditSink{}
		deferHandler := &modeApprovalHandler{mode: pkgmw.ApprovalModeDefer}
		eng1, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:          pol1,
			ApprovalHandler: deferHandler,
			AuditSink:       audit1,
		})
		if err != nil {
			t.Fatalf("NewEngine 1: %v", err)
		}
		defer func() { _ = eng1.Close(ctx) }()

		invoked := 0
		res1 := eng1.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s-hitl",
			ModuleID:        "jira",
			Tool:            "jira_delete_issue",
			RawTool:         "delete_issue",
			EffectiveScopes: []string{"issues:delete"},
			Args:            json.RawMessage(`{"issue":"PROJ-42"}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "deleted"}}}, nil
		})
		if invoked != 0 {
			t.Fatalf("tool must not be invoked on defer, got %d", invoked)
		}
		if res1.PendingApproval == nil || res1.CallOrigin != abi.MWOriginApprovalPending || res1.Response.IsError {
			t.Fatalf("expected non-error PendingApproval with origin approval_pending, got: %+v", res1)
		}
		if !strings.Contains(res1.Response.Content[0].Text, "[origin=approval_pending]") {
			t.Fatalf("expected outer post_call to unwind with approval_pending, got: %+v", res1.Response)
		}
		evs1 := audit1.snapshot()
		if len(evs1) == 0 || evs1[len(evs1)-1].EventType != "approval_pending" {
			t.Fatalf("expected approval_pending audit event, got: %+v", evs1)
		}

		// Simulate process restart via JSON round-trip of PendingApproval into brand new Engine.
		rawCheckpoint, err := json.Marshal(res1.PendingApproval)
		if err != nil {
			t.Fatal(err)
		}
		var restored pkgmw.PendingApproval
		if uErr := json.Unmarshal(rawCheckpoint, &restored); uErr != nil {
			t.Fatal(uErr)
		}

		pol2 := buildPolicy(false, gateBundle, false)
		audit2 := &recordingAuditSink{}
		eng2, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:          pol2,
			ApprovalHandler: pkgmw.FailClosedApprovalHandler{}, // handler must NOT be needed when valid grant matches!
			AuditSink:       audit2,
		})
		if err != nil {
			t.Fatalf("NewEngine 2: %v", err)
		}
		defer func() { _ = eng2.Close(ctx) }()

		grant := &pkgmw.ApprovalGrant{
			StepInstanceID:  restored.StepInstanceID,
			StepFingerprint: restored.StepFingerprint,
			Tool:            restored.Tool,
			ArgsSHA256:      restored.ArgsSHA256,
			Mode:            pkgmw.ApprovalModeApprove,
			ApprovedBy:      "alice@example.com",
		}
		res2 := eng2.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s-hitl",
			ModuleID:        "jira",
			Tool:            "jira_delete_issue",
			RawTool:         "delete_issue",
			EffectiveScopes: []string{"issues:delete"},
			Args:            restored.CanonicalArgs,
			ApprovalGrant:   grant,
		}, func(_ context.Context, finalArgs json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "deleted:" + string(finalArgs)}}}, nil
		})
		if invoked != 1 || res2.Response.IsError || res2.CallOrigin != abi.MWOriginTool {
			t.Fatalf("expected resumed call to invoke tool once, got invoked=%d res=%+v", invoked, res2)
		}
		if res2.AuditTags["approved_by"] != "alice@example.com" {
			t.Fatalf("expected approved_by audit tag, got: %+v", res2.AuditTags)
		}

		// DryRun via ApprovalGrant skips invoker, unwinds post_call, and returns plan.
		dryGrant := &pkgmw.ApprovalGrant{
			StepInstanceID:  restored.StepInstanceID,
			StepFingerprint: restored.StepFingerprint,
			Tool:            restored.Tool,
			ArgsSHA256:      restored.ArgsSHA256,
			Mode:            pkgmw.ApprovalModeDryRun,
			ApprovedBy:      "bob@example.com",
		}
		resDry := eng2.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s-hitl",
			ModuleID:        "jira",
			Tool:            "jira_delete_issue",
			RawTool:         "delete_issue",
			EffectiveScopes: []string{"issues:delete"},
			Args:            restored.CanonicalArgs,
			ApprovalGrant:   dryGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 1 {
			t.Fatalf("dry_run must NOT call ToolInvoker, invoked=%d", invoked)
		}
		if resDry.Response.IsError || resDry.CallOrigin != abi.MWOriginRespond || resDry.AuditTags["dry_run"] != "true" {
			t.Fatalf("unexpected dry_run result: %+v", resDry)
		}
		if !strings.Contains(resDry.Response.Content[0].Text, `"dry_run":true`) || !strings.Contains(resDry.Response.Content[0].Text, "[origin=respond]") {
			t.Fatalf("expected dry_run JSON plan and post_call unwind, got: %+v", resDry.Response)
		}
	})

	t.Run("adversarial tamper and bypass checks fail closed", func(t *testing.T) {
		pol := buildPolicy(false, gateBundle, false)
		eng, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:          pol,
			ApprovalHandler: &modeApprovalHandler{mode: pkgmw.ApprovalModeDefer},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = eng.Close(ctx) }()

		paused := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s-adv",
			ModuleID:        "jira",
			Tool:            "jira_delete_issue",
			RawTool:         "delete_issue",
			EffectiveScopes: []string{"issues:delete"},
			Args:            json.RawMessage(`{"issue":"PROJ-1"}`),
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			t.Fatal("invoker must not run during defer")
			return abi.CallToolResponse{}, nil
		})
		pa := paused.PendingApproval
		if pa == nil {
			t.Fatal("expected PendingApproval")
		}
		baseGrant := pkgmw.ApprovalGrant{
			StepInstanceID:  pa.StepInstanceID,
			StepFingerprint: pa.StepFingerprint,
			Tool:            pa.Tool,
			ArgsSHA256:      pa.ArgsSHA256,
			Mode:            pkgmw.ApprovalModeApprove,
			ApprovedBy:      "alice",
		}

		// 1. Mutate 1 field in Arguments -> APPROVAL_GRANT_MISMATCH.
		invoked := 0
		tamperedArgs := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s-adv",
			ModuleID:        "jira",
			Tool:            "jira_delete_issue",
			RawTool:         "delete_issue",
			EffectiveScopes: []string{"issues:delete"},
			Args:            json.RawMessage(`{"issue":"PROJ-999"}`),
			ApprovalGrant:   &baseGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 0 || !tamperedArgs.Response.IsError || !strings.Contains(tamperedArgs.Response.Error, "APPROVAL_GRANT_MISMATCH") {
			t.Fatalf("expected APPROVAL_GRANT_MISMATCH on tampered args, got: %+v", tamperedArgs)
		}

		// 2. Swap Tool name -> APPROVAL_GRANT_MISMATCH.
		tamperedTool := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s-adv",
			ModuleID:        "jira",
			Tool:            "jira_other_tool",
			RawTool:         "other_tool",
			EffectiveScopes: []string{"issues:delete"},
			Args:            pa.CanonicalArgs,
			ApprovalGrant:   &baseGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 0 || !tamperedTool.Response.IsError || !strings.Contains(tamperedTool.Response.Error, "APPROVAL_GRANT_MISMATCH") {
			t.Fatalf("expected APPROVAL_GRANT_MISMATCH on swapped tool, got: %+v", tamperedTool)
		}

		// 3. Middleware config/fingerprint change -> APPROVAL_GRANT_MISMATCH.
		engChanged, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:          buildPolicy(false, gateChangedBundle, false),
			ApprovalHandler: pkgmw.FailClosedApprovalHandler{},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = engChanged.Close(ctx) }()
		changedFP := engChanged.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s-adv",
			ModuleID:        "jira",
			Tool:            pa.Tool,
			RawTool:         pa.RawTool,
			EffectiveScopes: []string{"issues:delete"},
			Args:            pa.CanonicalArgs,
			ApprovalGrant:   &baseGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 0 || !changedFP.Response.IsError || !strings.Contains(changedFP.Response.Error, "APPROVAL_GRANT_MISMATCH") {
			t.Fatalf("expected APPROVAL_GRANT_MISMATCH on changed StepFingerprint, got: %+v", changedFP)
		}

		// 4. Enabling kill_switch at step 1 during pause blocks resume even with valid grant!
		engKS, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:          buildPolicy(true, gateBundle, false),
			ApprovalHandler: pkgmw.FailClosedApprovalHandler{},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = engKS.Close(ctx) }()
		blockedByKS := engKS.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s-adv",
			ModuleID:        "jira",
			Tool:            pa.Tool,
			RawTool:         pa.RawTool,
			EffectiveScopes: []string{"issues:delete"},
			Args:            pa.CanonicalArgs,
			ApprovalGrant:   &baseGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 0 || !blockedByKS.Response.IsError || blockedByKS.CallOrigin != abi.MWOriginDeny {
			t.Fatalf("expected kill_switch at step 1 to block resumed call, got: %+v", blockedByKS)
		}

		// 5. Second independent gate at step k+1 still pauses after step k grant is consumed.
		engTwoGates, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:          buildPolicy(false, gateBundle, true),
			ApprovalHandler: &modeApprovalHandler{mode: pkgmw.ApprovalModeDefer},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = engTwoGates.Close(ctx) }()
		resSecondGate := engTwoGates.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:       "s-adv",
			ModuleID:        "jira",
			Tool:            pa.Tool,
			RawTool:         pa.RawTool,
			EffectiveScopes: []string{"issues:delete"},
			Args:            pa.CanonicalArgs,
			ApprovalGrant:   &baseGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 0 || resSecondGate.PendingApproval == nil || resSecondGate.PendingApproval.StepInstanceID != "gate_2" {
			t.Fatalf("expected second gate gate_2 to pause after gate_1 grant, got: %+v", resSecondGate)
		}
	})
}

func TestPolicyHITLGateLifecycleAndSecurity(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "mw-dev")
	wasmPath := filepath.Join("..", "..", "dist", "fixtures", "evil-mw.wasm")
	const mwMan = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`
	outerBundle := filepath.Join(dir, "outer.mcpwm")
	mutateBundle := filepath.Join(dir, "mutate.mcpwm")
	packMiddlewareFile(t, wasmPath, mwMan, `{"mode":"post_record_origin","record_origin_in_text":true}`, keys, outerBundle)
	packMiddlewareFile(t, wasmPath, mwMan, `{"mode":"mutate_args","init_prefix":"pre:"}`, keys, mutateBundle)

	buildPolicy := func(killSwitchRO, withOuter, withMutate bool) *policy.Policy {
		var mwDefs, pipeSteps strings.Builder
		mwDefs.WriteString(`
middlewares:
  ks:
    builtin: "kill_switch"
    config:
      read_only: ` + map[bool]string{true: "true", false: "false"}[killSwitchRO])
		pipeSteps.WriteString(`
pipeline:
  - middleware: "ks"
    instance_id: "ks_step"`)
		if withOuter {
			mwDefs.WriteString(`
  outer:
    bundle: ` + jsonString(outerBundle))
			pipeSteps.WriteString(`
  - middleware: "outer"
    instance_id: "outer_step"`)
		}
		if withMutate {
			mwDefs.WriteString(`
  mut:
    bundle: ` + jsonString(mutateBundle))
			pipeSteps.WriteString(`
  - middleware: "mut"
    instance_id: "mut_step"`)
		}
		return parseTestPolicy(t, keys.PubPem, mwDefs.String()+pipeSteps.String())
	}

	t.Run("nil ApprovalHandler fails closed and emits audit event even with empty pipeline", func(t *testing.T) {
		pol := parseTestPolicy(t, keys.PubPem, "")
		audit := &recordingAuditSink{}
		eng, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:    pol,
			AuditSink: audit,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = eng.Close(ctx) }()

		invoked := 0
		res := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:          "s-nil",
			ModuleID:           "notes",
			Tool:               "notes_delete_note",
			RawTool:            "delete_note",
			EffectiveScopes:    []string{"notes:delete"},
			Args:               json.RawMessage(`{"id":"1"}`),
			PolicyApprovalRule: "scope:*:delete",
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 0 || !res.Response.IsError || res.CallOrigin != abi.MWOriginApprovalRequired {
			t.Fatalf("expected fail-closed approval_required, got invoked=%d res=%+v", invoked, res)
		}
		if !strings.Contains(res.Response.Error, "APPROVAL_REQUIRED") {
			t.Fatalf("expected APPROVAL_REQUIRED error, got %q", res.Response.Error)
		}
		evs := audit.snapshot()
		if len(evs) != 1 || evs[0].Tags["policy_hitl"] != "rejected" || evs[0].Tags["policy_hitl_rule"] != "scope:*:delete" {
			t.Fatalf("expected audit event for policy HITL gate with empty pipeline, got %+v", evs)
		}
	})

	t.Run("approve, reject, dry_run modes and request DryRun", func(t *testing.T) {
		pol := buildPolicy(false, true, false)
		for _, tc := range []struct {
			name       string
			mode       pkgmw.ApprovalMode
			reqDryRun  bool
			wantInvoke int
			wantOrigin string
			wantErr    bool
		}{
			{"approve", pkgmw.ApprovalModeApprove, false, 1, abi.MWOriginTool, false},
			{"reject", pkgmw.ApprovalModeReject, false, 0, abi.MWOriginApprovalRequired, true},
			{"dry_run decision", pkgmw.ApprovalModeDryRun, false, 0, abi.MWOriginRespond, false},
			{"approve with req.DryRun", pkgmw.ApprovalModeApprove, true, 0, abi.MWOriginRespond, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				eng, err := middleware.NewEngine(ctx, middleware.EngineConfig{
					Policy:          pol,
					ApprovalHandler: &modeApprovalHandler{mode: tc.mode, by: "reviewer"},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = eng.Close(ctx) }()

				invoked := 0
				res := eng.ExecuteCall(ctx, middleware.CallRequest{
					SessionID:          "s-mode",
					ModuleID:           "notes",
					Tool:               "notes_save_note",
					RawTool:            "save_note",
					EffectiveScopes:    []string{"notes:write"},
					Args:               json.RawMessage(`{"id":"42"}`),
					PolicyApprovalRule: "scope:*:write",
					DryRun:             tc.reqDryRun,
				}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
					invoked++
					return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "saved"}}}, nil
				})
				if invoked != tc.wantInvoke || res.CallOrigin != tc.wantOrigin || res.Response.IsError != tc.wantErr {
					t.Fatalf("unexpected result for %s: invoked=%d res=%+v", tc.name, invoked, res)
				}
				if tc.wantOrigin == abi.MWOriginRespond && !strings.Contains(res.Response.Content[0].Text, `"dry_run":true`) {
					t.Fatalf("expected dry_run response, got %+v", res.Response)
				}
			})
		}
	})

	t.Run("defer uses mutated canonical args, unwinds post_call, replays grants and rejects tampering", func(t *testing.T) {
		audit := &recordingAuditSink{}
		eng, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:          buildPolicy(false, true, true),
			ApprovalHandler: &modeApprovalHandler{mode: pkgmw.ApprovalModeDefer},
			AuditSink:       audit,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = eng.Close(ctx) }()

		invoked := 0
		res1 := eng.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:          "s-defer",
			ModuleID:           "notes",
			Tool:               "notes_save_note",
			RawTool:            "save_note",
			EffectiveScopes:    []string{"notes:write"},
			Args:               json.RawMessage(`{"id":"7","text":"hi"}`),
			PolicyApprovalRule: "scope:*:write",
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "saved"}}}, nil
		})
		if invoked != 0 || res1.PendingApproval == nil || res1.CallOrigin != abi.MWOriginApprovalPending || res1.Response.IsError {
			t.Fatalf("expected non-error approval_pending, got invoked=%d res=%+v", invoked, res1)
		}
		if res1.PendingApproval.StepInstanceID != middleware.PolicyHITLStepInstanceID {
			t.Fatalf("unexpected StepInstanceID: %q", res1.PendingApproval.StepInstanceID)
		}
		if !strings.Contains(string(res1.PendingApproval.CanonicalArgs), `"injected":"pre:ok"`) {
			t.Fatalf("expected pre_call mutated args in PendingApproval.CanonicalArgs, got %s", string(res1.PendingApproval.CanonicalArgs))
		}
		if !strings.Contains(res1.Response.Content[0].Text, "[origin=approval_pending]") {
			t.Fatalf("expected outer post_call unwind with approval_pending, got %+v", res1.Response)
		}
		evs := audit.snapshot()
		if len(evs) == 0 || evs[len(evs)-1].EventType != "approval_pending" || evs[len(evs)-1].InstanceID != middleware.PolicyHITLStepInstanceID {
			t.Fatalf("expected approval_pending audit event, got %+v", evs)
		}

		// JSON round-trip checkpoint.
		rawPA, err := json.Marshal(res1.PendingApproval)
		if err != nil {
			t.Fatal(err)
		}
		var pa pkgmw.PendingApproval
		if uErr := json.Unmarshal(rawPA, &pa); uErr != nil {
			t.Fatal(uErr)
		}

		baseGrant := pkgmw.ApprovalGrant{
			StepInstanceID:  pa.StepInstanceID,
			StepFingerprint: pa.StepFingerprint,
			Tool:            pa.Tool,
			ArgsSHA256:      pa.ArgsSHA256,
			Mode:            pkgmw.ApprovalModeApprove,
			ApprovedBy:      "alice",
		}

		// Valid Approve grant executes invoker with mutated args.
		engReplay, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:          buildPolicy(false, true, true),
			ApprovalHandler: pkgmw.FailClosedApprovalHandler{},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = engReplay.Close(ctx) }()
		var gotArgs string
		resOK := engReplay.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:          "s-defer",
			ModuleID:           "notes",
			Tool:               "notes_save_note",
			RawTool:            "save_note",
			EffectiveScopes:    []string{"notes:write"},
			Args:               json.RawMessage(`{"text":"hi","id":"7"}`), // different key order, same canonical JSON
			PolicyApprovalRule: "scope:*:write",
			ApprovalGrant:      &baseGrant,
		}, func(_ context.Context, finalArgs json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			gotArgs = string(finalArgs)
			return abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "ok"}}}, nil
		})
		if invoked != 1 || resOK.Response.IsError || resOK.CallOrigin != abi.MWOriginTool || !strings.Contains(gotArgs, `"injected":"pre:ok"`) {
			t.Fatalf("expected valid grant replay to succeed, invoked=%d gotArgs=%s res=%+v", invoked, gotArgs, resOK)
		}
		if resOK.AuditTags["policy_hitl"] != "approved" || resOK.AuditTags["approved_by"] != "alice" {
			t.Fatalf("unexpected audit tags: %+v", resOK.AuditTags)
		}

		// DryRun grant skips invoker.
		dryGrant := baseGrant
		dryGrant.Mode = pkgmw.ApprovalModeDryRun
		resDry := engReplay.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:          "s-defer",
			ModuleID:           "notes",
			Tool:               "notes_save_note",
			RawTool:            "save_note",
			EffectiveScopes:    []string{"notes:write"},
			Args:               json.RawMessage(`{"id":"7","text":"hi"}`),
			PolicyApprovalRule: "scope:*:write",
			ApprovalGrant:      &dryGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 1 || resDry.Response.IsError || resDry.CallOrigin != abi.MWOriginRespond || resDry.AuditTags["policy_hitl"] != "dry_run" {
			t.Fatalf("unexpected dry_run grant result: invoked=%d res=%+v", invoked, resDry)
		}

		// Reject grant returns approval_rejected without invoking.
		rejGrant := baseGrant
		rejGrant.Mode = pkgmw.ApprovalModeReject
		resRej := engReplay.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:          "s-defer",
			ModuleID:           "notes",
			Tool:               "notes_save_note",
			RawTool:            "save_note",
			EffectiveScopes:    []string{"notes:write"},
			Args:               json.RawMessage(`{"id":"7","text":"hi"}`),
			PolicyApprovalRule: "scope:*:write",
			ApprovalGrant:      &rejGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 1 || !resRej.Response.IsError || resRej.CallOrigin != abi.MWOriginApprovalRejected {
			t.Fatalf("unexpected reject grant result: invoked=%d res=%+v", invoked, resRej)
		}

		// TC-HITL-SEC-01: tampered arguments fail closed.
		tamperedArgs := engReplay.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:          "s-defer",
			ModuleID:           "notes",
			Tool:               "notes_save_note",
			RawTool:            "save_note",
			EffectiveScopes:    []string{"notes:write"},
			Args:               json.RawMessage(`{"id":"999","text":"hi"}`),
			PolicyApprovalRule: "scope:*:write",
			ApprovalGrant:      &baseGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 1 || !tamperedArgs.Response.IsError || !strings.Contains(tamperedArgs.Response.Error, "APPROVAL_GRANT_MISMATCH") {
			t.Fatalf("expected APPROVAL_GRANT_MISMATCH on tampered args, got: %+v", tamperedArgs)
		}

		// Swapped tool name fails closed.
		swappedTool := engReplay.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:          "s-defer",
			ModuleID:           "notes",
			Tool:               "notes_other_note",
			RawTool:            "other_note",
			EffectiveScopes:    []string{"notes:write"},
			Args:               json.RawMessage(`{"id":"7","text":"hi"}`),
			PolicyApprovalRule: "scope:*:write",
			ApprovalGrant:      &baseGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 1 || !swappedTool.Response.IsError || !strings.Contains(swappedTool.Response.Error, "APPROVAL_GRANT_MISMATCH") {
			t.Fatalf("expected APPROVAL_GRANT_MISMATCH on swapped tool, got: %+v", swappedTool)
		}

		// Tampered StepInstanceID fails closed.
		badStepGrant := baseGrant
		badStepGrant.StepInstanceID = "other:step"
		badStep := engReplay.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:          "s-defer",
			ModuleID:           "notes",
			Tool:               "notes_save_note",
			RawTool:            "save_note",
			EffectiveScopes:    []string{"notes:write"},
			Args:               json.RawMessage(`{"id":"7","text":"hi"}`),
			PolicyApprovalRule: "scope:*:write",
			ApprovalGrant:      &badStepGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 1 || !badStep.Response.IsError || !strings.Contains(badStep.Response.Error, "APPROVAL_GRANT_MISMATCH") {
			t.Fatalf("expected APPROVAL_GRANT_MISMATCH on tampered StepInstanceID, got: %+v", badStep)
		}

		// TC-HITL-SEC-02: changed PolicyApprovalRule changes StepFingerprint and fails closed.
		changedRule := engReplay.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:          "s-defer",
			ModuleID:           "notes",
			Tool:               "notes_save_note",
			RawTool:            "save_note",
			EffectiveScopes:    []string{"notes:write"},
			Args:               json.RawMessage(`{"id":"7","text":"hi"}`),
			PolicyApprovalRule: "tool:save_note",
			ApprovalGrant:      &baseGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 1 || !changedRule.Response.IsError || !strings.Contains(changedRule.Response.Error, "APPROVAL_GRANT_MISMATCH") {
			t.Fatalf("expected APPROVAL_GRANT_MISMATCH on changed PolicyApprovalRule, got: %+v", changedRule)
		}

		// TC-HITL-SEC-04: kill_switch pre_call blocks replay even with valid policy:hitl grant.
		engKS, err := middleware.NewEngine(ctx, middleware.EngineConfig{
			Policy:          buildPolicy(true, true, true),
			ApprovalHandler: pkgmw.FailClosedApprovalHandler{},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = engKS.Close(ctx) }()
		blockedByKS := engKS.ExecuteCall(ctx, middleware.CallRequest{
			SessionID:          "s-defer",
			ModuleID:           "notes",
			Tool:               "notes_save_note",
			RawTool:            "save_note",
			EffectiveScopes:    []string{"notes:write"},
			Args:               json.RawMessage(`{"id":"7","text":"hi"}`),
			PolicyApprovalRule: "scope:*:write",
			ApprovalGrant:      &baseGrant,
		}, func(_ context.Context, _ json.RawMessage) (abi.CallToolResponse, error) {
			invoked++
			return abi.CallToolResponse{}, nil
		})
		if invoked != 1 || !blockedByKS.Response.IsError || blockedByKS.CallOrigin != abi.MWOriginDeny {
			t.Fatalf("expected kill_switch to block resumed call, got invoked=%d res=%+v", invoked, blockedByKS)
		}
	})
}
