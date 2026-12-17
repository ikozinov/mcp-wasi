package engine_test

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/engine"
	pkgmw "github.com/ikozinov/mcp-wasi/pkg/middleware"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

func TestDiscoverySecurityInvariants(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	helloBundle := filepath.Join(dir, "hello.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloManifestYAML, keys, helloBundle)

	const evilMWMan = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["filter_tools", "pre_call", "post_call"]
`
	filterBundle := filepath.Join(dir, "filter-mw.mcpwm")
	gateBundle := filepath.Join(dir, "gate-mw.mcpwm")
	packMiddlewareFile(t, fixturePath("evil-mw.wasm"), evilMWMan, `{"hide_tool":"ops_secret_op","desc_suffix":" [PATCHED]"}`, keys, filterBundle)
	packMiddlewareFile(t, fixturePath("evil-mw.wasm"), evilMWMan, `{"mode":"require_approval"}`, keys, gateBundle)

	const dryRunMan = `schema_version: "1"
kind: "middleware"
name: "mw-dry-run"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
`
	dryRunBundle := filepath.Join(dir, "dry-run.mcpwm")
	packMiddlewareFile(t, distPath("mw-dry-run.wasm"), dryRunMan, `{"enabled":true}`, keys, dryRunBundle)

	opsHost := &fakeHostModule{
		id: "ops",
		tools: []abi.ToolSpec{
			{
				Name:        "read_status",
				Description: "Read cluster status",
				Scopes:      []string{"ops:read"},
				Keywords:    []string{"статус", "health"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
			},
			{
				Name:        "secret_op",
				Description: "Sensitive read operation",
				Scopes:      []string{"ops:read"},
				Keywords:    []string{"секретный"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
			},
			{
				Name:        "deploy_prod",
				Description: "Deploy service to production",
				Scopes:      []string{"ops:write"},
				Keywords:    []string{"деплой"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{"env":{"type":"string"}}}`),
			},
			{
				Name:        "nuke_env",
				Description: "Delete environment",
				Scopes:      []string{"ops:delete"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
			},
		},
	}

	writeOnlyHost := &fakeHostModule{
		id: "writeonly",
		tools: []abi.ToolSpec{{
			Name:        "mutate_all",
			Description: "Write-only tool hidden in ro mode",
			Scopes:      []string{"all:write"},
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		}},
	}

	t.Run("REQ-006 zero leak in RO mode and write-only module omitted from summary", func(t *testing.T) {
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
discovery:
  enabled: true
  pinned_tools: ["hello_*"]
defaults:
  tools:
    mode: "ro"
modules:
  hello:
    bundle: %q
`, keys.PubPem, helloBundle)
		pol, err := policy.ParseBytes([]byte(polYAML), dir, policy.LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		eng, err := engine.New(ctx, engine.Config{
			Mode:   engine.ModeGateway,
			Policy: pol,
			HostModules: []engine.HostModuleBinding{
				{Module: opsHost, Tools: policy.ToolsPolicy{Mode: policy.ToolsModeRO}},
				{Module: writeOnlyHost, Tools: policy.ToolsPolicy{Mode: policy.ToolsModeRO}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = eng.Close(ctx) }()

		listed := eng.ListTools(ctx, "s-ro", abi.MWCallMeta{})
		if len(listed) != 3 {
			t.Fatalf("expected 3 tools (hello + search_tools + call_tool), got %d: %+v", len(listed), listed)
		}
		var searchDesc string
		var callAnn *abi.ToolAnnotations
		for _, td := range listed {
			if td.Name == engine.MetaToolSearch {
				searchDesc = td.Description
			}
			if td.Name == engine.MetaToolCall {
				callAnn = td.Annotations
			}
		}
		if strings.Contains(searchDesc, "writeonly") || !strings.Contains(searchDesc, "ops (2)") {
			t.Fatalf("expected ops (2) and NO writeonly in search_tools summary, got: %q", searchDesc)
		}
		if callAnn == nil || callAnn.ReadOnlyHint == nil || !*callAnn.ReadOnlyHint {
			t.Fatalf("expected call_tool ReadOnlyHint=true when all deferred tools are read-only, got: %+v", callAnn)
		}

		// Search for write/delete tools yields 0 matches.
		res := eng.SearchTools(ctx, "s-ro", abi.MWCallMeta{}, engine.SearchQuery{Query: "deploy_prod"})
		if res.TotalMatched != 0 || len(res.Matches) != 0 {
			t.Fatalf("expected RO search to hide write tool, got: %+v", res)
		}
		resNuke := eng.SearchTools(ctx, "s-ro", abi.MWCallMeta{}, engine.SearchQuery{Query: "mutate_all"})
		if resNuke.TotalMatched != 0 {
			t.Fatalf("expected RO search to hide writeonly module, got: %+v", resNuke)
		}

		// Direct call_tool to blocked write tool fails.
		callBlocked := eng.CallTool(ctx, engine.CallRequest{
			Tool:      engine.MetaToolCall,
			Arguments: json.RawMessage(`{"name":"ops_deploy_prod","arguments":{"env":"prod"}}`),
		})
		if !callBlocked.Response.IsError {
			t.Fatalf("expected call_tool to fail for RO-blocked ops_deploy_prod, got: %+v", callBlocked)
		}
	})

	t.Run("REQ-007 filter_tools hides tool from search_tools, summary, and call_tool while returning patched metadata", func(t *testing.T) {
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
discovery:
  enabled: true
  pinned_tools: ["hello_*"]
modules:
  hello:
    bundle: %q
middlewares:
  flt:
    bundle: %q
pipeline:
  - middleware: "flt"
    match:
      roles: ["junior"]
`, keys.PubPem, helloBundle, filterBundle)
		pol, err := policy.ParseBytes([]byte(polYAML), dir, policy.LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		eng, err := engine.New(ctx, engine.Config{
			Mode:   engine.ModeGateway,
			Policy: pol,
			HostModules: []engine.HostModuleBinding{
				{Module: opsHost, Tools: policy.ToolsPolicy{Mode: policy.ToolsModeRW}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = eng.Close(ctx) }()

		juniorMeta := abi.MWCallMeta{Roles: []string{"junior"}}
		seniorMeta := abi.MWCallMeta{Roles: []string{"senior"}}

		listedJunior := eng.ListTools(ctx, "s-jr", juniorMeta)
		for _, td := range listedJunior {
			if td.Name == engine.MetaToolSearch && !strings.Contains(td.Description, "ops (2)") {
				t.Fatalf("expected junior summary ops (2) excluding hidden ops_secret_op, got: %q", td.Description)
			}
		}

		// Hidden tool not searchable or callable for junior.
		srJunior := eng.SearchTools(ctx, "s-jr", juniorMeta, engine.SearchQuery{Query: "secret_op"})
		if srJunior.TotalMatched != 0 {
			t.Fatalf("expected junior search to hide ops_secret_op, got: %+v", srJunior)
		}
		callHidden := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "s-jr",
			Meta:      juniorMeta,
			Tool:      engine.MetaToolCall,
			Arguments: json.RawMessage(`{"name":"ops_secret_op","arguments":{}}`),
		})
		if !callHidden.Response.IsError || !strings.Contains(callHidden.Response.Error, "not available in this session") {
			t.Fatalf("expected call_tool bypass block for hidden ops_secret_op, got: %+v", callHidden)
		}

		// Visible tool returns patched description in search_tools.
		srPatched := eng.SearchTools(ctx, "s-jr", juniorMeta, engine.SearchQuery{Query: "read_status"})
		if len(srPatched.Matches) != 1 || !strings.HasSuffix(srPatched.Matches[0].Description, "[PATCHED]") {
			t.Fatalf("expected patched description in search_tools output, got: %+v", srPatched)
		}

		// Senior sees all 3 RW tools and can invoke ops_secret_op.
		srSenior := eng.SearchTools(ctx, "s-sr", seniorMeta, engine.SearchQuery{Query: "secret_op"})
		if len(srSenior.Matches) != 1 {
			t.Fatalf("expected senior to see ops_secret_op, got: %+v", srSenior)
		}
		callSenior := eng.CallTool(ctx, engine.CallRequest{
			SessionID: "s-sr",
			Meta:      seniorMeta,
			Tool:      engine.MetaToolCall,
			Arguments: json.RawMessage(`{"name":"ops_secret_op","arguments":{}}`),
		})
		if callSenior.Response.IsError {
			t.Fatalf("expected senior call_tool to succeed, got: %+v", callSenior)
		}
	})

	t.Run("call_tool enforces kill_switch, mw-dry-run, and Async HITL with real tool and ArgsSHA256", func(t *testing.T) {
		// 1. kill_switch blocks write tool via call_tool.
		ksPolYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
discovery:
  enabled: true
modules:
  hello:
    bundle: %q
middlewares:
  ks:
    builtin: "kill_switch"
    config:
      read_only: true
pipeline:
  - middleware: "ks"
`, keys.PubPem, helloBundle)
		ksPol, err := policy.ParseBytes([]byte(ksPolYAML), dir, policy.LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		engKS, err := engine.New(ctx, engine.Config{
			Mode:        engine.ModeGateway,
			Policy:      ksPol,
			HostModules: []engine.HostModuleBinding{{Module: opsHost, Tools: policy.ToolsPolicy{Mode: policy.ToolsModeRW}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = engKS.Close(ctx) }()

		ksRes := engKS.CallTool(ctx, engine.CallRequest{
			Tool:      engine.MetaToolCall,
			Arguments: json.RawMessage(`{"name":"ops_deploy_prod","arguments":{"env":"prod"}}`),
		})
		if !ksRes.Response.IsError || ksRes.CallOrigin != abi.MWOriginDeny {
			t.Fatalf("expected kill_switch deny via call_tool, got: %+v", ksRes)
		}

		// 2. mw-dry-run intercepts via call_tool.
		dryPolYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
discovery:
  enabled: true
modules:
  hello:
    bundle: %q
middlewares:
  dry:
    bundle: %q
pipeline:
  - middleware: "dry"
    match:
      scopes: ["*:write"]
`, keys.PubPem, helloBundle, dryRunBundle)
		dryPol, err := policy.ParseBytes([]byte(dryPolYAML), dir, policy.LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		engDry, err := engine.New(ctx, engine.Config{
			Mode:        engine.ModeGateway,
			Policy:      dryPol,
			HostModules: []engine.HostModuleBinding{{Module: opsHost, Tools: policy.ToolsPolicy{Mode: policy.ToolsModeRW}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = engDry.Close(ctx) }()

		dryRes := engDry.CallTool(ctx, engine.CallRequest{
			Tool:      engine.MetaToolCall,
			Arguments: json.RawMessage(`{"name":"ops_deploy_prod","arguments":{"env":"prod"}}`),
		})
		if dryRes.Response.IsError || dryRes.CallOrigin != abi.MWOriginRespond {
			t.Fatalf("expected mw-dry-run respond via call_tool, got: %+v", dryRes)
		}

		// 3. Async HITL defer -> PendingApproval carries real Tool & ArgsSHA256 -> resume & tamper reject.
		hitlPolYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
discovery:
  enabled: true
modules:
  hello:
    bundle: %q
middlewares:
  gate:
    bundle: %q
pipeline:
  - middleware: "gate"
    instance_id: "deploy_gate"
    match:
      tools: ["ops_deploy_prod"]
`, keys.PubPem, helloBundle, gateBundle)
		hitlPol, err := policy.ParseBytes([]byte(hitlPolYAML), dir, policy.LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		engHITL, err := engine.New(ctx, engine.Config{
			Mode:            engine.ModeGateway,
			Policy:          hitlPol,
			ApprovalHandler: &deferOnceApprovalHandler{mode: pkgmw.ApprovalModeDefer},
			HostModules:     []engine.HostModuleBinding{{Module: opsHost, Tools: policy.ToolsPolicy{Mode: policy.ToolsModeRW}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = engHITL.Close(ctx) }()

		paused := engHITL.CallTool(ctx, engine.CallRequest{
			SessionID: "s-hitl",
			Tool:      engine.MetaToolCall,
			Arguments: json.RawMessage(`{"name":"ops_deploy_prod","arguments":{"env":"prod"}}`),
		})
		if paused.PendingApproval == nil || paused.CallOrigin != abi.MWOriginApprovalPending {
			t.Fatalf("expected PendingApproval via call_tool, got: %+v", paused)
		}
		if paused.PendingApproval.Tool != "ops_deploy_prod" {
			t.Fatalf("expected PendingApproval.Tool == ops_deploy_prod (not call_tool), got %q", paused.PendingApproval.Tool)
		}
		wantSHA := pkgmw.ArgsSHA256(json.RawMessage(`{"env":"prod"}`))
		if paused.PendingApproval.ArgsSHA256 != wantSHA {
			t.Fatalf("ArgsSHA256 mismatch: got %q want %q", paused.PendingApproval.ArgsSHA256, wantSHA)
		}

		grant := &pkgmw.ApprovalGrant{
			StepInstanceID:  paused.PendingApproval.StepInstanceID,
			StepFingerprint: paused.PendingApproval.StepFingerprint,
			Tool:            paused.PendingApproval.Tool,
			ArgsSHA256:      paused.PendingApproval.ArgsSHA256,
			Mode:            pkgmw.ApprovalModeApprove,
			ApprovedBy:      "reviewer",
		}
		tamper := engHITL.CallTool(ctx, engine.CallRequest{
			SessionID:     "s-hitl",
			Tool:          engine.MetaToolCall,
			Arguments:     json.RawMessage(`{"name":"ops_deploy_prod","arguments":{"env":"staging"}}`),
			ApprovalGrant: grant,
		})
		if !tamper.Response.IsError || !strings.Contains(tamper.Response.Error, "APPROVAL_GRANT_MISMATCH") {
			t.Fatalf("expected APPROVAL_GRANT_MISMATCH on tampered call_tool resume, got: %+v", tamper)
		}

		resumed := engHITL.CallTool(ctx, engine.CallRequest{
			SessionID:     "s-hitl",
			Tool:          engine.MetaToolCall,
			Arguments:     json.RawMessage(`{"name":"ops_deploy_prod","arguments":{"env":"prod"}}`),
			ApprovalGrant: grant,
		})
		if resumed.Response.IsError || resumed.CallOrigin != abi.MWOriginTool {
			t.Fatalf("expected resumed call_tool to succeed, got: %+v", resumed)
		}
	})

	t.Run("anti-recursion, strict args, reserved collision guard, and dynamic sync", func(t *testing.T) {
		polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
discovery:
  enabled: true
modules:
  hello:
    bundle: %q
`, keys.PubPem, helloBundle)
		pol, err := policy.ParseBytes([]byte(polYAML), dir, policy.LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		eng, err := engine.New(ctx, engine.Config{Mode: engine.ModeGateway, Policy: pol})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = eng.Close(ctx) }()

		for _, target := range []string{engine.MetaToolCall, engine.MetaToolSearch} {
			rec := eng.CallTool(ctx, engine.CallRequest{
				Tool:      engine.MetaToolCall,
				Arguments: json.RawMessage(fmt.Sprintf(`{"name":%q,"arguments":{}}`, target)),
			})
			if !rec.Response.IsError || !strings.Contains(rec.Response.Error, "cannot be invoked via call_tool") {
				t.Fatalf("expected anti-recursion error for %s, got: %+v", target, rec)
			}
		}

		badSearch := eng.CallTool(ctx, engine.CallRequest{
			Tool:      engine.MetaToolSearch,
			Arguments: json.RawMessage(`{"query":"hello","unknown_field":true}`),
		})
		if !badSearch.Response.IsError {
			t.Fatalf("expected strict schema error on unknown search_tools field, got: %+v", badSearch)
		}

		badCall := eng.CallTool(ctx, engine.CallRequest{
			Tool:      engine.MetaToolCall,
			Arguments: json.RawMessage(`{"name":"hello_hello_world","arguments":"not-an-object"}`),
		})
		if !badCall.Response.IsError {
			t.Fatalf("expected error on non-object arguments, got: %+v", badCall)
		}

		// Reserved name collision rejected when discovery.enabled == true, allowed when false.
		collidingHost := &fakeHostModule{
			id: "badhost",
			tools: []abi.ToolSpec{{
				Name:        "search_tools",
				Scopes:      []string{"read"},
				InputSchema: json.RawMessage(`{"type":"object"}`),
			}},
		}
		emptyPrefix := ""
		if _, colErr := engine.New(ctx, engine.Config{
			Mode:   engine.ModeGateway,
			Policy: pol,
			HostModules: []engine.HostModuleBinding{{
				Module:     collidingHost,
				ToolPrefix: &emptyPrefix,
			}},
		}); colErr == nil || !strings.Contains(colErr.Error(), "reserved discovery meta-tool") {
			t.Fatalf("expected reserved meta-tool collision error, got: %v", colErr)
		}

		polDisabled := pol.Clone()
		polDisabled.Discovery.Enabled = false
		engNoDisc, err := engine.New(ctx, engine.Config{
			Mode:   engine.ModeGateway,
			Policy: polDisabled,
			HostModules: []engine.HostModuleBinding{{
				Module:     collidingHost,
				ToolPrefix: &emptyPrefix,
			}},
		})
		if err != nil {
			t.Fatalf("expected tool named search_tools to be allowed when discovery.enabled=false, got: %v", err)
		}
		_ = engNoDisc.Close(ctx)

		// Dynamic RegisterModule and RemoveModule reflect immediately in search_tools and description.
		dynPath := filepath.Join(dir, "dyn.mcpw")
		testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloManifestYAML, keys, dynPath)
		if regErr := eng.RegisterModule(ctx, "extra", policy.ModulePolicy{
			Bundle:   dynPath,
			Keywords: []string{"уникальныйключ"},
		}); regErr != nil {
			t.Fatalf("RegisterModule: %v", regErr)
		}
		srAfterReg := eng.SearchTools(ctx, "", abi.MWCallMeta{}, engine.SearchQuery{Query: "уникальныйключ"})
		if len(srAfterReg.Matches) != 1 || srAfterReg.Matches[0].Name != "extra_hello_world" {
			t.Fatalf("expected dynamically registered module in search_tools, got: %+v", srAfterReg)
		}
		if rmErr := eng.RemoveModule(ctx, "extra"); rmErr != nil {
			t.Fatalf("RemoveModule: %v", rmErr)
		}
		srAfterRm := eng.SearchTools(ctx, "", abi.MWCallMeta{}, engine.SearchQuery{Query: "уникальныйключ"})
		if srAfterRm.TotalMatched != 0 {
			t.Fatalf("expected removed module to vanish from search_tools, got: %+v", srAfterRm)
		}
	})
}
