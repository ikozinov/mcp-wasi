package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/engine"
	pkgmw "github.com/ikozinov/mcp-wasi/pkg/middleware"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

type e2eCountingApprovalHandler struct {
	mu    sync.Mutex
	mode  pkgmw.ApprovalMode
	calls int
}

func (h *e2eCountingApprovalHandler) RequestApproval(_ context.Context, _ pkgmw.ApprovalRequest) (pkgmw.ApprovalDecision, error) {
	h.mu.Lock()
	h.calls++
	mode := h.mode
	h.mu.Unlock()
	return pkgmw.ApprovalDecision{Mode: mode}, nil
}

func (h *e2eCountingApprovalHandler) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls
}

type e2eRecordingNotesHost struct {
	mu     sync.Mutex
	called []string
}

func (*e2eRecordingNotesHost) ID() string { return "notes" }

func (*e2eRecordingNotesHost) Describe() abi.DescribeResponse {
	return abi.DescribeResponse{
		Name:    "notes",
		Version: "1.0.0",
		Tools: []abi.ToolSpec{
			{
				Name:        "read_note",
				Description: "Read a note",
				Scopes:      []string{"notes:read"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`),
			},
			{
				Name:        "save_note",
				Description: "Save a note",
				Scopes:      []string{"notes:write"},
				InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"},"body":{"type":"string"}}}`),
			},
		},
	}
}

func (h *e2eRecordingNotesHost) CallTool(_ context.Context, req abi.CallToolRequest) (abi.CallToolResponse, error) {
	h.mu.Lock()
	h.called = append(h.called, req.Name+":"+string(req.Arguments))
	h.mu.Unlock()
	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{
			Type: "text",
			Text: fmt.Sprintf("notes:%s:ok", req.Name),
		}},
	}, nil
}

func TestDeclarativePolicyHITLGateE2E(t *testing.T) {
	ctx := t.Context()
	repoRoot := embedRepoRoot(t)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "hitl-e2e")

	evilBundle := filepath.Join(dir, "evil.mcpw")
	const evilManifest = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "1.0.0"
abi_version: 1
capabilities:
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
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "fixtures", "evil-module.wasm"), evilManifest, keys, evilBundle)

	workDir := filepath.Join(dir, "work")
	if err := os.MkdirAll(workDir, 0o750); err != nil {
		t.Fatal(err)
	}

	buildPolicy := func(approvalScopes, approvalTools string, discovery bool) *policy.Policy {
		discYAML := ""
		if discovery {
			discYAML = "discovery:\n  enabled: true\n"
		}
		raw := fmt.Sprintf(`version: "1"
trusted_keys:
  hitl-e2e:
    algorithm: ed25519
    public_key_file: %q
%sdefaults:
  tools:
    mode: "rw"
    approval_scopes: %s
    approval_tools: %s
modules:
  gated:
    bundle: %q
    fs:
      mounts:
        - host_path: %q
          guest_path: "/work"
          mode: "rw"
  sandbox:
    bundle: %q
    fs:
      mounts:
        - host_path: %q
          guest_path: "/work"
          mode: "rw"
    tools:
      approval_scopes: []
      approval_tools: []
`, keys.PubPem, discYAML, approvalScopes, approvalTools, evilBundle, workDir, evilBundle, workDir)
		pol, err := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{})
		if err != nil {
			t.Fatalf("ParseBytes: %v", err)
		}
		return pol
	}

	compCache := engine.NewCompilationCache()
	defer func() { _ = compCache.Close(ctx) }()

	// 1. Batch defer 3 calls (HostModule tool match, HostModule scope match, .mcpw scope match),
	//    while sandbox .mcpw with approval_scopes: [] runs immediately.
	pol1 := buildPolicy(`["*:write","*:delete"]`, `["read_note"]`, false)
	audit1 := &e2eAuditSink{}
	appHandler := &e2eCountingApprovalHandler{mode: pkgmw.ApprovalModeDefer}
	notes1 := &e2eRecordingNotesHost{}

	eng1, err := engine.New(ctx, engine.Config{
		Mode:             engine.ModeGateway,
		Policy:           pol1,
		CompilationCache: compCache,
		ApprovalHandler:  appHandler,
		AuditSink:        audit1,
		HostModules:      []engine.HostModuleBinding{{Module: notes1}},
	})
	if err != nil {
		t.Fatalf("engine.New 1: %v", err)
	}

	sbRes := eng1.CallTool(ctx, engine.CallRequest{
		SessionID: "s1",
		Tool:      "sandbox_evil_write_file",
		Arguments: json.RawMessage(`{"path":"/work/sb.txt","content":"sandbox"}`),
	})
	if sbRes.Response.IsError || sbRes.CallOrigin != abi.MWOriginTool || appHandler.count() != 0 {
		t.Fatalf("expected sandbox override to execute without HITL, res=%+v calls=%d", sbRes, appHandler.count())
	}

	batch := []engine.CallRequest{
		{SessionID: "s1", Tool: "notes_read_note", Arguments: json.RawMessage(`{"id":"r1"}`)},
		{SessionID: "s1", Tool: "notes_save_note", Arguments: json.RawMessage(`{"id":"w1","body":"hello"}`)},
		{SessionID: "s1", Tool: "gated_evil_write_file", Arguments: json.RawMessage(`{"path":"/work/gated.txt","content":"approved"}`)},
	}
	var checkpoints []pkgmw.PendingApproval
	for _, req := range batch {
		res := eng1.CallTool(ctx, req)
		if res.PendingApproval == nil || res.CallOrigin != abi.MWOriginApprovalPending || res.Response.IsError {
			t.Fatalf("expected approval_pending for %s, got %+v", req.Tool, res)
		}
		raw, mErr := json.Marshal(res.PendingApproval)
		if mErr != nil {
			t.Fatal(mErr)
		}
		var pa pkgmw.PendingApproval
		if uErr := json.Unmarshal(raw, &pa); uErr != nil {
			t.Fatal(uErr)
		}
		checkpoints = append(checkpoints, pa)
	}
	if checkpoints[0].StepInstanceID != "policy:hitl" || checkpoints[1].StepInstanceID != "policy:hitl" || checkpoints[2].StepInstanceID != "policy:hitl" {
		t.Fatalf("unexpected StepInstanceIDs: %+v", checkpoints)
	}
	if _, statErr := os.Stat(filepath.Join(workDir, "gated.txt")); !os.IsNotExist(statErr) {
		t.Fatal("gated_evil_write_file must not execute on defer")
	}
	_ = eng1.Close(ctx)

	pendingAudits := 0
	for _, ev := range audit1.snapshot() {
		if ev.EventType == "approval_pending" && ev.InstanceID == "policy:hitl" {
			pendingAudits++
		}
	}
	if pendingAudits != 3 {
		t.Fatalf("expected 3 approval_pending audit events, got %d", pendingAudits)
	}

	// 2. Restart into fresh Engine and selectively replay 2 of 3 (notes_save_note + gated_evil_write_file).
	notes2 := &e2eRecordingNotesHost{}
	audit2 := &e2eAuditSink{}
	eng2, err := engine.New(ctx, engine.Config{
		Mode:             engine.ModeGateway,
		Policy:           pol1,
		CompilationCache: compCache,
		ApprovalHandler:  pkgmw.FailClosedApprovalHandler{},
		AuditSink:        audit2,
		HostModules:      []engine.HostModuleBinding{{Module: notes2}},
	})
	if err != nil {
		t.Fatalf("engine.New 2: %v", err)
	}
	defer func() { _ = eng2.Close(ctx) }()

	for _, idx := range []int{1, 2} {
		pa := checkpoints[idx]
		res := eng2.CallTool(ctx, engine.CallRequest{
			SessionID: "s1",
			Tool:      pa.Tool,
			Arguments: pa.CanonicalArgs,
			ApprovalGrant: &pkgmw.ApprovalGrant{
				StepInstanceID:  pa.StepInstanceID,
				StepFingerprint: pa.StepFingerprint,
				Tool:            pa.Tool,
				ArgsSHA256:      pa.ArgsSHA256,
				Mode:            pkgmw.ApprovalModeApprove,
				ApprovedBy:      "e2e-operator",
			},
		})
		if res.Response.IsError || res.CallOrigin != abi.MWOriginTool {
			t.Fatalf("expected replay[%d] to succeed, got %+v", idx, res)
		}
	}
	if len(notes2.called) != 1 || !strings.HasPrefix(notes2.called[0], "save_note:") {
		t.Fatalf("expected only save_note replayed on HostModule, got %v", notes2.called)
	}
	if data, rErr := os.ReadFile(filepath.Join(workDir, "gated.txt")); rErr != nil || string(data) != "approved" {
		t.Fatalf("expected gated.txt=approved, err=%v data=%q", rErr, string(data))
	}

	// 3. Security checks: args tamper & nil ApprovalHandler fail-closed.
	paSave := checkpoints[1]
	tampered := eng2.CallTool(ctx, engine.CallRequest{
		SessionID: "s1",
		Tool:      paSave.Tool,
		Arguments: json.RawMessage(`{"id":"tampered","body":"hello"}`),
		ApprovalGrant: &pkgmw.ApprovalGrant{
			StepInstanceID:  paSave.StepInstanceID,
			StepFingerprint: paSave.StepFingerprint,
			Tool:            paSave.Tool,
			ArgsSHA256:      paSave.ArgsSHA256,
			Mode:            pkgmw.ApprovalModeApprove,
			ApprovedBy:      "attacker",
		},
	})
	if !tampered.Response.IsError || !strings.Contains(tampered.Response.Error, "APPROVAL_GRANT_MISMATCH") {
		t.Fatalf("expected APPROVAL_GRANT_MISMATCH on tampered args, got %+v", tampered)
	}

	// 4. Policy profile change invalidates StepFingerprint even with identical args & tool.
	engChanged, err := engine.New(ctx, engine.Config{
		Mode:             engine.ModeGateway,
		Policy:           buildPolicy(`[]`, `["save_note"]`, false),
		CompilationCache: compCache,
		ApprovalHandler:  pkgmw.FailClosedApprovalHandler{},
		HostModules:      []engine.HostModuleBinding{{Module: &e2eRecordingNotesHost{}}},
	})
	if err != nil {
		t.Fatalf("engine.New changed: %v", err)
	}
	defer func() { _ = engChanged.Close(ctx) }()
	changedFP := engChanged.CallTool(ctx, engine.CallRequest{
		SessionID: "s1",
		Tool:      paSave.Tool,
		Arguments: paSave.CanonicalArgs,
		ApprovalGrant: &pkgmw.ApprovalGrant{
			StepInstanceID:  paSave.StepInstanceID,
			StepFingerprint: paSave.StepFingerprint,
			Tool:            paSave.Tool,
			ArgsSHA256:      paSave.ArgsSHA256,
			Mode:            pkgmw.ApprovalModeApprove,
			ApprovedBy:      "e2e-operator",
		},
	})
	if !changedFP.Response.IsError || !strings.Contains(changedFP.Response.Error, "APPROVAL_GRANT_MISMATCH") {
		t.Fatalf("expected APPROVAL_GRANT_MISMATCH on policy rule change, got %+v", changedFP)
	}

	// 5. Discovery call_tool parity with ApprovalHandler == nil (fail-closed) and valid grant.
	engDisc, err := engine.New(ctx, engine.Config{
		Mode:             engine.ModeGateway,
		Policy:           buildPolicy(`["*:write","*:delete"]`, `["read_note"]`, true),
		CompilationCache: compCache,
		HostModules:      []engine.HostModuleBinding{{Module: &e2eRecordingNotesHost{}}},
	})
	if err != nil {
		t.Fatalf("engine.New discovery: %v", err)
	}
	defer func() { _ = engDisc.Close(ctx) }()

	discFail := engDisc.CallTool(ctx, engine.CallRequest{
		Tool:      engine.MetaToolCall,
		Arguments: json.RawMessage(`{"name":"notes_save_note","arguments":{"id":"w1","body":"hello"}}`),
	})
	if !discFail.Response.IsError || discFail.CallOrigin != abi.MWOriginApprovalRequired {
		t.Fatalf("expected fail-closed approval_required via discovery call_tool, got %+v", discFail)
	}

	discOK := engDisc.CallTool(ctx, engine.CallRequest{
		Tool:      engine.MetaToolCall,
		Arguments: json.RawMessage(`{"name":"notes_save_note","arguments":{"id":"w1","body":"hello"}}`),
		ApprovalGrant: &pkgmw.ApprovalGrant{
			StepInstanceID:  paSave.StepInstanceID,
			StepFingerprint: paSave.StepFingerprint,
			Tool:            paSave.Tool,
			ArgsSHA256:      paSave.ArgsSHA256,
			Mode:            pkgmw.ApprovalModeApprove,
			ApprovedBy:      "e2e-operator",
		},
	})
	if discOK.Response.IsError || discOK.CallOrigin != abi.MWOriginTool {
		t.Fatalf("expected discovery call_tool replay to succeed, got %+v", discOK)
	}
}
