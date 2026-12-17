package middleware_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/middleware"
)

func TestPublicMiddlewareHooks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("FailClosedApprovalHandler formats risk and summary", func(t *testing.T) {
		dec, err := (middleware.FailClosedApprovalHandler{}).RequestApproval(ctx, middleware.ApprovalRequest{
			Reason: "dangerous write",
			Approval: &abi.MWApprovalContext{
				RiskLevel: "high",
				Summary:   "delete prod table",
			},
		})
		if err != nil {
			t.Fatalf("RequestApproval: %v", err)
		}
		if dec.Approved || dec.Code != "APPROVAL_REQUIRED" || !strings.Contains(dec.Message, "high") || !strings.Contains(dec.Message, "delete prod table") {
			t.Fatalf("unexpected decision: %+v", dec)
		}
	})

	t.Run("BuildCacheKey and CanonicalJSON are deterministic across key order", func(t *testing.T) {
		k1 := middleware.BuildCacheKey(middleware.CacheKeyInput{
			ModuleID:        "mod",
			RawTool:         "run",
			Args:            json.RawMessage(`{"b":2,"a":1}`),
			EffectiveScopes: []string{"write", "read"},
			Meta:            abi.MWCallMeta{TenantID: "t1", Taints: []string{"z", "a"}},
			StepFingerprints: []middleware.StepFingerprint{
				{InstanceID: "s1", Fingerprint: "fp1"},
			},
		})
		k2 := middleware.BuildCacheKey(middleware.CacheKeyInput{
			ModuleID:        "mod",
			RawTool:         "run",
			Args:            json.RawMessage(`{"a": 1, "b": 2}`),
			EffectiveScopes: []string{"read", "write"},
			Meta:            abi.MWCallMeta{TenantID: "t1", Taints: []string{"a", "z"}},
			StepFingerprints: []middleware.StepFingerprint{
				{InstanceID: "s1", Fingerprint: "fp1"},
			},
		})
		if k1 == "" || k1 != k2 {
			t.Fatalf("expected identical deterministic keys, got %q vs %q", k1, k2)
		}
		if got := string(middleware.CanonicalJSON(nil)); got != `{}` {
			t.Fatalf("expected empty JSON object for nil, got %q", got)
		}
	})

	t.Run("NoopCache, NoopSpillStore, and SlogAuditSink", func(t *testing.T) {
		var c middleware.NoopCache
		c.Set(ctx, "k", abi.CallToolResponse{}, 10)
		if _, ok := c.Get(ctx, "k"); ok {
			t.Fatal("NoopCache should never hit")
		}

		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, nil))

		resp := abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "ok"}}}
		out, err := (middleware.NoopSpillStore{Logger: logger}).Spill(ctx, middleware.SpillRequest{
			CallID:   "c1",
			ModuleID: "m1",
			Tool:     "t1",
			Response: resp,
		})
		if err != nil || len(out.Content) != 1 || out.Content[0].Text != "ok" {
			t.Fatalf("unexpected Spill result: %+v, %v", out, err)
		}

		(middleware.SlogAuditSink{Logger: logger}).Record(ctx, middleware.AuditEvent{
			EventType: "tool_call",
			CallID:    "c1",
			ModuleID:  "m1",
			Tool:      "t1",
		})
		if !strings.Contains(buf.String(), "middleware audit") {
			t.Fatalf("expected audit log output, got: %s", buf.String())
		}
	})

	t.Run("ApprovalDecision EffectiveMode and ArgsSHA256", func(t *testing.T) {
		if m := (middleware.ApprovalDecision{Approved: true}).EffectiveMode(); m != middleware.ApprovalModeApprove {
			t.Fatalf("expected legacy Approved=true -> approve, got %q", m)
		}
		if m := (middleware.ApprovalDecision{}).EffectiveMode(); m != middleware.ApprovalModeReject {
			t.Fatalf("expected empty decision -> reject, got %q", m)
		}
		if m := (middleware.ApprovalDecision{Approved: true, Mode: middleware.ApprovalModeDefer}).EffectiveMode(); m != middleware.ApprovalModeDefer {
			t.Fatalf("expected explicit Mode to override Approved, got %q", m)
		}
		h1 := middleware.ArgsSHA256(json.RawMessage(`{"b":2,"a":1}`))
		h2 := middleware.ArgsSHA256(json.RawMessage(`{"a":1,"b":2}`))
		if h1 == "" || h1 != h2 {
			t.Fatalf("expected identical canonical ArgsSHA256, got %q vs %q", h1, h2)
		}
	})
}
