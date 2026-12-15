package middleware_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/middleware"
)

func TestMiddlewareLifecycleAndHooks(t *testing.T) {
	mw := middleware.New("demo-mw", "1.2.3", "Demo middleware")
	mw.OnInit(func(instanceID string, config json.RawMessage) error {
		if instanceID == "bad" {
			return errors.New("bad instance")
		}
		if len(config) == 0 {
			return errors.New("missing config")
		}
		return nil
	})
	mw.OnFilterTools(func(req middleware.FilterToolsRequest) middleware.FilterToolsResponse {
		return middleware.FilterToolsResponse{
			Patches: []middleware.ToolPatch{{Name: req.Tools[0].Name, Hide: true}},
		}
	})
	mw.OnPreCall(func(env middleware.CallEnvelope) middleware.Verdict {
		if env.Tool == "blocked" {
			return middleware.Deny("blocked tool")
		}
		return middleware.Continue()
	})
	mw.OnPostCall(func(env middleware.CallEnvelope) middleware.Verdict {
		return middleware.MutateText("wrapped:" + env.CallOrigin)
	})

	desc := mw.Describe()
	if desc.Name != "demo-mw" || desc.Version != "1.2.3" || desc.Description != "Demo middleware" {
		t.Fatalf("unexpected describe metadata: %+v", desc)
	}
	wantHooks := []string{"filter_tools", "pre_call", "post_call"}
	if !slices.Equal(desc.Hooks, wantHooks) {
		t.Fatalf("hooks = %v, want %v", desc.Hooks, wantHooks)
	}

	if res := mw.Init(middleware.InitRequest{InstanceID: "ok", Config: json.RawMessage(`{"a":1}`)}); !res.OK {
		t.Fatalf("expected init OK, got %+v", res)
	}
	if res := mw.Init(middleware.InitRequest{InstanceID: "bad", Config: json.RawMessage(`{}`)}); res.OK || res.Error == "" {
		t.Fatalf("expected init failure, got %+v", res)
	}

	fResp := mw.FilterTools(middleware.FilterToolsRequest{
		Tools: []middleware.ExposedTool{{Name: "t1"}},
	})
	if len(fResp.Patches) != 1 || !fResp.Patches[0].Hide {
		t.Fatalf("unexpected filter response: %+v", fResp)
	}

	if v := mw.PreCall(middleware.CallEnvelope{Tool: "blocked"}); v.Action != middleware.ActionDeny || v.Reason != "blocked tool" {
		t.Fatalf("unexpected pre_call deny verdict: %+v", v)
	}
	if v := mw.PreCall(middleware.CallEnvelope{Tool: "ok"}); v.Action != middleware.ActionContinue {
		t.Fatalf("unexpected pre_call continue verdict: %+v", v)
	}
	if v := mw.PostCall(middleware.CallEnvelope{CallOrigin: middleware.OriginTool}); v.Action != middleware.ActionContinue || len(v.MutatedContent) != 1 || v.MutatedContent[0].Text != "wrapped:tool" {
		t.Fatalf("unexpected post_call verdict: %+v", v)
	}

	middleware.SetDefault(mw)
	got, err := middleware.GetDefault()
	if err != nil || got != mw {
		t.Fatalf("GetDefault mismatch: got=%v err=%v", got, err)
	}
	middleware.Log(middleware.LogInfo, "offline stub test")
}

func TestVerdictHelpers(t *testing.T) {
	t.Parallel()

	vReq := middleware.RequireApproval("needs approval", middleware.ApprovalContext{
		RiskLevel: "high",
		Summary:   "Write operation",
		Details:   map[string]string{"k": "v"},
	})
	if vReq.Action != middleware.ActionRequireApproval || vReq.Approval == nil || vReq.Approval.RiskLevel != "high" {
		t.Fatalf("unexpected RequireApproval verdict: %+v", vReq)
	}

	vResp := middleware.RespondText("dry-run")
	if vResp.Action != middleware.ActionRespond || vResp.MutatedIsError == nil || *vResp.MutatedIsError {
		t.Fatalf("unexpected RespondText verdict: %+v", vResp)
	}

	vBlocks := middleware.RespondBlocks([]middleware.ContentBlock{{Type: "text", Text: "err"}}, true)
	if vBlocks.Action != middleware.ActionRespond || vBlocks.MutatedIsError == nil || !*vBlocks.MutatedIsError {
		t.Fatalf("unexpected RespondBlocks verdict: %+v", vBlocks)
	}

	vArgs, err := middleware.MutateArgs(map[string]any{"limit": 10})
	if err != nil || vArgs.Action != middleware.ActionContinue || string(vArgs.MutatedArgs) != `{"limit":10}` {
		t.Fatalf("unexpected MutateArgs verdict: %+v err=%v", vArgs, err)
	}

	vRaw, err := middleware.MutateArgs(json.RawMessage(`{"raw":true}`))
	if err != nil || string(vRaw.MutatedArgs) != `{"raw":true}` {
		t.Fatalf("unexpected MutateArgs raw verdict: %+v err=%v", vRaw, err)
	}
}
