package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/middleware"
)

func TestDryRunMiddleware(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		cfg        string
		wantInitOK bool
		wantAction string
		wantSub    string
	}{
		{
			name:       "default config enabled short-circuits with prefix",
			cfg:        `{"enabled":true,"prefix":"[DRY-RUN] "}`,
			wantInitOK: true,
			wantAction: middleware.ActionRespond,
			wantSub:    `[DRY-RUN] {"arguments":{"page_id":"42"}`,
		},
		{
			name:       "custom prefix overrides default",
			cfg:        `{"enabled":true,"prefix":"[PLAN] "}`,
			wantInitOK: true,
			wantAction: middleware.ActionRespond,
			wantSub:    `[PLAN] `,
		},
		{
			name:       "disabled config passes through",
			cfg:        `{"enabled":false,"prefix":"[DRY-RUN] "}`,
			wantInitOK: true,
			wantAction: middleware.ActionContinue,
		},
		{
			name:       "invalid config JSON fails init",
			cfg:        `{not-json`,
			wantInitOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mw := newDryRunMiddleware()
			initResp := mw.Init(middleware.InitRequest{
				InstanceID: "dry-run-test",
				Config:     json.RawMessage(tc.cfg),
			})
			if initResp.OK != tc.wantInitOK {
				t.Fatalf("Init OK=%v, want %v (err=%q)", initResp.OK, tc.wantInitOK, initResp.Error)
			}
			if !tc.wantInitOK {
				return
			}

			verdict := mw.PreCall(middleware.CallEnvelope{
				CallID:          "call-1",
				ModuleID:        "confluence",
				Tool:            "confluence_add_comment",
				RawTool:         "add_comment",
				EffectiveScopes: []string{"comments:write"},
				Args:            json.RawMessage(`{"page_id":"42"}`),
			})
			if verdict.Action != tc.wantAction {
				t.Fatalf("Action=%q, want %q", verdict.Action, tc.wantAction)
			}
			if tc.wantAction == middleware.ActionRespond {
				if len(verdict.MutatedContent) == 0 || !strings.Contains(verdict.MutatedContent[0].Text, tc.wantSub) {
					t.Fatalf("expected %q in response text, got: %+v", tc.wantSub, verdict.MutatedContent)
				}
				if verdict.Effects == nil || verdict.Effects.Audit["dry_run"] != "true" {
					t.Fatalf("expected dry_run audit tag, got: %+v", verdict.Effects)
				}
			}
		})
	}
}
