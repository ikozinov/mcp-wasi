package abi_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

func TestMiddlewareABIRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("ToolSpec.Tags", func(t *testing.T) {
		t.Parallel()
		spec := abi.ToolSpec{
			Name:        "query",
			InputSchema: json.RawMessage(`{"type":"object"}`),
			Scopes:      []string{"query:read"},
			Tags:        []string{"sql", "analytics"},
		}
		raw, err := json.Marshal(spec)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var got abi.ToolSpec
		if uErr := json.Unmarshal(raw, &got); uErr != nil {
			t.Fatalf("Unmarshal: %v", uErr)
		}
		if !reflect.DeepEqual(spec, got) {
			t.Fatalf("got %+v, want %+v", got, spec)
		}

		// Backward compatibility: omitempty omits tags when nil/empty.
		noTags := abi.ToolSpec{Name: "ping", InputSchema: json.RawMessage(`{}`)}
		rawNoTags, err := json.Marshal(noTags)
		if err != nil {
			t.Fatalf("Marshal noTags: %v", err)
		}
		if strings.Contains(string(rawNoTags), "tags") {
			t.Fatalf("expected tags to be omitted, got %s", rawNoTags)
		}
	})

	t.Run("MWDescribeAndInit", func(t *testing.T) {
		t.Parallel()
		desc := abi.MWDescribeResponse{
			Name:        "mw-dry-run",
			Version:     "1.0.0",
			Description: "Dry run middleware",
			Hooks:       []string{abi.MWHookPreCall, abi.MWHookPostCall},
		}
		raw, err := json.Marshal(desc)
		if err != nil {
			t.Fatalf("Marshal desc: %v", err)
		}
		var gotDesc abi.MWDescribeResponse
		if uErr := json.Unmarshal(raw, &gotDesc); uErr != nil {
			t.Fatalf("Unmarshal desc: %v", uErr)
		}
		if !reflect.DeepEqual(desc, gotDesc) {
			t.Fatalf("got %+v, want %+v", gotDesc, desc)
		}

		initReq := abi.MWInitRequest{
			InstanceID: "dry_run_1",
			Config:     json.RawMessage(`{"prefix":"[DRY] "}`),
		}
		rawInit, err := json.Marshal(initReq)
		if err != nil {
			t.Fatalf("Marshal initReq: %v", err)
		}
		var gotInit abi.MWInitRequest
		if err := json.Unmarshal(rawInit, &gotInit); err != nil {
			t.Fatalf("Unmarshal initReq: %v", err)
		}
		if !reflect.DeepEqual(initReq, gotInit) {
			t.Fatalf("got %+v, want %+v", gotInit, initReq)
		}
	})

	t.Run("MWFilterTools", func(t *testing.T) {
		t.Parallel()
		newDesc := "patched description"
		ro := true
		req := abi.MWFilterToolsRequest{
			Meta: abi.MWCallMeta{
				SessionID: "sess-1",
				TenantID:  "acme",
				Subject:   "alice",
				Roles:     []string{"analyst"},
				ModelTier: "external",
				Taints:    []string{"pii"},
			},
			MWState: map[string]json.RawMessage{"k": json.RawMessage(`1`)},
			Tools: []abi.MWExposedTool{
				{
					Name:            "confl_get_page",
					ModuleID:        "confluence",
					RawName:         "get_page",
					InputSchema:     json.RawMessage(`{"type":"object"}`),
					EffectiveScopes: []string{"pages:read"},
					Tags:            []string{"docs"},
				},
			},
		}
		rawReq, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("Marshal req: %v", err)
		}
		var gotReq abi.MWFilterToolsRequest
		if uErr := json.Unmarshal(rawReq, &gotReq); uErr != nil {
			t.Fatalf("Unmarshal req: %v", uErr)
		}
		if !reflect.DeepEqual(req, gotReq) {
			t.Fatalf("got %+v, want %+v", gotReq, req)
		}

		resp := abi.MWFilterToolsResponse{
			Patches: []abi.MWToolPatch{
				{
					Name:        "confl_get_page",
					Description: &newDesc,
					Annotations: &abi.ToolAnnotations{ReadOnlyHint: &ro},
				},
			},
			Effects: &abi.MWEffects{
				Audit: map[string]string{"filtered": "1"},
			},
		}
		rawResp, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("Marshal resp: %v", err)
		}
		var gotResp abi.MWFilterToolsResponse
		if err := json.Unmarshal(rawResp, &gotResp); err != nil {
			t.Fatalf("Unmarshal resp: %v", err)
		}
		if !reflect.DeepEqual(resp, gotResp) {
			t.Fatalf("got %+v, want %+v", gotResp, resp)
		}
	})

	t.Run("MWCallEnvelopeAndVerdict", func(t *testing.T) {
		t.Parallel()
		env := abi.MWCallEnvelope{
			CallID:          "call-123",
			Tool:            "confl_add_comment",
			ModuleID:        "confluence",
			RawTool:         "add_comment",
			EffectiveScopes: []string{"comments:write"},
			Tags:            []string{"docs"},
			Args:            json.RawMessage(`{"page_id":"42"}`),
			Content:         []abi.ContentBlock{{Type: "text", Text: "ok"}},
			Artifacts: []abi.MWArtifactMeta{
				{
					Name:        "report.pdf",
					MIMEType:    "application/pdf",
					Kind:        abi.ArtifactKindBinary,
					SizeBytes:   8388608,
					MustPersist: true,
					Metadata:    map[string]string{"source": "confluence"},
				},
			},
			DurationMS: 12,
			CallOrigin: abi.MWOriginTool,
			Meta: abi.MWCallMeta{
				SessionID: "sess-1",
				ModelTier: "internal",
			},
			MWState: map[string]json.RawMessage{"count": json.RawMessage(`2`)},
		}
		rawEnv, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("Marshal env: %v", err)
		}
		var gotEnv abi.MWCallEnvelope
		if uErr := json.Unmarshal(rawEnv, &gotEnv); uErr != nil {
			t.Fatalf("Unmarshal env: %v", uErr)
		}
		if !reflect.DeepEqual(env, gotEnv) {
			t.Fatalf("got %+v, want %+v", gotEnv, env)
		}

		cacheable := true
		mutErr := false
		verdict := abi.MWVerdict{
			Action: abi.MWActionRequireApproval,
			Reason: "destructive action",
			Approval: &abi.MWApprovalContext{
				RiskLevel: "high",
				Summary:   "Delete comment",
				Details:   map[string]string{"page_id": "42"},
			},
			MutatedIsError: &mutErr,
			Effects: &abi.MWEffects{
				StatePatch: map[string]json.RawMessage{"last": json.RawMessage(`"42"`), "old": json.RawMessage(`null`)},
				AddTaints:  []string{"confidential"},
				Audit:      map[string]string{"rule": "r1"},
				Hints: &abi.MWHints{
					Cacheable:     &cacheable,
					TTLSeconds:    60,
					SpillToWork:   true,
					EscalateModel: "frontier",
				},
			},
		}
		rawV, err := json.Marshal(verdict)
		if err != nil {
			t.Fatalf("Marshal verdict: %v", err)
		}
		var gotV abi.MWVerdict
		if uErr := json.Unmarshal(rawV, &gotV); uErr != nil {
			t.Fatalf("Unmarshal verdict: %v", uErr)
		}
		if !reflect.DeepEqual(verdict, gotV) {
			t.Fatalf("got %+v, want %+v", gotV, verdict)
		}

		// Verify omitempty on minimal Continue verdict.
		minV := abi.MWVerdict{Action: abi.MWActionContinue}
		rawMin, err := json.Marshal(minV)
		if err != nil {
			t.Fatalf("Marshal minV: %v", err)
		}
		if string(rawMin) != `{"action":"continue"}` {
			t.Fatalf("unexpected minimal verdict JSON: %s", rawMin)
		}
	})
}
