package guest

import (
	"slices"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/abi"
)

func TestServerGrantedScopesAndFallback(t *testing.T) {
	t.Parallel()

	s := NewServer("test-mod", "1.0.0")
	var seenInInit []string
	var hasWriteInInit bool
	s.OnInit(func(_ map[string]string) error {
		seenInInit = s.GrantedScopes()
		hasWriteInInit = s.HasScope("query:write")
		return nil
	})

	var gotCallScopes []string
	var gotHasWrite bool
	s.AddTool(ToolSpec{
		Name:           "run_query",
		Scopes:         []string{"query:read"},
		OptionalScopes: []string{"query:write"},
		Annotations:    &ToolAnnotations{DestructiveHint: new(true)},
	}, func(req CallRequest) CallToolResponse {
		gotCallScopes = slices.Clone(req.GrantedScopes)
		gotHasWrite = req.HasScope("query:write")
		return TextResult("ok")
	})

	initScopes := []string{"query:read", "metadata:read"}
	resp := s.Init(abi.InitRequest{GrantedScopes: initScopes})
	if !resp.OK {
		t.Fatalf("Init failed: %+v", resp)
	}
	// Mutate caller slice to verify defensive cloning.
	initScopes[0] = "tampered"

	if !slices.Equal(seenInInit, []string{"query:read", "metadata:read"}) {
		t.Fatalf("OnInit saw unexpected scopes: %v", seenInInit)
	}
	if hasWriteInInit {
		t.Fatal("expected query:write to be false in OnInit")
	}
	if !s.HasScope("query:read") || s.HasScope("tampered") {
		t.Fatalf("unexpected Server.GrantedScopes(): %v", s.GrantedScopes())
	}

	// Mutating returned copy must not affect server state.
	copied := s.GrantedScopes()
	copied[0] = "mutated"
	if !s.HasScope("query:read") {
		t.Fatal("GrantedScopes() did not return a defensive copy")
	}

	// 1. CallTool with empty req.GrantedScopes falls back to server GrantedScopes.
	callResp := s.CallTool(abi.CallToolRequest{Name: "run_query"})
	if callResp.IsError {
		t.Fatalf("CallTool fallback failed: %+v", callResp)
	}
	if !slices.Equal(gotCallScopes, []string{"query:read", "metadata:read"}) || gotHasWrite {
		t.Fatalf("unexpected fallback call scopes: %v (hasWrite=%v)", gotCallScopes, gotHasWrite)
	}

	// 2. CallTool with explicit req.GrantedScopes uses per-call scopes.
	callResp = s.CallTool(abi.CallToolRequest{
		Name:          "run_query",
		GrantedScopes: []string{"query:read", "query:write"},
	})
	if callResp.IsError {
		t.Fatalf("CallTool explicit failed: %+v", callResp)
	}
	if !slices.Equal(gotCallScopes, []string{"query:read", "query:write"}) || !gotHasWrite {
		t.Fatalf("unexpected explicit call scopes: %v (hasWrite=%v)", gotCallScopes, gotHasWrite)
	}
}

func TestCallRequest_HasFailClosedPreCallMiddleware(t *testing.T) {
	t.Parallel()

	req := CallRequest{
		PreCallMiddlewares: []AppliedMiddleware{
			{Name: "mw-dry-run", InstanceID: "dr1", FailurePolicy: "fail_open"},
			{Name: "mw-sqlguard-snowflake", InstanceID: "sg1", FailurePolicy: "fail_closed"},
			{Name: "mw-approval", InstanceID: "ap1", FailurePolicy: "require_approval"},
		},
	}

	if req.HasFailClosedPreCallMiddleware("mw-dry-run") {
		t.Fatal("fail_open middleware must not satisfy HasFailClosedPreCallMiddleware")
	}
	if !req.HasFailClosedPreCallMiddleware("mw-sqlguard-snowflake") {
		t.Fatal("expected fail_closed mw-sqlguard-snowflake to return true")
	}
	if !req.HasFailClosedPreCallMiddleware("mw-approval") {
		t.Fatal("expected require_approval mw-approval to return true")
	}
	if !req.HasFailClosedPreCallMiddleware("") {
		t.Fatal("expected empty name to match any fail-closed/require_approval middleware")
	}
	if req.HasFailClosedPreCallMiddleware("other-mw") {
		t.Fatal("unexpected match for absent middleware name")
	}

	s := NewServer("test-mod", "1.0.0")
	var got []AppliedMiddleware
	s.AddTool(ToolSpec{Name: "exec", Scopes: []string{"query:read"}}, func(r CallRequest) CallToolResponse {
		got = r.PreCallMiddlewares
		return TextResult("ok")
	})
	resp := s.CallTool(abi.CallToolRequest{
		Name:               "exec",
		PreCallMiddlewares: []AppliedMiddleware{{Name: "mw-sqlguard-snowflake", InstanceID: "sg1", FailurePolicy: "fail_closed"}},
	})
	if resp.IsError || len(got) != 1 || got[0].Name != "mw-sqlguard-snowflake" {
		t.Fatalf("unexpected CallTool PreCallMiddlewares propagation: resp=%+v got=%+v", resp, got)
	}
}
