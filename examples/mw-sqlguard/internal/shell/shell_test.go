package shell_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/middleware"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/shell"
)

type stubClassifier struct {
	dialect string
}

func (s stubClassifier) Dialect() string { return s.dialect }

func (s stubClassifier) ValidateConfig(cfg guard.Config) error {
	for _, f := range cfg.AllowFunctions {
		if strings.EqualFold(f, "nextval") {
			return guardErr("nextval is immutable")
		}
	}
	return nil
}

type guardErr string

func (e guardErr) Error() string { return string(e) }

func (s stubClassifier) Classify(target guard.Target, _ guard.Config) guard.Decision {
	switch target.Text {
	case "SELECT 1":
		return guard.Decision{Dialect: s.dialect, Class: guard.ClassRead, ReasonCode: guard.ReasonRead, ByteOffset: -1, StatementCount: 1}
	case "DROP TABLE orders":
		return guard.Decision{Dialect: s.dialect, Class: guard.ClassWrite, ReasonCode: guard.ReasonWriteStatement, SubReason: "DropStmt", ByteOffset: -1, Message: "DropStmt is disallowed", StatementCount: 1, DetectedKinds: []string{"DropStmt"}}
	case "INSERT INTO t VALUES (1)":
		return guard.Decision{Dialect: s.dialect, Class: guard.ClassWrite, ReasonCode: guard.ReasonWriteStatement, SubReason: "InsertStmt", ByteOffset: -1, Message: "InsertStmt is disallowed", StatementCount: 1, DetectedKinds: []string{"InsertStmt"}}
	case "INSERT INTO t VALUES (1); DROP TABLE t":
		return guard.Decision{Dialect: s.dialect, Class: guard.ClassWrite, ReasonCode: guard.ReasonWriteStatement, SubReason: "DropStmt", ByteOffset: -1, Message: "DropStmt is disallowed", StatementCount: 2, MultiStatement: true}
	case "SELECT pg_sleep(5)":
		return guard.Decision{Dialect: s.dialect, Class: guard.ClassServerFunction, ReasonCode: guard.ReasonServerFunction, SubReason: "server_function", ByteOffset: -1, Message: "pg_sleep is blocked", StatementCount: 1}
	case "SELECT 1 // comment":
		return guard.Decision{Dialect: s.dialect, Class: guard.ClassAmbiguousText, ReasonCode: guard.ReasonAmbiguousText, SubReason: "slash_line_comment", ByteOffset: 9, Message: "C-style '//' comment is disallowed", StatementCount: 0}
	case "UNKNOWN STMT":
		return guard.Decision{Dialect: s.dialect, Class: guard.ClassUnclassified, ReasonCode: guard.ReasonUnclassified, SubReason: "parse_error", ByteOffset: -1, Message: "syntax error", StatementCount: 1}
	case "":
		return guard.Decision{Dialect: s.dialect, Class: guard.ClassEmpty, ReasonCode: guard.ReasonEmpty, SubReason: "empty_input", ByteOffset: -1, Message: "empty query", StatementCount: 0}
	default:
		return guard.Decision{Dialect: s.dialect, Class: guard.ClassRead, ReasonCode: guard.ReasonRead, ByteOffset: -1, StatementCount: 1}
	}
}

func TestConfigValidation(t *testing.T) {
	t.Parallel()

	c := stubClassifier{dialect: "postgres"}
	def := shell.DefaultSQLConfig()

	invalid := []string{
		`{"on_writes": "deny"}`,
		`{"on_write": "bogus"}`,
		`{"on_write": "allow_if_scope", "write_scopes": []}`,
		`{"template_guard": "weird"}`,
		`{"limits": {"max_query_bytes": 99999999}}`,
		`{"limits": {"max_paren_depth": 0}}`,
		`{"allow_functions": ["nextval"]}`,
		`{"arg_paths": []}`,
	}
	for _, raw := range invalid {
		if _, err := shell.DecodeAndValidateConfig(json.RawMessage(raw), def, c); err == nil {
			t.Errorf("expected config %s to fail validation", raw)
		}
	}

	valid, err := shell.DecodeAndValidateConfig(json.RawMessage(`{"on_write":"allow_if_scope","write_scopes":["query:write"]}`), def, c)
	if err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if !valid.AllowExplainAnalyze {
		t.Fatal("expected AllowExplainAnalyze to default to true")
	}
}

func TestMiddleware_ModesHygieneAuditAndMultiArg(t *testing.T) {
	t.Parallel()

	mw := shell.NewMiddleware("mw-sqlguard-pg", "1.0.0", "pg guard", stubClassifier{dialect: "postgres"}, shell.DefaultSQLConfig())

	// 1. Strict RO deny mode + multi-arg smuggling (second arg has DROP TABLE).
	if resp := mw.Init(middleware.InitRequest{InstanceID: "pg1", Config: json.RawMessage(`{"arg_paths":["sql","query"],"on_write":"deny"}`)}); !resp.OK {
		t.Fatalf("Init failed: %+v", resp)
	}
	vSmuggle := mw.PreCall(middleware.CallEnvelope{
		Tool: "pg_exec",
		Args: json.RawMessage(`{"sql":"SELECT 1","query":"DROP TABLE orders"}`),
	})
	if vSmuggle.Action != middleware.ActionDeny || vSmuggle.Effects == nil ||
		vSmuggle.Effects.Audit["sqlguard_class"] != "write" ||
		vSmuggle.Effects.Audit["sqlguard_action"] != "deny" {
		t.Fatalf("expected deny on smuggled second arg, got: %+v", vSmuggle)
	}

	// Missing arg_path -> fail-closed deny without write-scope hint.
	vMissing := mw.PreCall(middleware.CallEnvelope{Tool: "pg_exec", Args: json.RawMessage(`{"other":"SELECT 1"}`)})
	if vMissing.Action != middleware.ActionDeny || strings.Contains(vMissing.Reason, "query:write") {
		t.Fatalf("unexpected missing-arg verdict: %+v", vMissing)
	}

	// Non-write refusals must NEVER mention query:write.
	for _, payload := range []string{"SELECT pg_sleep(5)", "SELECT 1 // comment", "UNKNOWN STMT", ""} {
		raw, _ := json.Marshal(map[string]any{"sql": payload})
		v := mw.PreCall(middleware.CallEnvelope{Tool: "pg_exec", Args: raw})
		if v.Action != middleware.ActionDeny {
			t.Fatalf("expected deny for %q, got %+v", payload, v)
		}
		if strings.Contains(v.Reason, "query:write") {
			t.Fatalf("non-write refusal %q leaked query:write hint: %s", payload, v.Reason)
		}
		if payload == "SELECT 1 // comment" && !strings.Contains(v.Reason, "byte=9") {
			t.Fatalf("expected byte=9 in ambiguous_text reason, got: %s", v.Reason)
		}
	}

	// 2. allow_if_scope mode.
	if resp := mw.Init(middleware.InitRequest{
		InstanceID: "pg2",
		Config:     json.RawMessage(`{"arg_paths":["sql"],"on_write":"allow_if_scope","write_scopes":["query:write"]}`),
	}); !resp.OK {
		t.Fatalf("Init allow_if_scope failed: %+v", resp)
	}
	// Without scope -> deny with query:write hint.
	vNoScope := mw.PreCall(middleware.CallEnvelope{
		Tool:            "pg_exec",
		EffectiveScopes: []string{"query:read"},
		Args:            json.RawMessage(`{"sql":"INSERT INTO t VALUES (1)"}`),
	})
	if vNoScope.Action != middleware.ActionDeny || !strings.Contains(vNoScope.Reason, "query:write") {
		t.Fatalf("expected deny with query:write hint, got: %+v", vNoScope)
	}
	// With scope -> single statement write allowed, MutatedArgs stays nil.
	vWithScope := mw.PreCall(middleware.CallEnvelope{
		Tool:            "pg_exec",
		EffectiveScopes: []string{"query:read", "query:write"},
		Args:            json.RawMessage(`{"sql":"INSERT INTO t VALUES (1)"}`),
	})
	if vWithScope.Action != middleware.ActionContinue || len(vWithScope.MutatedArgs) != 0 ||
		vWithScope.Effects.Audit["sqlguard_action"] != "continue" {
		t.Fatalf("expected continue without mutation, got: %+v", vWithScope)
	}
	// With scope, multi-statement write is STILL denied.
	vMultiWrite := mw.PreCall(middleware.CallEnvelope{
		Tool:            "pg_exec",
		EffectiveScopes: []string{"query:write"},
		Args:            json.RawMessage(`{"sql":"INSERT INTO t VALUES (1); DROP TABLE t"}`),
	})
	if vMultiWrite.Action != middleware.ActionDeny {
		t.Fatalf("expected multi-statement write denied even with write scope, got: %+v", vMultiWrite)
	}

	// 3. require_approval mode.
	if resp := mw.Init(middleware.InitRequest{
		InstanceID: "pg3",
		Config:     json.RawMessage(`{"arg_paths":["sql"],"on_write":"require_approval"}`),
	}); !resp.OK {
		t.Fatalf("Init require_approval failed: %+v", resp)
	}
	vDrop := mw.PreCall(middleware.CallEnvelope{Tool: "pg_exec", Args: json.RawMessage(`{"sql":"DROP TABLE orders"}`)})
	if vDrop.Action != middleware.ActionRequireApproval || vDrop.Approval == nil || vDrop.Approval.RiskLevel != "critical" {
		t.Fatalf("expected require_approval with critical risk for DROP, got: %+v", vDrop)
	}
	vIns := mw.PreCall(middleware.CallEnvelope{Tool: "pg_exec", Args: json.RawMessage(`{"sql":"INSERT INTO t VALUES (1)"}`)})
	if vIns.Action != middleware.ActionRequireApproval || vIns.Approval == nil || vIns.Approval.RiskLevel != "high" {
		t.Fatalf("expected require_approval with high risk for INSERT, got: %+v", vIns)
	}
}
