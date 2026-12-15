package guard_test

import (
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

type fakeSQLDialect struct{}

func (fakeSQLDialect) Dialect() string { return "postgres" }

func (fakeSQLDialect) IsWriteKeyword(kw string) bool {
	return testWriteKW(kw)
}

func (fakeSQLDialect) WriteKeywords() []string {
	return []string{"INSERT", "UPDATE", "DELETE", "DROP"}
}

func (fakeSQLDialect) ValidateConfig(_ guard.Config) error { return nil }

func (fakeSQLDialect) AnalyzeStatement(stmtSQL string, ctx *guard.SQLContext) guard.Decision {
	upper := strings.ToUpper(strings.TrimSpace(stmtSQL))
	if strings.Contains(upper, "PANIC_TRIGGER") {
		panic("boom")
	}
	if strings.HasPrefix(upper, "DROP") || strings.HasPrefix(upper, "DELETE") {
		return guard.Decision{
			Dialect:    "postgres",
			Class:      guard.ClassWrite,
			ReasonCode: guard.ReasonWriteStatement,
			SubReason:  "write_stmt",
			ByteOffset: -1,
			Message:    "DropStmt is disallowed",
		}
	}
	if strings.Contains(upper, "QUERY_TO_XML(") {
		var args []guard.NestedArg
		switch {
		case strings.Contains(stmtSQL, "query => 'DELETE FROM shipment_events'"):
			args = []guard.NestedArg{{Name: "query", IsLiteral: true, StrValue: "DELETE FROM shipment_events"}}
		case strings.Contains(stmtSQL, "query_to_xml(raw_expr"):
			args = []guard.NestedArg{{IsLiteral: false}}
		case strings.Contains(stmtSQL, "query_to_xml('SELECT 1'"):
			args = []guard.NestedArg{{IsLiteral: true, StrValue: "SELECT 1"}}
		case strings.Contains(stmtSQL, "SELECT query_to_xml('SELECT query_to_xml('"):
			args = []guard.NestedArg{{IsLiteral: true, StrValue: "SELECT query_to_xml('SELECT 1', true, true, '')"}}
		}
		return guard.EvaluateNestedSQLCall("postgres", "query_to_xml", 0, args, ctx)
	}
	return guard.Decision{Dialect: "postgres", Class: guard.ClassRead, ReasonCode: guard.ReasonRead, ByteOffset: -1}
}

func TestSQLPipeline_NestedSQLAndPanicRecovery(t *testing.T) {
	t.Parallel()

	p := guard.NewSQLPipeline(fakeSQLDialect{})
	cfg := guard.DefaultConfig()

	// Named argument nested write -> ClassWrite.
	d1 := p.Classify(guard.Target{Kind: guard.TargetSQL, Text: "SELECT query_to_xml(query => 'DELETE FROM shipment_events', nulls => true)"}, cfg)
	if d1.Class != guard.ClassWrite || d1.SubReason != "nested_sql_write" {
		t.Fatalf("expected nested_sql_write, got: %+v", d1)
	}

	// Outer query contains backslash -> ClassServerFunction.
	d2 := p.Classify(guard.Target{Kind: guard.TargetSQL, Text: "SELECT '\\\\', query_to_xml('SELECT 1', true, true, '')"}, cfg)
	if d2.Class != guard.ClassServerFunction || d2.SubReason != "nested_sql_backslash" {
		t.Fatalf("expected nested_sql_backslash, got: %+v", d2)
	}

	// Dynamic nested SQL argument -> ClassServerFunction.
	d3 := p.Classify(guard.Target{Kind: guard.TargetSQL, Text: "SELECT query_to_xml(raw_expr, true, true, '') FROM shipment_events"}, cfg)
	if d3.Class != guard.ClassServerFunction || d3.SubReason != "dynamic_nested_sql" {
		t.Fatalf("expected dynamic_nested_sql, got: %+v", d3)
	}

	// Depth limit exceeded -> ClassServerFunction.
	shallow := cfg
	shallow.Limits.MaxNestedSQLDepth = 1
	d4 := p.Classify(guard.Target{Kind: guard.TargetSQL, Text: "SELECT query_to_xml('SELECT query_to_xml(''SELECT 1'')')"}, shallow)
	if d4.Class != guard.ClassServerFunction || d4.SubReason != "nested_sql_depth_exceeded" {
		t.Fatalf("expected nested_sql_depth_exceeded, got: %+v", d4)
	}

	// Multi-statement read rejected by default, allowed when AllowMultiRead=true.
	d5 := p.Classify(guard.Target{Kind: guard.TargetSQL, Text: "SELECT 1; SELECT 2"}, cfg)
	if d5.Class != guard.ClassAmbiguousText || d5.ReasonCode != guard.ReasonMultiStatement || !d5.MultiStatement || d5.StatementCount != 2 {
		t.Fatalf("expected multi_statement refusal, got: %+v", d5)
	}
	multiCfg := cfg
	multiCfg.AllowMultiRead = true
	d6 := p.Classify(guard.Target{Kind: guard.TargetSQL, Text: "SELECT 1; SELECT 2"}, multiCfg)
	if d6.Class != guard.ClassRead || !d6.MultiStatement || d6.StatementCount != 2 {
		t.Fatalf("expected ClassRead with AllowMultiRead=true, got: %+v", d6)
	}

	// Panic recovery -> fail-closed ClassUnclassified.
	d7 := p.Classify(guard.Target{Kind: guard.TargetSQL, Text: "SELECT PANIC_TRIGGER"}, cfg)
	if d7.Class != guard.ClassUnclassified || d7.SubReason != "internal_panic_recovered" {
		t.Fatalf("expected panic recovery unclassified, got: %+v", d7)
	}
}
