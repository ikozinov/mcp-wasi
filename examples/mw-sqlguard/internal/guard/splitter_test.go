package guard_test

import (
	"testing"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

func TestSplitStatements(t *testing.T) {
	t.Parallel()

	sr := guard.SplitStatements("  -- lead\n SELECT 'a;b', \"c;d\", $$e;f$$ FROM t; -- tail")
	if sr.HasEmptyStatement || len(sr.Statements) != 1 || sr.Statements[0].LeadingKeyword != "SELECT" {
		t.Fatalf("unexpected split for single statement with trailing semicolon: %+v", sr)
	}

	srMulti := guard.SplitStatements("SELECT 1; DROP TABLE t")
	if srMulti.HasEmptyStatement || len(srMulti.Statements) != 2 {
		t.Fatalf("expected 2 statements, got: %+v", srMulti)
	}
	if srMulti.Statements[0].LeadingKeyword != "SELECT" || srMulti.Statements[1].LeadingKeyword != "DROP" {
		t.Fatalf("unexpected leading keywords: %+v", srMulti.Statements)
	}

	srEmpty := guard.SplitStatements("   -- only comment   ")
	if dec, terminal := guard.EmptyOrSplitDecision("postgres", srEmpty); !terminal || dec.Class != guard.ClassEmpty || dec.ReasonCode != guard.ReasonEmpty {
		t.Fatalf("expected ClassEmpty for comment-only input, got terminal=%v dec=%+v", terminal, dec)
	}

	srSemi := guard.SplitStatements("SELECT 1;;")
	if dec, terminal := guard.EmptyOrSplitDecision("postgres", srSemi); !terminal || dec.Class != guard.ClassAmbiguousText || dec.SubReason != "empty_statement" {
		t.Fatalf("expected ambiguous_text/empty_statement for SELECT 1;;, got terminal=%v dec=%+v", terminal, dec)
	}
}
