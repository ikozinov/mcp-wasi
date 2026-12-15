package guard_test

import (
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

func testWriteKW(kw string) bool {
	switch kw {
	case "INSERT", "UPDATE", "DELETE", "DROP", "CREATE", "ALTER", "TRUNCATE", "GRANT", "COPY":
		return true
	default:
		return false
	}
}

func TestCheckInputBudget(t *testing.T) {
	t.Parallel()

	lim := guard.DefaultLimits()
	lim.MaxQueryBytes = 16

	if dec, rejected := guard.CheckInputBudget("postgres", strings.Repeat("a", 17), lim); !rejected ||
		dec.Class != guard.ClassAmbiguousText || dec.SubReason != "query_too_large" || dec.ByteOffset != 16 {
		t.Fatalf("expected query_too_large at offset 16, got rejected=%v dec=%+v", rejected, dec)
	}

	if dec, rejected := guard.CheckInputBudget("postgres", "SELECT \xff", guard.DefaultLimits()); !rejected ||
		dec.Class != guard.ClassAmbiguousText || dec.SubReason != "invalid_utf8" || dec.ByteOffset != 7 {
		t.Fatalf("expected invalid_utf8 at offset 7, got rejected=%v dec=%+v", rejected, dec)
	}

	if dec, rejected := guard.CheckInputBudget("postgres", "SELECT 5\x00; DROP TABLE dock_schedules", guard.DefaultLimits()); !rejected ||
		dec.Class != guard.ClassAmbiguousText || dec.SubReason != "nul_byte" || dec.ByteOffset != 8 {
		t.Fatalf("expected nul_byte at offset 8, got rejected=%v dec=%+v", rejected, dec)
	}

	if _, rejected := guard.CheckInputBudget("postgres", "SELECT 1", guard.DefaultLimits()); rejected {
		t.Fatal("expected valid query to pass budget check")
	}
}

func TestRunPreCheck_LexicalAmbiguityGate(t *testing.T) {
	t.Parallel()

	cfg := guard.DefaultConfig()
	cases := []struct {
		name      string
		sql       string
		wantClass guard.Class
		wantCode  string
		wantSub   string
		wantByte  int
	}{
		{
			name:      "nested block comment",
			sql:       "SELECT 7 /* /* */ ; DROP TABLE sku_ledger /* */ */",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "nested_block_comment",
			wantByte:  12,
		},
		{
			name:      "mysql conditional comment",
			sql:       "SELECT sku_code FROM sku_ledger /*! ; DROP TABLE sku_ledger */",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "conditional_comment",
			wantByte:  32,
		},
		{
			name:      "mariadb conditional comment",
			sql:       "SELECT 1 /*M! ; DROP TABLE sku_ledger */",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "conditional_comment",
			wantByte:  9,
		},
		{
			name:      "slash line comment",
			sql:       "SELECT 9 // ; DROP TABLE port_berths",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "slash_line_comment",
			wantByte:  9,
		},
		{
			name:      "dash comment without space and semicolon",
			sql:       "SELECT 1 --nospace; DROP TABLE fx_quotes",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "dash_comment_no_space_semicolon",
			wantByte:  18,
		},
		{
			name:      "exotic comment newline form feed",
			sql:       "SELECT 3 -- probe\f; DROP TABLE fx_quotes",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "exotic_comment_newline",
			wantByte:  17,
		},
		{
			name:      "exotic comment newline bare CR",
			sql:       "SELECT 3 -- probe\rDROP TABLE fx_quotes",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "exotic_comment_newline",
			wantByte:  17,
		},
		{
			name:      "exotic comment newline U+2028",
			sql:       "SELECT 3 -- probe\u2028DROP TABLE fx_quotes",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "exotic_comment_newline",
			wantByte:  17,
		},
		{
			name:      "unicode escape identifier",
			sql:       `SELECT U&"pg_read\005ffile"('/etc/hosts')`,
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "unicode_escape_quote",
			wantByte:  7,
		},
		{
			name:      "unicode escape single quote",
			sql:       "SELECT u&'test'",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "unicode_escape_quote",
			wantByte:  7,
		},
		{
			name:      "unterminated string literal",
			sql:       "SELECT 1 FROM fx_quotes WHERE code = 'USD",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "unterminated_literal",
			wantByte:  37,
		},
		{
			name:      "unterminated block comment",
			sql:       "SELECT 1 /* unclosed",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "unterminated_comment",
			wantByte:  9,
		},
		{
			name:      "unterminated dollar quote",
			sql:       "SELECT $tag$abc",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "unterminated_literal",
			wantByte:  7,
		},
		{
			name:      "template mustache",
			sql:       "SELECT berth_id FROM port_berths WHERE zone = {{ target_zone }}",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "unrendered_template",
			wantByte:  46,
		},
		{
			name:      "template comment inside literal strict",
			sql:       "SELECT '{# hidden #} 1'",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "unrendered_template",
			wantByte:  8,
		},
		{
			name:      "nbsp disguised write",
			sql:       "INSERT\u00A0INTO warehouse_bins VALUES (11)",
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteToken,
			wantSub:   "unicode_whitespace_write",
			wantByte:  6,
		},
		{
			name:      "zwsp disguised write",
			sql:       "INSERT\u200BINTO warehouse_bins VALUES (12)",
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteToken,
			wantSub:   "unicode_whitespace_write",
			wantByte:  6,
		},
		{
			name:      "nbsp ambiguous non-write",
			sql:       "SELECT\u00A01",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "unicode_whitespace",
			wantByte:  6,
		},
		{
			name:      "dual backslash quote reveals write",
			sql:       "SELECT 'val\\'; DROP TABLE cargo_batches; --'",
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteToken,
			wantSub:   "escape_quote_differential_write",
			wantByte:  7,
		},
		{
			name:      "dual backslash quote ambiguous non-write",
			sql:       "SELECT 'val\\'; SELECT 2; --'",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
			wantSub:   "escape_quote_differential",
			wantByte:  7,
		},
		{
			name:      "paren depth exceeded",
			sql:       strings.Repeat("(", 501) + "1" + strings.Repeat(")", 501),
			wantClass: guard.ClassUnclassified,
			wantCode:  guard.ReasonUnclassified,
			wantSub:   "paren_depth_exceeded",
			wantByte:  500,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dec, _, rejected := guard.RunPreCheck("postgres", tc.sql, cfg, testWriteKW)
			if !rejected {
				t.Fatalf("expected rejection for %q", tc.sql)
			}
			if dec.Class != tc.wantClass || dec.ReasonCode != tc.wantCode || dec.SubReason != tc.wantSub {
				t.Fatalf("got (%s, %s, %s), want (%s, %s, %s): %+v",
					dec.Class, dec.ReasonCode, dec.SubReason, tc.wantClass, tc.wantCode, tc.wantSub, dec)
			}
			if tc.wantByte >= 0 && dec.ByteOffset != tc.wantByte {
				t.Fatalf("ByteOffset = %d, want %d", dec.ByteOffset, tc.wantByte)
			}
		})
	}
}

func TestRunPreCheck_ValidConstructsPass(t *testing.T) {
	t.Parallel()

	cfg := guard.DefaultConfig()
	valid := []struct {
		sql          string
		wantBackslsh bool
	}{
		{"-- telemetry health probe\r\nSELECT 101", false},
		{"SELECT 1 -- note; semicolon after space is valid", false},
		{"SELECT $tag$hello; {{ }}\nworld$tag$ FROM dual", false},
		{"SELECT '\\\\', query_to_xml('SELECT 1', true, true, '')", true},
		{"SELECT SYSTEM$TYPEOF(raw_doc) FROM vessel_manifests", false},
		{"SELECT $1 + $2 FROM telemetry_frames", false},
		{strings.Repeat("(", 500) + "1" + strings.Repeat(")", 500), false},
	}

	for _, tc := range valid {
		localCfg := cfg
		if strings.Contains(tc.sql, "$tag$") {
			localCfg.TemplateGuard = guard.TemplateGuardUnquoted
		}
		dec, hasBS, rejected := guard.RunPreCheck("postgres", tc.sql, localCfg, testWriteKW)
		if rejected {
			t.Errorf("expected %q to pass precheck, got rejected: %+v", tc.sql, dec)
		}
		if hasBS != tc.wantBackslsh {
			t.Errorf("sql %q hasBackslash=%v, want %v", tc.sql, hasBS, tc.wantBackslsh)
		}
	}
}
