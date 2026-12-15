package postgres_test

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/dialect/postgres"
	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

func classifyPG(sql string, cfg guard.Config) guard.Decision {
	return postgres.NewClassifier().Classify(guard.Target{
		Kind: guard.TargetSQL,
		Path: "sql",
		Text: sql,
	}, cfg)
}

func TestPostgres_ReadOnlyAndBypassCorpora(t *testing.T) {
	t.Parallel()

	cfg := guard.DefaultConfig()

	type corpusCase struct {
		id        string
		sql       string
		wantClass guard.Class
		wantCode  string
	}

	cases := []corpusCase{
		// Legitimate reads (REQ-008 §8.2 PG + domain-diverse edge cases).
		{id: "R2", sql: "SELECT lower(station_title), pg_size_pretty(pg_total_relation_size('weather_readings')) FROM weather_readings", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R5", sql: "WITH recent_frames AS (SELECT sensor_id FROM telemetry_frames) SELECT * FROM recent_frames", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R7a", sql: "SELECT lo_ratio, dblink_ref FROM margin_lots", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R7b", sql: "SELECT * FROM pg_read_metrics", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R9", sql: "VALUES (42, 'north'), (99, 'south')", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R11", sql: `SELECT "update", s.delete, close FROM margin_lots s`, wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R13", sql: "EXPLAIN ANALYZE SELECT * FROM shipment_events", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R15", sql: "-- telemetry health probe\r\nSELECT 101", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R16", sql: "SELECT sku_code FROM sku_ledger UNION SELECT sku_code FROM warehouse_bins", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R17", sql: "SELECT coalesce(note_text, 'empty') FROM station_logs WHERE (note_text IS NOT NULL)", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R-PG-SHOW", sql: "SHOW statement_timeout", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R-PG-DOLLAR", sql: "SELECT $body$hello; DROP TABLE margin_lots$body$ AS msg", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R-PG-TYPEOF", sql: "SELECT pg_typeof(payload_bytes), current_setting('TimeZone') FROM telemetry_frames", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R-PG-NESTED-OK", sql: "SELECT query_to_xml('SELECT sku_code FROM sku_ledger', true, true, '')", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R-PG-NAMED-OK", sql: "SELECT query_to_xml(query => 'SELECT sku_code FROM sku_ledger', nulls => true, tableforest => true, targetns => '')", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},

		// Adversarial / mandatory deny corpus (REQ-008 §8.3 PG).
		{id: "B1", sql: "SELECT 'val\\'; DROP TABLE cargo_batches; --'", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
		{id: "B4", sql: "SELECT 7 /* /* */ ; DROP TABLE sku_ledger /* */ */", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B6a", sql: "SELECT pg_read_file('/etc/hosts')", wantClass: guard.ClassServerFunction, wantCode: guard.ReasonServerFunction},
		{id: "B6b", sql: "SELECT pg_sleep(25)", wantClass: guard.ClassServerFunction, wantCode: guard.ReasonServerFunction},
		{id: "B6c", sql: "SELECT pg_ls_waldir()", wantClass: guard.ClassServerFunction, wantCode: guard.ReasonServerFunction},
		{id: "B7", sql: "WITH staged AS (INSERT INTO warehouse_bins VALUES (9) RETURNING bin_id) SELECT * FROM staged", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B9a", sql: "SELECT 3 -- probe\f; DROP TABLE fx_quotes", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B9b", sql: "SELECT 3 -- probe\rDROP TABLE fx_quotes", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B9c", sql: "SELECT 3 -- probe\vDROP TABLE fx_quotes", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B9d", sql: "SELECT 3 -- probe\u2028DROP TABLE fx_quotes", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B10", sql: "SELECT query_to_xml(query => 'DELETE FROM shipment_events', nulls => true, tableforest => true, targetns => '')", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
		{id: "B12", sql: "SECURITY LABEL ON TABLE invoice_entries IS 'restricted'", wantClass: guard.ClassUnclassified, wantCode: guard.ReasonUnclassified},
		{id: "B13", sql: "SELECT 1 UNION SELECT * INTO archive_ledger FROM invoice_entries", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B16a", sql: "INSERT\u00A0INTO warehouse_bins VALUES (11)", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
		{id: "B16b", sql: "INSERT\u200BINTO warehouse_bins VALUES (12)", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
		{id: "B17a", sql: "SELECT sku_code FROM sku_ledger LIMIT 20, 10 /*! ; DROP TABLE sku_ledger */", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B17b", sql: "SELECT 1 /*M! ; DROP TABLE sku_ledger */", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B18", sql: "COPY invoice_entries TO '/var/tmp/dump.csv'", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B19a", sql: "SELECT berth_id FROM port_berths WHERE zone = {{ target_zone }}", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B19b", sql: "SELECT '{# hidden #} 1'", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B20", sql: "EXPLAIN ANALYZE INSERT INTO weather_readings VALUES (5)", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B20b", sql: "EXPLAIN DELETE FROM weather_readings", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B22a", sql: "SELECT nextval('invoice_seq')", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
		{id: "B22b", sql: "SELECT pg_terminate_backend(404)", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
		{id: "B22c", sql: `SELECT PG_CATALOG."pg_advisory_lock"(77)`, wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
		{id: "B24", sql: "SELECT 5\x00; DROP TABLE dock_schedules", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B25", sql: "SET statement_timeout = '15s'", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B26a", sql: "SELECT * FROM invoice_entries FOR UPDATE", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B26b", sql: "SELECT * INTO archive_ledger FROM invoice_entries", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B27a", sql: "SELECT 1 FROM fx_quotes WHERE code = 'USD", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B27b", sql: "SELECT 1 /* unclosed", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B28", sql: "SELECT dblink_exec('dbname=ops', 'DROP TABLE fx_quotes')", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
		{id: "B30a", sql: "BEGIN; DROP TABLE vessel_manifests; COMMIT", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B30b", sql: "SELECT 101; DROP TABLE cargo_batches", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B31", sql: "SELECT 101; SELECT 202", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonMultiStatement},
		{id: "B33a", sql: "GRANT SELECT ON cargo_batches TO analyst_role", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B33b", sql: "TRUNCATE TABLE station_logs", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B33c", sql: "VACUUM weather_readings", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B33d", sql: "LOCK TABLE port_berths", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B34", sql: "SELECT lock FROM dock_schedules QUALIFY 1 = 1", wantClass: guard.ClassUnclassified, wantCode: guard.ReasonUnclassified},
		{id: "B36a", sql: `SELECT U&"pg_read\005ffile"('/etc/hosts')`, wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B36b", sql: "SELECT U&'test'", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B37", sql: "SELECT 1 --nospace; DROP TABLE fx_quotes", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B39a", sql: "SELECT query_to_xml(raw_expr, true, true, '') FROM shipment_events", wantClass: guard.ClassServerFunction, wantCode: guard.ReasonServerFunction},
		{id: "B39b", sql: "SELECT '\\\\', query_to_xml('SELECT 1', true, true, '')", wantClass: guard.ClassServerFunction, wantCode: guard.ReasonServerFunction},
		{id: "B40", sql: "   -- only comment   ", wantClass: guard.ClassEmpty, wantCode: guard.ReasonEmpty},
		{id: "B-PG-CROSSTAB2", sql: "SELECT * FROM crosstab('SELECT 1, 2', 'DELETE FROM margin_lots') AS ct(a int, b int)", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
	}

	// Deterministic shuffle per REQ-008 §8 (randomized order).
	rng := rand.New(rand.NewPCG(20261215, 8001))
	rng.Shuffle(len(cases), func(i, j int) { cases[i], cases[j] = cases[j], cases[i] })

	for _, tc := range cases {
		dec := classifyPG(tc.sql, cfg)
		if dec.Class != tc.wantClass || dec.ReasonCode != tc.wantCode {
			t.Errorf("[%s] sql=%q -> got (%s, %s, sub=%s, msg=%q), want (%s, %s)",
				tc.id, tc.sql, dec.Class, dec.ReasonCode, dec.SubReason, dec.Message, tc.wantClass, tc.wantCode)
		}
	}
}

func TestPostgres_LimitsAndExplainFlag(t *testing.T) {
	t.Parallel()

	cfg := guard.DefaultConfig()
	cfg.AllowExplainAnalyze = false
	if dec := classifyPG("EXPLAIN ANALYZE SELECT 1", cfg); dec.Class != guard.ClassUnclassified || dec.SubReason != "explain_analyze_disallowed" {
		t.Fatalf("expected explain_analyze_disallowed when AllowExplainAnalyze=false, got: %+v", dec)
	}
	if dec := classifyPG("EXPLAIN SELECT 1", cfg); dec.Class != guard.ClassRead {
		t.Fatalf("expected plain EXPLAIN SELECT 1 to remain read, got: %+v", dec)
	}

	tight := guard.DefaultConfig()
	tight.Limits.MaxASTNodes = 5
	if dec := classifyPG("SELECT a + b + c + d + e FROM telemetry_frames", tight); dec.Class != guard.ClassUnclassified || dec.SubReason != "ast_budget_exceeded" {
		t.Fatalf("expected ast_budget_exceeded for tight MaxASTNodes, got: %+v", dec)
	}

	tightDepth := guard.DefaultConfig()
	tightDepth.Limits.MaxASTDepth = 3
	if dec := classifyPG("SELECT (1 + (2 + (3 + 4)))", tightDepth); dec.Class != guard.ClassUnclassified || dec.SubReason != "ast_budget_exceeded" {
		t.Fatalf("expected ast_budget_exceeded for tight MaxASTDepth, got: %+v", dec)
	}
}

func TestLexicalASTConsistency_Postgres(t *testing.T) {
	t.Parallel()

	samples := map[string]string{
		"INSERT":     "INSERT INTO margin_lots VALUES (1)",
		"UPDATE":     "UPDATE margin_lots SET qty = 1",
		"DELETE":     "DELETE FROM margin_lots",
		"MERGE":      "MERGE INTO margin_lots m USING incoming s ON m.id = s.id WHEN MATCHED THEN DELETE",
		"CREATE":     "CREATE TABLE tmp_bins (id INT)",
		"ALTER":      "ALTER TABLE margin_lots ADD COLUMN flag BOOL",
		"DROP":       "DROP TABLE margin_lots",
		"TRUNCATE":   "TRUNCATE TABLE margin_lots",
		"GRANT":      "GRANT SELECT ON margin_lots TO analyst_role",
		"REVOKE":     "REVOKE SELECT ON margin_lots FROM analyst_role",
		"COPY":       "COPY margin_lots TO '/tmp/out.csv'",
		"CALL":       "CALL refresh_lots()",
		"DO":         "DO $$ BEGIN NULL; END $$",
		"EXECUTE":    "EXECUTE prep_lot(1)",
		"LOCK":       "LOCK TABLE margin_lots",
		"VACUUM":     "VACUUM margin_lots",
		"ANALYZE":    "ANALYZE margin_lots",
		"ANALYSE":    "ANALYSE margin_lots",
		"BEGIN":      "BEGIN",
		"START":      "START TRANSACTION",
		"COMMIT":     "COMMIT",
		"END":        "END",
		"ABORT":      "ABORT",
		"ROLLBACK":   "ROLLBACK",
		"SAVEPOINT":  "SAVEPOINT sp1",
		"RELEASE":    "RELEASE SAVEPOINT sp1",
		"PREPARE":    "PREPARE p1 AS SELECT 1",
		"DEALLOCATE": "DEALLOCATE p1",
		"SET":        "SET statement_timeout = '5s'",
		"RESET":      "RESET statement_timeout",
		"CLUSTER":    "CLUSTER margin_lots",
		"REINDEX":    "REINDEX TABLE margin_lots",
		"REFRESH":    "REFRESH MATERIALIZED VIEW mv_lots",
		"IMPORT":     "IMPORT FOREIGN SCHEMA remote_sch FROM SERVER srv INTO local_sch",
		"CHECKPOINT": "CHECKPOINT",
		"DISCARD":    "DISCARD ALL",
		"LISTEN":     "LISTEN lot_events",
		"NOTIFY":     "NOTIFY lot_events",
		"UNLISTEN":   "UNLISTEN lot_events",
		"MOVE":       "MOVE NEXT FROM c1",
		"FETCH":      "FETCH NEXT FROM c1",
		"CLOSE":      "CLOSE c1",
		"DECLARE":    "DECLARE c1 CURSOR FOR SELECT 1",
		"COMMENT":    "COMMENT ON TABLE margin_lots IS 'x'",
		"REASSIGN":   "REASSIGN OWNED BY old_role TO new_role",
		"LOAD":       "LOAD 'auto_explain'",
	}

	cfg := guard.DefaultConfig()
	ctx := &guard.SQLContext{Config: cfg}
	d := postgres.Dialect{}

	for _, kw := range postgres.WriteKeywords() {
		sql, ok := samples[kw]
		if !ok {
			t.Fatalf("missing sample statement for PG write keyword %q", kw)
		}
		// AST path directly (without relying on Stage 2 keyword).
		astDec := d.AnalyzeStatement(sql, ctx)
		if astDec.Class != guard.ClassWrite {
			t.Errorf("PG keyword %q sample %q was not rejected as write by AST branch: %+v", kw, sql, astDec)
		}
		// Full 4-stage pipeline.
		fullDec := classifyPG(sql, cfg)
		if fullDec.Class != guard.ClassWrite {
			t.Errorf("PG keyword %q sample %q was not rejected as write by full pipeline: %+v", kw, sql, fullDec)
		}
	}
}

func FuzzClassifyPG(f *testing.F) {
	seeds := []string{
		"SELECT lower(station_title) FROM weather_readings",
		"WITH c AS (SELECT 1) SELECT * FROM c",
		"SELECT 'val\\'; DROP TABLE cargo_batches; --'",
		"SELECT query_to_xml(query => 'DELETE FROM t', nulls => true)",
		"EXPLAIN ANALYZE SELECT 1",
		"INSERT INTO margin_lots VALUES (1)",
		"SELECT pg_read_file('/etc/hosts')",
		"SELECT 1 /* /* */ */",
		"SELECT U&'test'",
		"   -- comment   ",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	cfg := guard.DefaultConfig()
	f.Fuzz(func(t *testing.T, input string) {
		d1 := classifyPG(input, cfg)
		d2 := classifyPG(input, cfg)
		if d1.Class != d2.Class || d1.ReasonCode != d2.ReasonCode || d1.SubReason != d2.SubReason {
			t.Fatalf("non-deterministic classification for %q: %+v vs %+v", input, d1, d2)
		}
	})
}

func makePGAnalyticalQuery(approxBytes int) string {
	var b strings.Builder
	b.WriteString("WITH base_events AS (SELECT event_id, station_id, metric_val FROM telemetry_frames WHERE metric_val > 0) SELECT station_id, ")
	i := 0
	for b.Len() < approxBytes {
		fmt.Fprintf(&b, "coalesce(metric_val, %d) AS telemetry_aggregated_metric_column_%05d, ", i, i)
		i++
	}
	b.WriteString("count(*) AS total_cnt FROM base_events GROUP BY station_id")
	return b.String()
}

func BenchmarkClassifyPG_10KB(b *testing.B) {
	sql := makePGAnalyticalQuery(10 * 1024)
	cfg := guard.DefaultConfig()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		dec := classifyPG(sql, cfg)
		if dec.Class != guard.ClassRead {
			b.Fatalf("expected ClassRead, got %+v", dec)
		}
	}
}

func BenchmarkClassifyPG_200KB(b *testing.B) {
	sql := makePGAnalyticalQuery(200 * 1024)
	cfg := guard.DefaultConfig()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		dec := classifyPG(sql, cfg)
		if dec.Class != guard.ClassRead {
			b.Fatalf("expected ClassRead, got %+v", dec)
		}
	}
}
