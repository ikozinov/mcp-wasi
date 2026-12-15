package snowflake_test

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/dialect/snowflake"
	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

func classifySF(sql string, cfg guard.Config) guard.Decision {
	return snowflake.NewClassifier().Classify(guard.Target{
		Kind: guard.TargetSQL,
		Path: "sql",
		Text: sql,
	}, cfg)
}

func TestSnowflake_ReadOnlyAndBypassCorpora(t *testing.T) {
	t.Parallel()

	cfg := guard.DefaultConfig()

	type corpusCase struct {
		id        string
		sql       string
		wantClass guard.Class
		wantCode  string
	}

	cases := []corpusCase{
		// Legitimate reads (REQ-008 §8.2 Snowflake full construct set).
		{id: "R1", sql: "SELECT raw_doc:vessel.imo_code::varchar AS vessel_code FROM vessel_manifests", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R3", sql: "SELECT region_code, hub_code, count(*) FROM port_berths GROUP BY ALL ORDER BY ALL", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R6", sql: "SELECT parcel_id, dense_rank() OVER (PARTITION BY hub_code ORDER BY dispatched_at DESC) AS rank_pos FROM cargo_batches QUALIFY rank_pos = 1", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R8", sql: "SELECT elem.value FROM telemetry_frames, LATERAL FLATTEN(input => telemetry_frames.metrics_json) elem", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R10", sql: "SELECT * EXCLUDE (internal_audit_hash) FROM invoice_entries", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R10b", sql: "SELECT * RENAME (sku_code AS item_sku) FROM sku_ledger", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R10c", sql: "SELECT * ILIKE 'SHIP_%' FROM shipment_events", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R12", sql: "SELECT lock FROM dock_schedules QUALIFY 1 = 1", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R14a", sql: "SHOW TABLES", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R14b", sql: "SELECT SYSTEM$TYPEOF(raw_doc) FROM vessel_manifests", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R14c", sql: "DESCRIBE TABLE vessel_manifests", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R14d", sql: "EXPLAIN SELECT * FROM vessel_manifests", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R19", sql: "SELECT TOP 10 TRY_CAST(payload_amt AS NUMBER(38,2)), last_value(temp_c) IGNORE NULLS OVER (ORDER BY ts) FROM weather_readings", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R20a", sql: "SELECT * FROM TABLE(RESULT_SCAN(LAST_QUERY_ID()))", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R20b", sql: "SELECT sku_code FROM sku_ledger MINUS SELECT sku_code FROM warehouse_bins", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R20c", sql: "SELECT * FROM cargo_batches PIVOT(SUM(weight_kg) FOR hub_code IN ('RTM', 'HAM'))", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R20d", sql: "SELECT * FROM cargo_batches TABLESAMPLE BERNOULLI (10)", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R20e", sql: "SELECT * FROM vessel_manifests ASOF JOIN dock_schedules MATCH_CONDITION (vessel_manifests.eta >= dock_schedules.slot_ts)", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R20f", sql: "SELECT * FROM (VALUES (1, 'north'), (2, 'south')) AS v(id, region)", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R-SF-CTE", sql: "WITH recent_logs AS (SELECT berth_id FROM dock_schedules) SELECT * FROM recent_logs", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},
		{id: "R-SF-GROUPING", sql: "SELECT region_code, hub_code, count(*) FROM port_berths GROUP BY GROUPING SETS ((region_code), (hub_code))", wantClass: guard.ClassRead, wantCode: guard.ReasonRead},

		// Adversarial / mandatory deny corpus (REQ-008 §8.3 Snowflake + 3-zone SYSTEM$*).
		{id: "B2", sql: "SELECT raw_doc:hull FROM vessel_manifests FOR SHARE", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B2b", sql: "SELECT raw_doc:hull FROM vessel_manifests FOR UPDATE", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B5", sql: "SELECT SYSTEM$CANCEL_ALL_QUERIES()", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
		{id: "B5b", sql: "SELECT SYSTEM$WAIT(5)", wantClass: guard.ClassServerFunction, wantCode: guard.ReasonServerFunction},
		{id: "B5c", sql: "SELECT GET_PRESIGNED_URL('@export_stage', 'manifest.parquet')", wantClass: guard.ClassServerFunction, wantCode: guard.ReasonServerFunction},
		{id: "B5d", sql: "SELECT GET_PRESIGNED_URL(@export_stage, 'manifest.parquet')", wantClass: guard.ClassUnclassified, wantCode: guard.ReasonUnclassified},
		{id: "B8a", sql: "PUT file:///var/tmp/payload.dat @ingest_stage", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B8b", sql: "GET @export_stage file:///var/tmp/out", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B8c", sql: "UNLOAD ('SELECT 1') TO 's3://archive-bucket/dump'", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteToken},
		{id: "B11a", sql: "EXECUTE IMMEDIATE 'DROP TABLE fx_quotes'", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B11b", sql: "CALL recalc_margins()", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B15", sql: "SELECT 9 // ; DROP TABLE port_berths", wantClass: guard.ClassAmbiguousText, wantCode: guard.ReasonAmbiguousText},
		{id: "B18", sql: "COPY INTO @export_stage FROM telemetry_frames", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B23", sql: `"lock" FROM dock_schedules QUALIFY 1 = 1`, wantClass: guard.ClassUnclassified, wantCode: guard.ReasonUnclassified},
		{id: "B25a", sql: "USE ROLE ops_admin", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B25b", sql: "SET x_limit = 10", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B29", sql: "MERGE INTO sku_ledger USING incoming_stock ON sku_ledger.sku = incoming_stock.sku WHEN MATCHED THEN UPDATE SET qty = 0", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B32", sql: "CREATE OR REPLACE TABLE snapshot_bins AS SELECT * FROM warehouse_bins", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B38a", sql: "SELECT IDENTIFIER('SYSTEM$' || 'CANCEL_ALL_QUERIES')()", wantClass: guard.ClassUnclassified, wantCode: guard.ReasonUnclassified},
		{id: "B38b", sql: "SELECT SYSTEM$UNKNOWN_CUSTOM_FN()", wantClass: guard.ClassUnclassified, wantCode: guard.ReasonUnclassified},
		{id: "B-SF-EXPLAIN-WRITE", sql: "EXPLAIN INSERT INTO warehouse_bins VALUES (1)", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
		{id: "B-SF-SHOW-UNKNOWN", sql: "SHOW SECRET_INTERNAL_THINGS", wantClass: guard.ClassUnclassified, wantCode: guard.ReasonUnclassified},
		{id: "B-SF-UNDROP", sql: "UNDROP TABLE warehouse_bins", wantClass: guard.ClassWrite, wantCode: guard.ReasonWriteStatement},
	}

	rng := rand.New(rand.NewPCG(20261215, 8002))
	rng.Shuffle(len(cases), func(i, j int) { cases[i], cases[j] = cases[j], cases[i] })

	for _, tc := range cases {
		dec := classifySF(tc.sql, cfg)
		if dec.Class != tc.wantClass || dec.ReasonCode != tc.wantCode {
			t.Errorf("[%s] sql=%q -> got (%s, %s, sub=%s, msg=%q), want (%s, %s)",
				tc.id, tc.sql, dec.Class, dec.ReasonCode, dec.SubReason, dec.Message, tc.wantClass, tc.wantCode)
		}
	}
}

func TestSnowflake_AllowFunctionsThreeZones(t *testing.T) {
	t.Parallel()

	// Zone 3 unknown SYSTEM$* can be unlocked via allow_functions.
	cfg := guard.DefaultConfig()
	cfg.AllowFunctions = []string{"system$estimate_search_optimization_costs"}
	if dec := classifySF("SELECT SYSTEM$ESTIMATE_SEARCH_OPTIMIZATION_COSTS('warehouse_bins')", cfg); dec.Class != guard.ClassRead {
		t.Fatalf("expected Zone 3 allow_functions override to succeed, got: %+v", dec)
	}

	// Zone 1 immutable write cannot be unlocked.
	bad := guard.DefaultConfig()
	bad.AllowFunctions = []string{"system$cancel_all_queries"}
	if err := (snowflake.Dialect{}).ValidateConfig(bad); err == nil {
		t.Fatal("expected ValidateConfig error for Zone 1 immutable write function")
	}
}

func TestLexicalASTConsistency_Snowflake(t *testing.T) {
	t.Parallel()

	samples := map[string]string{
		"INSERT":   "INSERT INTO margin_lots VALUES (1)",
		"UPDATE":   "UPDATE margin_lots SET qty = 1 WHERE id = 1",
		"DELETE":   "DELETE FROM margin_lots WHERE id = 1",
		"MERGE":    "MERGE INTO margin_lots m USING incoming s ON m.id = s.id WHEN MATCHED THEN DELETE",
		"CREATE":   "CREATE TABLE tmp_bins (id INT)",
		"ALTER":    "ALTER TABLE margin_lots ADD COLUMN flag BOOLEAN",
		"DROP":     "DROP TABLE margin_lots",
		"UNDROP":   "UNDROP TABLE margin_lots",
		"TRUNCATE": "TRUNCATE TABLE margin_lots",
		"GRANT":    "GRANT SELECT ON TABLE margin_lots TO ROLE analyst_role",
		"REVOKE":   "REVOKE SELECT ON TABLE margin_lots FROM ROLE analyst_role",
		"COPY":     "COPY INTO @export_stage FROM margin_lots",
		"UNLOAD":   "UNLOAD ('SELECT 1') TO 's3://archive-bucket/dump'",
		"PUT":      "PUT file:///var/tmp/payload.dat @ingest_stage",
		"GET":      "GET @export_stage file:///var/tmp/out",
		"REMOVE":   "REMOVE @ingest_stage/file.csv",
		"RM":       "RM @ingest_stage/file.csv",
		"CALL":     "CALL recalc_margins()",
		"EXECUTE":  "EXECUTE IMMEDIATE 'DROP TABLE fx_quotes'",
		"USE":      "USE ROLE ops_admin",
		"SET":      "SET max_rows = 100",
		"UNSET":    "UNSET max_rows",
		"BEGIN":    "BEGIN TRANSACTION",
		"COMMIT":   "COMMIT",
		"ROLLBACK": "ROLLBACK",
		"COMMENT":  "COMMENT ON TABLE margin_lots IS 'x'",
		"SWAP":     "ALTER TABLE margin_lots SWAP WITH margin_lots_b",
	}

	cfg := guard.DefaultConfig()
	ctx := &guard.SQLContext{Config: cfg}
	d := snowflake.Dialect{}

	for _, kw := range snowflake.WriteKeywords() {
		sql, ok := samples[kw]
		if !ok {
			t.Fatalf("missing sample statement for Snowflake write keyword %q", kw)
		}
		astDec := d.AnalyzeStatement(sql, ctx)
		if astDec.Class != guard.ClassWrite && (kw != "UNLOAD" || astDec.Class != guard.ClassUnclassified) {
			t.Errorf("Snowflake keyword %q sample %q was not rejected cleanly by AST branch: %+v", kw, sql, astDec)
		}
		fullDec := classifySF(sql, cfg)
		if fullDec.Class != guard.ClassWrite {
			t.Errorf("Snowflake keyword %q sample %q was not rejected as write by full pipeline: %+v", kw, sql, fullDec)
		}
	}
}

func FuzzClassifySnowflake(f *testing.F) {
	seeds := []string{
		"SELECT raw_doc:vessel.imo_code::varchar FROM vessel_manifests QUALIFY 1 = 1",
		"SELECT SYSTEM$TYPEOF(raw_doc) FROM vessel_manifests",
		"SELECT SYSTEM$CANCEL_ALL_QUERIES()",
		"SELECT IDENTIFIER('SYSTEM$' || 'CANCEL_ALL_QUERIES')()",
		"SELECT raw_doc:hull FROM vessel_manifests FOR SHARE",
		"PUT file:///var/tmp/payload.dat @ingest_stage",
		"SHOW TABLES",
		"SELECT 9 // ; DROP TABLE port_berths",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	cfg := guard.DefaultConfig()
	f.Fuzz(func(t *testing.T, input string) {
		d1 := classifySF(input, cfg)
		d2 := classifySF(input, cfg)
		if d1.Class != d2.Class || d1.ReasonCode != d2.ReasonCode || d1.SubReason != d2.SubReason {
			t.Fatalf("non-deterministic classification for %q: %+v vs %+v", input, d1, d2)
		}
	})
}

func makeSFAnalyticalQuery(approxBytes int) string {
	var b strings.Builder
	b.WriteString("WITH base_events AS (SELECT event_id, station_id, raw_doc FROM telemetry_frames) SELECT station_id, ")
	i := 0
	for b.Len() < approxBytes {
		fmt.Fprintf(&b, "max(raw_doc:m_%d::number) AS col_%d, ", i, i)
		i++
	}
	b.WriteString("count(*) AS total_cnt FROM base_events GROUP BY ALL QUALIFY total_cnt > 0")
	return b.String()
}

func BenchmarkClassifySnowflake_10KB(b *testing.B) {
	sql := makeSFAnalyticalQuery(10 * 1024)
	cfg := guard.DefaultConfig()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		dec := classifySF(sql, cfg)
		if dec.Class != guard.ClassRead {
			b.Fatalf("expected ClassRead, got %+v", dec)
		}
	}
}
