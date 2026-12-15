package main

import (
	"strings"
	"testing"
)

func TestValidateSQL_ReadOnlyAllowed(t *testing.T) {
	allowed := []string{
		"SELECT 1",
		"  select * from users;",
		"-- leading comment\n// second comment\n/* nested /* block */ comment */\nSELECT id FROM t",
		"WITH cte AS (SELECT 1) SELECT * FROM cte;",
		"SHOW DATABASES",
		"DESCRIBE TABLE my_db.my_schema.my_table",
		"DESC TABLE t",
		"EXPLAIN SELECT 1",
		"VALUES (1, 'a'), (2, 'b')",
		"SELECT 'hello; DROP TABLE users;', 'it''s; ok', 'esc\\'; DROP', \"col;name\", $$dollar; DROP TABLE x;$$ FROM dual",
		`SELECT "DELETE", "INSERT" FROM t`,
		"SELECT 1; -- trailing comment only",
	}
	for _, sql := range allowed {
		if err := validateSQL(sql, true); err != nil {
			t.Errorf("expected read-only SQL %q to be allowed, got: %v", sql, err)
		}
	}
}

func TestValidateSQL_ReadOnlyBlocked(t *testing.T) {
	blocked := []struct {
		sql     string
		wantSub string
	}{
		{"", "required"},
		{"   \n\t ", "required"},
		{"-- only comment", "no executable statement"},
		{";", "empty SQL statement"},
		{"SELECT 1;;", "multiple SQL statements"},
		{"SELECT 1; DROP TABLE users", "multiple SQL statements"},
		{"SELECT 1; SELECT 2", "multiple SQL statements"},
		{"/* unterminated", "unterminated block comment"},
		{"SELECT 'unterminated", "unterminated string literal"},
		{`SELECT "unterminated`, "unterminated quoted identifier"},
		{"SELECT $$unterminated", "unterminated dollar-quoted"},
		{"INSERT INTO t VALUES (1)", "SNOWFLAKE_READ_ONLY=false"},
		{"UPDATE t SET a = 1", "SNOWFLAKE_READ_ONLY=false"},
		{"DELETE FROM t", "SNOWFLAKE_READ_ONLY=false"},
		{"MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", "SNOWFLAKE_READ_ONLY=false"},
		{"DROP TABLE t", "SNOWFLAKE_READ_ONLY=false"},
		{"CREATE TABLE t (id INT)", "SNOWFLAKE_READ_ONLY=false"},
		{"ALTER TABLE t ADD COLUMN c INT", "SNOWFLAKE_READ_ONLY=false"},
		{"TRUNCATE TABLE t", "SNOWFLAKE_READ_ONLY=false"},
		{"GRANT SELECT ON TABLE t TO ROLE r", "SNOWFLAKE_READ_ONLY=false"},
		{"REVOKE SELECT ON TABLE t FROM ROLE r", "SNOWFLAKE_READ_ONLY=false"},
		{"COPY INTO t FROM @stage", "SNOWFLAKE_READ_ONLY=false"},
		{"PUT file:///tmp/a @stage", "SNOWFLAKE_READ_ONLY=false"},
		{"GET @stage file:///tmp/", "SNOWFLAKE_READ_ONLY=false"},
		{"CALL my_proc()", "SNOWFLAKE_READ_ONLY=false"},
		{"EXECUTE IMMEDIATE 'SELECT 1'", "SNOWFLAKE_READ_ONLY=false"},
		{"USE WAREHOUSE wh", "SNOWFLAKE_READ_ONLY=false"},
		{"SET x = 1", "SNOWFLAKE_READ_ONLY=false"},
		{"BEGIN", "SNOWFLAKE_READ_ONLY=false"},
		{"COMMIT", "SNOWFLAKE_READ_ONLY=false"},
		{"ROLLBACK", "SNOWFLAKE_READ_ONLY=false"},
		{"WITH cte AS (SELECT 1) DELETE FROM t", "SNOWFLAKE_READ_ONLY=false"},
		{"(SELECT 1)", "SNOWFLAKE_READ_ONLY=false"},
	}

	for _, tc := range blocked {
		err := validateSQL(tc.sql, true)
		if err == nil {
			t.Errorf("expected SQL %q to be rejected in read-only mode", tc.sql)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("SQL %q error = %q, want substring %q", tc.sql, err.Error(), tc.wantSub)
		}
	}
}

func TestValidateSQL_ReadWriteMode(t *testing.T) {
	allowed := []string{
		"INSERT INTO t VALUES (1)",
		"UPDATE t SET a = 2 WHERE id = 1;",
		"CREATE TABLE t (id INT)",
		"DELETE FROM t WHERE id = 1",
	}
	for _, sql := range allowed {
		if err := validateSQL(sql, false); err != nil {
			t.Errorf("expected SQL %q allowed when readOnly=false, got: %v", sql, err)
		}
	}

	if err := validateSQL("INSERT INTO t VALUES (1); DROP TABLE t", false); err == nil {
		t.Fatal("expected multi-statement to still be rejected when readOnly=false")
	}
}

func TestQuoteIdentifierAndFQN(t *testing.T) {
	got, err := quoteIdentifier("analytics_db")
	if err != nil || got != `"ANALYTICS_DB"` {
		t.Fatalf("quoteIdentifier(analytics_db) = %q, %v", got, err)
	}
	got, err = quoteIdentifier(`"myLowerDb"`)
	if err != nil || got != `"myLowerDb"` {
		t.Fatalf("quoteIdentifier(\"myLowerDb\") = %q, %v", got, err)
	}
	got, err = quoteIdentifier(`"a""b"`)
	if err != nil || got != `"a""b"` {
		t.Fatalf("quoteIdentifier(\"a\"\"b\") = %q, %v", got, err)
	}

	badIdents := []string{"", "a.b", "db; DROP", "db--", `""`, "bad\nname", "bad\x00name"}
	for _, bad := range badIdents {
		if _, idErr := quoteIdentifier(bad); idErr == nil {
			t.Errorf("expected quoteIdentifier(%q) to fail", bad)
		}
	}

	fqnTests := []struct {
		table  string
		defDB  string
		defSch string
		want   string
	}{
		{"orders", "prod_db", "public", `"PROD_DB"."PUBLIC"."ORDERS"`},
		{"orders", "prod_db", "", `"ORDERS"`},
		{"sales.orders", "prod_db", "public", `"PROD_DB"."SALES"."ORDERS"`},
		{"other_db.sales.orders", "prod_db", "public", `"OTHER_DB"."SALES"."ORDERS"`},
		{`"my.schema"."my.table"`, "prod_db", "", `"PROD_DB"."my.schema"."my.table"`},
	}
	for _, tc := range fqnTests {
		fqn, fErr := quoteFQN(tc.table, tc.defDB, tc.defSch)
		if fErr != nil || fqn != tc.want {
			t.Errorf("quoteFQN(%q, %q, %q) = %q, %v; want %q", tc.table, tc.defDB, tc.defSch, fqn, fErr, tc.want)
		}
	}

	badFQNs := []string{"", ".t", "a.", "a..b", "a.b.c.d", "a;DROP"}
	for _, bad := range badFQNs {
		if _, fErr := quoteFQN(bad, "db", "sch"); fErr == nil {
			t.Errorf("expected quoteFQN(%q) to fail", bad)
		}
	}
}

func TestQuoteLikeLiteral(t *testing.T) {
	got, err := quoteLikeLiteral(`PROD_%'\_1`)
	if err != nil {
		t.Fatalf("quoteLikeLiteral failed: %v", err)
	}
	want := `'PROD_%''\\_1'`
	if got != want {
		t.Fatalf("quoteLikeLiteral = %q, want %q", got, want)
	}
	if _, err := quoteLikeLiteral("bad\x00pat"); err == nil {
		t.Fatal("expected NUL in LIKE pattern to fail")
	}
}
