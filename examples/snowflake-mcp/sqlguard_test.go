package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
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
		{"INSERT INTO t VALUES (1)", "query:write"},
		{"UPDATE t SET a = 1", "query:write"},
		{"DELETE FROM t", "query:write"},
		{"MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", "query:write"},
		{"DROP TABLE t", "query:write"},
		{"CREATE TABLE t (id INT)", "query:write"},
		{"ALTER TABLE t ADD COLUMN c INT", "query:write"},
		{"TRUNCATE TABLE t", "query:write"},
		{"GRANT SELECT ON TABLE t TO ROLE r", "query:write"},
		{"REVOKE SELECT ON TABLE t FROM ROLE r", "query:write"},
		{"COPY INTO t FROM @stage", "query:write"},
		{"PUT file:///tmp/a @stage", "query:write"},
		{"GET @stage file:///tmp/", "query:write"},
		{"CALL my_proc()", "query:write"},
		{"EXECUTE IMMEDIATE 'SELECT 1'", "query:write"},
		{"USE WAREHOUSE wh", "query:write"},
		{"SET x = 1", "query:write"},
		{"BEGIN", "query:write"},
		{"COMMIT", "query:write"},
		{"ROLLBACK", "query:write"},
		{"WITH cte AS (SELECT 1) DELETE FROM t", "query:write"},
		{"(SELECT 1)", "query:write"},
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestHandleExecuteQuery_GrantedScopes(t *testing.T) {
	var httpCalls int
	client, err := NewClient(Config{Account: "org-acct", MaxRows: 100}, &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			httpCalls++
			body := `{"statementHandle":"h-1","resultSetMetaData":{"numRows":1,"rowType":[{"name":"N","type":"FIXED"}]},"data":[["1"]]}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	app := &snowflakeApp{
		cfg:    Config{Account: "org-acct", MaxRows: 100},
		client: client,
	}

	rawArgs, _ := json.Marshal(map[string]any{"sql": "INSERT INTO t VALUES (1)"})

	// 1. Only query:read granted -> sqlguard blocks locally without HTTP call.
	roResp := app.handleExecuteQuery(guest.CallRequest{
		Name:          "execute_query",
		Raw:           rawArgs,
		GrantedScopes: []string{"query:read"},
	})
	if !roResp.IsError || !strings.Contains(roResp.Error, "query:write") {
		t.Fatalf("expected sqlguard block with query:write hint, got: %+v", roResp)
	}
	if httpCalls != 0 {
		t.Fatalf("expected 0 HTTP calls in RO mode, got %d", httpCalls)
	}

	// 2. query:read + query:write granted -> write passes sqlguard and executes HTTP call.
	rwResp := app.handleExecuteQuery(guest.CallRequest{
		Name:          "execute_query",
		Raw:           rawArgs,
		GrantedScopes: []string{"query:read", "query:write"},
	})
	if rwResp.IsError {
		t.Fatalf("expected INSERT to succeed when query:write granted, got: %+v", rwResp)
	}
	if httpCalls != 1 {
		t.Fatalf("expected 1 HTTP call in RW mode, got %d", httpCalls)
	}
}
