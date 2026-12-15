package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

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

func TestHandleExecuteQuery_FailClosedAttestationAndScopes(t *testing.T) {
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

	rawSelect, _ := json.Marshal(map[string]any{"sql": "SELECT 1"})
	rawInsert, _ := json.Marshal(map[string]any{"sql": "INSERT INTO t VALUES (1)"})

	// 1. RO mode without any middleware -> fail-closed even for SELECT 1.
	noMWResp := app.handleExecuteQuery(guest.CallRequest{
		Name:          "execute_query",
		Raw:           rawSelect,
		GrantedScopes: []string{"query:read"},
	})
	if !noMWResp.IsError || !strings.Contains(noMWResp.Error, "mw-sqlguard-snowflake") {
		t.Fatalf("expected fail-closed error when no middleware ran in RO mode, got: %+v", noMWResp)
	}

	// 2. RO mode with fail_open mw-sqlguard-snowflake -> fail-closed.
	failOpenResp := app.handleExecuteQuery(guest.CallRequest{
		Name:          "execute_query",
		Raw:           rawSelect,
		GrantedScopes: []string{"query:read"},
		PreCallMiddlewares: []guest.AppliedMiddleware{
			{Name: "mw-sqlguard-snowflake", InstanceID: "sg", FailurePolicy: "fail_open"},
		},
	})
	if !failOpenResp.IsError || !strings.Contains(failOpenResp.Error, "mw-sqlguard-snowflake") {
		t.Fatalf("expected fail-closed error with fail_open policy, got: %+v", failOpenResp)
	}

	// 3. RO mode with unrelated fail_closed middleware -> fail-closed.
	otherMWResp := app.handleExecuteQuery(guest.CallRequest{
		Name:          "execute_query",
		Raw:           rawSelect,
		GrantedScopes: []string{"query:read"},
		PreCallMiddlewares: []guest.AppliedMiddleware{
			{Name: "mw-dry-run", InstanceID: "dr", FailurePolicy: "fail_closed"},
		},
	})
	if !otherMWResp.IsError || !strings.Contains(otherMWResp.Error, "mw-sqlguard-snowflake") {
		t.Fatalf("expected fail-closed error with wrong middleware name, got: %+v", otherMWResp)
	}
	if httpCalls != 0 {
		t.Fatalf("expected 0 HTTP calls for fail-closed rejections, got %d", httpCalls)
	}

	// 4. RO mode with fail_closed mw-sqlguard-snowflake -> proceeds to HTTP.
	okROResp := app.handleExecuteQuery(guest.CallRequest{
		Name:          "execute_query",
		Raw:           rawSelect,
		GrantedScopes: []string{"query:read"},
		PreCallMiddlewares: []guest.AppliedMiddleware{
			{Name: "mw-sqlguard-snowflake", InstanceID: "sg", FailurePolicy: "fail_closed"},
		},
	})
	if okROResp.IsError || httpCalls != 1 {
		t.Fatalf("expected RO query to succeed with fail-closed mw-sqlguard-snowflake, resp=%+v httpCalls=%d", okROResp, httpCalls)
	}

	// 5. RW mode (query:write granted) -> proceeds to HTTP without requiring middleware attestation.
	rwResp := app.handleExecuteQuery(guest.CallRequest{
		Name:          "execute_query",
		Raw:           rawInsert,
		GrantedScopes: []string{"query:read", "query:write"},
	})
	if rwResp.IsError || httpCalls != 2 {
		t.Fatalf("expected INSERT to succeed when query:write granted, resp=%+v httpCalls=%d", rwResp, httpCalls)
	}
}
