package e2e_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

const snowflakeTestManifest = `schema_version: "1"
kind: "tool"
name: "snowflake-mcp"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    domains:
      - "127.0.0.1"
    auth_profiles:
      - "snowflake"
  config:
    required:
      - "SNOWFLAKE_ACCOUNT"
    optional:
      - "SNOWFLAKE_WAREHOUSE"
      - "SNOWFLAKE_DATABASE"
      - "SNOWFLAKE_SCHEMA"
      - "SNOWFLAKE_ROLE"
      - "SNOWFLAKE_TIMEOUT_SEC"
      - "SNOWFLAKE_MAX_ROWS"
  secrets:
    expose_to_guest: []
  tools:
    scopes:
      - "metadata:read"
      - "query:read"
      - "query:write"
`

type recordedSnowflakeStatement struct {
	Statement  string            `json:"statement"`
	Database   string            `json:"database"`
	Schema     string            `json:"schema"`
	Warehouse  string            `json:"warehouse"`
	Role       string            `json:"role"`
	Parameters map[string]string `json:"parameters"`
}

type fakeSnowflakeServer struct {
	srv              *httptest.Server
	mu               sync.Mutex
	authHeaders      []string
	tokenTypeHeaders []string
	statements       []recordedSnowflakeStatement
	cancelledHandles []string
	asyncPollCounts  map[string]int
}

func startFakeSnowflake(t *testing.T, expectedPAT string) *fakeSnowflakeServer {
	t.Helper()
	f := &fakeSnowflakeServer{
		asyncPollCounts: make(map[string]int),
	}

	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		tokenType := r.Header.Get("X-Snowflake-Authorization-Token-Type")
		f.mu.Lock()
		f.authHeaders = append(f.authHeaders, auth)
		f.tokenTypeHeaders = append(f.tokenTypeHeaders, tokenType)
		f.mu.Unlock()

		if auth != "Bearer "+expectedPAT || tokenType != "PROGRAMMATIC_ACCESS_TOKEN" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"390100","sqlState":"08001","message":"Incorrect PAT or token type"}`))
			return
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/statements":
			f.handleSubmit(w, r)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v2/statements/"):
			f.handleGetStatement(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cancel"):
			handle := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v2/statements/"), "/cancel")
			f.mu.Lock()
			f.cancelledHandles = append(f.cancelledHandles, handle)
			f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"statementHandle":%q,"message":"Statement cancelled."}`, handle)
		default:
			http.NotFound(w, r)
		}
	}))

	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSnowflakeServer) handleSubmit(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var req recordedSnowflakeStatement
	_ = json.Unmarshal(raw, &req)

	f.mu.Lock()
	f.statements = append(f.statements, req)
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	sqlUpper := strings.ToUpper(req.Statement)

	switch {
	case strings.Contains(sqlUpper, "SYNC_TYPES"):
		_, _ = w.Write([]byte(`{
			"statementHandle": "h-e2e-sync",
			"message": "Statement executed successfully.",
			"resultSetMetaData": {
				"numRows": 2,
				"format": "jsonv2",
				"rowType": [
					{"name": "D", "type": "DATE"},
					{"name": "TZ", "type": "TIMESTAMP_TZ"},
					{"name": "OK", "type": "BOOLEAN"},
					{"name": "NOTE", "type": "TEXT"}
				]
			},
			"data": [
				["19723", "1616173619.000000000 1500", "true", "alpha"],
				["0", "1616173619.000000000 1440", "false", null]
			]
		}`))
	case strings.Contains(sqlUpper, "ASYNC_POLL"):
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"statementHandle":"h-e2e-async"}`))
	case strings.Contains(sqlUpper, "TIMEOUT_CANCEL"):
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"statementHandle":"h-e2e-timeout"}`))
	case strings.Contains(sqlUpper, "MULTI_PART"):
		_, _ = w.Write([]byte(`{
			"statementHandle": "h-e2e-part",
			"resultSetMetaData": {
				"numRows": 4,
				"format": "jsonv2",
				"rowType": [{"name": "VAL", "type": "TEXT"}],
				"partitionInfo": [{"rowCount": 2}, {"rowCount": 2}]
			},
			"data": [["r1"], ["r2"]]
		}`))
	case strings.Contains(sqlUpper, "SQL_ERROR"):
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"code":"002003","sqlState":"42S02","message":"Table does not exist","statementHandle":"h-e2e-err"}`))
	case strings.HasPrefix(sqlUpper, "SHOW DATABASES"):
		_, _ = w.Write([]byte(`{
			"statementHandle": "h-e2e-dbs",
			"resultSetMetaData": {
				"numRows": 1,
				"rowType": [
					{"name": "created_on", "type": "TIMESTAMP_LTZ"},
					{"name": "name", "type": "TEXT"},
					{"name": "extra_col", "type": "TEXT"},
					{"name": "owner", "type": "TEXT"}
				]
			},
			"data": [["1704110400.000000000", "ANALYTICS_DB", "ignored", "SYSADMIN"]]
		}`))
	case strings.HasPrefix(sqlUpper, "SHOW SCHEMAS"):
		_, _ = w.Write([]byte(`{
			"statementHandle": "h-e2e-schemas",
			"resultSetMetaData": {
				"numRows": 1,
				"rowType": [{"name": "name", "type": "TEXT"}, {"name": "database_name", "type": "TEXT"}]
			},
			"data": [["PUBLIC", "ANALYTICS_DB"]]
		}`))
	case strings.HasPrefix(sqlUpper, "SHOW OBJECTS") || strings.HasPrefix(sqlUpper, "SHOW TABLES"):
		_, _ = w.Write([]byte(`{
			"statementHandle": "h-e2e-tables",
			"resultSetMetaData": {
				"numRows": 1,
				"rowType": [{"name": "name", "type": "TEXT"}, {"name": "kind", "type": "TEXT"}]
			},
			"data": [["ORDERS", "TABLE"]]
		}`))
	case strings.HasPrefix(sqlUpper, "DESCRIBE TABLE"):
		_, _ = w.Write([]byte(`{
			"statementHandle": "h-e2e-desc",
			"resultSetMetaData": {
				"numRows": 1,
				"rowType": [{"name": "name", "type": "TEXT"}, {"name": "type", "type": "TEXT"}]
			},
			"data": [["ORDER_ID", "NUMBER(38,0)"]]
		}`))
	case strings.HasPrefix(sqlUpper, "INSERT"):
		_, _ = w.Write([]byte(`{
			"statementHandle": "h-e2e-ins",
			"message": "Number of rows inserted: 1",
			"resultSetMetaData": {"numRows": 1, "rowType": [{"name": "number of rows inserted", "type": "FIXED"}]},
			"data": [["1"]]
		}`))
	case strings.HasPrefix(sqlUpper, "SELECT "):
		_, _ = w.Write([]byte(`{
			"statementHandle": "h-e2e-sel",
			"resultSetMetaData": {"numRows": 1, "format": "jsonv2", "rowType": [{"name": "VAL", "type": "TEXT"}]},
			"data": [["ok"]]
		}`))
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeSnowflakeServer) handleGetStatement(w http.ResponseWriter, r *http.Request) {
	handle := strings.TrimPrefix(r.URL.Path, "/api/v2/statements/")
	part := r.URL.Query().Get("partition")

	if handle == "h-e2e-part" && part == "1" {
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		_, _ = gz.Write([]byte(`[["r3"], ["r4"]]`))
		_ = gz.Close()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzBuf.Bytes())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch handle {
	case "h-e2e-async":
		f.mu.Lock()
		f.asyncPollCounts[handle]++
		cnt := f.asyncPollCounts[handle]
		f.mu.Unlock()
		if cnt < 2 {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"statementHandle":"h-e2e-async"}`))
			return
		}
		_, _ = w.Write([]byte(`{
			"statementHandle": "h-e2e-async",
			"resultSetMetaData": {"numRows": 1, "rowType": [{"name": "STATUS", "type": "TEXT"}]},
			"data": [["async-ok"]]
		}`))
	case "h-e2e-timeout":
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"statementHandle":"h-e2e-timeout"}`))
	default:
		http.NotFound(w, r)
	}
}

func writeSnowflakePolicy(t *testing.T, dir, pubPem, bundlePath, sqlguardBundlePath string) string {
	t.Helper()
	polPath := filepath.Join(dir, "policy.yaml")
	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
providers:
  - type: env
    name: host-env
defaults:
  max_memory_mb: 128
  call_timeout: "30s"
  drain_timeout: "5s"
  max_http_response_mb: 16
modules:
  snowflake:
    bundle: %q
    enabled: true
    tool_prefix: "snowflake_"
    config:
      SNOWFLAKE_ACCOUNT:
        from_provider: "E2E_SNOWFLAKE_ACCOUNT"
      SNOWFLAKE_WAREHOUSE:
        value: "E2E_WH"
      SNOWFLAKE_DATABASE:
        value: "E2E_DB"
      SNOWFLAKE_SCHEMA:
        value: "PUBLIC"
      SNOWFLAKE_ROLE:
        value: "E2E_ROLE"
      SNOWFLAKE_TIMEOUT_SEC:
        value: "60"
      SNOWFLAKE_MAX_ROWS:
        value: "100"
    secrets:
      snowflake_pat:
        from_provider: "E2E_SNOWFLAKE_PAT"
        expose_to_guest: false
    http:
      allow_insecure_http: true
      allowed_domains:
        - "127.0.0.1"
      auth_profiles:
        snowflake:
          type: "bearer"
          token_secret: "snowflake_pat"
          allowed_domains:
            - "127.0.0.1"
    limits:
      max_memory_mb: 128
      call_timeout: "30s"

  snowflake_rw:
    bundle: %q
    enabled: false
    tools:
      mode: "rw"
    config:
      SNOWFLAKE_ACCOUNT:
        from_provider: "E2E_SNOWFLAKE_ACCOUNT"
      SNOWFLAKE_TIMEOUT_SEC:
        value: "1"
    secrets:
      snowflake_pat:
        from_provider: "E2E_SNOWFLAKE_PAT"
        expose_to_guest: false
    http:
      allow_insecure_http: true
      allowed_domains:
        - "127.0.0.1"
      auth_profiles:
        snowflake:
          type: "bearer"
          token_secret: "snowflake_pat"
          allowed_domains:
            - "127.0.0.1"
    limits:
      max_memory_mb: 128
      call_timeout: "15s"

middlewares:
  sqlguard_snowflake:
    bundle: %q
    failure_policy: "fail_closed"
    limits:
      max_memory_mb: 128
      recycle_memory_mb: 64
      call_timeout: "2s"
pipeline:
  - middleware: "sqlguard_snowflake"
    instance_id: "sf_guard"
    match:
      tags: ["sql:snowflake"]
    config:
      arg_paths: ["sql"]
      on_write: "allow_if_scope"
      write_scopes: ["query:write"]
`, pubPem, bundlePath, bundlePath, sqlguardBundlePath)
	if err := os.WriteFile(polPath, []byte(polYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return polPath
}

func packSnowflakeGuardE2E(t *testing.T, keys testutil.KeyMaterial, outPath string) {
	t.Helper()
	const sfGuardMan = `schema_version: "1"
kind: "middleware"
name: "mw-sqlguard-snowflake"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
  default_failure_policy: "fail_closed"
capabilities:
  resources:
    recommended_memory_mb: 128
`
	const sfGuardCfg = `{"arg_paths":["sql","query","statement"],"on_write":"deny","allow_explain_analyze":true,"template_guard":"strict"}`
	packMiddlewareBundleE2E(t, distWasmPath(t, "mw-sqlguard-snowflake.wasm"), sfGuardMan, sfGuardCfg, keys, outPath)
}

func TestE2ESnowflakeRunStdio(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	const testPAT = "sf-pat-secret-999"
	fake := startFakeSnowflake(t, testPAT)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	bundlePath := filepath.Join(dir, "snowflake-mcp.mcpw")
	testutil.PackBundleFile(t, distWasmPath(t, "snowflake-mcp.wasm"), snowflakeTestManifest, keys, bundlePath)
	sfGuardPath := filepath.Join(dir, "mw-sqlguard-snowflake.mcpwm")
	packSnowflakeGuardE2E(t, keys, sfGuardPath)
	polPath := writeSnowflakePolicy(t, dir, keys.PubPem, bundlePath, sfGuardPath)

	env := []string{
		"E2E_SNOWFLAKE_ACCOUNT=" + fake.srv.URL,
		"E2E_SNOWFLAKE_PAT=" + testPAT,
	}

	t.Run("read-only mode tools, polling, gzip partitions, and SQL guard", func(t *testing.T) {
		c, err := client.NewStdioMCPClient(binPath(t), env, "run", "--policy", polPath, "--module", "snowflake")
		if err != nil {
			t.Fatalf("NewStdioMCPClient: %v", err)
		}
		defer c.Close()
		if startErr := c.Start(ctx); startErr != nil {
			t.Fatal(startErr)
		}
		if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{
				ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
				ClientInfo:      mcp.Implementation{Name: "e2e-snowflake", Version: "1.0.0"},
			},
		}); initErr != nil {
			t.Fatal(initErr)
		}

		// 0. In default ro mode, execute_query reports readOnlyHint=true, destructiveHint=false.
		listRO, err := c.ListTools(ctx, mcp.ListToolsRequest{})
		if err != nil {
			t.Fatalf("ListTools(ro): %v", err)
		}
		var execRO *mcp.Tool
		for i := range listRO.Tools {
			if listRO.Tools[i].Name == "snowflake_execute_query" {
				execRO = &listRO.Tools[i]
				break
			}
		}
		if execRO == nil || execRO.Annotations.ReadOnlyHint == nil || !*execRO.Annotations.ReadOnlyHint ||
			execRO.Annotations.DestructiveHint == nil || *execRO.Annotations.DestructiveHint {
			t.Fatalf("expected snowflake_execute_query RO annotations (readOnly=true, destructive=false), got: %+v", execRO)
		}

		// 1. Sync 200 Markdown + jsonv2 date/timestamp decoding.
		res, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "snowflake_execute_query",
				Arguments: map[string]any{"sql": "SELECT SYNC_TYPES"},
			},
		})
		if err != nil || res.IsError {
			t.Fatalf("execute_query(SYNC_TYPES) failed: res=%+v err=%v", res, err)
		}
		mdText := res.Content[0].(mcp.TextContent).Text
		if strings.Contains(mdText, testPAT) {
			t.Fatalf("PAT leaked in markdown output: %s", mdText)
		}
		for _, want := range []string{"2024-01-01", "2021-03-19T18:06:59+01:00", "| NULL |"} {
			if !strings.Contains(mdText, want) {
				t.Fatalf("expected %q in markdown output: %s", want, mdText)
			}
		}

		// 2. Sync 200 JSON + database/schema override + warehouse/role pinning.
		jsonRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "snowflake_execute_query",
				Arguments: map[string]any{
					"sql":      "SELECT SYNC_TYPES",
					"database": "ARG_DB",
					"schema":   "ARG_SCHEMA",
					"format":   "json",
				},
			},
		})
		if err != nil || jsonRes.IsError {
			t.Fatalf("execute_query(json) failed: res=%+v err=%v", jsonRes, err)
		}
		var parsed struct {
			Columns []string         `json:"columns"`
			Rows    []map[string]any `json:"rows"`
		}
		if uErr := json.Unmarshal([]byte(jsonRes.Content[0].(mcp.TextContent).Text), &parsed); uErr != nil {
			t.Fatal(uErr)
		}
		if len(parsed.Rows) != 2 || parsed.Rows[0]["OK"] != true || parsed.Rows[1]["NOTE"] != nil {
			t.Fatalf("unexpected decoded JSON rows: %+v", parsed.Rows)
		}

		// 3. Async 202 polling -> 200.
		asyncRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "snowflake_execute_query",
				Arguments: map[string]any{"sql": "SELECT ASYNC_POLL"},
			},
		})
		if err != nil || asyncRes.IsError || !strings.Contains(asyncRes.Content[0].(mcp.TextContent).Text, "async-ok") {
			t.Fatalf("execute_query(ASYNC_POLL) failed: res=%+v err=%v", asyncRes, err)
		}

		// 4. Multi-partition gzip + max_rows truncation.
		partRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "snowflake_execute_query",
				Arguments: map[string]any{"sql": "SELECT MULTI_PART", "max_rows": 3},
			},
		})
		if err != nil || partRes.IsError {
			t.Fatalf("execute_query(MULTI_PART) failed: res=%+v err=%v", partRes, err)
		}
		partText := partRes.Content[0].(mcp.TextContent).Text
		if !strings.Contains(partText, "Rows: 3 of 4 (truncated=true)") || !strings.Contains(partText, "r3") || strings.Contains(partText, "r4") {
			t.Fatalf("unexpected multi-partition output: %s", partText)
		}

		// 5. 422 SQL error formatting.
		errRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "snowflake_execute_query",
				Arguments: map[string]any{"sql": "SELECT SQL_ERROR"},
			},
		})
		if err != nil || !errRes.IsError {
			t.Fatalf("expected 422 tool error, got res=%+v err=%v", errRes, err)
		}
		errTxt := errRes.Content[0].(mcp.TextContent).Text
		if !strings.Contains(errTxt, "002003") || !strings.Contains(errTxt, "42S02") {
			t.Fatalf("expected code & sqlState in error, got: %s", errTxt)
		}

		// 6. Read-only AST guard allows Snowflake-specific SELECT constructs and blocks writes/bypasses before HTTP.
		for _, okSQL := range []string{
			"SELECT parcel_id, dense_rank() OVER (PARTITION BY hub_code ORDER BY dispatched_at DESC) AS rank_pos FROM cargo_batches QUALIFY rank_pos = 1",
			"SELECT * EXCLUDE (internal_audit_hash) FROM invoice_entries",
			"SELECT elem.value FROM telemetry_frames, LATERAL FLATTEN(input => telemetry_frames.metrics_json) elem",
		} {
			okRes, okErr := c.CallTool(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{
					Name:      "snowflake_execute_query",
					Arguments: map[string]any{"sql": okSQL},
				},
			})
			if okErr != nil || okRes.IsError {
				t.Fatalf("expected Snowflake read query %q to succeed in RO mode, got res=%+v err=%v", okSQL, okRes, okErr)
			}
		}

		fake.mu.Lock()
		beforeGuardCount := len(fake.statements)
		fake.mu.Unlock()

		blockedInRO := []struct {
			sql     string
			wantSub string
		}{
			{"DROP TABLE orders", "query:write"},
			{"SELECT SYSTEM$CANCEL_ALL_QUERIES()", "query:write"},
			{"SELECT 1; DROP TABLE orders", ""},
			{"SELECT 1 // ; DROP TABLE port_berths", "byte=9"},
			{"COPY INTO @export_stage FROM telemetry_frames", "query:write"},
		}
		for _, tc := range blockedInRO {
			bRes, bErr := c.CallTool(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{
					Name:      "snowflake_execute_query",
					Arguments: map[string]any{"sql": tc.sql},
				},
			})
			if bErr != nil || !bRes.IsError {
				t.Fatalf("expected %q to be blocked by mw-sqlguard-snowflake, got res=%+v err=%v", tc.sql, bRes, bErr)
			}
			if tc.wantSub != "" && !strings.Contains(bRes.Content[0].(mcp.TextContent).Text, tc.wantSub) {
				t.Fatalf("blocked %q error = %q, want substring %q", tc.sql, bRes.Content[0].(mcp.TextContent).Text, tc.wantSub)
			}
		}
		fake.mu.Lock()
		afterGuardCount := len(fake.statements)
		fake.mu.Unlock()
		if afterGuardCount != beforeGuardCount {
			t.Fatalf("read-only guard sent HTTP request to Fake Snowflake (%d -> %d)", beforeGuardCount, afterGuardCount)
		}

		// 7. Discovery tools.
		dbRes, err := c.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "snowflake_list_databases"}})
		if err != nil || dbRes.IsError || !strings.Contains(dbRes.Content[0].(mcp.TextContent).Text, "ANALYTICS_DB") {
			t.Fatalf("list_databases failed: res=%+v err=%v", dbRes, err)
		}
		schRes, err := c.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "snowflake_list_schemas"}})
		if err != nil || schRes.IsError || !strings.Contains(schRes.Content[0].(mcp.TextContent).Text, "PUBLIC") {
			t.Fatalf("list_schemas failed: res=%+v err=%v", schRes, err)
		}
		objRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "snowflake_list_tables",
				Arguments: map[string]any{"include_views": true},
			},
		})
		if err != nil || objRes.IsError || !strings.Contains(objRes.Content[0].(mcp.TextContent).Text, "ORDERS") {
			t.Fatalf("list_tables(include_views=true) failed: res=%+v err=%v", objRes, err)
		}
		tblRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "snowflake_list_tables",
				Arguments: map[string]any{"include_views": false},
			},
		})
		if err != nil || tblRes.IsError || !strings.Contains(tblRes.Content[0].(mcp.TextContent).Text, "ORDERS") {
			t.Fatalf("list_tables(include_views=false) failed: res=%+v err=%v", tblRes, err)
		}
		descRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "snowflake_describe_table",
				Arguments: map[string]any{"table": "orders"},
			},
		})
		if err != nil || descRes.IsError || !strings.Contains(descRes.Content[0].(mcp.TextContent).Text, "ORDER_ID") {
			t.Fatalf("describe_table failed: res=%+v err=%v", descRes, err)
		}

		// Verify Fake Snowflake saw pinned warehouse/role, overridden db/schema, and Zero-Exposure PAT headers.
		fake.mu.Lock()
		stmts := append([]recordedSnowflakeStatement(nil), fake.statements...)
		auths := append([]string(nil), fake.authHeaders...)
		tokenTypes := append([]string(nil), fake.tokenTypeHeaders...)
		fake.mu.Unlock()

		if len(stmts) < 12 {
			t.Fatalf("expected >= 12 statements recorded, got %d", len(stmts))
		}
		if stmts[1].Warehouse != "E2E_WH" || stmts[1].Role != "E2E_ROLE" || stmts[1].Database != "ARG_DB" || stmts[1].Schema != "ARG_SCHEMA" {
			t.Fatalf("unexpected statement[1] context fields: %+v", stmts[1])
		}
		if stmts[len(stmts)-3].Statement != `SHOW OBJECTS IN SCHEMA "E2E_DB"."PUBLIC"` {
			t.Fatalf("expected SHOW OBJECTS query, got: %q", stmts[len(stmts)-3].Statement)
		}
		if stmts[len(stmts)-2].Statement != `SHOW TABLES IN SCHEMA "E2E_DB"."PUBLIC"` {
			t.Fatalf("expected SHOW TABLES query, got: %q", stmts[len(stmts)-2].Statement)
		}
		if stmts[len(stmts)-1].Statement != `DESCRIBE TABLE "E2E_DB"."PUBLIC"."ORDERS"` {
			t.Fatalf("expected DESCRIBE TABLE query, got: %q", stmts[len(stmts)-1].Statement)
		}
		for i, a := range auths {
			if a != "Bearer "+testPAT || tokenTypes[i] != "PROGRAMMATIC_ACCESS_TOKEN" {
				t.Fatalf("request %d had invalid auth=%q tokenType=%q", i, a, tokenTypes[i])
			}
		}
	})

	t.Run("read-write mode and 202 timeout cancel", func(t *testing.T) {
		c, err := client.NewStdioMCPClient(binPath(t), env, "run", "--policy", polPath, "--module", "snowflake_rw")
		if err != nil {
			t.Fatalf("NewStdioMCPClient(rw): %v", err)
		}
		defer c.Close()
		if startErr := c.Start(ctx); startErr != nil {
			t.Fatal(startErr)
		}
		if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{
				ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
				ClientInfo:      mcp.Implementation{Name: "e2e-snowflake-rw", Version: "1.0.0"},
			},
		}); initErr != nil {
			t.Fatal(initErr)
		}

		listRW, err := c.ListTools(ctx, mcp.ListToolsRequest{})
		if err != nil {
			t.Fatalf("ListTools(rw): %v", err)
		}
		var execRW *mcp.Tool
		for i := range listRW.Tools {
			if listRW.Tools[i].Name == "execute_query" {
				execRW = &listRW.Tools[i]
				break
			}
		}
		if execRW == nil || execRW.Annotations.ReadOnlyHint == nil || *execRW.Annotations.ReadOnlyHint ||
			execRW.Annotations.DestructiveHint == nil || !*execRW.Annotations.DestructiveHint {
			t.Fatalf("expected execute_query RW annotations (readOnly=false, destructive=true), got: %+v", execRW)
		}

		insRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "execute_query",
				Arguments: map[string]any{"sql": "INSERT INTO t VALUES (1)"},
			},
		})
		if err != nil || insRes.IsError || !strings.Contains(insRes.Content[0].(mcp.TextContent).Text, "number of rows inserted") {
			t.Fatalf("expected INSERT allowed with tools.mode=rw, got res=%+v err=%v", insRes, err)
		}

		// Multi-statement write and ambiguous_text remain blocked even in RW mode.
		for _, badRW := range []string{"INSERT INTO t VALUES (1); DROP TABLE t", "SELECT 1 // ; DROP TABLE t"} {
			rwBlk, rwBlkErr := c.CallTool(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{
					Name:      "execute_query",
					Arguments: map[string]any{"sql": badRW},
				},
			})
			if rwBlkErr != nil || !rwBlk.IsError {
				t.Fatalf("expected %q to stay blocked in RW mode, got res=%+v err=%v", badRW, rwBlk, rwBlkErr)
			}
		}

		toRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "execute_query",
				Arguments: map[string]any{"sql": "SELECT TIMEOUT_CANCEL"},
			},
		})
		if err != nil || !toRes.IsError {
			t.Fatalf("expected timeout error from TIMEOUT_CANCEL, got res=%+v err=%v", toRes, err)
		}
		toTxt := toRes.Content[0].(mcp.TextContent).Text
		if !strings.Contains(toTxt, "h-e2e-timeout") || !strings.Contains(toTxt, "cancelled") {
			t.Fatalf("expected statementHandle and cancelled in timeout error, got: %s", toTxt)
		}

		fake.mu.Lock()
		cancels := append([]string(nil), fake.cancelledHandles...)
		fake.mu.Unlock()
		if len(cancels) != 1 || cancels[0] != "h-e2e-timeout" {
			t.Fatalf("expected cancel for h-e2e-timeout, got: %v", cancels)
		}
	})

	t.Run("rw policy overridden by CLI --read-only reverts execute_query to RO", func(t *testing.T) {
		c, err := client.NewStdioMCPClient(binPath(t), env, "run", "--policy", polPath, "--module", "snowflake_rw", "--read-only")
		if err != nil {
			t.Fatalf("NewStdioMCPClient(--read-only): %v", err)
		}
		defer c.Close()
		if startErr := c.Start(ctx); startErr != nil {
			t.Fatal(startErr)
		}
		if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{
				ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
				ClientInfo:      mcp.Implementation{Name: "e2e-snowflake-ro-cli", Version: "1.0.0"},
			},
		}); initErr != nil {
			t.Fatal(initErr)
		}

		listRes, err := c.ListTools(ctx, mcp.ListToolsRequest{})
		if err != nil {
			t.Fatal(err)
		}
		var execTool *mcp.Tool
		for i := range listRes.Tools {
			if listRes.Tools[i].Name == "execute_query" {
				execTool = &listRes.Tools[i]
				break
			}
		}
		if execTool == nil || execTool.Annotations.ReadOnlyHint == nil || !*execTool.Annotations.ReadOnlyHint ||
			execTool.Annotations.DestructiveHint == nil || *execTool.Annotations.DestructiveHint {
			t.Fatalf("expected execute_query annotations clamped back to RO under --read-only, got: %+v", execTool)
		}

		fake.mu.Lock()
		before := len(fake.statements)
		fake.mu.Unlock()

		insRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "execute_query",
				Arguments: map[string]any{"sql": "INSERT INTO t VALUES (1)"},
			},
		})
		if err != nil || !insRes.IsError || !strings.Contains(insRes.Content[0].(mcp.TextContent).Text, "query:write") {
			t.Fatalf("expected INSERT blocked by sqlguard under --read-only, got res=%+v err=%v", insRes, err)
		}
		fake.mu.Lock()
		after := len(fake.statements)
		fake.mu.Unlock()
		if after != before {
			t.Fatalf("expected no HTTP request to Fake Snowflake when --read-only blocks INSERT (%d -> %d)", before, after)
		}
	})
	t.Run("ro mode without middleware or with fail_open fails closed on execute_query", func(t *testing.T) {
		noMWPol := filepath.Join(dir, "policy-no-mw.yaml")
		rawPol, readErr := os.ReadFile(polPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		noMWContent := strings.Split(string(rawPol), "\nmiddlewares:")[0] + "\n"
		if wErr := os.WriteFile(noMWPol, []byte(noMWContent), 0o600); wErr != nil {
			t.Fatal(wErr)
		}

		failOpenPol := filepath.Join(dir, "policy-fail-open.yaml")
		failOpenContent := strings.Replace(string(rawPol), `failure_policy: "fail_closed"`, `failure_policy: "fail_open"`, 1)
		if wErr := os.WriteFile(failOpenPol, []byte(failOpenContent), 0o600); wErr != nil {
			t.Fatal(wErr)
		}

		fake.mu.Lock()
		beforeCount := len(fake.statements)
		fake.mu.Unlock()

		// Case A: RO mode with NO middleware at all.
		cNoMW, err := client.NewStdioMCPClient(binPath(t), env, "run", "--policy", noMWPol, "--module", "snowflake")
		if err != nil {
			t.Fatal(err)
		}
		defer cNoMW.Close()
		if startErr := cNoMW.Start(ctx); startErr != nil {
			t.Fatal(startErr)
		}
		if _, initErr := cNoMW.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "e2e-no-mw", Version: "1.0.0"}},
		}); initErr != nil {
			t.Fatal(initErr)
		}

		for _, spoofedArgs := range []map[string]any{
			{"sql": "SELECT 1"},
			{"sql": "DROP TABLE orders"},
			{
				"sql": "SELECT 1",
				"pre_call_middlewares": []map[string]string{
					{"name": "mw-sqlguard-snowflake", "instance_id": "spoof", "failure_policy": "fail_closed"},
				},
			},
		} {
			res, callErr := cNoMW.CallTool(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{Name: "snowflake_execute_query", Arguments: spoofedArgs},
			})
			if callErr != nil || !res.IsError || !strings.Contains(res.Content[0].(mcp.TextContent).Text, "mw-sqlguard-snowflake") {
				t.Fatalf("expected fail-closed rejection on execute_query without middleware (args=%v), got res=%+v err=%v", spoofedArgs, res, callErr)
			}
		}

		fake.mu.Lock()
		afterExecCount := len(fake.statements)
		fake.mu.Unlock()
		if afterExecCount != beforeCount {
			t.Fatalf("execute_query without middleware must not reach Fake Snowflake (%d -> %d)", beforeCount, afterExecCount)
		}

		// Pure discovery tools still work without SQL middleware.
		for _, roTool := range []struct {
			name string
			args map[string]any
		}{
			{"snowflake_list_databases", nil},
			{"snowflake_list_schemas", nil},
			{"snowflake_list_tables", map[string]any{"include_views": true}},
			{"snowflake_describe_table", map[string]any{"table": "orders"}},
		} {
			r, rErr := cNoMW.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: roTool.name, Arguments: roTool.args}})
			if rErr != nil || r.IsError {
				t.Fatalf("expected discovery tool %s to work without SQL middleware, got res=%+v err=%v", roTool.name, r, rErr)
			}
		}

		// Case B: RO mode with failure_policy: fail_open -> execute_query still fails closed.
		cFailOpen, err := client.NewStdioMCPClient(binPath(t), env, "run", "--policy", failOpenPol, "--module", "snowflake")
		if err != nil {
			t.Fatal(err)
		}
		defer cFailOpen.Close()
		if startErr := cFailOpen.Start(ctx); startErr != nil {
			t.Fatal(startErr)
		}
		if _, initErr := cFailOpen.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "e2e-fail-open", Version: "1.0.0"}},
		}); initErr != nil {
			t.Fatal(initErr)
		}
		foRes, foErr := cFailOpen.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "snowflake_execute_query", Arguments: map[string]any{"sql": "SELECT 1"}},
		})
		if foErr != nil || !foRes.IsError || !strings.Contains(foRes.Content[0].(mcp.TextContent).Text, "mw-sqlguard-snowflake") {
			t.Fatalf("expected fail-closed rejection when middleware has fail_open policy, got res=%+v err=%v", foRes, foErr)
		}
	})
}

func TestE2ESnowflakeServeGatewayHTTP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	const testPAT = "sf-pat-gateway-secret-777"
	fake := startFakeSnowflake(t, testPAT)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	bundlePath := filepath.Join(dir, "snowflake-mcp.mcpw")
	testutil.PackBundleFile(t, distWasmPath(t, "snowflake-mcp.wasm"), snowflakeTestManifest, keys, bundlePath)
	sfGuardPath := filepath.Join(dir, "mw-sqlguard-snowflake.mcpwm")
	packSnowflakeGuardE2E(t, keys, sfGuardPath)
	polPath := writeSnowflakePolicy(t, dir, keys.PubPem, bundlePath, sfGuardPath)

	cmd := exec.CommandContext(ctx, binPath(t), "serve",
		"--policy", polPath,
		"--transport", "http",
		"--addr", "127.0.0.1:0",
		"--endpoint", "/mcp",
	)
	cmd.Env = append(os.Environ(),
		"E2E_SNOWFLAKE_ACCOUNT="+fake.srv.URL,
		"E2E_SNOWFLAKE_PAT="+testPAT,
	)

	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if startErr := cmd.Start(); startErr != nil {
		t.Fatalf("start serve: %v", startErr)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	go func() { _, _ = io.Copy(io.Discard, stdoutPipe) }()

	var stderrMu sync.Mutex
	var stderrBuf bytes.Buffer
	addrCh := make(chan string, 1)
	addrRe := regexp.MustCompile(`addr=(127\.0\.0\.1:\d+)`)
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		for sc.Scan() {
			line := sc.Text()
			stderrMu.Lock()
			stderrBuf.WriteString(line)
			stderrBuf.WriteByte('\n')
			stderrMu.Unlock()
			if m := addrRe.FindStringSubmatch(line); len(m) == 2 {
				select {
				case addrCh <- m[1]:
				default:
				}
			}
		}
	}()

	var listenAddr string
	select {
	case listenAddr = <-addrCh:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for Gateway HTTP address")
	}

	c, err := client.NewStreamableHttpClient("http://" + listenAddr + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if startErr := c.Start(ctx); startErr != nil {
		t.Fatal(startErr)
	}
	if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
			ClientInfo:      mcp.Implementation{Name: "e2e-gw-snowflake", Version: "1.0.0"},
		},
	}); initErr != nil {
		t.Fatal(initErr)
	}

	res, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "snowflake_execute_query",
			Arguments: map[string]any{"sql": "SELECT SYNC_TYPES"},
		},
	})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(mcp.TextContent).Text, "2024-01-01") {
		t.Fatalf("snowflake_execute_query failed: res=%+v err=%v", res, err)
	}

	dbRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{Name: "snowflake_list_databases"},
	})
	if err != nil || dbRes.IsError || !strings.Contains(dbRes.Content[0].(mcp.TextContent).Text, "ANALYTICS_DB") {
		t.Fatalf("snowflake_list_databases failed: res=%+v err=%v", dbRes, err)
	}

	stderrMu.Lock()
	stderrLogs := stderrBuf.String()
	stderrMu.Unlock()
	if strings.Contains(stderrLogs, testPAT) {
		t.Fatalf("PAT leaked into Gateway stderr logs: %s", stderrLogs)
	}
}
