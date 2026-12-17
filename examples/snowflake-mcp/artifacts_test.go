package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func newTestSnowflakeApp(t *testing.T, rawCfg map[string]string, handler http.HandlerFunc) *snowflakeApp {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	cfgMap := map[string]string{
		"SNOWFLAKE_ACCOUNT": srv.URL,
	}
	maps.Copy(cfgMap, rawCfg)
	cfg, err := parseConfig(cfgMap)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	client, err := NewClient(cfg, srv.Client())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return &snowflakeApp{cfg: cfg, client: client}
}

func TestSnowflakeArtifactContract_TC_EX_01_02_03(t *testing.T) {
	t.Run("TC-EX-01 typed JSONL vs standard Markdown", func(t *testing.T) {
		app := newTestSnowflakeApp(t, nil, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"statementHandle": "stmt-01",
				"resultSetMetaData": {
					"numRows": 2,
					"rowType": [
						{"name":"D","type":"date"},
						{"name":"TS","type":"timestamp_tz"},
						{"name":"FLAG","type":"boolean"},
						{"name":"NOTE","type":"text"}
					]
				},
				"data": [
					["19723", "1616173619.000000000 1440", "true", "alpha"],
					["19724", "1616173619.000000000 1440", "false", null]
				]
			}`))
		})

		args := json.RawMessage(`{"sql":"SELECT 1"}`)
		mw := []guest.AppliedMiddleware{{Name: "mw-sqlguard-snowflake", InstanceID: "sg", FailurePolicy: "fail_closed"}}

		// Standard mode (ArtifactSink=false)
		stdResp := app.handleExecuteQuery(guest.CallRequest{
			Name:               "execute_query",
			Raw:                args,
			GrantedScopes:      []string{"query:read"},
			PreCallMiddlewares: mw,
			HostCapabilities:   guest.HostCapabilities{ArtifactSink: false},
		})
		if stdResp.IsError || len(stdResp.Artifacts) != 0 {
			t.Fatalf("TC-EX-01 standard mode failed: %+v", stdResp)
		}
		if !strings.Contains(stdResp.Content[0].Text, "| 2024-01-01 |") {
			t.Fatalf("expected Markdown table in standard mode, got: %s", stdResp.Content[0].Text)
		}

		// ArtifactSink mode (ArtifactSink=true)
		artResp := app.handleExecuteQuery(guest.CallRequest{
			Name:               "execute_query",
			Raw:                args,
			GrantedScopes:      []string{"query:read"},
			PreCallMiddlewares: mw,
			HostCapabilities:   guest.HostCapabilities{ArtifactSink: true, MaxInlineBytes: 16384},
		})
		if artResp.IsError || len(artResp.Artifacts) != 1 {
			t.Fatalf("TC-EX-01 artifact mode failed: %+v", artResp)
		}
		art := artResp.Artifacts[0]
		if art.Name != "execute_query.jsonl" || art.MIMEType != "application/x-ndjson" || art.Kind != guest.ArtifactKindData {
			t.Fatalf("unexpected artifact header: %+v", art)
		}
		if art.Metadata["returned_rows"] != "2" || art.Metadata["statement_handle"] != "stmt-01" {
			t.Fatalf("unexpected metadata: %+v", art.Metadata)
		}
		lines := strings.Split(strings.TrimSpace(art.Text), "\n")
		if len(lines) != 2 {
			t.Fatalf("expected 2 JSONL lines, got %d: %q", len(lines), art.Text)
		}
		var row1, row2 map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &row1); err != nil {
			t.Fatalf("row1 invalid JSON: %v", err)
		}
		if err := json.Unmarshal([]byte(lines[1]), &row2); err != nil {
			t.Fatalf("row2 invalid JSON: %v", err)
		}
		if row1["D"] != "2024-01-01" || row1["TS"] != "2021-03-19T17:06:59Z" || row1["FLAG"] != true || row2["NOTE"] != nil {
			t.Fatalf("unexpected decoded JSONL rows: row1=%+v row2=%+v", row1, row2)
		}
	})

	t.Run("TC-EX-02 multi-partition gzip 150 rows and untruncated 6000-rune cell", func(t *testing.T) {
		longCell := strings.Repeat("Я", 6000)
		app := newTestSnowflakeApp(t, map[string]string{"SNOWFLAKE_MAX_ROWS": "5000"}, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.Contains(r.URL.RawQuery, "partition=1") {
				var rows [][]*string
				for i := 50; i < 150; i++ {
					id := strconv.Itoa(i + 1)
					val := fmt.Sprintf("row-%d", i+1)
					rows = append(rows, []*string{&id, &val})
				}
				rawPart, _ := json.Marshal(rows)
				var gzBuf bytes.Buffer
				gz := gzip.NewWriter(&gzBuf)
				_, _ = gz.Write(rawPart)
				_ = gz.Close()
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write(gzBuf.Bytes())
				return
			}

			var firstRows [][]*string
			for i := range 50 {
				id := strconv.Itoa(i + 1)
				val := fmt.Sprintf("row-%d", i+1)
				if i == 0 {
					val = longCell
				}
				firstRows = append(firstRows, []*string{&id, &val})
			}
			resp := map[string]any{
				"statementHandle": "stmt-multi",
				"resultSetMetaData": map[string]any{
					"numRows": 150,
					"rowType": []map[string]any{
						{"name": "ID", "type": "text"},
						{"name": "BODY", "type": "text"},
					},
					"partitionInfo": []map[string]any{
						{"rowCount": 50},
						{"rowCount": 100},
					},
				},
				"data": firstRows,
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		})

		mw := []guest.AppliedMiddleware{{Name: "mw-sqlguard-snowflake", InstanceID: "sg", FailurePolicy: "fail_closed"}}
		resp := app.handleExecuteQuery(guest.CallRequest{
			Name:               "execute_query",
			Raw:                json.RawMessage(`{"sql":"SELECT id, body FROM big_tbl","max_rows":5000}`),
			GrantedScopes:      []string{"query:read"},
			PreCallMiddlewares: mw,
			HostCapabilities:   guest.HostCapabilities{ArtifactSink: true, MaxInlineBytes: 16384},
		})
		if resp.IsError || len(resp.Artifacts) != 1 {
			t.Fatalf("TC-EX-02 failed: %+v", resp)
		}
		preview := resp.Content[0].Text
		if !strings.Contains(preview, "Showing first 20 of 150 rows") || !strings.Contains(preview, "... [truncated]") {
			t.Fatalf("expected 20-row truncated preview, got: %s", preview)
		}
		// Count Markdown data rows in preview (lines starting with "| " excluding header and separator).
		var tableRows int
		for line := range strings.SplitSeq(preview, "\n") {
			if strings.HasPrefix(line, "| ") && !strings.HasPrefix(line, "| ID |") && !strings.HasPrefix(line, "| --- |") {
				tableRows++
			}
		}
		if tableRows != 20 {
			t.Fatalf("expected exactly 20 preview rows, got %d", tableRows)
		}

		lines := strings.Split(strings.TrimSpace(resp.Artifacts[0].Text), "\n")
		if len(lines) != 150 {
			t.Fatalf("expected 150 JSONL rows, got %d", len(lines))
		}
		var firstObj map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &firstObj); err != nil {
			t.Fatal(err)
		}
		if firstObj["BODY"] != longCell {
			t.Fatalf("expected full untruncated 6000-rune cell in JSONL, got len=%d", len(fmt.Sprint(firstObj["BODY"])))
		}
	})

	t.Run("TC-EX-03 metadata discovery tools emit .jsonl when ArtifactSink=true", func(t *testing.T) {
		app := newTestSnowflakeApp(t, map[string]string{
			"SNOWFLAKE_DATABASE": "ANALYTICS",
			"SNOWFLAKE_SCHEMA":   "PUBLIC",
		}, func(w http.ResponseWriter, r *http.Request) {
			var body statementRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"statementHandle": "meta-1",
				"resultSetMetaData": {
					"numRows": 1,
					"rowType": [{"name":"name","type":"text"},{"name":"kind","type":"text"}]
				},
				"data": [["ITEM_1","TABLE"]]
			}`))
		})

		cases := []struct {
			tool    string
			handler func(guest.CallRequest) guest.CallToolResponse
			raw     string
		}{
			{"list_databases", app.handleListDatabases, `{}`},
			{"list_schemas", app.handleListSchemas, `{}`},
			{"list_tables", app.handleListTables, `{}`},
			{"describe_table", app.handleDescribeTable, `{"table":"ORDERS"}`},
		}
		for _, tc := range cases {
			std := tc.handler(guest.CallRequest{
				Name:             tc.tool,
				Raw:              json.RawMessage(tc.raw),
				HostCapabilities: guest.HostCapabilities{ArtifactSink: false},
			})
			if std.IsError || len(std.Artifacts) != 0 {
				t.Fatalf("%s standard mode failed: %+v", tc.tool, std)
			}

			art := tc.handler(guest.CallRequest{
				Name:             tc.tool,
				Raw:              json.RawMessage(tc.raw),
				HostCapabilities: guest.HostCapabilities{ArtifactSink: true},
			})
			if art.IsError || len(art.Artifacts) != 1 || art.Artifacts[0].Name != tc.tool+".jsonl" {
				t.Fatalf("%s artifact mode failed: %+v", tc.tool, art)
			}
		}
	})
}
