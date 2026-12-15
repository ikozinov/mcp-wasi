package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeCellTypes(t *testing.T) {
	tests := []struct {
		name     string
		raw      *string
		col      ColumnMeta
		wantText string
		wantJSON any
	}{
		{
			name:     "null value",
			raw:      nil,
			col:      ColumnMeta{Name: "C", Type: "TEXT"},
			wantText: "NULL",
			wantJSON: nil,
		},
		{
			name:     "date positive",
			raw:      new("19723"),
			col:      ColumnMeta{Name: "D", Type: "DATE"},
			wantText: "2024-01-01",
			wantJSON: "2024-01-01",
		},
		{
			name:     "date epoch and pre-epoch",
			raw:      new("-1"),
			col:      ColumnMeta{Name: "D", Type: "DATE"},
			wantText: "1969-12-31",
			wantJSON: "1969-12-31",
		},
		{
			name:     "time fractional trimmed",
			raw:      new("52215.123000000"),
			col:      ColumnMeta{Name: "T", Type: "TIME"},
			wantText: "14:30:15.123",
			wantJSON: "14:30:15.123",
		},
		{
			name:     "time whole seconds",
			raw:      new("0"),
			col:      ColumnMeta{Name: "T", Type: "TIME"},
			wantText: "00:00:00",
			wantJSON: "00:00:00",
		},
		{
			name:     "timestamp_ntz",
			raw:      new("1704110400.500000000"),
			col:      ColumnMeta{Name: "TS", Type: "TIMESTAMP_NTZ"},
			wantText: "2024-01-01T12:00:00.5",
			wantJSON: "2024-01-01T12:00:00.5",
		},
		{
			name:     "timestamp_ntz negative fractional",
			raw:      new("-0.500000000"),
			col:      ColumnMeta{Name: "TS", Type: "TIMESTAMP_NTZ"},
			wantText: "1969-12-31T23:59:59.5",
			wantJSON: "1969-12-31T23:59:59.5",
		},
		{
			name:     "timestamp_ltz",
			raw:      new("1704110400.000000000"),
			col:      ColumnMeta{Name: "TS", Type: "TIMESTAMP_LTZ"},
			wantText: "2024-01-01T12:00:00Z",
			wantJSON: "2024-01-01T12:00:00Z",
		},
		{
			name:     "timestamp_tz positive offset",
			raw:      new("1616173619.000000000 1500"),
			col:      ColumnMeta{Name: "TS", Type: "TIMESTAMP_TZ"},
			wantText: "2021-03-19T18:06:59+01:00",
			wantJSON: "2021-03-19T18:06:59+01:00",
		},
		{
			name:     "timestamp_tz zero offset",
			raw:      new("1616173619.000000000 1440"),
			col:      ColumnMeta{Name: "TS", Type: "TIMESTAMP_TZ"},
			wantText: "2021-03-19T17:06:59Z",
			wantJSON: "2021-03-19T17:06:59Z",
		},
		{
			name:     "timestamp_tz negative offset",
			raw:      new("1616173619.000000000 1140"),
			col:      ColumnMeta{Name: "TS", Type: "TIMESTAMP_TZ"},
			wantText: "2021-03-19T12:06:59-05:00",
			wantJSON: "2021-03-19T12:06:59-05:00",
		},
		{
			name:     "boolean true",
			raw:      new("true"),
			col:      ColumnMeta{Name: "B", Type: "BOOLEAN"},
			wantText: "true",
			wantJSON: true,
		},
		{
			name:     "boolean false",
			raw:      new("false"),
			col:      ColumnMeta{Name: "B", Type: "BOOLEAN"},
			wantText: "false",
			wantJSON: false,
		},
		{
			name:     "malformed date falls back safely",
			raw:      new("not-a-date"),
			col:      ColumnMeta{Name: "D", Type: "DATE"},
			wantText: "not-a-date",
			wantJSON: "not-a-date",
		},
		{
			name:     "out of range time falls back safely",
			raw:      new("90000"),
			col:      ColumnMeta{Name: "T", Type: "TIME"},
			wantText: "90000",
			wantJSON: "90000",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			txt, jv := decodeCell(tc.raw, tc.col)
			if txt != tc.wantText {
				t.Fatalf("text = %q, want %q", txt, tc.wantText)
			}
			if jv != tc.wantJSON {
				t.Fatalf("json = %#v, want %#v", jv, tc.wantJSON)
			}
		})
	}
}

func TestFormatResult_MarkdownAndJSON(t *testing.T) {
	longText := strings.Repeat("x", maxMarkdownCellRunes+25)
	res := &QueryResult{
		StatementHandle: "handle-1",
		Message:         "ok",
		Columns: []ColumnMeta{
			{Name: "ID", Type: "FIXED"},
			{Name: "ID", Type: "TEXT"},
			{Name: "FLAG", Type: "BOOLEAN"},
			{Name: "CREATED", Type: "DATE"},
		},
		Rows: [][]*string{
			{new("1"), new("a|b\r\nc"), new("true"), new("19723")},
			{new("2"), new(longText), nil, nil},
		},
		TotalRows: 5,
		Truncated: true,
	}

	md, err := formatResult(res, "markdown")
	if err != nil {
		t.Fatalf("formatResult(markdown) failed: %v", err)
	}
	if !strings.Contains(md, "Statement: handle-1 | Rows: 2 of 5 (truncated=true)") {
		t.Fatalf("missing header line in markdown: %s", md)
	}
	if !strings.Contains(md, `a\|b\nc`) {
		t.Fatalf("expected pipe and newline escaping in markdown: %s", md)
	}
	if !strings.Contains(md, "... [truncated]") {
		t.Fatalf("expected long cell truncation in markdown")
	}
	if !strings.Contains(md, "| NULL |") {
		t.Fatalf("expected NULL marker in markdown: %s", md)
	}

	js, err := formatResult(res, "json")
	if err != nil {
		t.Fatalf("formatResult(json) failed: %v", err)
	}
	var parsed struct {
		StatementHandle string           `json:"statement_handle"`
		Columns         []string         `json:"columns"`
		Rows            []map[string]any `json:"rows"`
		ReturnedRows    int              `json:"returned_rows"`
		TotalRows       int64            `json:"total_rows"`
		Truncated       bool             `json:"truncated"`
	}
	if uErr := json.Unmarshal([]byte(js), &parsed); uErr != nil {
		t.Fatalf("unmarshal json output: %v", uErr)
	}
	if len(parsed.Columns) != 4 || parsed.Columns[0] != "ID" || parsed.Columns[1] != "ID_2" {
		t.Fatalf("expected deduplicated columns, got: %v", parsed.Columns)
	}
	if parsed.Rows[0]["FLAG"] != true || parsed.Rows[0]["CREATED"] != "2024-01-01" {
		t.Fatalf("unexpected decoded JSON row 0: %#v", parsed.Rows[0])
	}
	if parsed.Rows[1]["ID_2"] != longText {
		t.Fatalf("expected JSON format not to truncate long cell")
	}
	if parsed.Rows[1]["FLAG"] != nil {
		t.Fatalf("expected nil JSON value for NULL cell, got %#v", parsed.Rows[1]["FLAG"])
	}
	if parsed.ReturnedRows != 2 || parsed.TotalRows != 5 || !parsed.Truncated {
		t.Fatalf("unexpected metadata: %+v", parsed)
	}
}

func TestFormatResult_ZeroRowsAndInvalidFormat(t *testing.T) {
	res := &QueryResult{
		StatementHandle: "h0",
		Message:         "Number of rows updated: 3",
		Columns:         []ColumnMeta{{Name: "number of rows updated", Type: "FIXED"}},
	}
	md, err := formatResult(res, "")
	if err != nil {
		t.Fatalf("formatResult failed: %v", err)
	}
	if !strings.Contains(md, "No rows returned.") || !strings.Contains(md, "Number of rows updated: 3") {
		t.Fatalf("unexpected empty markdown output: %s", md)
	}

	if _, err := formatResult(res, "xml"); err == nil {
		t.Fatal("expected unsupported format error")
	}
}

func TestProjectColumns(t *testing.T) {
	res := &QueryResult{
		StatementHandle: "h1",
		Columns: []ColumnMeta{
			{Name: "created_on"},
			{Name: "extra_col"},
			{Name: "name"},
		},
		Rows: [][]*string{
			{new("2024-01-01"), new("ignore"), new("ANALYTICS")},
		},
		TotalRows: 1,
	}

	proj := projectColumns(res, []string{"name", "owner", "created_on"})
	if len(proj.Columns) != 2 || proj.Columns[0].Name != "name" || proj.Columns[1].Name != "created_on" {
		t.Fatalf("unexpected projected columns: %+v", proj.Columns)
	}
	if *proj.Rows[0][0] != "ANALYTICS" || *proj.Rows[0][1] != "2024-01-01" {
		t.Fatalf("unexpected projected row values: %+v", proj.Rows[0])
	}

	fallback := projectColumns(res, []string{"missing_a", "missing_b"})
	if len(fallback.Columns) != 3 {
		t.Fatalf("expected fallback to all columns when none match, got %d", len(fallback.Columns))
	}
}
