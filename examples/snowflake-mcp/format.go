package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxMarkdownCellRunes = 4096
	defaultPreviewRows   = 20
)

// ColumnMeta describes a column in a Snowflake SQL REST API v2 ResultSet.
type ColumnMeta struct {
	Name        string
	Type        string
	LogicalType string
	Scale       int
	Precision   int
	Nullable    bool
}

// QueryResult is the decoded, row-bounded result of a Snowflake statement execution.
type QueryResult struct {
	StatementHandle string
	Message         string
	Columns         []ColumnMeta
	Rows            [][]*string
	TotalRows       int64
	Truncated       bool
}

// projectColumns selects preferred columns (case-insensitive, in preferred order)
// when at least one preferred column exists; otherwise it returns res unchanged.
func projectColumns(res *QueryResult, preferred []string) *QueryResult {
	if res == nil || len(preferred) == 0 || len(res.Columns) == 0 {
		return res
	}
	colIndex := make(map[string]int, len(res.Columns))
	for i, c := range res.Columns {
		key := strings.ToLower(c.Name)
		if _, exists := colIndex[key]; !exists {
			colIndex[key] = i
		}
	}

	var picked []int
	for _, name := range preferred {
		if idx, ok := colIndex[strings.ToLower(name)]; ok {
			picked = append(picked, idx)
		}
	}
	if len(picked) == 0 {
		return res
	}

	cols := make([]ColumnMeta, len(picked))
	for i, idx := range picked {
		cols[i] = res.Columns[idx]
	}

	rows := make([][]*string, len(res.Rows))
	for rIdx, row := range res.Rows {
		projected := make([]*string, len(picked))
		for cIdx, idx := range picked {
			if idx < len(row) {
				projected[cIdx] = row[idx]
			}
		}
		rows[rIdx] = projected
	}

	return &QueryResult{
		StatementHandle: res.StatementHandle,
		Message:         res.Message,
		Columns:         cols,
		Rows:            rows,
		TotalRows:       res.TotalRows,
		Truncated:       res.Truncated,
	}
}

// decodeCell formats a Snowflake jsonv2 string cell according to column metadata.
// It returns a display string (for Markdown) and a JSON-typed value.
func decodeCell(raw *string, col ColumnMeta) (string, any) {
	if raw == nil {
		return "NULL", nil
	}
	val := *raw
	typ := strings.ToUpper(strings.TrimSpace(col.LogicalType))
	if typ == "" {
		typ = strings.ToUpper(strings.TrimSpace(col.Type))
	}

	switch typ {
	case "DATE":
		if formatted, ok := formatSnowflakeDate(val); ok {
			return formatted, formatted
		}
	case "TIME":
		if formatted, ok := formatSnowflakeTime(val); ok {
			return formatted, formatted
		}
	case "TIMESTAMP_NTZ":
		if t, ok := parseEpochDecimal(val); ok {
			formatted := t.UTC().Format("2006-01-02T15:04:05.999999999")
			return formatted, formatted
		}
	case "TIMESTAMP_LTZ":
		if t, ok := parseEpochDecimal(val); ok {
			formatted := t.UTC().Format("2006-01-02T15:04:05.999999999Z")
			return formatted, formatted
		}
	case "TIMESTAMP_TZ":
		if formatted, ok := formatSnowflakeTimestampTZ(val); ok {
			return formatted, formatted
		}
	case "BOOLEAN":
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "true", "1":
			return "true", true
		case "false", "0":
			return "false", false
		}
	}
	return val, val
}

func formatSnowflakeDate(val string) (string, bool) {
	days, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
	if err != nil || days < -100000000 || days > 100000000 {
		return "", false
	}
	t := time.Unix(days*86400, 0).UTC()
	return t.Format("2006-01-02"), true
}

func formatSnowflakeTime(val string) (string, bool) {
	sec, nsec, neg, ok := parseDecimalParts(strings.TrimSpace(val))
	if !ok || neg || sec < 0 || sec >= 86400 {
		return "", false
	}
	t := time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC).
		Add(time.Duration(sec)*time.Second + time.Duration(nsec)*time.Nanosecond)
	return t.Format("15:04:05.999999999"), true
}

func formatSnowflakeTimestampTZ(val string) (string, bool) {
	parts := strings.Fields(val)
	if len(parts) != 2 {
		return "", false
	}
	t, ok := parseEpochDecimal(parts[0])
	if !ok {
		return "", false
	}
	rawOffset, err := strconv.Atoi(parts[1])
	if err != nil {
		return "", false
	}
	offsetMin := rawOffset - 1440
	if offsetMin < -1440 || offsetMin > 1440 {
		return "", false
	}
	if offsetMin == 0 {
		return t.UTC().Format("2006-01-02T15:04:05.999999999Z"), true
	}
	loc := time.FixedZone("", offsetMin*60)
	return t.In(loc).Format("2006-01-02T15:04:05.999999999-07:00"), true
}

func parseEpochDecimal(s string) (time.Time, bool) {
	absSec, nsec, neg, ok := parseDecimalParts(strings.TrimSpace(s))
	if !ok {
		return time.Time{}, false
	}
	sec := absSec
	if neg {
		if nsec > 0 {
			sec = -absSec - 1
			nsec = 1_000_000_000 - nsec
		} else {
			sec = -absSec
		}
	}
	return time.Unix(sec, nsec).UTC(), true
}

func parseDecimalParts(s string) (absSec int64, nsec int64, neg bool, ok bool) {
	if s == "" {
		return 0, 0, false, false
	}
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return 0, 0, false, false
	}

	intPart, fracPart, hasDot := strings.Cut(s, ".")
	if intPart == "" {
		intPart = "0"
	}
	sec, err := strconv.ParseInt(intPart, 10, 64)
	if err != nil || sec < 0 {
		return 0, 0, false, false
	}
	if !hasDot || fracPart == "" {
		return sec, 0, neg, true
	}
	if len(fracPart) > 9 {
		fracPart = fracPart[:9]
	}
	for len(fracPart) < 9 {
		fracPart += "0"
	}
	ns, err := strconv.ParseInt(fracPart, 10, 64)
	if err != nil || ns < 0 {
		return 0, 0, false, false
	}
	return sec, ns, neg, true
}

// formatResult renders res in "markdown" (default) or "json".
func formatResult(res *QueryResult, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "markdown":
		return formatMarkdown(res), nil
	case "json":
		return formatJSON(res)
	default:
		return "", fmt.Errorf("unsupported format %q (expected \"markdown\" or \"json\")", format)
	}
}

func formatMarkdown(res *QueryResult) string {
	return formatMarkdownRows(res, len(res.Rows))
}

func formatMarkdownPreview(res *QueryResult, previewRows int) string {
	if previewRows <= 0 {
		previewRows = defaultPreviewRows
	}
	return formatMarkdownRows(res, previewRows)
}

func formatMarkdownRows(res *QueryResult, rowLimit int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Statement: %s | Rows: %d of %d (truncated=%t)",
		res.StatementHandle, len(res.Rows), res.TotalRows, res.Truncated)

	if len(res.Rows) == 0 {
		b.WriteString("\n\nNo rows returned.")
		if strings.TrimSpace(res.Message) != "" {
			b.WriteString("\n")
			b.WriteString(res.Message)
		}
		return b.String()
	}

	if len(res.Columns) == 0 {
		return b.String()
	}

	b.WriteString("\n\n|")
	for _, c := range res.Columns {
		b.WriteByte(' ')
		b.WriteString(sanitizeMarkdownCell(c.Name))
		b.WriteString(" |")
	}
	b.WriteString("\n|")
	for range res.Columns {
		b.WriteString(" --- |")
	}

	shown := min(len(res.Rows), rowLimit)
	for _, row := range res.Rows[:shown] {
		b.WriteString("\n|")
		for idx, col := range res.Columns {
			var raw *string
			if idx < len(row) {
				raw = row[idx]
			}
			text, _ := decodeCell(raw, col)
			b.WriteByte(' ')
			b.WriteString(sanitizeMarkdownCell(text))
			b.WriteString(" |")
		}
	}
	if shown < len(res.Rows) {
		fmt.Fprintf(&b, "\n\nShowing first %d of %d rows (full dataset in JSONL artifact).", shown, len(res.Rows))
	}
	return b.String()
}

func sanitizeMarkdownCell(s string) string {
	if utf8.RuneCountInString(s) > maxMarkdownCellRunes {
		runes := []rune(s)
		s = string(runes[:maxMarkdownCellRunes]) + "... [truncated]"
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}

func formatJSON(res *QueryResult) (string, error) {
	colNames := dedupeColumnNames(res.Columns)
	rows := make([]map[string]any, 0, len(res.Rows))
	for _, row := range res.Rows {
		obj := make(map[string]any, len(colNames))
		for idx, name := range colNames {
			var raw *string
			if idx < len(row) {
				raw = row[idx]
			}
			_, jsonVal := decodeCell(raw, res.Columns[idx])
			obj[name] = jsonVal
		}
		rows = append(rows, obj)
	}

	payload := struct {
		StatementHandle string           `json:"statement_handle"`
		Message         string           `json:"message,omitempty"`
		Columns         []string         `json:"columns"`
		Rows            []map[string]any `json:"rows"`
		ReturnedRows    int              `json:"returned_rows"`
		TotalRows       int64            `json:"total_rows"`
		Truncated       bool             `json:"truncated"`
	}{
		StatementHandle: res.StatementHandle,
		Message:         res.Message,
		Columns:         colNames,
		Rows:            rows,
		ReturnedRows:    len(rows),
		TotalRows:       res.TotalRows,
		Truncated:       res.Truncated,
	}

	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal json result: %w", err)
	}
	return string(raw), nil
}

// formatJSONL encodes all returned rows as newline-delimited JSON objects without cell truncation.
func formatJSONL(res *QueryResult) (string, error) {
	colNames := dedupeColumnNames(res.Columns)
	var b strings.Builder
	obj := make(map[string]any, len(colNames))
	for _, row := range res.Rows {
		clear(obj)
		for idx, name := range colNames {
			var raw *string
			if idx < len(row) {
				raw = row[idx]
			}
			_, jsonVal := decodeCell(raw, res.Columns[idx])
			obj[name] = jsonVal
		}
		line, err := json.Marshal(obj)
		if err != nil {
			return "", fmt.Errorf("marshal jsonl row: %w", err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func dedupeColumnNames(cols []ColumnMeta) []string {
	used := make(map[string]struct{}, len(cols))
	out := make([]string, len(cols))
	for i, c := range cols {
		base := c.Name
		if base == "" {
			base = fmt.Sprintf("col_%d", i+1)
		}
		name := base
		for suffix := 2; ; suffix++ {
			if _, exists := used[name]; !exists {
				break
			}
			name = fmt.Sprintf("%s_%d", base, suffix)
		}
		used[name] = struct{}{}
		out[i] = name
	}
	return out
}
