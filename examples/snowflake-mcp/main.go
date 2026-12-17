package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
	"github.com/ikozinov/mcp-wasi/sdk/guest/wasmhttp"
)

var (
	databasesProjectedCols = []string{"name", "owner", "comment", "created_on", "kind"}
	schemasProjectedCols   = []string{"name", "database_name", "owner", "comment", "created_on"}
	tablesProjectedCols    = []string{"name", "kind", "database_name", "schema_name", "rows", "bytes", "owner", "comment"}
	describeProjectedCols  = []string{"name", "type", "kind", "null?", "default", "primary key", "unique key", "comment"}
)

type snowflakeApp struct {
	cfg    Config
	client *Client
}

func init() {
	s := guest.NewServer("snowflake-mcp", "1.0.0")
	app := &snowflakeApp{}

	s.OnInit(func(rawCfg map[string]string) error {
		cfg, err := parseConfig(rawCfg)
		if err != nil {
			return err
		}
		httpClient := wasmhttp.NewClient(
			wasmhttp.WithAuthProfile("snowflake"),
			wasmhttp.WithTimeout(maxSingleHTTPTimeout),
		)
		client, err := NewClient(cfg, httpClient)
		if err != nil {
			return err
		}
		app.cfg = cfg
		app.client = client
		return nil
	})

	registerTools(s, app)
	guest.SetDefault(s)
}

func parseConfig(raw map[string]string) (Config, error) {
	account := strings.TrimSpace(raw["SNOWFLAKE_ACCOUNT"])
	if account == "" {
		return Config{}, errors.New("SNOWFLAKE_ACCOUNT is required")
	}

	timeoutSec := parsePositiveOrDefault(raw["SNOWFLAKE_TIMEOUT_SEC"], defaultTimeoutSec)
	maxRows := parsePositiveOrDefault(raw["SNOWFLAKE_MAX_ROWS"], defaultMaxRows)

	return Config{
		Account:    account,
		Warehouse:  strings.TrimSpace(raw["SNOWFLAKE_WAREHOUSE"]),
		Database:   strings.TrimSpace(raw["SNOWFLAKE_DATABASE"]),
		Schema:     strings.TrimSpace(raw["SNOWFLAKE_SCHEMA"]),
		Role:       strings.TrimSpace(raw["SNOWFLAKE_ROLE"]),
		TimeoutSec: clampPositiveInt(timeoutSec, defaultTimeoutSec, maxTimeoutSec),
		MaxRows:    clampPositiveInt(maxRows, defaultMaxRows, maxMaxRows),
	}, nil
}

func parsePositiveOrDefault(raw string, def int) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func formatProp() guest.PropertySchema {
	p := guest.StringProp("Output format: \"markdown\" (default) or \"json\"")
	p.Enum = []string{"markdown", "json"}
	return p
}

func registerTools(s *guest.Server, app *snowflakeApp) {
	s.AddTool(guest.ToolSpec{
		Name:           "execute_query",
		Description:    "Execute a single Snowflake SQL query (read-only by default via mw-sqlguard-snowflake middleware in policy.yaml unless query:write scope is granted) and return formatted rows.",
		Scopes:         []string{"query:read"},
		OptionalScopes: []string{"query:write"},
		Tags:           []string{"sql", "sql:snowflake"},
		Annotations:    &guest.ToolAnnotations{DestructiveHint: new(true)},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"sql":      guest.StringProp("SQL statement to execute", true),
			"database": guest.StringProp("Optional database override for this query"),
			"schema":   guest.StringProp("Optional schema override for this query"),
			"max_rows": guest.IntProp("Maximum rows to return (default 100, max 1000)"),
			"format":   formatProp(),
		}),
	}, app.handleExecuteQuery)

	s.AddTool(guest.ToolSpec{
		Name:        "list_databases",
		Description: "List accessible Snowflake databases (SHOW DATABASES).",
		Scopes:      []string{"metadata:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"like":     guest.StringProp("Optional SQL LIKE filter pattern (e.g. ANALYTICS%)"),
			"max_rows": guest.IntProp("Maximum rows to return (default 100, max 1000)"),
			"format":   formatProp(),
		}),
	}, app.handleListDatabases)

	s.AddTool(guest.ToolSpec{
		Name:        "list_schemas",
		Description: "List schemas in a Snowflake database (SHOW SCHEMAS).",
		Scopes:      []string{"metadata:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"database": guest.StringProp("Target database (defaults to SNOWFLAKE_DATABASE)"),
			"like":     guest.StringProp("Optional SQL LIKE filter pattern"),
			"max_rows": guest.IntProp("Maximum rows to return (default 100, max 1000)"),
			"format":   formatProp(),
		}),
	}, app.handleListSchemas)

	s.AddTool(guest.ToolSpec{
		Name:        "list_tables",
		Description: "List tables and optionally views in a Snowflake schema or database.",
		Scopes:      []string{"metadata:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"database":      guest.StringProp("Target database (defaults to SNOWFLAKE_DATABASE)"),
			"schema":        guest.StringProp("Target schema (defaults to SNOWFLAKE_SCHEMA)"),
			"like":          guest.StringProp("Optional SQL LIKE filter pattern"),
			"include_views": guest.BoolProp("Include views alongside tables (default true)"),
			"max_rows":      guest.IntProp("Maximum rows to return (default 100, max 1000)"),
			"format":        formatProp(),
		}),
	}, app.handleListTables)

	s.AddTool(guest.ToolSpec{
		Name:        "describe_table",
		Description: "Describe columns of a Snowflake table or view (DESCRIBE TABLE).",
		Scopes:      []string{"metadata:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"table":    guest.StringProp("Table or view name (TABLE, SCHEMA.TABLE, or DB.SCHEMA.TABLE)", true),
			"database": guest.StringProp("Default database if not specified in table"),
			"schema":   guest.StringProp("Default schema if not specified in table"),
			"format":   formatProp(),
		}),
	}, app.handleDescribeTable)
}

func (a *snowflakeApp) handleExecuteQuery(req guest.CallRequest) guest.CallToolResponse {
	if a.client == nil {
		return guest.ErrorResult("snowflake client is not initialized")
	}
	sql, err := req.RequireString("sql")
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	if !req.HasScope("query:write") && !req.HasFailClosedPreCallMiddleware("mw-sqlguard-snowflake") {
		return guest.ErrorResult("read-only mode requires an active fail-closed pre_call SQL guard middleware (mw-sqlguard-snowflake) in policy.yaml, or grant query:write scope")
	}

	db, _ := req.String("database")
	schema, _ := req.String("schema")
	format, _ := req.String("format")
	maxRows := a.resolveMaxRows(req)

	res, err := a.client.Execute(context.Background(), ExecuteRequest{
		SQL:      sql,
		Database: db,
		Schema:   schema,
		MaxRows:  maxRows,
	})
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	return formatSnowflakeToolResponse(req, "execute_query", res, format)
}

func (a *snowflakeApp) handleListDatabases(req guest.CallRequest) guest.CallToolResponse {
	if a.client == nil {
		return guest.ErrorResult("snowflake client is not initialized")
	}
	sql := "SHOW DATABASES"
	if like, ok := req.String("like"); ok && strings.TrimSpace(like) != "" {
		lit, err := quoteLikeLiteral(like)
		if err != nil {
			return guest.ErrorResult(err.Error())
		}
		sql += " LIKE " + lit
	}
	return a.runProjectedQuery(req, "list_databases", sql, "", "", a.resolveMaxRows(req), reqString(req, "format"), databasesProjectedCols)
}

func (a *snowflakeApp) handleListSchemas(req guest.CallRequest) guest.CallToolResponse {
	if a.client == nil {
		return guest.ErrorResult("snowflake client is not initialized")
	}
	var b strings.Builder
	b.WriteString("SHOW SCHEMAS")
	if like, ok := req.String("like"); ok && strings.TrimSpace(like) != "" {
		lit, err := quoteLikeLiteral(like)
		if err != nil {
			return guest.ErrorResult(err.Error())
		}
		b.WriteString(" LIKE ")
		b.WriteString(lit)
	}

	db := firstNonEmpty(reqString(req, "database"), a.cfg.Database)
	if db != "" {
		quotedDB, err := quoteIdentifier(db)
		if err != nil {
			return guest.ErrorResult(fmt.Sprintf("invalid database %q: %v", db, err))
		}
		b.WriteString(" IN DATABASE ")
		b.WriteString(quotedDB)
	}
	return a.runProjectedQuery(req, "list_schemas", b.String(), "", "", a.resolveMaxRows(req), reqString(req, "format"), schemasProjectedCols)
}

func (a *snowflakeApp) handleListTables(req guest.CallRequest) guest.CallToolResponse {
	if a.client == nil {
		return guest.ErrorResult("snowflake client is not initialized")
	}
	includeViews := req.Bool("include_views", true)
	var b strings.Builder
	if includeViews {
		b.WriteString("SHOW OBJECTS")
	} else {
		b.WriteString("SHOW TABLES")
	}
	if like, ok := req.String("like"); ok && strings.TrimSpace(like) != "" {
		lit, err := quoteLikeLiteral(like)
		if err != nil {
			return guest.ErrorResult(err.Error())
		}
		b.WriteString(" LIKE ")
		b.WriteString(lit)
	}

	db := firstNonEmpty(reqString(req, "database"), a.cfg.Database)
	schema := firstNonEmpty(reqString(req, "schema"), a.cfg.Schema)
	scopeClause, err := buildScopeClause(db, schema)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	b.WriteString(scopeClause)

	return a.runProjectedQuery(req, "list_tables", b.String(), "", "", a.resolveMaxRows(req), reqString(req, "format"), tablesProjectedCols)
}

func buildScopeClause(db, schema string) (string, error) {
	switch {
	case db != "" && schema != "":
		qDB, err := quoteIdentifier(db)
		if err != nil {
			return "", fmt.Errorf("invalid database %q: %w", db, err)
		}
		qSchema, err := quoteIdentifier(schema)
		if err != nil {
			return "", fmt.Errorf("invalid schema %q: %w", schema, err)
		}
		return " IN SCHEMA " + qDB + "." + qSchema, nil
	case schema != "":
		qSchema, err := quoteIdentifier(schema)
		if err != nil {
			return "", fmt.Errorf("invalid schema %q: %w", schema, err)
		}
		return " IN SCHEMA " + qSchema, nil
	case db != "":
		qDB, err := quoteIdentifier(db)
		if err != nil {
			return "", fmt.Errorf("invalid database %q: %w", db, err)
		}
		return " IN DATABASE " + qDB, nil
	default:
		return "", nil
	}
}

func (a *snowflakeApp) handleDescribeTable(req guest.CallRequest) guest.CallToolResponse {
	if a.client == nil {
		return guest.ErrorResult("snowflake client is not initialized")
	}
	table, err := req.RequireString("table")
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	db := firstNonEmpty(reqString(req, "database"), a.cfg.Database)
	schema := firstNonEmpty(reqString(req, "schema"), a.cfg.Schema)

	fqn, err := quoteFQN(table, db, schema)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	sql := "DESCRIBE TABLE " + fqn
	return a.runProjectedQuery(req, "describe_table", sql, db, schema, maxMaxRows, reqString(req, "format"), describeProjectedCols)
}

func (a *snowflakeApp) resolveMaxRows(req guest.CallRequest) int {
	requested := req.Int("max_rows", a.cfg.MaxRows)
	limit := maxMaxRows
	if !req.SupportsArtifactSink() {
		limit = max(standardMaxMaxRows, a.cfg.MaxRows)
	}
	return clampPositiveInt(requested, a.cfg.MaxRows, limit)
}

func (a *snowflakeApp) runProjectedQuery(
	req guest.CallRequest,
	toolName, sql, db, schema string,
	maxRows int,
	format string,
	preferredCols []string,
) guest.CallToolResponse {
	res, err := a.client.Execute(context.Background(), ExecuteRequest{
		SQL:      sql,
		Database: db,
		Schema:   schema,
		MaxRows:  maxRows,
	})
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	projected := projectColumns(res, preferredCols)
	return formatSnowflakeToolResponse(req, toolName, projected, format)
}

func formatSnowflakeToolResponse(
	req guest.CallRequest,
	toolName string,
	res *QueryResult,
	format string,
) guest.CallToolResponse {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "markdown", "json":
	default:
		return guest.ErrorResult(fmt.Sprintf("unsupported format %q (expected \"markdown\" or \"json\")", format))
	}

	if !req.SupportsArtifactSink() {
		out, err := formatResult(res, format)
		if err != nil {
			return guest.ErrorResult(err.Error())
		}
		return guest.TextResult(out)
	}

	jsonlText, err := formatJSONL(res)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	preview := formatMarkdownPreview(res, defaultPreviewRows)
	meta := map[string]string{
		"statement_handle": res.StatementHandle,
		"columns":          strings.Join(dedupeColumnNames(res.Columns), ","),
		"returned_rows":    strconv.Itoa(len(res.Rows)),
		"total_rows":       strconv.FormatInt(res.TotalRows, 10),
		"truncated":        strconv.FormatBool(res.Truncated),
	}
	art := guest.DataArtifact(toolName+".jsonl", "application/x-ndjson", jsonlText, meta)
	return guest.TextResultWithArtifacts(preview, art)
}

func reqString(req guest.CallRequest, key string) string {
	v, _ := req.String(key)
	return v
}

func main() {}
