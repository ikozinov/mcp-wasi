package main

import (
	"github.com/ikozinov/mcp-wasi/sdk/middleware"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/dialect/snowflake"
	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/shell"
)

func init() {
	mw := shell.NewMiddleware(
		"mw-sqlguard-snowflake",
		"1.0.0",
		"Snowflake AST-based SQL guard middleware powered by bytebase/omni/snowflake.",
		snowflake.NewClassifier(),
		shell.DefaultSQLConfig(),
	)
	middleware.SetDefault(mw)
}

func main() {}
