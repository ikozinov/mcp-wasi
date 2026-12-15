package main

import (
	"github.com/ikozinov/mcp-wasi/sdk/middleware"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/dialect/postgres"
	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/shell"
)

func init() {
	mw := shell.NewMiddleware(
		"mw-sqlguard-pg",
		"1.0.0",
		"PostgreSQL AST-based SQL guard middleware powered by bytebase/omni/pg.",
		postgres.NewClassifier(),
		shell.DefaultSQLConfig(),
	)
	middleware.SetDefault(mw)
}

func main() {}
