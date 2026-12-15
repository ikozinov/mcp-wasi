package main

import (
	"github.com/ikozinov/mcp-wasi/sdk/middleware"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/dialect/mongo"
	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/shell"
)

func init() {
	mw := shell.NewMiddleware(
		"mw-sqlguard-mongo",
		"1.0.0",
		"MongoDB JSON command and aggregation pipeline guard middleware (zero SQL parser dependencies).",
		mongo.NewClassifier(),
		shell.DefaultMongoConfig(),
	)
	middleware.SetDefault(mw)
}

func main() {}
