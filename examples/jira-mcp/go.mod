module github.com/ikozinov/mcp-wasi/examples/jira-mcp

go 1.27

require (
	github.com/andygrunwald/go-jira v1.16.0
	github.com/google/uuid v1.6.0
	github.com/ikozinov/mcp-wasi v0.0.0
)

require (
	github.com/fatih/structs v1.1.0 // indirect
	github.com/golang-jwt/jwt/v4 v4.4.2 // indirect
	github.com/google/go-querystring v1.2.0 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/trivago/tgo v1.0.7 // indirect
)

replace github.com/ikozinov/mcp-wasi => ../..
