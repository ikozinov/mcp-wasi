module github.com/ikozinov/mcp-wasi/examples/confl-mcp

go 1.27

require (
	github.com/JohannesKaufmann/html-to-markdown/v2 v2.5.2
	github.com/ikozinov/mcp-wasi v0.0.0
	github.com/pmezard/go-difflib v1.0.0
	github.com/yuin/goldmark v1.8.4
)

require (
	github.com/JohannesKaufmann/dom v0.3.1 // indirect
	golang.org/x/net v0.65.0 // indirect
)

replace github.com/ikozinov/mcp-wasi => ../..
