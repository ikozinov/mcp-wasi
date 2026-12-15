package main

import (
	"fmt"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func init() {
	s := guest.NewServer("hello", "2.0.0")
	s.AddTool(guest.ToolSpec{
		Name:        "hello_world",
		Description: "Return a v2 greeting",
		Scopes:      []string{"read"},
		Annotations: &guest.ToolAnnotations{
			IdempotentHint: new(true),
			OpenWorldHint:  new(false),
		},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"name": guest.StringProp("Name to greet"),
		}),
	}, func(req guest.CallRequest) guest.CallToolResponse {
		name, ok := req.String("name")
		if !ok || name == "" {
			name = "World"
		}
		return guest.TextResult(fmt.Sprintf("Hello v2, %s!", name))
	})

	s.AddTool(guest.ToolSpec{
		Name:        "hello_farewell",
		Description: "Return a friendly farewell",
		Scopes:      []string{"read"},
		Annotations: &guest.ToolAnnotations{
			IdempotentHint: new(true),
			OpenWorldHint:  new(false),
		},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"name": guest.StringProp("Name to bid farewell"),
		}),
	}, func(req guest.CallRequest) guest.CallToolResponse {
		name, ok := req.String("name")
		if !ok || name == "" {
			name = "World"
		}
		return guest.TextResult(fmt.Sprintf("Goodbye, %s!", name))
	})

	guest.SetDefault(s)
}

func main() {}
