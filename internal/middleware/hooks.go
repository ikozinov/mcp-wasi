package middleware

import (
	"context"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

// Middleware is the unified host-side interceptor interface implemented by both
// signed Wasm bundles (MiddlewareSlot) and built-in Go middlewares (builtin:*).
type Middleware interface {
	Name() string
	InstanceID() string
	Hooks() []string
	HasHook(hook string) bool
	Fingerprint() string
	FilterTools(ctx context.Context, req abi.MWFilterToolsRequest) (abi.MWFilterToolsResponse, error)
	PreCall(ctx context.Context, env abi.MWCallEnvelope) (abi.MWVerdict, error)
	PostCall(ctx context.Context, env abi.MWCallEnvelope) (abi.MWVerdict, error)
	EnsureLatest(ctx context.Context) (updated bool, err error)
	Close(ctx context.Context) error
}
