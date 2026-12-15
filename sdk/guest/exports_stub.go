//go:build !wasm

package guest

import (
	"errors"

	"github.com/ikozinov/mcp-wasi/internal/abi"
)

// ConfigGet is a native non-wasm stub for unit testing guest logic on the host.
func ConfigGet(_ string) (string, bool) {
	return "", false
}

// Log is a native non-wasm stub.
func Log(_ uint32, _ string) {}

// DoHTTP is a native non-wasm stub.
func DoHTTP(_ abi.HTTPRequest) (abi.HTTPResponse, error) {
	return abi.HTTPResponse{}, errors.New("guest.DoHTTP requires GOOS=wasip1 GOARCH=wasm")
}
