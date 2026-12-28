//go:build !wasm

package guest

import (
	"errors"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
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

func rawHTTPOpen(_ abi.HTTPRequest) (abi.HTTPOpenResponse, error) {
	return abi.HTTPOpenResponse{}, errors.New("guest.OpenHTTP requires GOOS=wasip1 GOARCH=wasm")
}

func rawHTTPRead(_ uint32, _ []byte, _ uint32) (uint32, uint32) {
	return abi.HTTPReadError, 0
}

func rawHTTPClose(_ uint32) {}
