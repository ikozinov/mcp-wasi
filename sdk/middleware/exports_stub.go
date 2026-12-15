//go:build !wasm

package middleware

// Log is a native non-wasm stub for offline unit testing middleware logic on the host.
func Log(_ uint32, _ string) {}
