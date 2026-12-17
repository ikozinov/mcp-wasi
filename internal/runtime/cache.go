package runtime

import (
	"context"
	"fmt"

	"github.com/tetratelabs/wazero"
)

// CompilationCache wraps a wazero.CompilationCache so it can be shared across
// multiple per-workspace Engines and middleware pools without exposing wazero types.
type CompilationCache struct {
	raw wazero.CompilationCache
}

// NewCompilationCache constructs an in-memory CompilationCache.
func NewCompilationCache() *CompilationCache {
	return &CompilationCache{raw: wazero.NewCompilationCache()}
}

// NewCompilationCacheWithDir constructs a disk-backed CompilationCache at dir.
func NewCompilationCacheWithDir(dir string) (*CompilationCache, error) {
	c, err := wazero.NewCompilationCacheWithDir(dir)
	if err != nil {
		return nil, fmt.Errorf("create disk compilation cache %q: %w", dir, err)
	}
	return &CompilationCache{raw: c}, nil
}

// Raw returns the underlying wazero.CompilationCache, falling back to the
// process default cache when c is nil.
func (c *CompilationCache) Raw() wazero.CompilationCache {
	if c == nil || c.raw == nil {
		return defaultCompilationCache
	}
	return c.raw
}

// Close releases resources held by the underlying compilation cache.
func (c *CompilationCache) Close(ctx context.Context) error {
	if c == nil || c.raw == nil {
		return nil
	}
	return c.raw.Close(ctx)
}
