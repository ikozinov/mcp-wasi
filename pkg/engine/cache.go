package engine

import (
	"context"
	"slices"
	"sync"

	"github.com/ikozinov/mcp-wasi/internal/runtime"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

// DescribeCache is a thread-safe in-memory cache of deterministic mcp_describe
// metadata keyed by verified bundle SHA-256.
type DescribeCache struct {
	mu   sync.RWMutex
	data map[string]abi.DescribeResponse
}

// NewDescribeCache constructs an empty DescribeCache.
func NewDescribeCache() *DescribeCache {
	return &DescribeCache{
		data: make(map[string]abi.DescribeResponse),
	}
}

// Get returns a defensive copy of the cached DescribeResponse for bundleSHA256.
func (c *DescribeCache) Get(bundleSHA256 string) (abi.DescribeResponse, bool) {
	if c == nil || bundleSHA256 == "" {
		return abi.DescribeResponse{}, false
	}
	c.mu.RLock()
	desc, ok := c.data[bundleSHA256]
	c.mu.RUnlock()
	if !ok {
		return abi.DescribeResponse{}, false
	}
	return cloneDescribeResponse(desc), true
}

// Set stores a defensive copy of desc for bundleSHA256.
func (c *DescribeCache) Set(bundleSHA256 string, desc abi.DescribeResponse) {
	if c == nil || bundleSHA256 == "" {
		return
	}
	c.mu.Lock()
	c.data[bundleSHA256] = cloneDescribeResponse(desc)
	c.mu.Unlock()
}

func cloneDescribeResponse(in abi.DescribeResponse) abi.DescribeResponse {
	out := abi.DescribeResponse{
		Name:              in.Name,
		Version:           in.Version,
		ResourceTemplates: slices.Clone(in.ResourceTemplates),
	}
	if len(in.Tools) > 0 {
		out.Tools = make([]abi.ToolSpec, len(in.Tools))
		for i, t := range in.Tools {
			t.InputSchema = slices.Clone(t.InputSchema)
			t.Scopes = slices.Clone(t.Scopes)
			t.OptionalScopes = slices.Clone(t.OptionalScopes)
			t.Tags = slices.Clone(t.Tags)
			t.Keywords = slices.Clone(t.Keywords)
			t.Annotations = cloneAnnotations(t.Annotations)
			out.Tools[i] = t
		}
	}
	return out
}

// CompilationCache manages shared compiled Wasm machine code and bundle describe
// metadata across multiple per-workspace Engine instances in a single process.
type CompilationCache struct {
	raw  *runtime.CompilationCache
	desc *DescribeCache
}

// NewCompilationCache creates an in-memory shared CompilationCache.
func NewCompilationCache() *CompilationCache {
	return &CompilationCache{
		raw:  runtime.NewCompilationCache(),
		desc: NewDescribeCache(),
	}
}

// NewCompilationCacheWithDir creates a disk-backed shared CompilationCache at dir.
func NewCompilationCacheWithDir(dir string) (*CompilationCache, error) {
	raw, err := runtime.NewCompilationCacheWithDir(dir)
	if err != nil {
		return nil, err
	}
	return &CompilationCache{
		raw:  raw,
		desc: NewDescribeCache(),
	}, nil
}

// DescribeCache returns the DescribeCache associated with this CompilationCache.
func (c *CompilationCache) DescribeCache() *DescribeCache {
	if c == nil {
		return nil
	}
	return c.desc
}

// Close releases underlying compilation cache resources.
// Callers must only call Close after all Engines sharing this cache have closed.
func (c *CompilationCache) Close(ctx context.Context) error {
	if c == nil || c.raw == nil {
		return nil
	}
	return c.raw.Close(ctx)
}

func (c *CompilationCache) internal() *runtime.CompilationCache {
	if c == nil {
		return nil
	}
	return c.raw
}
