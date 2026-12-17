package provider

import (
	"context"
	"maps"
	"sync"
)

// MapProvider is a thread-safe in-memory Provider for host applications and tests
// to inject configuration and secret values without mutating process environment variables.
type MapProvider struct {
	name   string
	mu     sync.RWMutex
	values map[string]string
}

// NewMapProvider constructs a MapProvider seeded with a copy of values.
func NewMapProvider(name string, values map[string]string) *MapProvider {
	if name == "" {
		name = "map"
	}
	cp := make(map[string]string, len(values))
	maps.Copy(cp, values)
	return &MapProvider{
		name:   name,
		values: cp,
	}
}

// Name returns the provider's identifier.
func (p *MapProvider) Name() string {
	return p.name
}

// Set adds or updates key with value.
func (p *MapProvider) Set(key, value string) {
	p.mu.Lock()
	if p.values == nil {
		p.values = make(map[string]string)
	}
	p.values[key] = value
	p.mu.Unlock()
}

// Delete removes key from the provider.
func (p *MapProvider) Delete(key string) {
	p.mu.Lock()
	delete(p.values, key)
	p.mu.Unlock()
}

// Resolve looks up key in the in-memory map, returning a fresh copy of the bytes
// so calling ResolvedValue.Wipe does not corrupt stored entries.
func (p *MapProvider) Resolve(_ context.Context, key string, _ ValueKind) (*ResolvedValue, bool, error) {
	p.mu.RLock()
	val, ok := p.values[key]
	p.mu.RUnlock()
	if !ok {
		return nil, false, nil
	}
	return &ResolvedValue{
		Value:        []byte(val),
		ProviderName: p.name,
	}, true, nil
}
