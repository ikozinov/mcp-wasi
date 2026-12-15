package provider

import (
	"context"
	"os"
)

// EnvProvider resolves config and secret values from host environment variables.
type EnvProvider struct {
	name   string
	prefix string
}

// NewEnvProvider constructs an EnvProvider with an optional key prefix.
func NewEnvProvider(name, prefix string) *EnvProvider {
	if name == "" {
		name = "host-env"
	}
	return &EnvProvider{name: name, prefix: prefix}
}

// Name returns the provider's identifier.
func (p *EnvProvider) Name() string {
	return p.name
}

// Resolve looks up prefix+key in the host process environment.
func (p *EnvProvider) Resolve(_ context.Context, key string, _ ValueKind) (*ResolvedValue, bool, error) {
	val, ok := os.LookupEnv(p.prefix + key)
	if !ok {
		return nil, false, nil
	}
	return &ResolvedValue{
		Value:        []byte(val),
		ProviderName: p.name,
	}, true, nil
}
