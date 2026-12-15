package provider

import (
	"context"
	"errors"
	"maps"
)

// StaticConfigProvider serves plain non-secret values from policy.yaml.
// It strictly refuses KindSecret lookups.
type StaticConfigProvider struct {
	name   string
	values map[string]string
}

// NewStaticConfigProvider creates a StaticConfigProvider from a map of config values.
func NewStaticConfigProvider(name string, values map[string]string) *StaticConfigProvider {
	if name == "" {
		name = "static-config"
	}
	cp := make(map[string]string, len(values))
	maps.Copy(cp, values)
	return &StaticConfigProvider{
		name:   name,
		values: cp,
	}
}

// Name returns the provider's identifier.
func (p *StaticConfigProvider) Name() string {
	return p.name
}

// Resolve returns a config value or refuses secret lookups.
func (p *StaticConfigProvider) Resolve(_ context.Context, key string, kind ValueKind) (*ResolvedValue, bool, error) {
	if kind == KindSecret {
		return nil, false, errors.New("StaticConfigProvider cannot resolve secrets")
	}
	v, ok := p.values[key]
	if !ok {
		return nil, false, nil
	}
	return &ResolvedValue{
		Value:        []byte(v),
		ProviderName: p.name,
	}, true, nil
}
