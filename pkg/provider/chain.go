package provider

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

// ChainProvider queries ordered providers until one finds the requested key.
type ChainProvider struct {
	logger    *slog.Logger
	providers []Provider
}

// NewChainProvider constructs a ChainProvider from ordered providers.
func NewChainProvider(logger *slog.Logger, providers ...Provider) *ChainProvider {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &ChainProvider{
		logger:    logger,
		providers: providers,
	}
}

// BuildFromPolicy instantiates configured providers from policy.yaml.
// When specs is empty, it defaults to a single host EnvProvider.
func BuildFromPolicy(specs []policy.ProviderSpec, logger *slog.Logger) (*ChainProvider, error) {
	return BuildWithExtras(specs, nil, logger)
}

// BuildWithExtras instantiates a ChainProvider placing extra host-supplied providers
// ahead of the providers declared in policy.yaml (or the default EnvProvider if specs is empty).
func BuildWithExtras(specs []policy.ProviderSpec, extras []Provider, logger *slog.Logger) (*ChainProvider, error) {
	providers := make([]Provider, 0, len(extras)+max(len(specs), 1))
	for _, ex := range extras {
		if ex != nil {
			providers = append(providers, ex)
		}
	}
	if len(specs) == 0 {
		providers = append(providers, NewEnvProvider("host-env", ""))
		return NewChainProvider(logger, providers...), nil
	}
	for _, spec := range specs {
		switch spec.Type {
		case "env":
			providers = append(providers, NewEnvProvider(spec.Name, spec.Prefix))
		default:
			return nil, fmt.Errorf("unsupported provider type %q", spec.Type)
		}
	}
	return NewChainProvider(logger, providers...), nil
}

// Resolve queries each provider in order, logging only provider_name and key (never the value).
func (c *ChainProvider) Resolve(ctx context.Context, key string, kind ValueKind) (*ResolvedValue, bool, error) {
	for _, p := range c.providers {
		val, found, err := p.Resolve(ctx, key, kind)
		if err != nil {
			return nil, false, fmt.Errorf("provider %s resolving %q: %w", p.Name(), key, err)
		}
		if found {
			c.logger.DebugContext(ctx, "resolved key",
				"provider", val.ProviderName,
				"key", key,
				"kind", string(kind),
			)
			return val, true, nil
		}
	}
	return nil, false, nil
}
