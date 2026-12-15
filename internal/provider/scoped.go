package provider

import (
	"context"
	"fmt"

	"github.com/ikozinov/mcp-wasi/internal/policy"
)

// ScopedResolver enforces per-module isolation over ChainProvider and handles
// module key -> provider key mapping.
type ScopedResolver struct {
	moduleID       string
	chain          *ChainProvider
	staticCfg      *StaticConfigProvider
	configSpecs    map[string]policy.ConfigSpec
	secretSpecs    map[string]policy.SecretSpec
	onSecretLoaded func(secret string)
}

// NewScopedResolver constructs a ScopedResolver bound to a single ModulePolicy.
func NewScopedResolver(
	moduleID string,
	mod policy.ModulePolicy,
	chain *ChainProvider,
	onSecretLoaded func(secret string),
) *ScopedResolver {
	staticVals := make(map[string]string)
	for k, spec := range mod.Config {
		if spec.Value != "" {
			staticVals[k] = spec.Value
		}
	}
	return &ScopedResolver{
		moduleID:       moduleID,
		chain:          chain,
		staticCfg:      NewStaticConfigProvider("policy-static:"+moduleID, staticVals),
		configSpecs:    mod.Config,
		secretSpecs:    mod.Secrets,
		onSecretLoaded: onSecretLoaded,
	}
}

// ResolveAllInitConfig resolves all allowed non-secret config entries and any
// secrets marked expose_to_guest: true for passing to mcp_init.
func (r *ScopedResolver) ResolveAllInitConfig(ctx context.Context) (map[string]string, error) {
	out := make(map[string]string, len(r.configSpecs))

	for key, spec := range r.configSpecs {
		val, found, err := r.resolveConfigSpec(ctx, key, spec)
		if err != nil {
			return nil, fmt.Errorf("module %q config %q: %w", r.moduleID, key, err)
		}
		if !found {
			if spec.Optional {
				continue
			}
			return nil, fmt.Errorf("module %q missing required config %q (provider key %q)", r.moduleID, key, spec.FromProvider)
		}
		out[key] = val
	}

	for key, spec := range r.secretSpecs {
		if !spec.ExposeToGuest {
			continue
		}
		val, found, err := r.resolveSecretSpec(ctx, spec)
		if err != nil {
			return nil, fmt.Errorf("module %q exposed secret %q: %w", r.moduleID, key, err)
		}
		if !found {
			if spec.Optional {
				continue
			}
			return nil, fmt.Errorf("module %q missing required exposed secret %q (provider key %q)", r.moduleID, key, spec.FromProvider)
		}
		out[key] = val
	}
	return out, nil
}

// ResolveGuestKey resolves a single key requested via mcpwasi.config_get.
// Unconfigured keys and Zero-Exposure secrets (expose_to_guest: false) are hidden.
func (r *ScopedResolver) ResolveGuestKey(ctx context.Context, key string) (string, bool) {
	if spec, ok := r.configSpecs[key]; ok {
		val, found, err := r.resolveConfigSpec(ctx, key, spec)
		if err != nil || !found {
			return "", false
		}
		return val, true
	}
	if spec, ok := r.secretSpecs[key]; ok && spec.ExposeToGuest {
		val, found, err := r.resolveSecretSpec(ctx, spec)
		if err != nil || !found {
			return "", false
		}
		return val, true
	}
	return "", false
}

// ResolveSecret resolves a module secret for host-side use (e.g. Zero-Exposure HTTP Auth).
func (r *ScopedResolver) ResolveSecret(ctx context.Context, secretName string) (string, error) {
	spec, ok := r.secretSpecs[secretName]
	if !ok {
		return "", fmt.Errorf("module %q secret %q is not declared in policy", r.moduleID, secretName)
	}
	val, found, err := r.resolveSecretSpec(ctx, spec)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("module %q secret %q (provider key %q) not found", r.moduleID, secretName, spec.FromProvider)
	}
	return val, nil
}

func (r *ScopedResolver) resolveConfigSpec(ctx context.Context, key string, spec policy.ConfigSpec) (string, bool, error) {
	if spec.FromProvider != "" && r.chain != nil {
		res, found, err := r.chain.Resolve(ctx, spec.FromProvider, KindConfig)
		if err != nil {
			return "", false, err
		}
		if found {
			s := string(res.Value)
			res.Wipe()
			return s, true, nil
		}
	}
	res, found, err := r.staticCfg.Resolve(ctx, key, KindConfig)
	if err != nil || !found {
		return "", false, err
	}
	s := string(res.Value)
	res.Wipe()
	return s, true, nil
}

func (r *ScopedResolver) resolveSecretSpec(ctx context.Context, spec policy.SecretSpec) (string, bool, error) {
	if r.chain == nil {
		return "", false, nil
	}
	res, found, err := r.chain.Resolve(ctx, spec.FromProvider, KindSecret)
	if err != nil || !found {
		return "", false, err
	}
	s := string(res.Value)
	res.Wipe()
	if r.onSecretLoaded != nil && s != "" {
		r.onSecretLoaded(s)
	}
	return s, true, nil
}
