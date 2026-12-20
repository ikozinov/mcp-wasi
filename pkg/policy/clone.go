package policy

import (
	"crypto/ed25519"
	"maps"
	"slices"
)

// Clone returns a deep copy of Policy safe for concurrent per-workspace customization.
func (p *Policy) Clone() *Policy {
	if p == nil {
		return nil
	}
	out := &Policy{
		Version:     p.Version,
		TrustedKeys: maps.Clone(p.TrustedKeys),
		Providers:   slices.Clone(p.Providers),
		Context:     cloneContextPolicy(p.Context),
		Discovery:   cloneDiscoveryPolicy(p.Discovery),
		Defaults:    cloneDefaults(p.Defaults),
		Pipeline:    make([]PipelineStepPolicy, len(p.Pipeline)),
	}
	if p.Modules != nil {
		out.Modules = make(map[string]ModulePolicy, len(p.Modules))
		for k, mod := range p.Modules {
			out.Modules[k] = cloneModulePolicy(mod)
		}
	}
	if p.Middlewares != nil {
		out.Middlewares = make(map[string]MiddlewareDefPolicy, len(p.Middlewares))
		for k, mw := range p.Middlewares {
			out.Middlewares[k] = cloneMiddlewareDefPolicy(mw)
		}
	}
	for i, step := range p.Pipeline {
		out.Pipeline[i] = clonePipelineStepPolicy(step)
	}
	if p.ResolvedKeys != nil {
		out.ResolvedKeys = make(map[string]ed25519.PublicKey, len(p.ResolvedKeys))
		for k, pub := range p.ResolvedKeys {
			out.ResolvedKeys[k] = slices.Clone(pub)
		}
	}
	return out
}

func cloneContextPolicy(c ContextPolicy) ContextPolicy {
	c.Defaults.Roles = slices.Clone(c.Defaults.Roles)
	return c
}

func cloneDiscoveryPolicy(d DiscoveryPolicy) DiscoveryPolicy {
	d.PinnedTools = slices.Clone(d.PinnedTools)
	return d
}

func cloneDefaults(d Defaults) Defaults {
	d.Tools = cloneToolsPolicy(d.Tools)
	d.EffectiveTools = cloneEffectiveToolsPolicy(d.EffectiveTools)
	d.Middleware = cloneMiddlewareLimitsPolicy(d.Middleware)
	d.Spill = cloneSpillPolicy(d.Spill)
	d.EffectiveSpill = cloneEffectiveSpillPolicy(d.EffectiveSpill)
	return d
}

func cloneModulePolicy(m ModulePolicy) ModulePolicy {
	m.Enabled = clonePtr(m.Enabled)
	m.ToolPrefix = clonePtr(m.ToolPrefix)
	m.Tags = slices.Clone(m.Tags)
	m.Keywords = slices.Clone(m.Keywords)
	if m.ToolKeywords != nil {
		tk := make(map[string][]string, len(m.ToolKeywords))
		for k, v := range m.ToolKeywords {
			tk[k] = slices.Clone(v)
		}
		m.ToolKeywords = tk
	}
	m.Config = maps.Clone(m.Config)
	m.Secrets = maps.Clone(m.Secrets)
	m.HTTP = cloneHTTPPolicy(m.HTTP)
	m.FS.Mounts = slices.Clone(m.FS.Mounts)
	m.Tools = cloneToolsPolicy(m.Tools)
	m.Limits.IdleTimeout = clonePtr(m.Limits.IdleTimeout)
	m.EffectiveTools = cloneEffectiveToolsPolicy(m.EffectiveTools)
	m.Spill = cloneSpillPolicy(m.Spill)
	m.EffectiveSpill = cloneEffectiveSpillPolicy(m.EffectiveSpill)
	return m
}

func cloneHTTPPolicy(hp HTTPPolicy) HTTPPolicy {
	hp.AllowedDomains = slices.Clone(hp.AllowedDomains)
	if hp.AuthProfiles != nil {
		profiles := make(map[string]AuthProfile, len(hp.AuthProfiles))
		for k, prof := range hp.AuthProfiles {
			prof.AllowedDomains = slices.Clone(prof.AllowedDomains)
			profiles[k] = prof
		}
		hp.AuthProfiles = profiles
	}
	return hp
}

func cloneToolsPolicy(tp ToolsPolicy) ToolsPolicy {
	tp.AllowedScopes = slices.Clone(tp.AllowedScopes)
	tp.DeniedScopes = slices.Clone(tp.DeniedScopes)
	tp.AllowedTools = slices.Clone(tp.AllowedTools)
	tp.DeniedTools = slices.Clone(tp.DeniedTools)
	tp.ApprovalScopes = slices.Clone(tp.ApprovalScopes)
	tp.ApprovalTools = slices.Clone(tp.ApprovalTools)
	return tp
}

func cloneEffectiveToolsPolicy(eff EffectiveToolsPolicy) EffectiveToolsPolicy {
	eff.AllowedScopes = slices.Clone(eff.AllowedScopes)
	eff.DeniedScopes = slices.Clone(eff.DeniedScopes)
	eff.AllowedTools = slices.Clone(eff.AllowedTools)
	eff.DeniedTools = slices.Clone(eff.DeniedTools)
	eff.ApprovalScopes = slices.Clone(eff.ApprovalScopes)
	eff.ApprovalTools = slices.Clone(eff.ApprovalTools)
	return eff
}

func cloneMiddlewareLimitsPolicy(ml MiddlewareLimitsPolicy) MiddlewareLimitsPolicy {
	ml.MinWarm = clonePtr(ml.MinWarm)
	ml.PoolSize = clonePtr(ml.PoolSize)
	ml.IdleTimeout = clonePtr(ml.IdleTimeout)
	ml.RecycleMemoryMB = clonePtr(ml.RecycleMemoryMB)
	return ml
}

func cloneMiddlewareDefPolicy(def MiddlewareDefPolicy) MiddlewareDefPolicy {
	def.Limits = cloneMiddlewareLimitsPolicy(def.Limits)
	def.Config = cloneAnyMap(def.Config)
	return def
}

func clonePipelineStepPolicy(s PipelineStepPolicy) PipelineStepPolicy {
	s.Enabled = clonePtr(s.Enabled)
	s.Config = cloneAnyMap(s.Config)
	s.Match = cloneMatchPolicy(s.Match)
	return s
}

func cloneMatchPolicy(m MatchPolicy) MatchPolicy {
	m.Modules = slices.Clone(m.Modules)
	m.Tools = slices.Clone(m.Tools)
	m.Scopes = slices.Clone(m.Scopes)
	m.Tags = slices.Clone(m.Tags)
	m.Roles = slices.Clone(m.Roles)
	m.Tenants = slices.Clone(m.Tenants)
	m.ModelTiers = slices.Clone(m.ModelTiers)
	if m.Args != nil {
		args := make([]ArgMatchRule, len(m.Args))
		for i, r := range m.Args {
			r.In = slices.Clone(r.In)
			args[i] = r
		}
		m.Args = args
	}
	return m
}

func cloneAnyMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneAnyValue(v)
	}
	return out
}

func cloneAnyValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return cloneAnyMap(tv)
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = cloneAnyValue(elem)
		}
		return out
	default:
		return v
	}
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
