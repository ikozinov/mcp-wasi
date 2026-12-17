package provider

import (
	"context"
	"time"
)

// ValueKind distinguishes non-secret config entries from sensitive secrets.
type ValueKind string

const (
	KindConfig ValueKind = "config"
	KindSecret ValueKind = "secret"
)

// ResolvedValue carries a resolved config or secret value and its provenance metadata.
type ResolvedValue struct {
	Value        []byte
	ProviderName string
	Version      string
	ExpiresAt    *time.Time
}

// Wipe zeroes out the underlying value slice after use.
func (v *ResolvedValue) Wipe() {
	if v == nil {
		return
	}
	clear(v.Value)
}

// Provider resolves configuration or secret values by key.
type Provider interface {
	Name() string
	Resolve(ctx context.Context, key string, kind ValueKind) (*ResolvedValue, bool, error)
}
