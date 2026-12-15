package oci

import (
	"errors"
	"fmt"
	"strings"

	"oras.land/oras-go/v2/registry"
)

const ociPrefix = "oci://"

// IsOCIRef reports whether raw uses the explicit oci:// scheme prefix.
func IsOCIRef(raw string) bool {
	return strings.HasPrefix(strings.TrimSpace(raw), ociPrefix)
}

// NormalizeRef trims whitespace and any leading oci:// scheme prefix.
func NormalizeRef(raw string) string {
	trimmed := strings.TrimSpace(raw)
	return strings.TrimPrefix(trimmed, ociPrefix)
}

// ParseRef parses and validates an OCI artifact reference (with optional oci:// prefix).
// When requireTag is true (Push), digest-only or tagless references are rejected.
func ParseRef(raw string, requireTag bool) (registry.Reference, error) {
	cleaned := NormalizeRef(raw)
	if cleaned == "" {
		return registry.Reference{}, errors.New("oci reference is required")
	}
	if requireTag && strings.Contains(cleaned, "@") {
		return registry.Reference{}, fmt.Errorf("push reference %q must use a tag, not a digest", raw)
	}

	ref, err := registry.ParseReference(cleaned)
	if err != nil {
		return registry.Reference{}, fmt.Errorf("invalid oci reference %q: %w", raw, err)
	}
	if strings.TrimSpace(ref.Registry) == "" || strings.TrimSpace(ref.Repository) == "" {
		return registry.Reference{}, fmt.Errorf("oci reference %q must include registry and repository", raw)
	}
	if strings.TrimSpace(ref.Reference) == "" {
		return registry.Reference{}, fmt.Errorf("oci reference %q must include a tag or digest", raw)
	}
	if requireTag {
		if _, dgstErr := ref.Digest(); dgstErr == nil {
			return registry.Reference{}, fmt.Errorf("push reference %q must specify a tag", raw)
		}
	}
	return ref, nil
}

// FormatOCIRef renders a parsed OCI reference with the oci:// scheme.
func FormatOCIRef(ref registry.Reference) string {
	return ociPrefix + ref.String()
}
