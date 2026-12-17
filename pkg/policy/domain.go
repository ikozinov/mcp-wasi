package policy

import (
	"net"
	"strings"
)

// NormalizeHost canonicalizes a domain pattern or hostname for allowlist matching.
// It rejects ports, slashes, whitespace, empty strings, and malformed wildcards.
func NormalizeHost(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.ContainsAny(s, "/:\\ \t\r\n") {
		return "", false
	}
	if strings.Contains(s, "*") {
		if !strings.HasPrefix(s, "*.") || strings.Contains(s[2:], "*") || len(s) <= 2 {
			return "", false
		}
	}
	return s, true
}

// MatchDomain reports whether host matches pattern.
// Wildcard patterns (*.example.com) match one or more subdomains (a.example.com, a.b.example.com),
// never the apex domain (example.com) or suffix spoofs (evil-example.com).
func MatchDomain(pattern, host string) bool {
	p, okP := NormalizeHost(pattern)
	h, okH := NormalizeHost(host)
	if !okP || !okH {
		return false
	}
	if strings.Contains(h, "*") {
		return false
	}
	if net.ParseIP(h) != nil && strings.HasPrefix(p, "*.") {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".example.com"
		return len(h) > len(suffix) && strings.HasSuffix(h, suffix)
	}
	return p == h
}

// DomainAllowed reports whether host matches at least one pattern in allowlist.
func DomainAllowed(allowlist []string, host string) bool {
	for _, pat := range allowlist {
		if MatchDomain(pat, host) {
			return true
		}
	}
	return false
}

// patternCoveredBy reports whether every host matched by childPattern is also matched by parentPatterns.
func patternCoveredBy(childPattern string, parentPatterns []string) bool {
	child, ok := NormalizeHost(childPattern)
	if !ok {
		return false
	}
	if !strings.HasPrefix(child, "*.") {
		return DomainAllowed(parentPatterns, child)
	}
	childSuffix := child[1:] // ".example.com"
	for _, rawParent := range parentPatterns {
		parent, okP := NormalizeHost(rawParent)
		if !okP || !strings.HasPrefix(parent, "*.") {
			continue
		}
		parentSuffix := parent[1:]
		if childSuffix == parentSuffix || strings.HasSuffix(childSuffix, parentSuffix) {
			return true
		}
	}
	return false
}
