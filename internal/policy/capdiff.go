package policy

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/ikozinov/mcp-wasi/internal/abi"
	"github.com/ikozinov/mcp-wasi/internal/bundle"
)

// CheckCapabilities validates that every capability requested by manifest is granted by mod.
func CheckCapabilities(manifest bundle.Manifest, mod ModulePolicy) error {
	var errs []string

	errs = append(errs, checkHTTPDomains(manifest.Capabilities.HTTP.Domains, mod.HTTP.AllowedDomains)...)
	errs = append(errs, checkHTTPDomainFromConfig(manifest.Capabilities.HTTP.DomainFromConfig, mod)...)

	for _, prof := range manifest.Capabilities.HTTP.AuthProfiles {
		if _, ok := mod.HTTP.AuthProfiles[prof]; !ok {
			errs = append(errs, fmt.Sprintf("unauthorized http auth_profile %q", prof))
		}
	}

	for _, reqKey := range manifest.Capabilities.Config.Required {
		if _, ok := mod.Config[reqKey]; !ok {
			errs = append(errs, fmt.Sprintf("missing required config key %q in policy", reqKey))
		}
	}

	for _, secKey := range manifest.Capabilities.Secrets.ExposeToGuest {
		spec, ok := mod.Secrets[secKey]
		if !ok || !spec.ExposeToGuest {
			errs = append(errs, fmt.Sprintf("unauthorized expose_to_guest secret %q", secKey))
		}
	}

	errs = append(errs, checkFSMounts(manifest.Capabilities.FS.Mounts, mod.FS.Mounts)...)
	errs = append(errs, checkManifestToolScopes(manifest.Capabilities.Tools.Scopes)...)

	if len(errs) > 0 {
		return errors.New("capability diff check failed: " + strings.Join(errs, "; "))
	}
	return nil
}

func checkManifestToolScopes(scopes []string) []string {
	var errs []string
	seen := make(map[string]struct{}, len(scopes))
	for _, s := range scopes {
		if err := abi.ValidateScope(s); err != nil {
			errs = append(errs, fmt.Sprintf("invalid manifest capabilities.tools.scopes entry %q: %v", s, err))
			continue
		}
		if _, dup := seen[s]; dup {
			errs = append(errs, fmt.Sprintf("duplicate manifest capabilities.tools.scopes entry %q", s))
			continue
		}
		seen[s] = struct{}{}
	}
	return errs
}

func checkHTTPDomains(reqDomains, allowedDomains []string) []string {
	var errs []string
	for _, req := range reqDomains {
		normReq, ok := NormalizeHost(req)
		if !ok {
			errs = append(errs, fmt.Sprintf("invalid manifest domain %q", req))
			continue
		}
		if strings.HasPrefix(normReq, "*.") {
			if !wildcardHasPolicyGrant(normReq, allowedDomains) {
				errs = append(errs, fmt.Sprintf("unauthorized http domain %q", req))
			}
			continue
		}
		if !DomainAllowed(allowedDomains, normReq) {
			errs = append(errs, fmt.Sprintf("unauthorized http domain %q", req))
		}
	}
	return errs
}

func wildcardHasPolicyGrant(reqWildcard string, allowedDomains []string) bool {
	if patternCoveredBy(reqWildcard, allowedDomains) {
		return true
	}
	for _, allowed := range allowedDomains {
		if MatchDomain(reqWildcard, allowed) {
			return true
		}
	}
	return false
}

// ValidateConfigURL validates a URL or bare hostname from a config entry against hp.
func ValidateConfigURL(raw string, hp HTTPPolicy) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("URL is empty")
	}
	target := trimmed
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.User != nil {
		return errors.New("userinfo in URL is forbidden")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !hp.AllowInsecureHTTP {
			return errors.New("http scheme denied by policy (allow_insecure_http is false)")
		}
	default:
		return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("URL host is required")
	}
	if !DomainAllowed(hp.AllowedDomains, host) {
		return fmt.Errorf("domain %q is not in http.allowed_domains", host)
	}
	return nil
}

func checkHTTPDomainFromConfig(cfgKeys []string, mod ModulePolicy) []string {
	if len(cfgKeys) == 0 {
		return nil
	}
	if len(mod.HTTP.AllowedDomains) == 0 {
		return []string{"unauthorized http domain_from_config: policy http.allowed_domains is empty"}
	}
	var errs []string
	for _, rawKey := range cfgKeys {
		cfgKey := strings.TrimSpace(rawKey)
		if cfgKey == "" {
			errs = append(errs, "invalid manifest http.domain_from_config entry")
			continue
		}
		spec, ok := mod.Config[cfgKey]
		if !ok {
			errs = append(errs, fmt.Sprintf("unauthorized http domain_from_config %q: config key is not declared in policy", cfgKey))
			continue
		}
		if val := strings.TrimSpace(spec.Value); val != "" {
			if err := ValidateConfigURL(val, mod.HTTP); err != nil {
				errs = append(errs, fmt.Sprintf("unauthorized http domain_from_config %q (value %q): %v", cfgKey, val, err))
			}
		}
	}
	return errs
}

// CheckResolvedCapabilities verifies manifest capabilities that depend on
// provider-resolved init config values (e.g. http.domain_from_config).
func CheckResolvedCapabilities(manifest bundle.Manifest, mod ModulePolicy, resolvedCfg map[string]string) error {
	var errs []string
	for _, rawKey := range manifest.Capabilities.HTTP.DomainFromConfig {
		cfgKey := strings.TrimSpace(rawKey)
		if cfgKey == "" {
			errs = append(errs, "invalid manifest http.domain_from_config entry")
			continue
		}
		val := strings.TrimSpace(resolvedCfg[cfgKey])
		if val == "" {
			continue
		}
		if err := ValidateConfigURL(val, mod.HTTP); err != nil {
			errs = append(errs, fmt.Sprintf("unauthorized resolved http domain_from_config %q (%q): %v", cfgKey, val, err))
		}
	}
	if len(errs) > 0 {
		return errors.New("capability diff check failed: " + strings.Join(errs, "; "))
	}
	return nil
}

func checkFSMounts(reqMounts []bundle.FSMountCapability, granted []FSMount) []string {
	var errs []string
	for _, req := range reqMounts {
		if req.Optional {
			continue
		}
		matched := false
		for _, g := range granted {
			if g.GuestPath == req.GuestPath && fsModeCovers(g.Mode, req.Mode) {
				matched = true
				break
			}
		}
		if !matched {
			errs = append(errs, fmt.Sprintf("unauthorized required fs mount %q (mode=%s)", req.GuestPath, req.Mode))
		}
	}
	return errs
}

func fsModeCovers(grantedMode, requiredMode string) bool {
	if grantedMode == "rw" {
		return requiredMode == "ro" || requiredMode == "rw"
	}
	return grantedMode == "ro" && requiredMode == "ro"
}
