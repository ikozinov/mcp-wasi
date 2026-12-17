package policy

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/bundle"
)

// CapabilityDiff describes structured capability differences between a bundle
// manifest and the target ModulePolicy (or an empty ModulePolicy for new installs).
type CapabilityDiff struct {
	HasEscalations        bool                       `json:"has_escalations"`
	AddedHTTPDomains      []string                   `json:"added_http_domains,omitempty"`
	AddedDomainFromConfig []string                   `json:"added_domain_from_config,omitempty"`
	AddedAuthProfiles     []string                   `json:"added_auth_profiles,omitempty"`
	AddedRequiredConfig   []string                   `json:"added_required_config,omitempty"`
	AddedExposedSecrets   []string                   `json:"added_exposed_secrets,omitempty"`
	AddedFSMounts         []bundle.FSMountCapability `json:"added_fs_mounts,omitempty"`
	AddedToolScopes       []string                   `json:"added_tool_scopes,omitempty"`
	InvalidEntries        []string                   `json:"invalid_entries,omitempty"`
}

// DiffCapabilities computes the structured capability diff between manifest and mod
// with deterministic sorting and deduplication.
func DiffCapabilities(manifest bundle.Manifest, mod ModulePolicy) CapabilityDiff {
	diff, _ := diffCapabilitiesDetailed(manifest, mod)
	return diff
}

// CheckCapabilities validates that every capability requested by manifest is granted by mod.
func CheckCapabilities(manifest bundle.Manifest, mod ModulePolicy) error {
	_, errs := diffCapabilitiesDetailed(manifest, mod)
	if len(errs) > 0 {
		return errors.New("capability diff check failed: " + strings.Join(errs, "; "))
	}
	return nil
}

func diffCapabilitiesDetailed(manifest bundle.Manifest, mod ModulePolicy) (CapabilityDiff, []string) {
	var diff CapabilityDiff
	var errs []string

	diff.AddedHTTPDomains, diff.InvalidEntries, errs = collectHTTPDomainDiff(
		manifest.Capabilities.HTTP.Domains,
		mod.HTTP.AllowedDomains,
		diff.InvalidEntries,
		errs,
	)
	diff.AddedDomainFromConfig, diff.InvalidEntries, errs = collectDomainFromConfigDiff(
		manifest.Capabilities.HTTP.DomainFromConfig,
		mod,
		diff.InvalidEntries,
		errs,
	)
	diff.AddedAuthProfiles, errs = collectMissingMapKeys(
		manifest.Capabilities.HTTP.AuthProfiles,
		mod.HTTP.AuthProfiles,
		"unauthorized http auth_profile %q",
		errs,
	)
	diff.AddedRequiredConfig, errs = collectMissingMapKeys(
		manifest.Capabilities.Config.Required,
		mod.Config,
		"missing required config key %q in policy",
		errs,
	)
	diff.AddedExposedSecrets, errs = collectExposedSecretsDiff(
		manifest.Capabilities.Secrets.ExposeToGuest,
		mod.Secrets,
		errs,
	)
	diff.AddedFSMounts, errs = collectFSMountsDiff(
		manifest.Capabilities.FS.Mounts,
		mod.FS.Mounts,
		errs,
	)
	diff.AddedToolScopes, diff.InvalidEntries, errs = collectToolScopesDiff(
		manifest.Capabilities.Tools.Scopes,
		mod.EffectiveTools,
		diff.InvalidEntries,
		errs,
	)

	sortAndDedupeDiff(&diff)
	return diff, errs
}

func collectHTTPDomainDiff(
	reqDomains, allowedDomains, invalid, errs []string,
) (added, nextInvalid, nextErrs []string) {
	for _, req := range reqDomains {
		normReq, ok := NormalizeHost(req)
		if !ok {
			invalid = append(invalid, req)
			errs = append(errs, fmt.Sprintf("invalid manifest domain %q", req))
			continue
		}
		if strings.HasPrefix(normReq, "*.") {
			if !wildcardHasPolicyGrant(normReq, allowedDomains) {
				added = append(added, req)
				errs = append(errs, fmt.Sprintf("unauthorized http domain %q", req))
			}
			continue
		}
		if !DomainAllowed(allowedDomains, normReq) {
			added = append(added, req)
			errs = append(errs, fmt.Sprintf("unauthorized http domain %q", req))
		}
	}
	return added, invalid, errs
}

func collectDomainFromConfigDiff(
	cfgKeys []string,
	mod ModulePolicy,
	invalid, errs []string,
) (added, nextInvalid, nextErrs []string) {
	if len(cfgKeys) == 0 {
		return nil, invalid, errs
	}
	if len(mod.HTTP.AllowedDomains) == 0 {
		errs = append(errs, "unauthorized http domain_from_config: policy http.allowed_domains is empty")
		for _, rawKey := range cfgKeys {
			cfgKey := strings.TrimSpace(rawKey)
			if cfgKey == "" {
				invalid = append(invalid, "http.domain_from_config:<empty>")
			} else {
				added = append(added, cfgKey)
			}
		}
		return added, invalid, errs
	}
	for _, rawKey := range cfgKeys {
		cfgKey := strings.TrimSpace(rawKey)
		if cfgKey == "" {
			invalid = append(invalid, "http.domain_from_config:<empty>")
			errs = append(errs, "invalid manifest http.domain_from_config entry")
			continue
		}
		spec, ok := mod.Config[cfgKey]
		if !ok {
			added = append(added, cfgKey)
			errs = append(errs, fmt.Sprintf("unauthorized http domain_from_config %q: config key is not declared in policy", cfgKey))
			continue
		}
		if val := strings.TrimSpace(spec.Value); val != "" {
			if err := ValidateConfigURL(val, mod.HTTP); err != nil {
				added = append(added, cfgKey)
				errs = append(errs, fmt.Sprintf("unauthorized http domain_from_config %q (value %q): %v", cfgKey, val, err))
			}
		}
	}
	return added, invalid, errs
}

func collectMissingMapKeys[V any](
	required []string,
	granted map[string]V,
	errFmt string,
	errs []string,
) ([]string, []string) {
	var missing []string
	for _, k := range required {
		if _, ok := granted[k]; !ok {
			missing = append(missing, k)
			errs = append(errs, fmt.Sprintf(errFmt, k))
		}
	}
	return missing, errs
}

func collectExposedSecretsDiff(
	requested []string,
	granted map[string]SecretSpec,
	errs []string,
) ([]string, []string) {
	var added []string
	for _, secKey := range requested {
		spec, ok := granted[secKey]
		if !ok || !spec.ExposeToGuest {
			added = append(added, secKey)
			errs = append(errs, fmt.Sprintf("unauthorized expose_to_guest secret %q", secKey))
		}
	}
	return added, errs
}

func collectFSMountsDiff(
	reqMounts []bundle.FSMountCapability,
	granted []FSMount,
	errs []string,
) ([]bundle.FSMountCapability, []string) {
	var added []bundle.FSMountCapability
	for _, req := range reqMounts {
		if req.Optional {
			continue
		}
		if !fsMountCovered(req, granted) {
			added = append(added, req)
			errs = append(errs, fmt.Sprintf("unauthorized required fs mount %q (mode=%s)", req.GuestPath, req.Mode))
		}
	}
	return added, errs
}

func fsMountCovered(req bundle.FSMountCapability, granted []FSMount) bool {
	for _, g := range granted {
		if g.GuestPath == req.GuestPath && fsModeCovers(g.Mode, req.Mode) {
			return true
		}
	}
	return false
}

func collectToolScopesDiff(
	scopes []string,
	eff EffectiveToolsPolicy,
	invalid, errs []string,
) (added, nextInvalid, nextErrs []string) {
	seen := make(map[string]struct{}, len(scopes))
	for _, s := range scopes {
		if err := abi.ValidateScope(s); err != nil {
			invalid = append(invalid, s)
			errs = append(errs, fmt.Sprintf("invalid manifest capabilities.tools.scopes entry %q: %v", s, err))
			continue
		}
		if _, dup := seen[s]; dup {
			errs = append(errs, fmt.Sprintf("duplicate manifest capabilities.tools.scopes entry %q", s))
			continue
		}
		seen[s] = struct{}{}
		if !eff.ScopeAllowed(s) {
			added = append(added, s)
		}
	}
	return added, invalid, errs
}

func sortAndDedupeDiff(d *CapabilityDiff) {
	d.AddedHTTPDomains = sortAndDedupeStrings(d.AddedHTTPDomains)
	d.AddedDomainFromConfig = sortAndDedupeStrings(d.AddedDomainFromConfig)
	d.AddedAuthProfiles = sortAndDedupeStrings(d.AddedAuthProfiles)
	d.AddedRequiredConfig = sortAndDedupeStrings(d.AddedRequiredConfig)
	d.AddedExposedSecrets = sortAndDedupeStrings(d.AddedExposedSecrets)
	d.AddedToolScopes = sortAndDedupeStrings(d.AddedToolScopes)
	d.InvalidEntries = sortAndDedupeStrings(d.InvalidEntries)

	if len(d.AddedFSMounts) > 1 {
		slices.SortFunc(d.AddedFSMounts, func(a, b bundle.FSMountCapability) int {
			if c := cmp.Compare(a.GuestPath, b.GuestPath); c != 0 {
				return c
			}
			return cmp.Compare(a.Mode, b.Mode)
		})
	}

	d.HasEscalations = len(d.AddedHTTPDomains) > 0 ||
		len(d.AddedDomainFromConfig) > 0 ||
		len(d.AddedAuthProfiles) > 0 ||
		len(d.AddedRequiredConfig) > 0 ||
		len(d.AddedExposedSecrets) > 0 ||
		len(d.AddedFSMounts) > 0 ||
		len(d.AddedToolScopes) > 0 ||
		len(d.InvalidEntries) > 0
}

func sortAndDedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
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

func fsModeCovers(grantedMode, requiredMode string) bool {
	if grantedMode == "rw" {
		return requiredMode == "ro" || requiredMode == "rw"
	}
	return grantedMode == "ro" && requiredMode == "ro"
}
