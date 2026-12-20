package policy

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/bundle"
)

const maxPatternLength = 128

// ToolDecision holds the outcome of evaluating a tool against EffectiveToolsPolicy.
type ToolDecision struct {
	Allowed         bool
	Reason          string // "", "unscoped", "denied_tools", "allowed_tools", "scope_denied"
	DeniedScope     string
	EffectiveScopes []string
}

// DefaultEffectiveToolsPolicy returns the default read-only EffectiveToolsPolicy (mode: "ro").
func DefaultEffectiveToolsPolicy() EffectiveToolsPolicy {
	return EffectiveToolsPolicy{
		AllowedScopes: []string{"read", "*:read"},
	}
}

// ValidateScopePattern validates a scope glob pattern allowed in policy.yaml.
func ValidateScopePattern(pattern string) error {
	if pattern == "" {
		return errors.New("scope pattern must not be empty")
	}
	if len(pattern) > maxPatternLength {
		return fmt.Errorf("scope pattern %q exceeds max length of %d bytes", pattern, maxPatternLength)
	}
	for i := range len(pattern) {
		ch := pattern[i]
		isLower := ch >= 'a' && ch <= 'z'
		isDigit := ch >= '0' && ch <= '9'
		isSpecial := ch == '_' || ch == ':' || ch == '*' || ch == '?' || ch == '-'
		if !isLower && !isDigit && !isSpecial {
			return fmt.Errorf("invalid character %q in scope pattern %q", ch, pattern)
		}
	}
	if _, err := path.Match(pattern, ""); err != nil {
		return fmt.Errorf("invalid glob in scope pattern %q: %w", pattern, err)
	}
	return nil
}

// ValidateToolPattern validates a raw tool name glob pattern allowed in policy.yaml.
func ValidateToolPattern(pattern string) error {
	if pattern == "" {
		return errors.New("tool pattern must not be empty")
	}
	if len(pattern) > maxPatternLength {
		return fmt.Errorf("tool pattern %q exceeds max length of %d bytes", pattern, maxPatternLength)
	}
	if strings.ContainsRune(pattern, '/') {
		return fmt.Errorf("tool pattern %q must not contain '/'", pattern)
	}
	for _, r := range pattern {
		if unicode.IsSpace(r) {
			return fmt.Errorf("tool pattern %q must not contain whitespace", pattern)
		}
	}
	if _, err := path.Match(pattern, ""); err != nil {
		return fmt.Errorf("invalid glob in tool pattern %q: %w", pattern, err)
	}
	return nil
}

func validatePatterns(prefix, field string, patterns []string, validate func(string) error) error {
	for _, p := range patterns {
		if err := validate(p); err != nil {
			return fmt.Errorf("%s %s: %w", prefix, field, err)
		}
	}
	return nil
}

func validateToolsPolicy(prefix string, tp ToolsPolicy) error {
	mode := strings.TrimSpace(tp.Mode)
	switch mode {
	case "", ToolsModeRO, ToolsModeRW, ToolsModeFull:
	default:
		return fmt.Errorf("%s: unsupported tools.mode %q (expected ro, rw, or full)", prefix, tp.Mode)
	}
	if mode != "" && tp.AllowedScopes != nil {
		return fmt.Errorf("%s: tools.mode and tools.allowed_scopes are mutually exclusive", prefix)
	}
	checks := []struct {
		field    string
		patterns []string
		validate func(string) error
	}{
		{"allowed_scopes", tp.AllowedScopes, ValidateScopePattern},
		{"denied_scopes", tp.DeniedScopes, ValidateScopePattern},
		{"allowed_tools", tp.AllowedTools, ValidateToolPattern},
		{"denied_tools", tp.DeniedTools, ValidateToolPattern},
		{"approval_scopes", tp.ApprovalScopes, ValidateScopePattern},
		{"approval_tools", tp.ApprovalTools, ValidateToolPattern},
	}
	for _, c := range checks {
		if err := validatePatterns(prefix, c.field, c.patterns, c.validate); err != nil {
			return err
		}
	}
	return nil
}

func expandToolsMode(mode string) []string {
	switch mode {
	case ToolsModeRW:
		return []string{"read", "*:read", "write", "*:write"}
	case ToolsModeFull:
		return []string{"*"}
	default:
		return []string{"read", "*:read"}
	}
}

func resolveDefaultToolsPolicy(tp ToolsPolicy) (EffectiveToolsPolicy, error) {
	if err := validateToolsPolicy("defaults.tools", tp); err != nil {
		return EffectiveToolsPolicy{}, err
	}
	eff := EffectiveToolsPolicy{
		DeniedScopes:   slices.Clone(tp.DeniedScopes),
		AllowedTools:   slices.Clone(tp.AllowedTools),
		DeniedTools:    slices.Clone(tp.DeniedTools),
		ApprovalScopes: slices.Clone(tp.ApprovalScopes),
		ApprovalTools:  slices.Clone(tp.ApprovalTools),
	}
	mode := strings.TrimSpace(tp.Mode)
	switch {
	case mode != "":
		eff.AllowedScopes = expandToolsMode(mode)
	case tp.AllowedScopes != nil:
		eff.AllowedScopes = slices.Clone(tp.AllowedScopes)
	default:
		eff.AllowedScopes = expandToolsMode(ToolsModeRO)
	}
	return eff, nil
}

// ResolveModuleToolsPolicy validates tp and merges it on top of default tools policy defs.
func ResolveModuleToolsPolicy(id string, tp ToolsPolicy, defs EffectiveToolsPolicy) (EffectiveToolsPolicy, error) {
	if err := validateToolsPolicy(fmt.Sprintf("module %q tools", id), tp); err != nil {
		return EffectiveToolsPolicy{}, err
	}
	eff := EffectiveToolsPolicy{
		AllowedScopes:    slices.Clone(defs.AllowedScopes),
		DeniedScopes:     slices.Clone(defs.DeniedScopes),
		AllowedTools:     slices.Clone(defs.AllowedTools),
		DeniedTools:      slices.Clone(defs.DeniedTools),
		ApprovalScopes:   slices.Clone(defs.ApprovalScopes),
		ApprovalTools:    slices.Clone(defs.ApprovalTools),
		ReadOnlyOverride: defs.ReadOnlyOverride,
	}
	mode := strings.TrimSpace(tp.Mode)
	switch {
	case mode != "":
		eff.AllowedScopes = expandToolsMode(mode)
	case tp.AllowedScopes != nil:
		eff.AllowedScopes = slices.Clone(tp.AllowedScopes)
	}
	if tp.DeniedScopes != nil {
		eff.DeniedScopes = slices.Clone(tp.DeniedScopes)
	}
	if tp.AllowedTools != nil {
		eff.AllowedTools = slices.Clone(tp.AllowedTools)
	}
	if tp.DeniedTools != nil {
		eff.DeniedTools = slices.Clone(tp.DeniedTools)
	}
	if tp.ApprovalScopes != nil {
		eff.ApprovalScopes = slices.Clone(tp.ApprovalScopes)
	}
	if tp.ApprovalTools != nil {
		eff.ApprovalTools = slices.Clone(tp.ApprovalTools)
	}
	return eff, nil
}

// RequiresApproval reports whether an allowed tool requires human-in-the-loop
// approval based on ApprovalTools (matched against rawTool) or ApprovalScopes
// (matched against effectiveScopes). Returns ("tool:<pattern>") or ("scope:<pattern>").
func (p EffectiveToolsPolicy) RequiresApproval(rawTool string, effectiveScopes []string) (bool, string) {
	for _, pat := range p.ApprovalTools {
		if ok, err := path.Match(pat, rawTool); err == nil && ok {
			return true, "tool:" + pat
		}
	}
	for _, pat := range p.ApprovalScopes {
		for _, scope := range effectiveScopes {
			if ok, err := path.Match(pat, scope); err == nil && ok {
				return true, "scope:" + pat
			}
		}
	}
	return false, ""
}

// ScopeAllowed reports whether a concrete scope is permitted under this EffectiveToolsPolicy.
func (p EffectiveToolsPolicy) ScopeAllowed(scope string) bool {
	if abi.ValidateScope(scope) != nil {
		return false
	}
	if p.ReadOnlyOverride && !abi.IsReadScope(scope) {
		return false
	}
	if matchesAnyPattern(p.DeniedScopes, scope) {
		return false
	}
	return matchesAnyPattern(p.AllowedScopes, scope)
}

// GrantedManifestScopes returns the sorted, deduplicated subset of manifestScopes
// permitted by this EffectiveToolsPolicy.
func (p EffectiveToolsPolicy) GrantedManifestScopes(manifestScopes []string) []string {
	if len(manifestScopes) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(manifestScopes))
	out := make([]string, 0, len(manifestScopes))
	for _, s := range manifestScopes {
		if _, dup := seen[s]; dup {
			continue
		}
		if p.ScopeAllowed(s) {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// EvaluateTool checks whether tool is allowed under eff (AND-semantics on required Scopes,
// deny > allow) and resolves effective scopes including permitted OptionalScopes.
func EvaluateTool(tool abi.ToolSpec, eff EffectiveToolsPolicy) ToolDecision {
	if len(tool.Scopes) == 0 {
		return ToolDecision{Allowed: false, Reason: "unscoped"}
	}
	if matchesAnyPattern(eff.DeniedTools, tool.Name) {
		return ToolDecision{Allowed: false, Reason: "denied_tools"}
	}
	if len(eff.AllowedTools) > 0 && !matchesAnyPattern(eff.AllowedTools, tool.Name) {
		return ToolDecision{Allowed: false, Reason: "allowed_tools"}
	}
	for _, s := range tool.Scopes {
		if !eff.ScopeAllowed(s) {
			return ToolDecision{
				Allowed:     false,
				Reason:      "scope_denied",
				DeniedScope: s,
			}
		}
	}

	seen := make(map[string]struct{}, len(tool.Scopes)+len(tool.OptionalScopes))
	effective := make([]string, 0, len(tool.Scopes)+len(tool.OptionalScopes))
	for _, s := range tool.Scopes {
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			effective = append(effective, s)
		}
	}
	for _, opt := range tool.OptionalScopes {
		if !eff.ScopeAllowed(opt) {
			continue
		}
		if _, dup := seen[opt]; !dup {
			seen[opt] = struct{}{}
			effective = append(effective, opt)
		}
	}
	slices.Sort(effective)
	return ToolDecision{
		Allowed:         true,
		EffectiveScopes: effective,
	}
}

func matchesAnyPattern(patterns []string, value string) bool {
	for _, pat := range patterns {
		if ok, err := path.Match(pat, value); err == nil && ok {
			return true
		}
	}
	return false
}

// ValidateDescribeScopes enforces strict fail-closed consistency between guest-reported
// tool scopes in mcp_describe and the signed manifest's capabilities.tools.scopes.
func ValidateDescribeScopes(manifest bundle.Manifest, desc abi.DescribeResponse) error {
	declared := make(map[string]struct{}, len(manifest.Capabilities.Tools.Scopes))
	for _, s := range manifest.Capabilities.Tools.Scopes {
		declared[s] = struct{}{}
	}
	for _, tool := range desc.Tools {
		if err := validateToolScopes(tool, declared); err != nil {
			return err
		}
	}
	return nil
}

func validateToolScopes(tool abi.ToolSpec, declared map[string]struct{}) error {
	if len(tool.Scopes) == 0 {
		return fmt.Errorf("tool %q must declare at least one scope", tool.Name)
	}
	reqSeen := make(map[string]struct{}, len(tool.Scopes))
	for _, s := range tool.Scopes {
		if err := abi.ValidateScope(s); err != nil {
			return fmt.Errorf("tool %q invalid scope %q: %w", tool.Name, s, err)
		}
		if _, dup := reqSeen[s]; dup {
			return fmt.Errorf("tool %q duplicate scope %q", tool.Name, s)
		}
		if _, ok := declared[s]; !ok {
			return fmt.Errorf("tool %q declares undeclared scope %q (not in manifest capabilities.tools.scopes)", tool.Name, s)
		}
		reqSeen[s] = struct{}{}
	}

	optSeen := make(map[string]struct{}, len(tool.OptionalScopes))
	for _, opt := range tool.OptionalScopes {
		if err := abi.ValidateScope(opt); err != nil {
			return fmt.Errorf("tool %q invalid optional scope %q: %w", tool.Name, opt, err)
		}
		if _, dup := optSeen[opt]; dup {
			return fmt.Errorf("tool %q duplicate optional scope %q", tool.Name, opt)
		}
		if _, overlap := reqSeen[opt]; overlap {
			return fmt.Errorf("tool %q optional scope %q duplicates required scope", tool.Name, opt)
		}
		if _, ok := declared[opt]; !ok {
			return fmt.Errorf("tool %q declares undeclared optional scope %q (not in manifest capabilities.tools.scopes)", tool.Name, opt)
		}
		optSeen[opt] = struct{}{}
	}
	return nil
}
