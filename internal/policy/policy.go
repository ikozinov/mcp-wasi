package policy

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultMaxMemoryMB       uint32 = 128
	defaultCallTimeout              = 60 * time.Second
	defaultDrainTimeout             = 30 * time.Second
	defaultMaxHTTPResponseMB uint32 = 32

	ToolsModeRO   = "ro"
	ToolsModeRW   = "rw"
	ToolsModeFull = "full"
)

// Policy represents the parsed and validated host policy.yaml configuration.
type Policy struct {
	Version     string                         `yaml:"version"`
	TrustedKeys map[string]TrustedKeySpec      `yaml:"trusted_keys"`
	Providers   []ProviderSpec                 `yaml:"providers"`
	Context     ContextPolicy                  `yaml:"context,omitempty"`
	Defaults    Defaults                       `yaml:"defaults"`
	Modules     map[string]ModulePolicy        `yaml:"modules"`
	Middlewares map[string]MiddlewareDefPolicy `yaml:"middlewares,omitempty"`
	Pipeline    []PipelineStepPolicy           `yaml:"pipeline,omitempty"`

	ResolvedKeys map[string]ed25519.PublicKey `yaml:"-"`
}

// ProviderSpec configures one Secret/Config provider in ChainProvider.
type ProviderSpec struct {
	Type   string `yaml:"type"`
	Name   string `yaml:"name"`
	Prefix string `yaml:"prefix,omitempty"`
}

// Defaults sets global runtime limits and default tool access rules inherited by modules.
type Defaults struct {
	MaxMemoryMB       uint32                 `yaml:"max_memory_mb"`
	CallTimeout       string                 `yaml:"call_timeout"`
	DrainTimeout      string                 `yaml:"drain_timeout"`
	MaxHTTPResponseMB uint32                 `yaml:"max_http_response_mb"`
	Tools             ToolsPolicy            `yaml:"tools"`
	Middleware        MiddlewareLimitsPolicy `yaml:"middleware,omitempty"`

	CallTimeoutDuration  time.Duration             `yaml:"-"`
	DrainTimeoutDuration time.Duration             `yaml:"-"`
	EffectiveTools       EffectiveToolsPolicy      `yaml:"-"`
	EffectiveMiddleware  EffectiveMiddlewareLimits `yaml:"-"`
}

// ModulePolicy defines the security sandbox and bindings for a single module slot.
type ModulePolicy struct {
	Bundle     string                `yaml:"bundle"`
	Enabled    *bool                 `yaml:"enabled"`
	ToolPrefix *string               `yaml:"tool_prefix"`
	Tags       []string              `yaml:"tags,omitempty"`
	Config     map[string]ConfigSpec `yaml:"config"`
	Secrets    map[string]SecretSpec `yaml:"secrets"`
	HTTP       HTTPPolicy            `yaml:"http"`
	FS         FSPolicy              `yaml:"fs"`
	Tools      ToolsPolicy           `yaml:"tools"`
	Limits     ModuleLimits          `yaml:"limits"`

	EffectiveLimits EffectiveLimits      `yaml:"-"`
	EffectiveTools  EffectiveToolsPolicy `yaml:"-"`
}

// ToolsPolicy configures scope-based and name-based tool access control.
type ToolsPolicy struct {
	Mode          string   `yaml:"mode,omitempty"`
	AllowedScopes []string `yaml:"allowed_scopes,omitempty"`
	DeniedScopes  []string `yaml:"denied_scopes,omitempty"`
	AllowedTools  []string `yaml:"allowed_tools,omitempty"`
	DeniedTools   []string `yaml:"denied_tools,omitempty"`
}

// EffectiveToolsPolicy holds resolved, validated tool access rules for a module.
type EffectiveToolsPolicy struct {
	AllowedScopes    []string
	DeniedScopes     []string
	AllowedTools     []string
	DeniedTools      []string
	ReadOnlyOverride bool
}

// IsEnabled reports whether the module is enabled (defaults to true when omitted).
func (m ModulePolicy) IsEnabled() bool {
	if m.Enabled == nil {
		return true
	}
	return *m.Enabled
}

// ConfigSpec maps a guest non-secret config key to a static value or provider key.
type ConfigSpec struct {
	Value        string `yaml:"value"`
	FromProvider string `yaml:"from_provider"`
	Optional     bool   `yaml:"optional"`
}

// SecretSpec maps a secret key to a ChainProvider key. Literal Value is forbidden.
type SecretSpec struct {
	Value         string `yaml:"value"`
	FromProvider  string `yaml:"from_provider"`
	ExposeToGuest bool   `yaml:"expose_to_guest"`
	Optional      bool   `yaml:"optional"`
}

// HTTPPolicy configures domain/scheme allowlist and Zero-Exposure auth profiles.
type HTTPPolicy struct {
	AllowedDomains    []string               `yaml:"allowed_domains"`
	AllowInsecureHTTP bool                   `yaml:"allow_insecure_http"`
	AuthProfiles      map[string]AuthProfile `yaml:"auth_profiles"`
}

// AuthProfile defines host-injected credentials for allowed domains.
type AuthProfile struct {
	Type           string   `yaml:"type"` // basic | bearer | header
	UsernameSecret string   `yaml:"username_secret"`
	PasswordSecret string   `yaml:"password_secret"`
	TokenSecret    string   `yaml:"token_secret"`
	HeaderName     string   `yaml:"header_name"`
	AllowedDomains []string `yaml:"allowed_domains"`
}

// FSPolicy configures WASI preopened mounts.
type FSPolicy struct {
	Mounts []FSMount `yaml:"mounts"`
}

// FSMount maps a host directory into guest WASI FS.
type FSMount struct {
	HostPath  string `yaml:"host_path"`
	GuestPath string `yaml:"guest_path"`
	Mode      string `yaml:"mode"` // ro | rw
}

// ModuleLimits overrides global defaults per module.
type ModuleLimits struct {
	MaxMemoryMB       uint32 `yaml:"max_memory_mb"`
	CallTimeout       string `yaml:"call_timeout"`
	DrainTimeout      string `yaml:"drain_timeout"`
	MaxHTTPResponseMB uint32 `yaml:"max_http_response_mb"`
}

// EffectiveLimits holds resolved limits with defaults applied.
type EffectiveLimits struct {
	MaxMemoryMB       uint32
	CallTimeout       time.Duration
	DrainTimeout      time.Duration
	MaxHTTPResponseMB uint32
}

// LoadOptions customizes policy loading validation (e.g. offline verify).
type LoadOptions struct {
	SkipMountHostCheck bool
}

// Load reads, resolves paths, and validates a policy.yaml file.
func Load(path string) (*Policy, error) {
	return LoadWithOptions(path, LoadOptions{})
}

// LoadWithOptions reads, resolves paths, and validates a policy.yaml file with options.
func LoadWithOptions(path string, opts LoadOptions) (*Policy, error) {
	cleanPath := filepath.Clean(path)
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("read policy %s: %w", cleanPath, err)
	}
	absPath, err := filepath.Abs(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("abs path %s: %w", cleanPath, err)
	}
	return parseWithOptions(raw, filepath.Dir(absPath), opts)
}

// Parse parses raw YAML policy bytes, resolves relative paths against baseDir, and validates all rules.
func Parse(data []byte, baseDir string) (*Policy, error) {
	return parseWithOptions(data, baseDir, LoadOptions{})
}

func parseWithOptions(data []byte, baseDir string, opts LoadOptions) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse policy YAML: %w", err)
	}
	if p.Version != "" && p.Version != "1" {
		return nil, fmt.Errorf("unsupported policy version %q", p.Version)
	}
	if p.Version == "" {
		p.Version = "1"
	}

	keys, err := resolveTrustedKeys(p.TrustedKeys, baseDir)
	if err != nil {
		return nil, err
	}
	p.ResolvedKeys = keys

	if err := resolveContextPolicy(&p.Context); err != nil {
		return nil, err
	}
	if err := resolveDefaults(&p.Defaults); err != nil {
		return nil, err
	}

	homeDir, _ := os.UserHomeDir()
	for id, mod := range p.Modules {
		resolvedMod, modErr := resolveAndValidateModule(id, mod, p.Defaults, baseDir, homeDir, opts)
		if modErr != nil {
			return nil, modErr
		}
		p.Modules[id] = resolvedMod
	}
	if err := resolveAndValidateMiddlewareDefs(p.Middlewares, p.Defaults.EffectiveMiddleware, baseDir, homeDir); err != nil {
		return nil, err
	}
	if err := resolveAndValidatePipeline(p.Pipeline, p.Middlewares); err != nil {
		return nil, err
	}
	return &p, nil
}

func resolveDefaults(d *Defaults) error {
	if d.MaxMemoryMB == 0 {
		d.MaxMemoryMB = defaultMaxMemoryMB
	}
	if d.MaxHTTPResponseMB == 0 {
		d.MaxHTTPResponseMB = defaultMaxHTTPResponseMB
	}
	var err error
	d.CallTimeoutDuration = defaultCallTimeout
	if strings.TrimSpace(d.CallTimeout) != "" {
		d.CallTimeoutDuration, err = time.ParseDuration(d.CallTimeout)
		if err != nil || d.CallTimeoutDuration <= 0 {
			return fmt.Errorf("invalid defaults.call_timeout %q", d.CallTimeout)
		}
	}
	d.DrainTimeoutDuration = defaultDrainTimeout
	if strings.TrimSpace(d.DrainTimeout) != "" {
		d.DrainTimeoutDuration, err = time.ParseDuration(d.DrainTimeout)
		if err != nil || d.DrainTimeoutDuration <= 0 {
			return fmt.Errorf("invalid defaults.drain_timeout %q", d.DrainTimeout)
		}
	}
	effTools, err := resolveDefaultToolsPolicy(d.Tools)
	if err != nil {
		return err
	}
	d.EffectiveTools = effTools
	effMW, err := resolveMiddlewareLimits("defaults.middleware", d.Middleware, DefaultEffectiveMiddlewareLimits())
	if err != nil {
		return err
	}
	d.EffectiveMiddleware = effMW
	return nil
}

func resolveAndValidateModule(
	id string,
	mod ModulePolicy,
	defs Defaults,
	baseDir, homeDir string,
	opts LoadOptions,
) (ModulePolicy, error) {
	if strings.TrimSpace(mod.Bundle) == "" {
		return mod, fmt.Errorf("module %q: bundle path is required", id)
	}
	mod.Bundle = resolvePath(mod.Bundle, baseDir, homeDir)

	if err := validateConfigAndSecrets(id, mod); err != nil {
		return mod, err
	}
	if err := validateHTTPPolicy(id, mod.HTTP); err != nil {
		return mod, err
	}
	mounts, err := validateAndResolveMounts(id, mod.FS.Mounts, baseDir, homeDir, opts.SkipMountHostCheck)
	if err != nil {
		return mod, err
	}
	mod.FS.Mounts = mounts

	limits, err := resolveModuleLimits(id, mod.Limits, defs)
	if err != nil {
		return mod, err
	}
	mod.EffectiveLimits = limits

	effTools, err := resolveModuleToolsPolicy(id, mod.Tools, defs.EffectiveTools)
	if err != nil {
		return mod, err
	}
	mod.EffectiveTools = effTools
	return mod, nil
}

// ApplyReadOnlyOverride enforces a monotonically narrowing read-only override
// across defaults and every module in the policy (e.g. via CLI --read-only).
func (p *Policy) ApplyReadOnlyOverride() {
	p.Defaults.EffectiveTools.ReadOnlyOverride = true
	for id, mod := range p.Modules {
		mod.EffectiveTools.ReadOnlyOverride = true
		p.Modules[id] = mod
	}
}

func validateConfigAndSecrets(id string, mod ModulePolicy) error {
	for k, spec := range mod.Config {
		if strings.TrimSpace(spec.Value) == "" && strings.TrimSpace(spec.FromProvider) == "" && !spec.Optional {
			return fmt.Errorf("module %q config %q: must specify value or from_provider", id, k)
		}
	}
	for k, spec := range mod.Secrets {
		if strings.TrimSpace(spec.Value) != "" {
			return fmt.Errorf("module %q secret %q: static value in policy.yaml is forbidden; use from_provider", id, k)
		}
		if strings.TrimSpace(spec.FromProvider) == "" {
			return fmt.Errorf("module %q secret %q: from_provider is required", id, k)
		}
	}
	return nil
}

func validateHTTPPolicy(id string, hp HTTPPolicy) error {
	for _, d := range hp.AllowedDomains {
		if _, ok := NormalizeHost(d); !ok {
			return fmt.Errorf("module %q: invalid allowed_domain %q", id, d)
		}
	}
	for profName, prof := range hp.AuthProfiles {
		switch prof.Type {
		case "basic", "bearer", "header":
		default:
			return fmt.Errorf("module %q auth_profile %q: unsupported type %q", id, profName, prof.Type)
		}
		if prof.Type == "header" && strings.TrimSpace(prof.HeaderName) == "" {
			return fmt.Errorf("module %q auth_profile %q: header_name is required for type=header", id, profName)
		}
		if len(prof.AllowedDomains) == 0 {
			return fmt.Errorf("module %q auth_profile %q: allowed_domains must not be empty", id, profName)
		}
		for _, dom := range prof.AllowedDomains {
			if !patternCoveredBy(dom, hp.AllowedDomains) {
				return fmt.Errorf("module %q auth_profile %q domain %q is not a subset of http.allowed_domains", id, profName, dom)
			}
		}
	}
	return nil
}

func validateAndResolveMounts(id string, mounts []FSMount, baseDir, homeDir string, skipHostCheck bool) ([]FSMount, error) {
	out := make([]FSMount, len(mounts))
	for i, m := range mounts {
		if !strings.HasPrefix(m.GuestPath, "/") || strings.Contains(m.GuestPath, "..") {
			return nil, fmt.Errorf("module %q fs mount %q: guest_path must start with / and must not contain parent traversal", id, m.GuestPath)
		}
		if m.Mode != "ro" && m.Mode != "rw" {
			return nil, fmt.Errorf("module %q fs mount %q: mode must be ro or rw", id, m.GuestPath)
		}
		resolved := resolvePath(m.HostPath, baseDir, homeDir)
		if !skipHostCheck {
			info, err := os.Stat(resolved)
			if err != nil {
				return nil, fmt.Errorf("module %q fs mount %q host_path %q: %w", id, m.GuestPath, resolved, err)
			}
			if !info.IsDir() {
				return nil, fmt.Errorf("module %q fs mount %q host_path %q is not a directory", id, m.GuestPath, resolved)
			}
		}
		m.HostPath = resolved
		out[i] = m
	}
	return out, nil
}

func resolveModuleLimits(id string, ml ModuleLimits, defs Defaults) (EffectiveLimits, error) {
	eff := EffectiveLimits{
		MaxMemoryMB:       defs.MaxMemoryMB,
		CallTimeout:       defs.CallTimeoutDuration,
		DrainTimeout:      defs.DrainTimeoutDuration,
		MaxHTTPResponseMB: defs.MaxHTTPResponseMB,
	}
	if ml.MaxMemoryMB > 0 {
		eff.MaxMemoryMB = ml.MaxMemoryMB
	}
	if ml.MaxHTTPResponseMB > 0 {
		eff.MaxHTTPResponseMB = ml.MaxHTTPResponseMB
	}
	if strings.TrimSpace(ml.CallTimeout) != "" {
		d, err := time.ParseDuration(ml.CallTimeout)
		if err != nil || d <= 0 {
			return eff, fmt.Errorf("module %q: invalid call_timeout %q", id, ml.CallTimeout)
		}
		eff.CallTimeout = d
	}
	if strings.TrimSpace(ml.DrainTimeout) != "" {
		d, err := time.ParseDuration(ml.DrainTimeout)
		if err != nil || d <= 0 {
			return eff, fmt.Errorf("module %q: invalid drain_timeout %q", id, ml.DrainTimeout)
		}
		eff.DrainTimeout = d
	}
	return eff, nil
}

func resolvePath(p, baseDir, homeDir string) string {
	if p == "~" && homeDir != "" {
		return homeDir
	}
	if strings.HasPrefix(p, "~/") && homeDir != "" {
		return filepath.Join(homeDir, p[2:])
	}
	if filepath.IsAbs(p) || baseDir == "" {
		return filepath.Clean(p)
	}
	return filepath.Clean(filepath.Join(baseDir, p))
}
