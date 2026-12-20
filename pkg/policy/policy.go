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

	ModuleInitModeEager = "eager"
	ModuleInitModeLazy  = "lazy"
)

// Policy represents the parsed and validated host policy.yaml configuration.
type Policy struct {
	Version     string                         `yaml:"version"`
	TrustedKeys map[string]TrustedKeySpec      `yaml:"trusted_keys"`
	Providers   []ProviderSpec                 `yaml:"providers"`
	Context     ContextPolicy                  `yaml:"context,omitempty"`
	Discovery   DiscoveryPolicy                `yaml:"discovery,omitempty"`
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
	InitMode          string                 `yaml:"init_mode,omitempty"`
	IdleTimeout       string                 `yaml:"idle_timeout,omitempty"`
	Tools             ToolsPolicy            `yaml:"tools"`
	Middleware        MiddlewareLimitsPolicy `yaml:"middleware,omitempty"`
	Spill             SpillPolicy            `yaml:"spill,omitempty"`

	CallTimeoutDuration  time.Duration             `yaml:"-"`
	DrainTimeoutDuration time.Duration             `yaml:"-"`
	EffectiveInitMode    string                    `yaml:"-"`
	IdleTimeoutDuration  time.Duration             `yaml:"-"`
	EffectiveTools       EffectiveToolsPolicy      `yaml:"-"`
	EffectiveMiddleware  EffectiveMiddlewareLimits `yaml:"-"`
	EffectiveSpill       EffectiveSpillPolicy      `yaml:"-"`
}

// ModulePolicy defines the security sandbox and bindings for a single module slot.
type ModulePolicy struct {
	Bundle       string                `yaml:"bundle"`
	Enabled      *bool                 `yaml:"enabled"`
	ToolPrefix   *string               `yaml:"tool_prefix"`
	Tags         []string              `yaml:"tags,omitempty"`
	Keywords     []string              `yaml:"keywords,omitempty"`
	ToolKeywords map[string][]string   `yaml:"tool_keywords,omitempty"`
	Config       map[string]ConfigSpec `yaml:"config"`
	Secrets      map[string]SecretSpec `yaml:"secrets"`
	HTTP         HTTPPolicy            `yaml:"http"`
	FS           FSPolicy              `yaml:"fs"`
	Tools        ToolsPolicy           `yaml:"tools"`
	Limits       ModuleLimits          `yaml:"limits"`
	Spill        SpillPolicy           `yaml:"spill,omitempty"`

	EffectiveLimits EffectiveLimits      `yaml:"-"`
	EffectiveTools  EffectiveToolsPolicy `yaml:"-"`
	EffectiveSpill  EffectiveSpillPolicy `yaml:"-"`
}

// ToolsPolicy configures scope-based and name-based tool access control.
type ToolsPolicy struct {
	Mode           string   `yaml:"mode,omitempty"`
	AllowedScopes  []string `yaml:"allowed_scopes,omitempty"`
	DeniedScopes   []string `yaml:"denied_scopes,omitempty"`
	AllowedTools   []string `yaml:"allowed_tools,omitempty"`
	DeniedTools    []string `yaml:"denied_tools,omitempty"`
	ApprovalScopes []string `yaml:"approval_scopes,omitempty"`
	ApprovalTools  []string `yaml:"approval_tools,omitempty"`
}

// EffectiveToolsPolicy holds resolved, validated tool access rules for a module.
type EffectiveToolsPolicy struct {
	AllowedScopes    []string
	DeniedScopes     []string
	AllowedTools     []string
	DeniedTools      []string
	ApprovalScopes   []string
	ApprovalTools    []string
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
	MaxMemoryMB       uint32  `yaml:"max_memory_mb"`
	CallTimeout       string  `yaml:"call_timeout"`
	DrainTimeout      string  `yaml:"drain_timeout"`
	MaxHTTPResponseMB uint32  `yaml:"max_http_response_mb"`
	InitMode          string  `yaml:"init_mode,omitempty"`
	IdleTimeout       *string `yaml:"idle_timeout,omitempty"`
}

// EffectiveLimits holds resolved limits with defaults applied.
type EffectiveLimits struct {
	MaxMemoryMB       uint32
	CallTimeout       time.Duration
	DrainTimeout      time.Duration
	MaxHTTPResponseMB uint32
	InitMode          string
	IdleTimeout       time.Duration
}

// LoadOptions customizes policy loading validation (e.g. offline verify or path var binding).
type LoadOptions struct {
	SkipMountHostCheck bool
	PathVars           map[string]string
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
	return ParseBytes(raw, filepath.Dir(absPath), opts)
}

// Parse parses raw YAML policy bytes, resolves relative paths against baseDir, and validates all rules.
func Parse(data []byte, baseDir string) (*Policy, error) {
	return ParseBytes(data, baseDir, LoadOptions{})
}

// ParseBytes parses raw YAML policy bytes with options, resolves relative paths against baseDir,
// and validates all rules.
func ParseBytes(raw []byte, baseDir string, opts LoadOptions) (*Policy, error) {
	return parseWithOptions(raw, baseDir, opts)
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
	if err := resolveDiscoveryPolicy(&p.Discovery); err != nil {
		return nil, err
	}
	homeDir, _ := os.UserHomeDir()
	if err := resolveDefaults(&p.Defaults, baseDir, homeDir, opts); err != nil {
		return nil, err
	}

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

func resolveDefaults(d *Defaults, baseDir, homeDir string, opts LoadOptions) error {
	if d.MaxMemoryMB == 0 {
		d.MaxMemoryMB = defaultMaxMemoryMB
	}
	if d.MaxHTTPResponseMB == 0 {
		d.MaxHTTPResponseMB = defaultMaxHTTPResponseMB
	}
	if err := resolveDefaultDurationsAndModes(d); err != nil {
		return err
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
	spillPol, effSpill, err := resolveDefaultSpillPolicy(d.Spill, baseDir, homeDir, opts)
	if err != nil {
		return err
	}
	d.Spill = spillPol
	d.EffectiveSpill = effSpill
	return nil
}

func resolveDefaultDurationsAndModes(d *Defaults) error {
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
	d.EffectiveInitMode = ModuleInitModeEager
	if mode := strings.TrimSpace(d.InitMode); mode != "" {
		if mode != ModuleInitModeEager && mode != ModuleInitModeLazy {
			return fmt.Errorf("invalid defaults.init_mode %q (expected eager or lazy)", d.InitMode)
		}
		d.EffectiveInitMode = mode
	}
	d.IdleTimeoutDuration = 0
	if strings.TrimSpace(d.IdleTimeout) != "" {
		d.IdleTimeoutDuration, err = time.ParseDuration(strings.TrimSpace(d.IdleTimeout))
		if err != nil || d.IdleTimeoutDuration < 0 {
			return fmt.Errorf("invalid defaults.idle_timeout %q", d.IdleTimeout)
		}
	}
	return nil
}

// ResolveModulePolicy validates and resolves a single ModulePolicy against defaults and options.
func ResolveModulePolicy(id string, mod ModulePolicy, defs Defaults, baseDir string, opts LoadOptions) (ModulePolicy, error) {
	homeDir, _ := os.UserHomeDir()
	return resolveAndValidateModule(id, mod, defs, baseDir, homeDir, opts)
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
	mounts, err := validateAndResolveMounts(id, mod.FS.Mounts, baseDir, homeDir, opts)
	if err != nil {
		return mod, err
	}
	mod.FS.Mounts = mounts

	limits, err := resolveModuleLimits(id, mod.Limits, defs)
	if err != nil {
		return mod, err
	}
	mod.EffectiveLimits = limits

	effTools, err := ResolveModuleToolsPolicy(id, mod.Tools, defs.EffectiveTools)
	if err != nil {
		return mod, err
	}
	mod.EffectiveTools = effTools

	spillPol, effSpill, err := resolveModuleSpillPolicy(id, mod.Spill, defs.EffectiveSpill, baseDir, homeDir, opts)
	if err != nil {
		return mod, err
	}
	mod.Spill = spillPol
	mod.EffectiveSpill = effSpill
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

func validateAndResolveMounts(id string, mounts []FSMount, baseDir, homeDir string, opts LoadOptions) ([]FSMount, error) {
	out := make([]FSMount, len(mounts))
	for i, m := range mounts {
		if !strings.HasPrefix(m.GuestPath, "/") || strings.Contains(m.GuestPath, "..") {
			return nil, fmt.Errorf("module %q fs mount %q: guest_path must start with / and must not contain parent traversal", id, m.GuestPath)
		}
		if m.Mode != "ro" && m.Mode != "rw" {
			return nil, fmt.Errorf("module %q fs mount %q: mode must be ro or rw", id, m.GuestPath)
		}
		resolved, err := resolveMountHostPath(id, m, baseDir, homeDir, opts)
		if err != nil {
			return nil, err
		}
		m.HostPath = resolved
		out[i] = m
	}
	return out, nil
}

func resolveMountHostPath(id string, m FSMount, baseDir, homeDir string, opts LoadOptions) (string, error) {
	raw, deferred, err := expandRawMountPath(id, m, opts)
	if err != nil || deferred {
		return raw, err
	}
	resolved := resolvePath(raw, baseDir, homeDir)
	if !opts.SkipMountHostCheck {
		if err := validateExistingDir(id, m.GuestPath, resolved); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

func expandRawMountPath(id string, m FSMount, opts LoadOptions) (string, bool, error) {
	raw := m.HostPath
	if !strings.Contains(raw, "${") {
		return raw, false, nil
	}
	if len(opts.PathVars) == 0 {
		if opts.SkipMountHostCheck {
			return raw, true, nil
		}
		return "", false, fmt.Errorf("module %q fs mount %q host_path %q: unresolved path variable", id, m.GuestPath, raw)
	}
	expanded, err := expandMountHostPath(raw, opts.PathVars)
	if err != nil {
		return "", false, fmt.Errorf("module %q fs mount %q: %w", id, m.GuestPath, err)
	}
	return expanded, false, nil
}

func validateExistingDir(id, guestPath, hostPath string) error {
	info, err := os.Stat(hostPath)
	if err != nil {
		return fmt.Errorf("module %q fs mount %q host_path %q: %w", id, guestPath, hostPath, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("module %q fs mount %q host_path %q is not a directory", id, guestPath, hostPath)
	}
	return nil
}

func resolveModuleLimits(id string, ml ModuleLimits, defs Defaults) (EffectiveLimits, error) {
	initMode := defs.EffectiveInitMode
	if initMode == "" {
		initMode = ModuleInitModeEager
	}
	eff := EffectiveLimits{
		MaxMemoryMB:       defs.MaxMemoryMB,
		CallTimeout:       defs.CallTimeoutDuration,
		DrainTimeout:      defs.DrainTimeoutDuration,
		MaxHTTPResponseMB: defs.MaxHTTPResponseMB,
		InitMode:          initMode,
		IdleTimeout:       defs.IdleTimeoutDuration,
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
	if mode := strings.TrimSpace(ml.InitMode); mode != "" {
		if mode != ModuleInitModeEager && mode != ModuleInitModeLazy {
			return eff, fmt.Errorf("module %q: invalid init_mode %q (expected eager or lazy)", id, ml.InitMode)
		}
		eff.InitMode = mode
	}
	if ml.IdleTimeout != nil {
		d, err := time.ParseDuration(strings.TrimSpace(*ml.IdleTimeout))
		if err != nil || d < 0 {
			return eff, fmt.Errorf("module %q: invalid idle_timeout %q", id, *ml.IdleTimeout)
		}
		eff.IdleTimeout = d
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
