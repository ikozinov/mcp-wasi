package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

const (
	// FailurePolicyFailClosed aborts the call (or hides matched tools) on middleware failure.
	FailurePolicyFailClosed = "fail_closed"
	// FailurePolicyRequireApproval delegates middleware failure handling to ApprovalHandler.
	FailurePolicyRequireApproval = "require_approval"
	// FailurePolicyFailOpen ignores middleware failure, discards effects, and continues.
	FailurePolicyFailOpen = "fail_open"

	// MiddlewareInitModeLazy defers Wasm instantiation until the first matched call (default).
	MiddlewareInitModeLazy = "lazy"
	// MiddlewareInitModeEager warms up and verifies mw_describe/mw_init at host startup.
	MiddlewareInitModeEager = "eager"

	// BuiltinKillSwitch is the built-in Go read-only kill-switch middleware.
	BuiltinKillSwitch = "kill_switch"
)

const (
	defaultMWPoolSize        = 4
	defaultMWIdleTimeout     = 5 * time.Minute
	defaultMWMaxMemoryMB     = uint32(64)
	defaultMWRecycleMemoryMB = uint32(32)
	defaultMWCallTimeout     = 500 * time.Millisecond
	defaultMWDrainTimeout    = 10 * time.Second

	defaultMaxStateBytes  = 64 * 1024
	defaultMaxStateKeys   = 256
	defaultMaxTaints      = 64
	defaultSessionIdleTTL = 30 * time.Minute
)

// ContextPolicy configures caller metadata defaults, opt-in HTTP header mapping, and State Store quotas.
type ContextPolicy struct {
	Defaults       ContextDefaultsPolicy `yaml:"defaults,omitempty"`
	TrustedHeaders TrustedHeadersPolicy  `yaml:"trusted_headers,omitempty"`
	State          StatePolicy           `yaml:"state,omitempty"`

	EffectiveState EffectiveStatePolicy `yaml:"-"`
}

// ContextDefaultsPolicy defines static default MWCallMeta fields.
type ContextDefaultsPolicy struct {
	TenantID  string   `yaml:"tenant_id,omitempty"`
	Subject   string   `yaml:"subject,omitempty"`
	Roles     []string `yaml:"roles,omitempty"`
	ModelTier string   `yaml:"model_tier,omitempty"`
}

// TrustedHeadersPolicy enables explicit opt-in HTTP header extraction in Streamable HTTP mode.
type TrustedHeadersPolicy struct {
	Enabled   bool   `yaml:"enabled,omitempty"`
	TenantID  string `yaml:"tenant_id,omitempty"`
	Subject   string `yaml:"subject,omitempty"`
	Roles     string `yaml:"roles,omitempty"`
	ModelTier string `yaml:"model_tier,omitempty"`
}

// StatePolicy configures Namespaced State Store quotas and session idle TTL.
type StatePolicy struct {
	MaxStateBytes  int    `yaml:"max_state_bytes,omitempty"`
	MaxStateKeys   int    `yaml:"max_state_keys,omitempty"`
	MaxTaints      int    `yaml:"max_taints,omitempty"`
	SessionIdleTTL string `yaml:"session_idle_ttl,omitempty"`
}

// EffectiveStatePolicy holds resolved State Store limits and TTLs.
type EffectiveStatePolicy struct {
	MaxStateBytes  int
	MaxStateKeys   int
	MaxTaints      int
	SessionIdleTTL time.Duration
}

// MiddlewareLimitsPolicy configures Warm Instance Pool behavior and limits.
type MiddlewareLimitsPolicy struct {
	InitMode        string  `yaml:"init_mode,omitempty"`
	MinWarm         *int    `yaml:"min_warm,omitempty"`
	PoolSize        *int    `yaml:"pool_size,omitempty"`
	IdleTimeout     *string `yaml:"idle_timeout,omitempty"`
	MaxMemoryMB     uint32  `yaml:"max_memory_mb,omitempty"`
	RecycleMemoryMB *uint32 `yaml:"recycle_memory_mb,omitempty"`
	CallTimeout     string  `yaml:"call_timeout,omitempty"`
	DrainTimeout    string  `yaml:"drain_timeout,omitempty"`
}

// EffectiveMiddlewareLimits holds resolved Warm Instance Pool limits with defaults applied.
type EffectiveMiddlewareLimits struct {
	InitMode        string
	MinWarm         int
	PoolSize        int
	IdleTimeout     time.Duration
	MaxMemoryMB     uint32
	RecycleMemoryMB uint32
	CallTimeout     time.Duration
	DrainTimeout    time.Duration
}

// MiddlewareDefPolicy defines a named middleware entry in policy.yaml (either .mcpwm bundle or builtin).
type MiddlewareDefPolicy struct {
	Bundle        string                 `yaml:"bundle,omitempty"`
	Builtin       string                 `yaml:"builtin,omitempty"`
	FailurePolicy string                 `yaml:"failure_policy,omitempty"`
	Limits        MiddlewareLimitsPolicy `yaml:"limits,omitempty"`
	Config        map[string]any         `yaml:"config,omitempty"`

	EffectiveFailurePolicy string                    `yaml:"-"`
	EffectiveLimits        EffectiveMiddlewareLimits `yaml:"-"`
}

// PipelineStepPolicy defines one ordered step in the Onion Pipeline (outermost to innermost).
type PipelineStepPolicy struct {
	Middleware    string         `yaml:"middleware"`
	InstanceID    string         `yaml:"instance_id,omitempty"`
	Enabled       *bool          `yaml:"enabled,omitempty"`
	FailurePolicy string         `yaml:"failure_policy,omitempty"`
	Config        map[string]any `yaml:"config,omitempty"`
	Match         MatchPolicy    `yaml:"match,omitempty"`

	EffectiveInstanceID    string `yaml:"-"`
	EffectiveFailurePolicy string `yaml:"-"`
}

// IsEnabled reports whether this pipeline step is active (defaults to true when omitted).
func (s PipelineStepPolicy) IsEnabled() bool {
	if s.Enabled == nil {
		return true
	}
	return *s.Enabled
}

// MatchPolicy filters which tool calls or catalog tools activate a pipeline step.
type MatchPolicy struct {
	Modules    []string       `yaml:"modules,omitempty"`
	Tools      []string       `yaml:"tools,omitempty"`
	Scopes     []string       `yaml:"scopes,omitempty"`
	Tags       []string       `yaml:"tags,omitempty"`
	Roles      []string       `yaml:"roles,omitempty"`
	Tenants    []string       `yaml:"tenants,omitempty"`
	ModelTiers []string       `yaml:"model_tiers,omitempty"`
	Args       []ArgMatchRule `yaml:"args,omitempty"`
}

// ArgMatchRule matches a dynamic JSON argument value at dot-path using exactly one predicate.
type ArgMatchRule struct {
	Path      string
	Equals    any
	In        []any
	Glob      string
	Exists    bool
	HasEquals bool
	HasIn     bool
	HasGlob   bool
	HasExists bool
}

// UnmarshalYAML parses ArgMatchRule while preserving presence of falsy predicate values.
func (r *ArgMatchRule) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return errors.New("match.args rule must be a YAML mapping")
	}
	var next ArgMatchRule
	for i := 0; i+1 < len(value.Content); i += 2 {
		key := value.Content[i].Value
		val := value.Content[i+1]
		switch key {
		case "path":
			if err := val.Decode(&next.Path); err != nil {
				return fmt.Errorf("match.args.path: %w", err)
			}
		case "equals":
			if err := val.Decode(&next.Equals); err != nil {
				return fmt.Errorf("match.args.equals: %w", err)
			}
			next.HasEquals = true
		case "in":
			if err := val.Decode(&next.In); err != nil {
				return fmt.Errorf("match.args.in: %w", err)
			}
			next.HasIn = true
		case "glob":
			if err := val.Decode(&next.Glob); err != nil {
				return fmt.Errorf("match.args.glob: %w", err)
			}
			next.HasGlob = true
		case "exists":
			if err := val.Decode(&next.Exists); err != nil {
				return fmt.Errorf("match.args.exists: %w", err)
			}
			next.HasExists = true
		default:
			return fmt.Errorf("unknown field %q in match.args rule", key)
		}
	}
	*r = next
	return nil
}

// MatchToolInfo provides tool metadata used when evaluating a pipeline step matcher.
type MatchToolInfo struct {
	ExposedName     string
	RawName         string
	ModuleID        string
	EffectiveScopes []string
	Tags            []string
}

// DefaultEffectiveMiddlewareLimits returns the baseline Warm Instance Pool limits.
func DefaultEffectiveMiddlewareLimits() EffectiveMiddlewareLimits {
	return EffectiveMiddlewareLimits{
		InitMode:        MiddlewareInitModeLazy,
		MinWarm:         0,
		PoolSize:        defaultMWPoolSize,
		IdleTimeout:     defaultMWIdleTimeout,
		MaxMemoryMB:     defaultMWMaxMemoryMB,
		RecycleMemoryMB: defaultMWRecycleMemoryMB,
		CallTimeout:     defaultMWCallTimeout,
		DrainTimeout:    defaultMWDrainTimeout,
	}
}

func resolveContextPolicy(c *ContextPolicy) error {
	eff := EffectiveStatePolicy{
		MaxStateBytes:  defaultMaxStateBytes,
		MaxStateKeys:   defaultMaxStateKeys,
		MaxTaints:      defaultMaxTaints,
		SessionIdleTTL: defaultSessionIdleTTL,
	}
	if c.State.MaxStateBytes < 0 {
		return errors.New("context.state.max_state_bytes must be >= 0")
	}
	if c.State.MaxStateBytes > 0 {
		eff.MaxStateBytes = c.State.MaxStateBytes
	}
	if c.State.MaxStateKeys < 0 {
		return errors.New("context.state.max_state_keys must be >= 0")
	}
	if c.State.MaxStateKeys > 0 {
		eff.MaxStateKeys = c.State.MaxStateKeys
	}
	if c.State.MaxTaints < 0 {
		return errors.New("context.state.max_taints must be >= 0")
	}
	if c.State.MaxTaints > 0 {
		eff.MaxTaints = c.State.MaxTaints
	}
	if strings.TrimSpace(c.State.SessionIdleTTL) != "" {
		d, err := time.ParseDuration(c.State.SessionIdleTTL)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid context.state.session_idle_ttl %q", c.State.SessionIdleTTL)
		}
		eff.SessionIdleTTL = d
	}
	c.EffectiveState = eff
	return nil
}

func resolveMiddlewareLimits(prefix string, in MiddlewareLimitsPolicy, base EffectiveMiddlewareLimits) (EffectiveMiddlewareLimits, error) {
	eff := base
	if err := applyInitModeAndCounts(&eff, prefix, in); err != nil {
		return eff, err
	}
	if err := applyMiddlewareDurations(&eff, prefix, in); err != nil {
		return eff, err
	}
	if err := applyMiddlewareMemory(&eff, prefix, in); err != nil {
		return eff, err
	}
	if eff.MinWarm > eff.PoolSize {
		return eff, fmt.Errorf("%s: min_warm (%d) must be <= pool_size (%d)", prefix, eff.MinWarm, eff.PoolSize)
	}
	return eff, nil
}

func applyInitModeAndCounts(eff *EffectiveMiddlewareLimits, prefix string, in MiddlewareLimitsPolicy) error {
	mode := strings.TrimSpace(in.InitMode)
	switch mode {
	case "":
	case MiddlewareInitModeLazy, MiddlewareInitModeEager:
		eff.InitMode = mode
	default:
		return fmt.Errorf("%s: unsupported init_mode %q (expected lazy or eager)", prefix, in.InitMode)
	}
	if in.MinWarm != nil {
		if *in.MinWarm < 0 {
			return fmt.Errorf("%s: min_warm must be >= 0", prefix)
		}
		eff.MinWarm = *in.MinWarm
	}
	if in.PoolSize != nil {
		if *in.PoolSize < 1 {
			return fmt.Errorf("%s: pool_size must be >= 1", prefix)
		}
		eff.PoolSize = *in.PoolSize
	}
	return nil
}

func applyMiddlewareDurations(eff *EffectiveMiddlewareLimits, prefix string, in MiddlewareLimitsPolicy) error {
	if in.IdleTimeout != nil {
		d, err := time.ParseDuration(strings.TrimSpace(*in.IdleTimeout))
		if err != nil || d < 0 {
			return fmt.Errorf("%s: invalid idle_timeout %q", prefix, *in.IdleTimeout)
		}
		eff.IdleTimeout = d
	}
	if strings.TrimSpace(in.CallTimeout) != "" {
		d, err := time.ParseDuration(in.CallTimeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s: invalid call_timeout %q", prefix, in.CallTimeout)
		}
		eff.CallTimeout = d
	}
	if strings.TrimSpace(in.DrainTimeout) != "" {
		d, err := time.ParseDuration(in.DrainTimeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s: invalid drain_timeout %q", prefix, in.DrainTimeout)
		}
		eff.DrainTimeout = d
	}
	return nil
}

func applyMiddlewareMemory(eff *EffectiveMiddlewareLimits, prefix string, in MiddlewareLimitsPolicy) error {
	if in.MaxMemoryMB > 0 {
		eff.MaxMemoryMB = in.MaxMemoryMB
		if in.RecycleMemoryMB == nil && eff.RecycleMemoryMB > eff.MaxMemoryMB {
			eff.RecycleMemoryMB = eff.MaxMemoryMB
		}
	}
	if in.RecycleMemoryMB != nil {
		if *in.RecycleMemoryMB == 0 {
			return fmt.Errorf("%s: recycle_memory_mb must be > 0", prefix)
		}
		eff.RecycleMemoryMB = *in.RecycleMemoryMB
	}
	if eff.RecycleMemoryMB > eff.MaxMemoryMB {
		return fmt.Errorf("%s: recycle_memory_mb (%d) must be <= max_memory_mb (%d)", prefix, eff.RecycleMemoryMB, eff.MaxMemoryMB)
	}
	return nil
}

func resolveFailurePolicy(prefix, raw, fallback string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return fallback, nil
	}
	switch v {
	case FailurePolicyFailClosed, FailurePolicyRequireApproval, FailurePolicyFailOpen:
		return v, nil
	default:
		return "", fmt.Errorf("%s: unsupported failure_policy %q", prefix, raw)
	}
}

func resolveAndValidateMiddlewareDefs(
	defs map[string]MiddlewareDefPolicy,
	defaultLimits EffectiveMiddlewareLimits,
	baseDir, homeDir string,
) error {
	for id, def := range defs {
		hasBundle := strings.TrimSpace(def.Bundle) != ""
		hasBuiltin := strings.TrimSpace(def.Builtin) != ""
		if hasBundle == hasBuiltin {
			return fmt.Errorf("middleware %q: must specify exactly one of bundle or builtin", id)
		}
		if hasBundle {
			def.Bundle = resolvePath(def.Bundle, baseDir, homeDir)
		} else {
			switch strings.TrimSpace(def.Builtin) {
			case BuiltinKillSwitch:
			default:
				return fmt.Errorf("middleware %q: unsupported builtin %q", id, def.Builtin)
			}
		}

		fp, err := resolveFailurePolicy(fmt.Sprintf("middleware %q", id), def.FailurePolicy, FailurePolicyFailClosed)
		if err != nil {
			return err
		}
		def.EffectiveFailurePolicy = fp

		limits, err := resolveMiddlewareLimits(fmt.Sprintf("middleware %q limits", id), def.Limits, defaultLimits)
		if err != nil {
			return err
		}
		def.EffectiveLimits = limits
		defs[id] = def
	}
	return nil
}

func resolveAndValidatePipeline(steps []PipelineStepPolicy, defs map[string]MiddlewareDefPolicy) error {
	seenInstances := make(map[string]struct{}, len(steps))
	for i := range steps {
		step := steps[i]
		def, ok := defs[step.Middleware]
		if !ok {
			return fmt.Errorf("pipeline[%d]: unknown middleware %q", i, step.Middleware)
		}
		instID := strings.TrimSpace(step.InstanceID)
		if instID == "" {
			instID = step.Middleware
		}
		if _, dup := seenInstances[instID]; dup {
			return fmt.Errorf("pipeline[%d]: duplicate instance_id %q", i, instID)
		}
		seenInstances[instID] = struct{}{}
		step.EffectiveInstanceID = instID

		fp, err := resolveFailurePolicy(fmt.Sprintf("pipeline[%d]", i), step.FailurePolicy, def.EffectiveFailurePolicy)
		if err != nil {
			return err
		}
		step.EffectiveFailurePolicy = fp

		if err := validateMatchPolicy(fmt.Sprintf("pipeline[%d].match", i), step.Match); err != nil {
			return err
		}
		steps[i] = step
	}
	return nil
}

func validateMatchPolicy(prefix string, m MatchPolicy) error {
	for _, list := range []struct {
		name  string
		items []string
	}{
		{"modules", m.Modules},
		{"tools", m.Tools},
		{"scopes", m.Scopes},
		{"tags", m.Tags},
		{"roles", m.Roles},
		{"tenants", m.Tenants},
		{"model_tiers", m.ModelTiers},
	} {
		for _, pat := range list.items {
			if pat == "" {
				return fmt.Errorf("%s.%s: pattern must not be empty", prefix, list.name)
			}
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("%s.%s: invalid glob pattern %q: %w", prefix, list.name, pat, err)
			}
		}
	}
	for i, rule := range m.Args {
		if err := validateArgMatchRule(fmt.Sprintf("%s.args[%d]", prefix, i), rule); err != nil {
			return err
		}
	}
	return nil
}

func validateArgMatchRule(prefix string, r ArgMatchRule) error {
	if strings.TrimSpace(r.Path) == "" {
		return fmt.Errorf("%s: path is required", prefix)
	}
	for seg := range strings.SplitSeq(r.Path, ".") {
		if seg == "" {
			return fmt.Errorf("%s: invalid dot-path %q (empty segment)", prefix, r.Path)
		}
	}
	count := 0
	if r.HasEquals {
		count++
	}
	if r.HasIn {
		count++
	}
	if r.HasGlob {
		count++
	}
	if r.HasExists {
		count++
	}
	if count != 1 {
		return fmt.Errorf("%s: must specify exactly one predicate (equals, in, glob, or exists)", prefix)
	}
	if r.HasGlob {
		if _, err := path.Match(r.Glob, ""); err != nil {
			return fmt.Errorf("%s.glob: invalid glob pattern %q: %w", prefix, r.Glob, err)
		}
	}
	if r.HasIn && len(r.In) == 0 {
		return fmt.Errorf("%s.in: list must not be empty", prefix)
	}
	return nil
}

// ApplyEagerInitOverride switches all configured modules and middlewares to eager init mode
// (e.g. via CLI --eager-init for CI and humanless agent loops).
func (p *Policy) ApplyEagerInitOverride() {
	p.Defaults.EffectiveInitMode = ModuleInitModeEager
	for id, mod := range p.Modules {
		mod.EffectiveLimits.InitMode = ModuleInitModeEager
		p.Modules[id] = mod
	}
	p.Defaults.EffectiveMiddleware.InitMode = MiddlewareInitModeEager
	for id, def := range p.Middlewares {
		def.EffectiveLimits.InitMode = MiddlewareInitModeEager
		p.Middlewares[id] = def
	}
}

// MatchStepForCatalog reports whether step matches tool and caller meta during tools/list.
// Steps with non-empty match.args are skipped because call arguments do not exist at catalog time.
func MatchStepForCatalog(step PipelineStepPolicy, meta abi.MWCallMeta, tool MatchToolInfo) bool {
	if len(step.Match.Args) > 0 {
		return false
	}
	return matchStaticFields(step.Match, meta, tool)
}

// MatchStep reports whether step matches caller meta, tool info, and current JSON arguments.
func MatchStep(step PipelineStepPolicy, meta abi.MWCallMeta, tool MatchToolInfo, currentArgs json.RawMessage) bool {
	if !matchStaticFields(step.Match, meta, tool) {
		return false
	}
	if len(step.Match.Args) == 0 {
		return true
	}
	argsMap := decodeArgsObject(currentArgs)
	for _, rule := range step.Match.Args {
		if !evalArgRule(rule, argsMap) {
			return false
		}
	}
	return true
}

func matchStaticFields(m MatchPolicy, meta abi.MWCallMeta, tool MatchToolInfo) bool {
	if len(m.Modules) > 0 && !matchesAnyPattern(m.Modules, tool.ModuleID) {
		return false
	}
	if len(m.Tools) > 0 && !matchesAnyPattern(m.Tools, tool.ExposedName) {
		return false
	}
	if len(m.Scopes) > 0 && !matchesAnyValue(m.Scopes, tool.EffectiveScopes) {
		return false
	}
	if len(m.Tags) > 0 && !matchesAnyValue(m.Tags, tool.Tags) {
		return false
	}
	if len(m.Roles) > 0 && !matchesAnyValue(m.Roles, meta.Roles) {
		return false
	}
	if len(m.Tenants) > 0 && !matchesAnyPattern(m.Tenants, meta.TenantID) {
		return false
	}
	if len(m.ModelTiers) > 0 && !matchesAnyPattern(m.ModelTiers, meta.ModelTier) {
		return false
	}
	return true
}

func matchesAnyValue(patterns, values []string) bool {
	return slices.ContainsFunc(values, func(v string) bool {
		return matchesAnyPattern(patterns, v)
	})
}

func decodeArgsObject(raw json.RawMessage) map[string]any {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

func evalArgRule(rule ArgMatchRule, argsMap map[string]any) bool {
	val, found := lookupDotPath(argsMap, rule.Path)
	if rule.HasExists {
		return found == rule.Exists
	}
	if !found {
		return false
	}
	if rule.HasEquals {
		return valuesEqual(val, rule.Equals)
	}
	if rule.HasIn {
		for _, candidate := range rule.In {
			if valuesEqual(val, candidate) {
				return true
			}
		}
		return false
	}
	if rule.HasGlob {
		s, ok := val.(string)
		if !ok {
			return false
		}
		matched, err := path.Match(rule.Glob, s)
		return err == nil && matched
	}
	return false
}

func lookupDotPath(argsMap map[string]any, dotPath string) (any, bool) {
	if argsMap == nil {
		return nil, false
	}
	var cur any = argsMap
	for seg := range strings.SplitSeq(dotPath, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func valuesEqual(a, b any) bool {
	if numA, okA := toFloat64(a); okA {
		if numB, okB := toFloat64(b); okB {
			return numA == numB
		}
		return false
	}
	switch va := a.(type) {
	case string:
		vb, ok := b.(string)
		return ok && va == vb
	case bool:
		vb, ok := b.(bool)
		return ok && va == vb
	case nil:
		return b == nil
	default:
		return fmt.Sprint(a) == fmt.Sprint(b)
	}
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	case json.Number:
		f, err := strconv.ParseFloat(n.String(), 64)
		return f, err == nil
	default:
		return 0, false
	}
}
