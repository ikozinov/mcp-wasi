package policy

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// SpillBackend constants select where spilled tool artifacts are stored.
const (
	SpillBackendNone        = "none"
	SpillBackendMCPResource = "mcp_resource"
	SpillBackendFilesystem  = "filesystem"
)

// SpillMode constants control when tool responses trigger spill offloading.
const (
	SpillModeAuto   = "auto"
	SpillModeAlways = "always"
	SpillModeNever  = "never"
)

// Default and bounded limits for SpillPolicy.
const (
	DefaultSpillMaxInlineBytes  = 16 * 1024
	DefaultSpillPreviewBytes    = 2048
	DefaultSpillMaxFileBytes    = 32 * 1024 * 1024
	DefaultSpillMaxSessionBytes = 128 * 1024 * 1024
	DefaultSpillResourceTTL     = 15 * time.Minute
	DefaultSpillGuestPrefix     = ".artifacts"

	minSpillInlineBytes  = 256
	maxSpillInlineBytes  = 1 << 20
	minSpillPreviewBytes = 128
	maxSpillPreviewBytes = 65536
	minSpillFileBytes    = 1024
	maxSpillFileBytes    = 256 << 20
	maxSpillResourceTTL  = 24 * time.Hour
)

// ToolSpillOverride overrides spill behavior for a single raw tool name within a module.
type ToolSpillOverride struct {
	Mode           string `yaml:"mode,omitempty"`
	MaxInlineBytes int    `yaml:"max_inline_bytes,omitempty"`
}

// SpillPolicy configures declarative artifact and tool-output spill offloading.
type SpillPolicy struct {
	Backend         string                       `yaml:"backend,omitempty"`
	Mode            string                       `yaml:"mode,omitempty"`
	HostDir         string                       `yaml:"host_dir,omitempty"`
	GuestPrefix     string                       `yaml:"guest_prefix,omitempty"`
	MaxInlineBytes  int                          `yaml:"max_inline_bytes,omitempty"`
	PreviewBytes    int                          `yaml:"preview_bytes,omitempty"`
	MaxFileBytes    int64                        `yaml:"max_file_bytes,omitempty"`
	MaxSessionBytes int64                        `yaml:"max_session_bytes,omitempty"`
	ResourceTTL     string                       `yaml:"resource_ttl,omitempty"`
	Tools           map[string]ToolSpillOverride `yaml:"tools,omitempty"`
}

// EffectiveSpillPolicy holds resolved, validated spill settings with defaults inherited.
type EffectiveSpillPolicy struct {
	Backend         string
	Mode            string
	HostDir         string
	GuestPrefix     string
	MaxInlineBytes  int
	PreviewBytes    int
	MaxFileBytes    int64
	MaxSessionBytes int64
	ResourceTTL     time.Duration
	Tools           map[string]ToolSpillOverride
}

// EffectiveForTool returns the resolved (mode, maxInlineBytes, previewBytes) for rawTool.
func (e EffectiveSpillPolicy) EffectiveForTool(rawTool string) (mode string, maxInlineBytes, previewBytes int) {
	mode = e.Mode
	if mode == "" {
		mode = SpillModeAuto
	}
	maxInlineBytes = e.MaxInlineBytes
	if maxInlineBytes <= 0 {
		maxInlineBytes = DefaultSpillMaxInlineBytes
	}
	previewBytes = e.PreviewBytes
	if previewBytes <= 0 {
		previewBytes = DefaultSpillPreviewBytes
	}
	if ov, ok := e.Tools[rawTool]; ok {
		if ov.Mode != "" {
			mode = ov.Mode
		}
		if ov.MaxInlineBytes > 0 {
			maxInlineBytes = ov.MaxInlineBytes
		}
	}
	return mode, maxInlineBytes, previewBytes
}

func defaultEffectiveSpillPolicy() EffectiveSpillPolicy {
	return EffectiveSpillPolicy{
		Backend:         SpillBackendNone,
		Mode:            SpillModeAuto,
		GuestPrefix:     DefaultSpillGuestPrefix,
		MaxInlineBytes:  DefaultSpillMaxInlineBytes,
		PreviewBytes:    DefaultSpillPreviewBytes,
		MaxFileBytes:    DefaultSpillMaxFileBytes,
		MaxSessionBytes: DefaultSpillMaxSessionBytes,
		ResourceTTL:     DefaultSpillResourceTTL,
	}
}

func resolveDefaultSpillPolicy(
	sp SpillPolicy,
	baseDir, homeDir string,
	opts LoadOptions,
) (SpillPolicy, EffectiveSpillPolicy, error) {
	if len(sp.Tools) > 0 {
		return sp, EffectiveSpillPolicy{}, errors.New("defaults.spill.tools is not supported; configure per-tool overrides under modules.<id>.spill.tools")
	}
	return resolveSpillPolicy("defaults.spill", sp, defaultEffectiveSpillPolicy(), baseDir, homeDir, opts)
}

func resolveModuleSpillPolicy(
	id string,
	sp SpillPolicy,
	defs EffectiveSpillPolicy,
	baseDir, homeDir string,
	opts LoadOptions,
) (SpillPolicy, EffectiveSpillPolicy, error) {
	scope := fmt.Sprintf("module %q spill", id)
	return resolveSpillPolicy(scope, sp, defs, baseDir, homeDir, opts)
}

func resolveSpillPolicy(
	scope string,
	sp SpillPolicy,
	parent EffectiveSpillPolicy,
	baseDir, homeDir string,
	opts LoadOptions,
) (SpillPolicy, EffectiveSpillPolicy, error) {
	eff := cloneEffectiveSpillPolicy(parent)

	if err := applySpillBackendAndMode(scope, sp, &eff); err != nil {
		return sp, eff, err
	}
	if err := applySpillLimits(scope, sp, &eff); err != nil {
		return sp, eff, err
	}
	if err := applySpillPaths(scope, &sp, &eff, baseDir, homeDir, opts); err != nil {
		return sp, eff, err
	}
	if err := applySpillToolOverrides(scope, sp.Tools, &eff); err != nil {
		return sp, eff, err
	}
	return sp, eff, nil
}

func applySpillBackendAndMode(scope string, sp SpillPolicy, eff *EffectiveSpillPolicy) error {
	if raw := strings.TrimSpace(sp.Backend); raw != "" {
		switch raw {
		case SpillBackendNone, SpillBackendMCPResource, SpillBackendFilesystem:
			eff.Backend = raw
		default:
			return fmt.Errorf("%s: unsupported backend %q (expected none, mcp_resource, or filesystem)", scope, sp.Backend)
		}
	}
	if raw := strings.TrimSpace(sp.Mode); raw != "" {
		switch raw {
		case SpillModeAuto, SpillModeAlways, SpillModeNever:
			eff.Mode = raw
		default:
			return fmt.Errorf("%s: unsupported mode %q (expected auto, always, or never)", scope, sp.Mode)
		}
	}
	return nil
}

func applySpillLimits(scope string, sp SpillPolicy, eff *EffectiveSpillPolicy) error {
	if sp.MaxInlineBytes != 0 {
		if sp.MaxInlineBytes < minSpillInlineBytes || sp.MaxInlineBytes > maxSpillInlineBytes {
			return fmt.Errorf("%s: max_inline_bytes %d must be in [%d, %d]", scope, sp.MaxInlineBytes, minSpillInlineBytes, maxSpillInlineBytes)
		}
		eff.MaxInlineBytes = sp.MaxInlineBytes
	}
	if sp.PreviewBytes != 0 {
		if sp.PreviewBytes < minSpillPreviewBytes || sp.PreviewBytes > maxSpillPreviewBytes {
			return fmt.Errorf("%s: preview_bytes %d must be in [%d, %d]", scope, sp.PreviewBytes, minSpillPreviewBytes, maxSpillPreviewBytes)
		}
		eff.PreviewBytes = sp.PreviewBytes
	}
	if sp.MaxFileBytes != 0 {
		if sp.MaxFileBytes < minSpillFileBytes || sp.MaxFileBytes > maxSpillFileBytes {
			return fmt.Errorf("%s: max_file_bytes %d must be in [%d, %d]", scope, sp.MaxFileBytes, minSpillFileBytes, maxSpillFileBytes)
		}
		eff.MaxFileBytes = sp.MaxFileBytes
	}
	if sp.MaxSessionBytes != 0 {
		eff.MaxSessionBytes = sp.MaxSessionBytes
	}
	if eff.MaxSessionBytes < eff.MaxFileBytes {
		return fmt.Errorf("%s: max_session_bytes (%d) must be >= max_file_bytes (%d)", scope, eff.MaxSessionBytes, eff.MaxFileBytes)
	}
	if raw := strings.TrimSpace(sp.ResourceTTL); raw != "" {
		ttl, err := time.ParseDuration(raw)
		if err != nil || ttl <= 0 || ttl > maxSpillResourceTTL {
			return fmt.Errorf("%s: resource_ttl %q must be in (0, 24h]", scope, sp.ResourceTTL)
		}
		eff.ResourceTTL = ttl
	}
	return nil
}

func applySpillPaths(
	scope string,
	sp *SpillPolicy,
	eff *EffectiveSpillPolicy,
	baseDir, homeDir string,
	opts LoadOptions,
) error {
	if sp.GuestPrefix != "" {
		norm, err := validateAndNormalizeGuestPrefix(scope, sp.GuestPrefix)
		if err != nil {
			return err
		}
		sp.GuestPrefix = norm
		eff.GuestPrefix = norm
	}

	if sp.HostDir != "" {
		resolved, err := resolveSpillHostDir(scope, sp.HostDir, baseDir, homeDir, opts, eff.Backend == SpillBackendFilesystem)
		if err != nil {
			return err
		}
		sp.HostDir = resolved
		eff.HostDir = resolved
	}

	if eff.Backend == SpillBackendFilesystem && strings.TrimSpace(eff.HostDir) == "" {
		return fmt.Errorf("%s: host_dir is required when backend is %q", scope, SpillBackendFilesystem)
	}
	return nil
}

func validateAndNormalizeGuestPrefix(scope, raw string) (string, error) {
	if raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("%s: guest_prefix %q must not have leading or trailing whitespace", scope, raw)
	}
	if strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%s: guest_prefix %q contains forbidden characters", scope, raw)
	}
	if hasParentSegment(raw) {
		return "", fmt.Errorf("%s: guest_prefix %q must not contain '..'", scope, raw)
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%s: guest_prefix %q is invalid", scope, raw)
	}
	return cleaned, nil
}

func resolveSpillHostDir(
	scope, rawHostDir, baseDir, homeDir string,
	opts LoadOptions,
	checkExists bool,
) (string, error) {
	if strings.ContainsRune(rawHostDir, '\x00') {
		return "", fmt.Errorf("%s: host_dir contains NUL byte", scope)
	}
	if hasParentSegment(rawHostDir) {
		return "", fmt.Errorf("%s: path traversal '..' is forbidden in host_dir %q", scope, rawHostDir)
	}
	if strings.Contains(rawHostDir, "${") {
		return resolveExpandedSpillHostDir(scope, rawHostDir, baseDir, homeDir, opts, checkExists)
	}

	resolved := resolvePath(rawHostDir, baseDir, homeDir)
	if checkExists && !opts.SkipMountHostCheck {
		if err := validateSpillHostDirDirect(scope, resolved); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

func resolveExpandedSpillHostDir(
	scope, rawHostDir, baseDir, homeDir string,
	opts LoadOptions,
	checkExists bool,
) (string, error) {
	if len(opts.PathVars) == 0 {
		if opts.SkipMountHostCheck {
			return rawHostDir, nil
		}
		return "", fmt.Errorf("%s: host_dir %q has unresolved path variable", scope, rawHostDir)
	}
	expanded, firstRoot, err := expandSpillHostDir(rawHostDir, opts.PathVars)
	if err != nil {
		return "", fmt.Errorf("%s: %w", scope, err)
	}
	resolved := resolvePath(expanded, baseDir, homeDir)
	if checkExists && !opts.SkipMountHostCheck {
		if err := validateSpillHostDirRoot(scope, firstRoot, resolved); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

func expandSpillHostDir(raw string, vars map[string]string) (resolved, firstRoot string, err error) {
	expanded, err := expandMountHostPath(raw, vars)
	if err != nil {
		return "", "", err
	}
	// Find first variable value as the workspace root boundary.
	if _, afterStart, found := strings.Cut(raw, "${"); found {
		if varName, _, closed := strings.Cut(afterStart, "}"); closed {
			firstRoot = filepath.Clean(vars[varName])
		}
	}
	return expanded, firstRoot, nil
}

func validateSpillHostDirRoot(scope, firstRoot, resolved string) error {
	if firstRoot != "" {
		info, err := os.Stat(firstRoot)
		if err != nil {
			return fmt.Errorf("%s: host_dir root %q: %w", scope, firstRoot, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s: host_dir root %q is not a directory", scope, firstRoot)
		}
	}
	if info, err := os.Stat(resolved); err == nil && !info.IsDir() {
		return fmt.Errorf("%s: host_dir %q exists and is not a directory", scope, resolved)
	}
	return nil
}

func validateSpillHostDirDirect(scope, resolved string) error {
	info, err := os.Stat(resolved)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s: host_dir %q is not a directory", scope, resolved)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("%s: host_dir %q: %w", scope, resolved, err)
	}
	parent := filepath.Dir(resolved)
	pInfo, pErr := os.Stat(parent)
	if pErr != nil {
		return fmt.Errorf("%s: host_dir parent %q: %w", scope, parent, pErr)
	}
	if !pInfo.IsDir() {
		return fmt.Errorf("%s: host_dir parent %q is not a directory", scope, parent)
	}
	return nil
}

func applySpillToolOverrides(scope string, overrides map[string]ToolSpillOverride, eff *EffectiveSpillPolicy) error {
	if len(overrides) == 0 {
		return nil
	}
	if eff.Tools == nil {
		eff.Tools = make(map[string]ToolSpillOverride, len(overrides))
	} else {
		eff.Tools = maps.Clone(eff.Tools)
	}

	for rawName, ov := range overrides {
		if strings.TrimSpace(rawName) == "" {
			return fmt.Errorf("%s: tools override key must not be empty", scope)
		}
		if ov.Mode != "" && ov.Mode != SpillModeAuto && ov.Mode != SpillModeAlways && ov.Mode != SpillModeNever {
			return fmt.Errorf("%s: tool %q unsupported mode %q", scope, rawName, ov.Mode)
		}
		if ov.MaxInlineBytes != 0 && (ov.MaxInlineBytes < minSpillInlineBytes || ov.MaxInlineBytes > maxSpillInlineBytes) {
			return fmt.Errorf("%s: tool %q max_inline_bytes %d must be in [%d, %d]", scope, rawName, ov.MaxInlineBytes, minSpillInlineBytes, maxSpillInlineBytes)
		}
		eff.Tools[rawName] = ov
	}
	return nil
}

func cloneSpillPolicy(sp SpillPolicy) SpillPolicy {
	sp.Tools = maps.Clone(sp.Tools)
	return sp
}

func cloneEffectiveSpillPolicy(eff EffectiveSpillPolicy) EffectiveSpillPolicy {
	eff.Tools = maps.Clone(eff.Tools)
	return eff
}
