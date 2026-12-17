package policy

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// BindPathVars clones the policy and substitutes ${VAR_NAME} placeholders inside
// modules.<id>.fs.mounts[].host_path, defaults.spill.host_dir, and modules.<id>.spill.host_dir.
// It fails closed on unresolved placeholders, path traversal attempts, or missing/non-directory targets.
func (p *Policy) BindPathVars(vars map[string]string) (*Policy, error) {
	if p == nil {
		return nil, errors.New("policy is nil")
	}
	out := p.Clone()

	if err := bindSpillHostDir("defaults.spill", &out.Defaults.Spill, &out.Defaults.EffectiveSpill, vars); err != nil {
		return nil, err
	}

	for id, mod := range out.Modules {
		if len(mod.FS.Mounts) > 0 {
			mounts, err := bindModuleMounts(id, mod.FS.Mounts, vars)
			if err != nil {
				return nil, err
			}
			mod.FS.Mounts = mounts
		}
		if mod.Spill.HostDir == "" {
			mod.EffectiveSpill.HostDir = out.Defaults.EffectiveSpill.HostDir
		} else {
			if err := bindSpillHostDir(fmt.Sprintf("module %q spill", id), &mod.Spill, &mod.EffectiveSpill, vars); err != nil {
				return nil, err
			}
		}
		out.Modules[id] = mod
	}
	return out, nil
}

func bindSpillHostDir(scope string, sp *SpillPolicy, eff *EffectiveSpillPolicy, vars map[string]string) error {
	raw := eff.HostDir
	if sp.HostDir != "" {
		raw = sp.HostDir
	}
	if raw == "" {
		return nil
	}
	resolved, err := resolveBoundSpillDir(scope, raw, eff.Backend == SpillBackendFilesystem, vars)
	if err != nil {
		return err
	}
	if sp.HostDir != "" {
		sp.HostDir = resolved
	}
	eff.HostDir = resolved
	return nil
}

func resolveBoundSpillDir(scope, raw string, validateFS bool, vars map[string]string) (string, error) {
	if !strings.Contains(raw, "${") {
		resolved := filepath.Clean(raw)
		if validateFS {
			if err := validateSpillHostDirDirect(scope, resolved); err != nil {
				return "", err
			}
		}
		return resolved, nil
	}
	expanded, firstRoot, err := expandSpillHostDir(raw, vars)
	if err != nil {
		return "", fmt.Errorf("%s: %w", scope, err)
	}
	if validateFS {
		if err := validateSpillHostDirRoot(scope, firstRoot, expanded); err != nil {
			return "", err
		}
	}
	return expanded, nil
}

func bindModuleMounts(id string, mounts []FSMount, vars map[string]string) ([]FSMount, error) {
	out := make([]FSMount, len(mounts))
	for i, m := range mounts {
		resolved := m.HostPath
		if strings.Contains(resolved, "${") {
			expanded, err := expandMountHostPath(resolved, vars)
			if err != nil {
				return nil, fmt.Errorf("module %q fs mount %q: %w", id, m.GuestPath, err)
			}
			resolved = filepath.Clean(expanded)
		}
		if err := validateExistingDir(id, m.GuestPath, resolved); err != nil {
			return nil, err
		}
		m.HostPath = resolved
		out[i] = m
	}
	return out, nil
}

func expandMountHostPath(raw string, vars map[string]string) (string, error) {
	var b strings.Builder
	rest := raw
	firstRoot := ""

	for {
		prefix, afterStart, found := strings.Cut(rest, "${")
		if hasParentSegment(prefix) {
			return "", fmt.Errorf("path traversal '..' is forbidden in host_path %q", raw)
		}
		b.WriteString(prefix)
		if !found {
			break
		}

		varName, remainder, closed := strings.Cut(afterStart, "}")
		if !closed {
			return "", fmt.Errorf("malformed path variable in host_path %q", raw)
		}
		val, err := lookupMountPathVar(varName, raw, vars)
		if err != nil {
			return "", err
		}
		if b.Len() == 0 {
			firstRoot = filepath.Clean(val)
		}
		b.WriteString(val)
		rest = remainder
	}

	resolved := filepath.Clean(b.String())
	if firstRoot != "" {
		if err := ensureWithinRoot(firstRoot, resolved); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

func lookupMountPathVar(varName, raw string, vars map[string]string) (string, error) {
	if !isValidPathVarName(varName) {
		return "", fmt.Errorf("invalid path variable name %q in host_path %q", varName, raw)
	}
	val, ok := vars[varName]
	if !ok || strings.TrimSpace(val) == "" {
		return "", fmt.Errorf("unresolved path variable ${%s}", varName)
	}
	if hasParentSegment(val) {
		return "", fmt.Errorf("path traversal '..' is forbidden in variable ${%s}", varName)
	}
	return val, nil
}

func ensureWithinRoot(root, target string) error {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return fmt.Errorf("resolve path relative to %q: %w", root, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path %q escapes root %q", target, root)
	}
	return nil
}

func hasParentSegment(p string) bool {
	if p == "" {
		return false
	}
	normalized := strings.ReplaceAll(p, `\`, "/")
	for seg := range strings.SplitSeq(normalized, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isValidPathVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		ch := name[i]
		isAlpha := (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_'
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}
