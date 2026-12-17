package policy_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/pkg/bundle"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

func TestSpillPolicyValidationAndInheritance(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	_, pubPath, err := bundle.GenerateKeyPair(dir, "k1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	t.Run("defaults when spill omitted", func(t *testing.T) {
		t.Parallel()
		yamlData := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
modules:
  hello:
    bundle: "./hello.mcpw"
`, pubPath)
		pol, parseErr := policy.Parse([]byte(yamlData), dir)
		if parseErr != nil {
			t.Fatalf("Parse failed: %v", parseErr)
		}
		eff := pol.Defaults.EffectiveSpill
		if eff.Backend != policy.SpillBackendNone || eff.Mode != policy.SpillModeAuto ||
			eff.MaxInlineBytes != policy.DefaultSpillMaxInlineBytes ||
			eff.PreviewBytes != policy.DefaultSpillPreviewBytes ||
			eff.MaxFileBytes != policy.DefaultSpillMaxFileBytes ||
			eff.MaxSessionBytes != policy.DefaultSpillMaxSessionBytes ||
			eff.ResourceTTL != 15*time.Minute ||
			eff.GuestPrefix != ".artifacts" {
			t.Fatalf("unexpected default EffectiveSpill: %+v", eff)
		}
		modEff := pol.Modules["hello"].EffectiveSpill
		if modEff.Backend != policy.SpillBackendNone || modEff.MaxInlineBytes != policy.DefaultSpillMaxInlineBytes {
			t.Fatalf("unexpected module inherited EffectiveSpill: %+v", modEff)
		}
	})

	t.Run("inheritance, tool overrides, and Clone isolation", func(t *testing.T) {
		t.Parallel()
		workDir := filepath.Join(dir, "ws1")
		if mkErr := os.MkdirAll(workDir, 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		yamlData := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
defaults:
  spill:
    backend: "filesystem"
    mode: "auto"
    host_dir: %q
    guest_prefix: "/work/.artifacts/"
    max_inline_bytes: 16384
    preview_bytes: 1024
    max_file_bytes: 1048576
    max_session_bytes: 4194304
    resource_ttl: "30m"
modules:
  snowflake:
    bundle: "./snowflake.mcpw"
    spill:
      tools:
        execute_query:
          mode: "always"
          max_inline_bytes: 8192
`, pubPath, filepath.Join(workDir, ".artifacts"))

		pol, parseErr := policy.Parse([]byte(yamlData), dir)
		if parseErr != nil {
			t.Fatalf("Parse failed: %v", parseErr)
		}
		eff := pol.Modules["snowflake"].EffectiveSpill
		if eff.Backend != policy.SpillBackendFilesystem || eff.GuestPrefix != "/work/.artifacts" {
			t.Fatalf("unexpected module EffectiveSpill: %+v", eff)
		}
		mode, maxInl, prev := eff.EffectiveForTool("execute_query")
		if mode != policy.SpillModeAlways || maxInl != 8192 || prev != 1024 {
			t.Fatalf("EffectiveForTool(execute_query) = (%q, %d, %d)", mode, maxInl, prev)
		}
		modeOther, maxInlOther, _ := eff.EffectiveForTool("list_tables")
		if modeOther != policy.SpillModeAuto || maxInlOther != 16384 {
			t.Fatalf("EffectiveForTool(list_tables) = (%q, %d)", modeOther, maxInlOther)
		}

		cloned := pol.Clone()
		cloned.Modules["snowflake"].EffectiveSpill.Tools["execute_query"] = policy.ToolSpillOverride{Mode: policy.SpillModeNever}
		origMode, _, _ := pol.Modules["snowflake"].EffectiveSpill.EffectiveForTool("execute_query")
		if origMode != policy.SpillModeAlways {
			t.Fatalf("Clone mutated original Tools map: got %q", origMode)
		}
	})

	t.Run("validation rejects invalid settings", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			body string
			want string
		}{
			{
				name: "bad backend",
				body: `defaults:
  spill:
    backend: "s3"`,
				want: "unsupported backend",
			},
			{
				name: "bad mode",
				body: `defaults:
  spill:
    mode: "sometimes"`,
				want: "unsupported mode",
			},
			{
				name: "filesystem missing host_dir",
				body: `defaults:
  spill:
    backend: "filesystem"`,
				want: "host_dir is required",
			},
			{
				name: "guest_prefix traversal",
				body: `defaults:
  spill:
    guest_prefix: "/work/../evil"`,
				want: "must not contain '..'",
			},
			{
				name: "guest_prefix backslash",
				body: `defaults:
  spill:
    guest_prefix: "a\\b"`,
				want: "forbidden characters",
			},
			{
				name: "max_inline_bytes too small",
				body: `defaults:
  spill:
    max_inline_bytes: 100`,
				want: "max_inline_bytes",
			},
			{
				name: "preview_bytes too large",
				body: `defaults:
  spill:
    preview_bytes: 999999`,
				want: "preview_bytes",
			},
			{
				name: "max_session_bytes < max_file_bytes",
				body: `defaults:
  spill:
    max_file_bytes: 2048
    max_session_bytes: 1024`,
				want: "max_session_bytes",
			},
			{
				name: "resource_ttl > 24h",
				body: `defaults:
  spill:
    resource_ttl: "25h"`,
				want: "resource_ttl",
			},
			{
				name: "host_dir traversal",
				body: `defaults:
  spill:
    backend: "filesystem"
    host_dir: "/tmp/../escape"`,
				want: "path traversal",
			},
			{
				name: "defaults.spill.tools rejected",
				body: `defaults:
  spill:
    tools:
      foo:
        mode: "always"`,
				want: "defaults.spill.tools",
			},
			{
				name: "empty tool override key",
				body: `modules:
  hello:
    bundle: "./hello.mcpw"
    spill:
      tools:
        " ":
          mode: "always"`,
				want: "must not be empty",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				full := fmt.Sprintf("version: \"1\"\ntrusted_keys:\n  k1:\n    algorithm: ed25519\n    public_key_file: %q\n%s\n", pubPath, tc.body)
				_, parseErr := policy.Parse([]byte(full), dir)
				if parseErr == nil || !strings.Contains(parseErr.Error(), tc.want) {
					t.Fatalf("Parse() error = %v, want substring %q", parseErr, tc.want)
				}
			})
		}
	})
}

func TestSpillPolicyBindPathVars(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	_, pubPath, err := bundle.GenerateKeyPair(dir, "k1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	workDir := filepath.Join(dir, "workspace-a")
	if mkErr := os.MkdirAll(workDir, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}

	yamlTemplate := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
defaults:
  spill:
    backend: "filesystem"
    host_dir: "${WORK_DIR}/.artifacts"
    guest_prefix: "/work/.artifacts"
modules:
  hello:
    bundle: "./hello.mcpw"
`, pubPath)

	// Without SkipMountHostCheck and without PathVars, parsing fails closed.
	if _, parseErr := policy.Parse([]byte(yamlTemplate), dir); parseErr == nil {
		t.Fatal("expected error for unresolved ${WORK_DIR} without SkipMountHostCheck")
	}

	// Load template with SkipMountHostCheck, then BindPathVars per workspace.
	tmpl, err := policy.ParseBytes([]byte(yamlTemplate), dir, policy.LoadOptions{SkipMountHostCheck: true})
	if err != nil {
		t.Fatalf("ParseBytes(SkipMountHostCheck): %v", err)
	}

	bound, err := tmpl.BindPathVars(map[string]string{"WORK_DIR": workDir})
	if err != nil {
		t.Fatalf("BindPathVars failed: %v", err)
	}
	wantHostDir := filepath.Join(workDir, ".artifacts")
	if bound.Defaults.EffectiveSpill.HostDir != wantHostDir {
		t.Fatalf("Defaults.EffectiveSpill.HostDir = %q, want %q", bound.Defaults.EffectiveSpill.HostDir, wantHostDir)
	}
	if bound.Modules["hello"].EffectiveSpill.HostDir != wantHostDir {
		t.Fatalf("Modules[hello].EffectiveSpill.HostDir = %q, want %q", bound.Modules["hello"].EffectiveSpill.HostDir, wantHostDir)
	}
	// Original template must remain untouched.
	if tmpl.Defaults.EffectiveSpill.HostDir != "${WORK_DIR}/.artifacts" {
		t.Fatalf("template mutated: %q", tmpl.Defaults.EffectiveSpill.HostDir)
	}

	// Adversarial path traversal via BindPathVars must fail closed.
	if _, travErr := tmpl.BindPathVars(map[string]string{"WORK_DIR": workDir + "/../escape"}); travErr == nil {
		t.Fatal("expected traversal error from BindPathVars")
	}

	// Template with ${WORK_DIR}/../escape must fail at parse/bind.
	badYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
defaults:
  spill:
    backend: "filesystem"
    host_dir: "${WORK_DIR}/../escape"
modules:
  hello:
    bundle: "./hello.mcpw"
`, pubPath)
	if _, badErr := policy.ParseBytes([]byte(badYAML), dir, policy.LoadOptions{SkipMountHostCheck: true}); badErr == nil {
		t.Fatal("expected traversal error for ${WORK_DIR}/../escape")
	}
}
