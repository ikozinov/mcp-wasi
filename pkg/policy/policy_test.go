package policy_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/bundle"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

func TestMatchDomain(t *testing.T) {
	cases := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"company.atlassian.net", "company.atlassian.net", true},
		{"company.atlassian.net", "COMPANY.ATLASSIAN.NET.", true},
		{"company.atlassian.net", "other.atlassian.net", false},
		{"*.atlassian.net", "company.atlassian.net", true},
		{"*.atlassian.net", "sub.company.atlassian.net", true},
		{"*.atlassian.net", "atlassian.net", false},
		{"*.atlassian.net", "evil-atlassian.net", false},
		{"*.atlassian.net", "company.atlassian.net:443", false},
		{"*.atlassian.net", "127.0.0.1", false},
		{"*atlassian.net", "company.atlassian.net", false},
	}

	for _, tc := range cases {
		if got := policy.MatchDomain(tc.pattern, tc.host); got != tc.want {
			t.Errorf("MatchDomain(%q, %q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
		}
	}
}

func TestPolicyValidationRules(t *testing.T) {
	dir := t.TempDir()
	_, pubPath, err := bundle.GenerateKeyPair(dir, "k1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	t.Run("rejects literal secret value in policy.yaml", func(t *testing.T) {
		yamlData := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
modules:
  confl:
    bundle: "./confl.mcpw"
    secrets:
      api_token:
        value: "hardcoded-secret"
        from_provider: "CONFLUENCE_API_TOKEN"
`, pubPath)
		_, parseErr := policy.Parse([]byte(yamlData), dir)
		if parseErr == nil || !strings.Contains(parseErr.Error(), "forbidden") {
			t.Fatalf("expected literal secret rejection, got: %v", parseErr)
		}
	})

	t.Run("rejects auth_profile domain outside http.allowed_domains", func(t *testing.T) {
		yamlData := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
modules:
  confl:
    bundle: "./confl.mcpw"
    http:
      allowed_domains:
        - "company.atlassian.net"
      auth_profiles:
        confl:
          type: bearer
          token_secret: tok
          allowed_domains:
            - "evil.com"
`, pubPath)
		_, parseErr := policy.Parse([]byte(yamlData), dir)
		if parseErr == nil || !strings.Contains(parseErr.Error(), "not a subset") {
			t.Fatalf("expected auth_profile subset error, got: %v", parseErr)
		}
	})

	t.Run("rejects empty trusted_keys", func(t *testing.T) {
		yamlData := `version: "1"
trusted_keys: {}
`
		_, parseErr := policy.Parse([]byte(yamlData), dir)
		if parseErr == nil || !strings.Contains(parseErr.Error(), "empty") {
			t.Fatalf("expected empty trusted_keys error, got: %v", parseErr)
		}
	})

	t.Run("validates mounts and resolves ~ and defaults", func(t *testing.T) {
		uploadDir := filepath.Join(dir, "uploads")
		if err := os.MkdirAll(uploadDir, 0o750); err != nil {
			t.Fatal(err)
		}
		yamlData := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
modules:
  confl:
    bundle: "./confl.mcpw"
    tool_prefix: ""
    fs:
      mounts:
        - host_path: %q
          guest_path: "/uploads"
          mode: "ro"
`, pubPath, uploadDir)
		pol, parseErr := policy.Parse([]byte(yamlData), dir)
		if parseErr != nil {
			t.Fatalf("unexpected parse error: %v", parseErr)
		}
		mod := pol.Modules["confl"]
		if mod.ToolPrefix == nil || *mod.ToolPrefix != "" {
			t.Fatalf("expected explicit empty tool_prefix, got %v", mod.ToolPrefix)
		}
		if mod.EffectiveLimits.MaxMemoryMB != 128 {
			t.Fatalf("expected default MaxMemoryMB=128, got %d", mod.EffectiveLimits.MaxMemoryMB)
		}
	})
}

func TestCheckCapabilities(t *testing.T) {
	mod := policy.ModulePolicy{
		Config: map[string]policy.ConfigSpec{
			"CONFLUENCE_URL": {FromProvider: "CONFLUENCE_URL"},
		},
		Secrets: map[string]policy.SecretSpec{
			"api_token": {FromProvider: "TOKEN", ExposeToGuest: false},
			"hmac_key":  {FromProvider: "HMAC", ExposeToGuest: true},
		},
		HTTP: policy.HTTPPolicy{
			AllowedDomains: []string{"company.atlassian.net", "api.media.atlassian.com"},
			AuthProfiles: map[string]policy.AuthProfile{
				"confluence": {Type: "basic", AllowedDomains: []string{"company.atlassian.net"}},
			},
		},
		FS: policy.FSPolicy{
			Mounts: []policy.FSMount{
				{HostPath: "/tmp", GuestPath: "/uploads", Mode: "ro"},
			},
		},
	}

	validMan := bundle.Manifest{
		SchemaVersion: "1",
		Name:          "confl-mcp",
		Version:       "1.0.0",
		ABIVersion:    1,
		Capabilities: bundle.Capabilities{
			HTTP: bundle.HTTPCapability{
				Domains:      []string{"*.atlassian.net"},
				AuthProfiles: []string{"confluence"},
			},
			Config:  bundle.ConfigCapability{Required: []string{"CONFLUENCE_URL"}},
			Secrets: bundle.SecretsCapability{ExposeToGuest: []string{"hmac_key"}},
			FS: bundle.FSCapability{Mounts: []bundle.FSMountCapability{
				{GuestPath: "/uploads", Mode: "ro", Optional: false},
			}},
		},
	}
	if err := policy.CheckCapabilities(validMan, mod); err != nil {
		t.Fatalf("expected valid capability diff to pass, got: %v", err)
	}

	// Escalation cases
	badDomain := validMan
	badDomain.Capabilities.HTTP.Domains = []string{"company.atlassian.net", "evil.com"}
	if err := policy.CheckCapabilities(badDomain, mod); err == nil || !strings.Contains(err.Error(), "evil.com") {
		t.Fatalf("expected evil.com capability denial, got: %v", err)
	}

	badExpose := validMan
	badExpose.Capabilities.Secrets.ExposeToGuest = []string{"api_token"}
	if err := policy.CheckCapabilities(badExpose, mod); err == nil || !strings.Contains(err.Error(), "api_token") {
		t.Fatalf("expected expose_to_guest denial for api_token, got: %v", err)
	}

	badFS := validMan
	badFS.Capabilities.FS.Mounts = []bundle.FSMountCapability{{GuestPath: "/uploads", Mode: "rw", Optional: false}}
	if err := policy.CheckCapabilities(badFS, mod); err == nil || !strings.Contains(err.Error(), "mode=rw") {
		t.Fatalf("expected rw fs mount denial when policy only grants ro, got: %v", err)
	}
}

func TestValidateConfigURL(t *testing.T) {
	hpTLS := policy.HTTPPolicy{
		AllowedDomains:    []string{"gitlab.com", "gitlab.company.com"},
		AllowInsecureHTTP: false,
	}
	hpInsecure := policy.HTTPPolicy{
		AllowedDomains:    []string{"127.0.0.1", "gitlab.company.com"},
		AllowInsecureHTTP: true,
	}

	validCases := []struct {
		name string
		raw  string
		hp   policy.HTTPPolicy
	}{
		{"gitlab.com", "https://gitlab.com", hpTLS},
		{"self-hosted with api path", "https://gitlab.company.com/api/v4", hpTLS},
		{"bare hostname", "gitlab.company.com", hpTLS},
		{"bare hostname with path", "gitlab.company.com/api/v4", hpTLS},
		{"http loopback when allowed", "http://127.0.0.1:8080", hpInsecure},
	}
	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			if err := policy.ValidateConfigURL(tc.raw, tc.hp); err != nil {
				t.Fatalf("ValidateConfigURL(%q) unexpected error: %v", tc.raw, err)
			}
		})
	}

	invalidCases := []struct {
		name    string
		raw     string
		hp      policy.HTTPPolicy
		wantSub string
	}{
		{"empty", "   ", hpTLS, "empty"},
		{"ftp scheme", "ftp://gitlab.com", hpTLS, "unsupported URL scheme"},
		{"userinfo", "https://user:pass@gitlab.com", hpTLS, "userinfo"},
		{"http disallowed", "http://gitlab.company.com", hpTLS, "allow_insecure_http"},
		{"unauthorized domain", "https://evil.example.com", hpTLS, "allowed_domains"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			err := policy.ValidateConfigURL(tc.raw, tc.hp)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("ValidateConfigURL(%q) = %v, want substring %q", tc.raw, err, tc.wantSub)
			}
		})
	}
}

func TestCheckCapabilitiesDomainFromConfig(t *testing.T) {
	baseManifest := bundle.Manifest{
		SchemaVersion: "1",
		Name:          "gitlab-mcp",
		Version:       "1.0.0",
		ABIVersion:    1,
		Capabilities: bundle.Capabilities{
			HTTP: bundle.HTTPCapability{
				DomainFromConfig: []string{"GITLAB_API_URL"},
				AuthProfiles:     []string{"gitlab"},
			},
			Config: bundle.ConfigCapability{
				Required: []string{"GITLAB_API_URL"},
			},
		},
	}

	t.Run("passes for gitlab.com with static fallback", func(t *testing.T) {
		mod := policy.ModulePolicy{
			Config: map[string]policy.ConfigSpec{
				"GITLAB_API_URL": {FromProvider: "GITLAB_API_URL", Value: "https://gitlab.com"},
			},
			HTTP: policy.HTTPPolicy{
				AllowedDomains: []string{"gitlab.com"},
				AuthProfiles: map[string]policy.AuthProfile{
					"gitlab": {Type: "header", HeaderName: "PRIVATE-TOKEN", AllowedDomains: []string{"gitlab.com"}},
				},
			},
		}
		if err := policy.CheckCapabilities(baseManifest, mod); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("passes for self-hosted without static value", func(t *testing.T) {
		mod := policy.ModulePolicy{
			Config: map[string]policy.ConfigSpec{
				"GITLAB_API_URL": {FromProvider: "GITLAB_API_URL"},
			},
			HTTP: policy.HTTPPolicy{
				AllowedDomains: []string{"gitlab.company.com"},
				AuthProfiles: map[string]policy.AuthProfile{
					"gitlab": {Type: "header", HeaderName: "PRIVATE-TOKEN", AllowedDomains: []string{"gitlab.company.com"}},
				},
			},
		}
		if err := policy.CheckCapabilities(baseManifest, mod); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("rejects empty allowed_domains", func(t *testing.T) {
		mod := policy.ModulePolicy{
			Config: map[string]policy.ConfigSpec{
				"GITLAB_API_URL": {FromProvider: "GITLAB_API_URL"},
			},
			HTTP: policy.HTTPPolicy{
				AuthProfiles: map[string]policy.AuthProfile{
					"gitlab": {Type: "header", HeaderName: "PRIVATE-TOKEN", AllowedDomains: []string{"gitlab.com"}},
				},
			},
		}
		err := policy.CheckCapabilities(baseManifest, mod)
		if err == nil || !strings.Contains(err.Error(), "allowed_domains is empty") {
			t.Fatalf("expected empty allowed_domains error, got: %v", err)
		}
	})

	t.Run("rejects blank entry in domain_from_config", func(t *testing.T) {
		man := baseManifest
		man.Capabilities.HTTP.DomainFromConfig = []string{"  "}
		mod := policy.ModulePolicy{
			Config: map[string]policy.ConfigSpec{
				"GITLAB_API_URL": {FromProvider: "GITLAB_API_URL"},
			},
			HTTP: policy.HTTPPolicy{
				AllowedDomains: []string{"gitlab.com"},
				AuthProfiles: map[string]policy.AuthProfile{
					"gitlab": {Type: "header", HeaderName: "PRIVATE-TOKEN", AllowedDomains: []string{"gitlab.com"}},
				},
			},
		}
		err := policy.CheckCapabilities(man, mod)
		if err == nil || !strings.Contains(err.Error(), "invalid manifest http.domain_from_config entry") {
			t.Fatalf("expected invalid entry error, got: %v", err)
		}
	})

	t.Run("rejects undeclared config key", func(t *testing.T) {
		man := baseManifest
		man.Capabilities.HTTP.DomainFromConfig = []string{"UNDECLARED_URL"}
		mod := policy.ModulePolicy{
			Config: map[string]policy.ConfigSpec{
				"GITLAB_API_URL": {FromProvider: "GITLAB_API_URL"},
			},
			HTTP: policy.HTTPPolicy{
				AllowedDomains: []string{"gitlab.com"},
				AuthProfiles: map[string]policy.AuthProfile{
					"gitlab": {Type: "header", HeaderName: "PRIVATE-TOKEN", AllowedDomains: []string{"gitlab.com"}},
				},
			},
		}
		err := policy.CheckCapabilities(man, mod)
		if err == nil || !strings.Contains(err.Error(), "not declared in policy") {
			t.Fatalf("expected undeclared config key error, got: %v", err)
		}
	})

	t.Run("rejects mismatched static value offline", func(t *testing.T) {
		mod := policy.ModulePolicy{
			Config: map[string]policy.ConfigSpec{
				"GITLAB_API_URL": {Value: "https://gitlab.com"},
			},
			HTTP: policy.HTTPPolicy{
				AllowedDomains: []string{"gitlab.company.com"},
				AuthProfiles: map[string]policy.AuthProfile{
					"gitlab": {Type: "header", HeaderName: "PRIVATE-TOKEN", AllowedDomains: []string{"gitlab.company.com"}},
				},
			},
		}
		err := policy.CheckCapabilities(baseManifest, mod)
		if err == nil || !strings.Contains(err.Error(), "gitlab.com") {
			t.Fatalf("expected static value mismatch error, got: %v", err)
		}
	})

	t.Run("rejects insecure http static value when disallowed", func(t *testing.T) {
		mod := policy.ModulePolicy{
			Config: map[string]policy.ConfigSpec{
				"GITLAB_API_URL": {Value: "http://gitlab.company.com"},
			},
			HTTP: policy.HTTPPolicy{
				AllowedDomains:    []string{"gitlab.company.com"},
				AllowInsecureHTTP: false,
				AuthProfiles: map[string]policy.AuthProfile{
					"gitlab": {Type: "header", HeaderName: "PRIVATE-TOKEN", AllowedDomains: []string{"gitlab.company.com"}},
				},
			},
		}
		err := policy.CheckCapabilities(baseManifest, mod)
		if err == nil || !strings.Contains(err.Error(), "allow_insecure_http") {
			t.Fatalf("expected insecure http rejection, got: %v", err)
		}
	})
}

func TestCheckResolvedCapabilities(t *testing.T) {
	man := bundle.Manifest{
		SchemaVersion: "1",
		Name:          "gitlab-mcp",
		Version:       "1.0.0",
		ABIVersion:    1,
		Capabilities: bundle.Capabilities{
			HTTP: bundle.HTTPCapability{
				DomainFromConfig: []string{"GITLAB_API_URL"},
			},
		},
	}
	mod := policy.ModulePolicy{
		HTTP: policy.HTTPPolicy{
			AllowedDomains:    []string{"gitlab.company.com"},
			AllowInsecureHTTP: false,
		},
	}

	if err := policy.CheckResolvedCapabilities(man, mod, map[string]string{"GITLAB_API_URL": "https://gitlab.company.com/api/v4"}); err != nil {
		t.Fatalf("expected matching resolved URL to pass, got: %v", err)
	}
	if err := policy.CheckResolvedCapabilities(man, mod, map[string]string{}); err != nil {
		t.Fatalf("expected empty optional key to be skipped, got: %v", err)
	}
	if err := policy.CheckResolvedCapabilities(man, mod, map[string]string{"GITLAB_API_URL": "https://evil.example.com"}); err == nil || !strings.Contains(err.Error(), "evil.example.com") {
		t.Fatalf("expected mismatched resolved domain error, got: %v", err)
	}
	if err := policy.CheckResolvedCapabilities(man, mod, map[string]string{"GITLAB_API_URL": "http://gitlab.company.com"}); err == nil || !strings.Contains(err.Error(), "allow_insecure_http") {
		t.Fatalf("expected http scheme error, got: %v", err)
	}
	if err := policy.CheckResolvedCapabilities(man, mod, map[string]string{"GITLAB_API_URL": "https://u:p@gitlab.company.com"}); err == nil || !strings.Contains(err.Error(), "userinfo") {
		t.Fatalf("expected userinfo error, got: %v", err)
	}
}

func TestToolsPolicyParsingModesAndInheritance(t *testing.T) {
	dir := t.TempDir()
	_, pubPath, err := bundle.GenerateKeyPair(dir, "k1")
	if err != nil {
		t.Fatal(err)
	}

	parsePol := func(t *testing.T, body string) (*policy.Policy, error) {
		t.Helper()
		full := fmt.Sprintf("version: \"1\"\ntrusted_keys:\n  k1:\n    algorithm: ed25519\n    public_key_file: %q\n%s", pubPath, body)
		return policy.Parse([]byte(full), dir)
	}

	t.Run("defaults to ro when tools section omitted", func(t *testing.T) {
		pol, pErr := parsePol(t, `modules:
  confl:
    bundle: "./confl.mcpw"
`)
		if pErr != nil {
			t.Fatalf("Parse failed: %v", pErr)
		}
		eff := pol.Modules["confl"].EffectiveTools
		if !slices.Equal(eff.AllowedScopes, []string{"read", "*:read"}) {
			t.Fatalf("default AllowedScopes = %v, want [read *:read]", eff.AllowedScopes)
		}
		if !eff.ScopeAllowed("read") || !eff.ScopeAllowed("pages:read") || eff.ScopeAllowed("write") || eff.ScopeAllowed("comments:write") || eff.ScopeAllowed("attachments:delete") {
			t.Fatalf("unexpected ro scope decisions for %+v", eff)
		}
	})

	t.Run("expands ro, rw, full modes and inherits per dimension", func(t *testing.T) {
		pol, pErr := parsePol(t, `defaults:
  tools:
    mode: "rw"
    denied_scopes: ["secrets:*"]
    denied_tools: ["dangerous_*"]
modules:
  inherited_rw:
    bundle: "./a.mcpw"
  override_full:
    bundle: "./b.mcpw"
    tools:
      mode: "full"
      allowed_tools: ["confluence_*"]
  explicit_empty:
    bundle: "./c.mcpw"
    tools:
      allowed_scopes: []
      denied_tools: []
`)
		if pErr != nil {
			t.Fatalf("Parse failed: %v", pErr)
		}

		rw := pol.Modules["inherited_rw"].EffectiveTools
		if !rw.ScopeAllowed("read") || !rw.ScopeAllowed("comments:write") || rw.ScopeAllowed("attachments:delete") || rw.ScopeAllowed("admin") || rw.ScopeAllowed("secrets:read") {
			t.Fatalf("unexpected inherited_rw scope decisions: %+v", rw)
		}
		if !slices.Equal(rw.DeniedTools, []string{"dangerous_*"}) {
			t.Fatalf("expected inherited denied_tools, got %v", rw.DeniedTools)
		}

		full := pol.Modules["override_full"].EffectiveTools
		if !full.ScopeAllowed("attachments:delete") || !full.ScopeAllowed("pipelines:trigger") || full.ScopeAllowed("secrets:write") {
			t.Fatalf("unexpected override_full scope decisions: %+v", full)
		}
		if !slices.Equal(full.AllowedTools, []string{"confluence_*"}) || !slices.Equal(full.DeniedTools, []string{"dangerous_*"}) {
			t.Fatalf("unexpected override_full tool filters: %+v", full)
		}

		empty := pol.Modules["explicit_empty"].EffectiveTools
		if len(empty.AllowedScopes) != 0 || empty.ScopeAllowed("read") {
			t.Fatalf("explicit allowed_scopes: [] should deny all scopes, got %+v", empty)
		}
		if len(empty.DeniedTools) != 0 {
			t.Fatalf("explicit denied_tools: [] should clear inherited denied_tools, got %v", empty.DeniedTools)
		}
	})

	t.Run("rejects invalid mode, mutual exclusion, and bad patterns", func(t *testing.T) {
		badCases := []struct {
			name    string
			yaml    string
			wantSub string
		}{
			{
				"invalid mode",
				"defaults:\n  tools:\n    mode: admin\n",
				"unsupported tools.mode",
			},
			{
				"mode and allowed_scopes mutually exclusive",
				"modules:\n  m:\n    bundle: ./m.mcpw\n    tools:\n      mode: ro\n      allowed_scopes: [\"read\"]\n",
				"mutually exclusive",
			},
			{
				"mode and empty allowed_scopes mutually exclusive",
				"modules:\n  m:\n    bundle: ./m.mcpw\n    tools:\n      mode: ro\n      allowed_scopes: []\n",
				"mutually exclusive",
			},
			{
				"bad scope pattern uppercase",
				"modules:\n  m:\n    bundle: ./m.mcpw\n    tools:\n      allowed_scopes: [\"Pages:read\"]\n",
				"allowed_scopes",
			},
			{
				"bad scope pattern slash",
				"modules:\n  m:\n    bundle: ./m.mcpw\n    tools:\n      denied_scopes: [\"pages/read\"]\n",
				"denied_scopes",
			},
			{
				"bad tool pattern whitespace",
				"modules:\n  m:\n    bundle: ./m.mcpw\n    tools:\n      denied_tools: [\"bad tool\"]\n",
				"denied_tools",
			},
			{
				"bad tool pattern slash",
				"modules:\n  m:\n    bundle: ./m.mcpw\n    tools:\n      allowed_tools: [\"a/b\"]\n",
				"allowed_tools",
			},
			{
				"bad glob syntax in tool pattern",
				"modules:\n  m:\n    bundle: ./m.mcpw\n    tools:\n      denied_tools: [\"[unclosed\"]\n",
				"invalid glob",
			},
			{
				"disallowed bracket in scope pattern",
				"modules:\n  m:\n    bundle: ./m.mcpw\n    tools:\n      denied_scopes: [\"[unclosed\"]\n",
				"invalid character",
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, pErr := parsePol(t, tc.yaml); pErr == nil || !strings.Contains(pErr.Error(), tc.wantSub) {
					t.Fatalf("expected error containing %q, got: %v", tc.wantSub, pErr)
				}
			})
		}
	})

	t.Run("ApplyReadOnlyOverride narrows monotonically without expanding", func(t *testing.T) {
		pol, pErr := parsePol(t, `modules:
  confl:
    bundle: "./confl.mcpw"
    tools:
      mode: "full"
      denied_scopes: ["pages:read"]
`)
		if pErr != nil {
			t.Fatalf("Parse failed: %v", pErr)
		}
		pol.ApplyReadOnlyOverride()
		eff := pol.Modules["confl"].EffectiveTools
		if !eff.ReadOnlyOverride {
			t.Fatal("expected ReadOnlyOverride=true")
		}
		if !eff.ScopeAllowed("comments:read") || !eff.ScopeAllowed("read") {
			t.Fatal("expected non-denied read scopes to remain allowed")
		}
		if eff.ScopeAllowed("pages:read") {
			t.Fatal("ApplyReadOnlyOverride must NOT expand previously denied pages:read")
		}
		if eff.ScopeAllowed("comments:write") || eff.ScopeAllowed("attachments:delete") || eff.ScopeAllowed("admin") {
			t.Fatal("ApplyReadOnlyOverride must block all non-read scopes")
		}
	})
}

func TestEvaluateToolGrantedScopesAndValidateDescribe(t *testing.T) {
	t.Parallel()

	t.Run("EvaluateTool AND semantics, deny > allow, OptionalScopes", func(t *testing.T) {
		eff := policy.EffectiveToolsPolicy{
			AllowedScopes: []string{"*:read", "comments:write"},
			DeniedScopes:  []string{"users:read"},
			AllowedTools:  []string{"confluence_*", "execute_query"},
			DeniedTools:   []string{"confluence_secret_*"},
		}

		if d := policy.EvaluateTool(abi.ToolSpec{Name: "confluence_unscoped"}, eff); d.Allowed || d.Reason != "unscoped" {
			t.Fatalf("expected unscoped deny, got %+v", d)
		}
		if d := policy.EvaluateTool(abi.ToolSpec{Name: "confluence_secret_get", Scopes: []string{"pages:read"}}, eff); d.Allowed || d.Reason != "denied_tools" {
			t.Fatalf("expected denied_tools, got %+v", d)
		}
		if d := policy.EvaluateTool(abi.ToolSpec{Name: "other_tool", Scopes: []string{"pages:read"}}, eff); d.Allowed || d.Reason != "allowed_tools" {
			t.Fatalf("expected allowed_tools, got %+v", d)
		}
		if d := policy.EvaluateTool(abi.ToolSpec{Name: "confluence_user", Scopes: []string{"pages:read", "users:read"}}, eff); d.Allowed || d.Reason != "scope_denied" || d.DeniedScope != "users:read" {
			t.Fatalf("expected AND-scope deny on users:read, got %+v", d)
		}
		if d := policy.EvaluateTool(abi.ToolSpec{Name: "confluence_upload", Scopes: []string{"attachments:write"}}, eff); d.Allowed || d.Reason != "scope_denied" {
			t.Fatalf("expected scope_denied for attachments:write, got %+v", d)
		}

		// Adaptive tool: required query:read granted, optional query:write denied, optional comments:write granted.
		d := policy.EvaluateTool(abi.ToolSpec{
			Name:           "execute_query",
			Scopes:         []string{"query:read"},
			OptionalScopes: []string{"query:write", "comments:write"},
		}, eff)
		if !d.Allowed || !slices.Equal(d.EffectiveScopes, []string{"comments:write", "query:read"}) {
			t.Fatalf("unexpected adaptive decision: %+v", d)
		}
	})

	t.Run("GrantedManifestScopes returns sorted granted subset", func(t *testing.T) {
		eff := policy.DefaultEffectiveToolsPolicy()
		got := eff.GrantedManifestScopes([]string{"query:write", "query:read", "metadata:read", "query:read"})
		if !slices.Equal(got, []string{"metadata:read", "query:read"}) {
			t.Fatalf("GrantedManifestScopes = %v, want [metadata:read query:read]", got)
		}
	})

	t.Run("ValidateDescribeScopes strict fail-closed", func(t *testing.T) {
		man := bundle.Manifest{
			Capabilities: bundle.Capabilities{
				Tools: bundle.ToolsCapability{
					Scopes: []string{"query:read", "query:write"},
				},
			},
		}
		validDesc := abi.DescribeResponse{
			Tools: []abi.ToolSpec{
				{Name: "execute_query", Scopes: []string{"query:read"}, OptionalScopes: []string{"query:write"}},
			},
		}
		if err := policy.ValidateDescribeScopes(man, validDesc); err != nil {
			t.Fatalf("expected valid describe scopes, got: %v", err)
		}

		errCases := []struct {
			name    string
			tools   []abi.ToolSpec
			wantSub string
		}{
			{"empty scopes", []abi.ToolSpec{{Name: "t"}}, "at least one scope"},
			{"undeclared required", []abi.ToolSpec{{Name: "t", Scopes: []string{"admin"}}}, "undeclared scope"},
			{"undeclared optional", []abi.ToolSpec{{Name: "t", Scopes: []string{"query:read"}, OptionalScopes: []string{"admin"}}}, "undeclared optional scope"},
			{"duplicate required", []abi.ToolSpec{{Name: "t", Scopes: []string{"query:read", "query:read"}}}, "duplicate scope"},
			{"duplicate optional", []abi.ToolSpec{{Name: "t", Scopes: []string{"query:read"}, OptionalScopes: []string{"query:write", "query:write"}}}, "duplicate optional scope"},
			{"overlap required and optional", []abi.ToolSpec{{Name: "t", Scopes: []string{"query:read"}, OptionalScopes: []string{"query:read"}}}, "duplicates required scope"},
			{"invalid syntax", []abi.ToolSpec{{Name: "t", Scopes: []string{"*:read"}}}, "invalid scope"},
		}
		for _, tc := range errCases {
			t.Run(tc.name, func(t *testing.T) {
				err := policy.ValidateDescribeScopes(man, abi.DescribeResponse{Tools: tc.tools})
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("expected error containing %q, got: %v", tc.wantSub, err)
				}
			})
		}
	})

	t.Run("CheckCapabilities allows partial scope grants but rejects invalid manifest scopes", func(t *testing.T) {
		man := bundle.Manifest{
			Capabilities: bundle.Capabilities{
				Tools: bundle.ToolsCapability{Scopes: []string{"read", "write", "delete"}},
			},
		}
		mod := policy.ModulePolicy{
			EffectiveTools: policy.DefaultEffectiveToolsPolicy(),
		}
		if err := policy.CheckCapabilities(man, mod); err != nil {
			t.Fatalf("CheckCapabilities should allow full manifest scopes under ro policy: %v", err)
		}

		badMan := bundle.Manifest{
			Capabilities: bundle.Capabilities{
				Tools: bundle.ToolsCapability{Scopes: []string{"*:read"}},
			},
		}
		if err := policy.CheckCapabilities(badMan, mod); err == nil || !strings.Contains(err.Error(), "capabilities.tools.scopes") {
			t.Fatalf("expected invalid manifest scope error, got: %v", err)
		}
	})
}

func TestMiddlewarePolicyParsingAndMatcher(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, pubPath, err := bundle.GenerateKeyPair(dir, "k1")
	if err != nil {
		t.Fatal(err)
	}
	parsePol := func(t *testing.T, body string) (*policy.Policy, error) {
		t.Helper()
		full := fmt.Sprintf("version: \"1\"\ntrusted_keys:\n  k1:\n    algorithm: ed25519\n    public_key_file: %q\n%s", pubPath, body)
		return policy.Parse([]byte(full), "/repo/configs")
	}

	t.Run("parses context, defaults.middleware, middlewares, pipeline, and ApplyEagerInitOverride", func(t *testing.T) {
		raw := `context:
  defaults:
    tenant_id: "acme"
    subject: "alice"
    roles: ["analyst", "dev"]
    model_tier: "external"
  trusted_headers:
    enabled: false
    roles: "X-MCP-Roles"
  state:
    max_state_bytes: 32768
    max_state_keys: 64
    max_taints: 16
    session_idle_ttl: "15m"
defaults:
  middleware:
    init_mode: "lazy"
    min_warm: 0
    pool_size: 6
    idle_timeout: "2m"
    max_memory_mb: 64
    recycle_memory_mb: 32
    call_timeout: "250ms"
    drain_timeout: "5s"
modules:
  confluence:
    bundle: "../dist/confl-mcp.mcpw"
    tags: ["docs", "wiki"]
middlewares:
  ks:
    builtin: "kill_switch"
    config:
      read_only: true
  dry_run:
    bundle: "../dist/mw-dry-run.mcpwm"
    failure_policy: "fail_open"
    limits:
      min_warm: 1
      idle_timeout: "0s"
pipeline:
  - middleware: "ks"
  - middleware: "dry_run"
    instance_id: "confl_dry"
    failure_policy: "require_approval"
    match:
      modules: ["confluence"]
      tools: ["confluence_*"]
      scopes: ["*:write", "*:delete"]
      tags: ["docs"]
      roles: ["analyst"]
      tenants: ["acme"]
      model_tiers: ["external"]
      args:
        - path: "meta.space"
          in: ["PROD", "FIN"]
        - path: "dry"
          equals: false
        - path: "title"
          glob: "RFC-*"
        - path: "reason"
          exists: true
`
		pol, pErr := parsePol(t, raw)
		if pErr != nil {
			t.Fatalf("Parse failed: %v", pErr)
		}
		if pol.Context.EffectiveState.MaxStateBytes != 32768 || pol.Context.EffectiveState.SessionIdleTTL != 15*time.Minute {
			t.Fatalf("unexpected EffectiveState: %+v", pol.Context.EffectiveState)
		}
		if !slices.Equal(pol.Modules["confluence"].Tags, []string{"docs", "wiki"}) {
			t.Fatalf("unexpected module tags: %v", pol.Modules["confluence"].Tags)
		}
		dr := pol.Middlewares["dry_run"]
		if dr.Bundle != "/repo/dist/mw-dry-run.mcpwm" {
			t.Fatalf("unexpected resolved bundle path: %s", dr.Bundle)
		}
		if dr.EffectiveLimits.InitMode != "lazy" || dr.EffectiveLimits.MinWarm != 1 || dr.EffectiveLimits.PoolSize != 6 || dr.EffectiveLimits.IdleTimeout != 0 {
			t.Fatalf("unexpected dry_run effective limits: %+v", dr.EffectiveLimits)
		}
		if pol.Pipeline[0].EffectiveInstanceID != "ks" || pol.Pipeline[0].EffectiveFailurePolicy != "fail_closed" {
			t.Fatalf("unexpected step 0 defaults: %+v", pol.Pipeline[0])
		}
		if pol.Pipeline[1].EffectiveInstanceID != "confl_dry" || pol.Pipeline[1].EffectiveFailurePolicy != "require_approval" {
			t.Fatalf("unexpected step 1 overrides: %+v", pol.Pipeline[1])
		}

		// Matcher tests (dynamic match.args + catalog mode)
		meta := abi.MWCallMeta{TenantID: "acme", Roles: []string{"analyst"}, ModelTier: "external"}
		tool := policy.MatchToolInfo{
			ExposedName:     "confluence_add_comment",
			RawName:         "add_comment",
			ModuleID:        "confluence",
			EffectiveScopes: []string{"comments:write"},
			Tags:            []string{"docs"},
		}
		if policy.MatchStepForCatalog(pol.Pipeline[1], meta, tool) {
			t.Fatal("expected MatchStepForCatalog to skip step with match.args")
		}
		if !policy.MatchStepForCatalog(pol.Pipeline[0], meta, tool) {
			t.Fatal("expected MatchStepForCatalog to match empty match step")
		}
		matchArgs := json.RawMessage(`{"meta":{"space":"PROD"},"dry":false,"title":"RFC-123","reason":"audit"}`)
		if !policy.MatchStep(pol.Pipeline[1], meta, tool, matchArgs) {
			t.Fatal("expected MatchStep to match valid args")
		}
		mismatchArgs := json.RawMessage(`{"meta":{"space":"DEV"},"dry":false,"title":"RFC-123","reason":"audit"}`)
		if policy.MatchStep(pol.Pipeline[1], meta, tool, mismatchArgs) {
			t.Fatal("expected MatchStep to reject mismatched nested arg")
		}

		pol.ApplyEagerInitOverride()
		if pol.Middlewares["dry_run"].EffectiveLimits.InitMode != "eager" || pol.Defaults.EffectiveMiddleware.InitMode != "eager" {
			t.Fatalf("ApplyEagerInitOverride did not update InitMode")
		}
	})

	t.Run("validation rejects invalid middleware and pipeline definitions", func(t *testing.T) {
		invalidCases := []struct {
			name    string
			yaml    string
			wantSub string
		}{
			{
				name: "both bundle and builtin",
				yaml: `middlewares:
  bad:
    bundle: "a.mcpwm"
    builtin: "kill_switch"
`,
				wantSub: "exactly one of bundle or builtin",
			},
			{
				name: "unknown builtin",
				yaml: `middlewares:
  bad:
    builtin: "unknown_mw"
`,
				wantSub: "unsupported builtin",
			},
			{
				name: "min_warm > pool_size",
				yaml: `middlewares:
  bad:
    builtin: "kill_switch"
    limits:
      min_warm: 5
      pool_size: 2
`,
				wantSub: "min_warm",
			},
			{
				name: "recycle_memory_mb > max_memory_mb",
				yaml: `middlewares:
  bad:
    builtin: "kill_switch"
    limits:
      max_memory_mb: 32
      recycle_memory_mb: 64
`,
				wantSub: "recycle_memory_mb",
			},
			{
				name: "duplicate pipeline instance_id",
				yaml: `middlewares:
  ks:
    builtin: "kill_switch"
pipeline:
  - middleware: "ks"
  - middleware: "ks"
`,
				wantSub: "duplicate instance_id",
			},
			{
				name: "unknown pipeline middleware",
				yaml: `pipeline:
  - middleware: "missing"
`,
				wantSub: "unknown middleware",
			},
			{
				name: "arg match with multiple predicates",
				yaml: `middlewares:
  ks:
    builtin: "kill_switch"
pipeline:
  - middleware: "ks"
    match:
      args:
        - path: "a"
          equals: "x"
          glob: "x*"
`,
				wantSub: "exactly one predicate",
			},
			{
				name: "arg match with invalid dot path",
				yaml: `middlewares:
  ks:
    builtin: "kill_switch"
pipeline:
  - middleware: "ks"
    match:
      args:
        - path: "a..b"
          exists: true
`,
				wantSub: "empty segment",
			},
		}

		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, pErr := parsePol(t, tc.yaml); pErr == nil || !strings.Contains(pErr.Error(), tc.wantSub) {
					t.Fatalf("expected error containing %q, got: %v", tc.wantSub, pErr)
				}
			})
		}
	})
}

func TestParseBytesCloneBindPathVarsAndModuleInitLimits(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, pubPath, err := bundle.GenerateKeyPair(dir, "k1")
	if err != nil {
		t.Fatal(err)
	}
	workA := filepath.Join(dir, "work-a")
	workASub := filepath.Join(workA, "sub")
	workB := filepath.Join(dir, "work-b")
	workBSub := filepath.Join(workB, "sub")
	if mkErr := os.MkdirAll(workASub, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	if mkErr := os.MkdirAll(workBSub, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}

	raw := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
defaults:
  init_mode: "lazy"
  idle_timeout: "5m"
modules:
  sandbox:
    bundle: "mod.mcpw"
    config:
      ENDPOINT:
        value: "${WORK_DIR}/api"
    secrets:
      TOKEN:
        from_provider: "${WORK_DIR}_TOK"
    http:
      allowed_domains:
        - "api.example.com"
    fs:
      mounts:
        - host_path: "${WORK_DIR}"
          guest_path: "/work"
          mode: "rw"
        - host_path: "${WORK_DIR}/sub"
          guest_path: "/sub"
          mode: "ro"
  eager_mod:
    bundle: "eager.mcpw"
    limits:
      init_mode: "eager"
      idle_timeout: "0s"
`, pubPath)

	t.Run("ParseBytes fails closed on unresolved path var without SkipMountHostCheck", func(t *testing.T) {
		if _, pErr := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{}); pErr == nil || !strings.Contains(pErr.Error(), "unresolved path variable") {
			t.Fatalf("expected unresolved path variable error, got: %v", pErr)
		}
	})

	t.Run("ParseBytes with PathVars binds mounts directly", func(t *testing.T) {
		pol, pErr := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{
			PathVars: map[string]string{"WORK_DIR": workA},
		})
		if pErr != nil {
			t.Fatalf("ParseBytes with PathVars: %v", pErr)
		}
		if pol.Modules["sandbox"].FS.Mounts[0].HostPath != workA {
			t.Fatalf("expected bound mount %q, got %q", workA, pol.Modules["sandbox"].FS.Mounts[0].HostPath)
		}
		if pol.Modules["sandbox"].FS.Mounts[1].HostPath != workASub {
			t.Fatalf("expected bound sub mount %q, got %q", workASub, pol.Modules["sandbox"].FS.Mounts[1].HostPath)
		}
	})

	t.Run("Clone, BindPathVars isolation, non-mount injection guard, and init_mode/idle_timeout", func(t *testing.T) {
		basePol, pErr := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{SkipMountHostCheck: true})
		if pErr != nil {
			t.Fatalf("ParseBytes(SkipMountHostCheck): %v", pErr)
		}
		if basePol.Defaults.EffectiveInitMode != policy.ModuleInitModeLazy || basePol.Defaults.IdleTimeoutDuration != 5*time.Minute {
			t.Fatalf("unexpected defaults init/idle: %+v", basePol.Defaults)
		}
		sb := basePol.Modules["sandbox"]
		if sb.EffectiveLimits.InitMode != policy.ModuleInitModeLazy || sb.EffectiveLimits.IdleTimeout != 5*time.Minute {
			t.Fatalf("unexpected sandbox limits: %+v", sb.EffectiveLimits)
		}
		eg := basePol.Modules["eager_mod"]
		if eg.EffectiveLimits.InitMode != policy.ModuleInitModeEager || eg.EffectiveLimits.IdleTimeout != 0 {
			t.Fatalf("unexpected eager_mod limits: %+v", eg.EffectiveLimits)
		}

		// BindPathVars clones without mutating basePol.
		polA, errA := basePol.BindPathVars(map[string]string{"WORK_DIR": workA})
		if errA != nil {
			t.Fatalf("BindPathVars A: %v", errA)
		}
		polB, errB := basePol.BindPathVars(map[string]string{"WORK_DIR": workB})
		if errB != nil {
			t.Fatalf("BindPathVars B: %v", errB)
		}
		if basePol.Modules["sandbox"].FS.Mounts[0].HostPath != "${WORK_DIR}" {
			t.Fatalf("BindPathVars mutated basePol: %q", basePol.Modules["sandbox"].FS.Mounts[0].HostPath)
		}
		if polA.Modules["sandbox"].FS.Mounts[0].HostPath != workA {
			t.Fatalf("unexpected polA mount: %q", polA.Modules["sandbox"].FS.Mounts[0].HostPath)
		}
		if polB.Modules["sandbox"].FS.Mounts[0].HostPath != workB {
			t.Fatalf("unexpected polB mount: %q", polB.Modules["sandbox"].FS.Mounts[0].HostPath)
		}

		// Placeholders in config/secrets/bundle/domains are never substituted.
		if polA.Modules["sandbox"].Config["ENDPOINT"].Value != "${WORK_DIR}/api" {
			t.Fatalf("BindPathVars must not expand config values, got %q", polA.Modules["sandbox"].Config["ENDPOINT"].Value)
		}
		if polA.Modules["sandbox"].Secrets["TOKEN"].FromProvider != "${WORK_DIR}_TOK" {
			t.Fatalf("BindPathVars must not expand secret keys, got %q", polA.Modules["sandbox"].Secrets["TOKEN"].FromProvider)
		}

		// Clone isolation + ApplyEagerInitOverride.
		cloned := polA.Clone()
		cloned.ApplyEagerInitOverride()
		if cloned.Defaults.EffectiveInitMode != policy.ModuleInitModeEager || cloned.Modules["sandbox"].EffectiveLimits.InitMode != policy.ModuleInitModeEager {
			t.Fatal("ApplyEagerInitOverride did not switch modules to eager")
		}
		if polA.Modules["sandbox"].EffectiveLimits.InitMode != policy.ModuleInitModeLazy {
			t.Fatal("Clone did not isolate EffectiveLimits from ApplyEagerInitOverride")
		}
	})

	t.Run("BindPathVars rejects missing var, traversal, and missing dir", func(t *testing.T) {
		pol, pErr := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{SkipMountHostCheck: true})
		if pErr != nil {
			t.Fatal(pErr)
		}
		if _, err := pol.BindPathVars(map[string]string{}); err == nil || !strings.Contains(err.Error(), "unresolved") {
			t.Fatalf("expected unresolved error, got: %v", err)
		}
		if _, err := pol.BindPathVars(map[string]string{"WORK_DIR": filepath.Join(dir, "does-not-exist")}); err == nil {
			t.Fatal("expected error for non-existent directory")
		}

		traversalRaw := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
modules:
  sandbox:
    bundle: "mod.mcpw"
    fs:
      mounts:
        - host_path: "${WORK_DIR}/../escape"
          guest_path: "/work"
          mode: "rw"
`, pubPath)
		travPol, tErr := policy.ParseBytes([]byte(traversalRaw), dir, policy.LoadOptions{SkipMountHostCheck: true})
		if tErr != nil {
			t.Fatal(tErr)
		}
		if _, err := travPol.BindPathVars(map[string]string{"WORK_DIR": workA}); err == nil || !strings.Contains(err.Error(), "traversal") {
			t.Fatalf("expected traversal rejection, got: %v", err)
		}
	})

	t.Run("rejects invalid init_mode and negative idle_timeout", func(t *testing.T) {
		badInit := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
defaults:
  init_mode: "bogus"
`, pubPath)
		if _, err := policy.ParseBytes([]byte(badInit), dir, policy.LoadOptions{}); err == nil || !strings.Contains(err.Error(), "init_mode") {
			t.Fatalf("expected invalid init_mode error, got: %v", err)
		}

		badIdle := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
modules:
  m:
    bundle: "m.mcpw"
    limits:
      idle_timeout: "-1s"
`, pubPath)
		if _, err := policy.ParseBytes([]byte(badIdle), dir, policy.LoadOptions{}); err == nil || !strings.Contains(err.Error(), "idle_timeout") {
			t.Fatalf("expected invalid idle_timeout error, got: %v", err)
		}
	})
}

func TestDiffCapabilitiesStructured(t *testing.T) {
	t.Parallel()

	fullManifest := bundle.Manifest{
		SchemaVersion: "1",
		Kind:          bundle.KindTool,
		Name:          "plugin-x",
		Version:       "1.2.0",
		ABIVersion:    1,
		Capabilities: bundle.Capabilities{
			HTTP: bundle.HTTPCapability{
				Domains:          []string{"api.github.com", "*.slack.com"},
				DomainFromConfig: []string{"ENTERPRISE_URL"},
				AuthProfiles:     []string{"gh_bearer"},
			},
			Config: bundle.ConfigCapability{
				Required: []string{"ENTERPRISE_URL"},
			},
			Secrets: bundle.SecretsCapability{
				ExposeToGuest: []string{"WEBHOOK_SECRET"},
			},
			FS: bundle.FSCapability{
				Mounts: []bundle.FSMountCapability{
					{GuestPath: "/work", Mode: "rw"},
					{GuestPath: "/cache", Mode: "ro", Optional: true},
				},
			},
			Tools: bundle.ToolsCapability{
				Scopes: []string{"repo:write", "repo:read"},
			},
		},
	}

	grantedMod := policy.ModulePolicy{
		Config: map[string]policy.ConfigSpec{
			"ENTERPRISE_URL": {Value: "https://git.corp.local"},
		},
		Secrets: map[string]policy.SecretSpec{
			"WEBHOOK_SECRET": {FromProvider: "WH_SEC", ExposeToGuest: true},
		},
		HTTP: policy.HTTPPolicy{
			AllowedDomains: []string{"api.github.com", "*.slack.com", "git.corp.local"},
			AuthProfiles: map[string]policy.AuthProfile{
				"gh_bearer": {Type: "bearer", TokenSecret: "GH_TOK", AllowedDomains: []string{"api.github.com"}},
			},
		},
		FS: policy.FSPolicy{
			Mounts: []policy.FSMount{{HostPath: "/tmp/w", GuestPath: "/work", Mode: "rw"}},
		},
		EffectiveTools: policy.EffectiveToolsPolicy{
			AllowedScopes: []string{"read", "*:read", "write", "*:write"},
		},
	}

	t.Run("new install against empty ModulePolicy reports all required capabilities", func(t *testing.T) {
		diff := policy.DiffCapabilities(fullManifest, policy.ModulePolicy{})
		if !diff.HasEscalations {
			t.Fatal("expected HasEscalations=true against empty policy")
		}
		if !slices.Equal(diff.AddedHTTPDomains, []string{"*.slack.com", "api.github.com"}) {
			t.Fatalf("unexpected AddedHTTPDomains: %v", diff.AddedHTTPDomains)
		}
		if !slices.Equal(diff.AddedDomainFromConfig, []string{"ENTERPRISE_URL"}) {
			t.Fatalf("unexpected AddedDomainFromConfig: %v", diff.AddedDomainFromConfig)
		}
		if !slices.Equal(diff.AddedAuthProfiles, []string{"gh_bearer"}) {
			t.Fatalf("unexpected AddedAuthProfiles: %v", diff.AddedAuthProfiles)
		}
		if !slices.Equal(diff.AddedRequiredConfig, []string{"ENTERPRISE_URL"}) {
			t.Fatalf("unexpected AddedRequiredConfig: %v", diff.AddedRequiredConfig)
		}
		if !slices.Equal(diff.AddedExposedSecrets, []string{"WEBHOOK_SECRET"}) {
			t.Fatalf("unexpected AddedExposedSecrets: %v", diff.AddedExposedSecrets)
		}
		if len(diff.AddedFSMounts) != 1 || diff.AddedFSMounts[0].GuestPath != "/work" || diff.AddedFSMounts[0].Mode != "rw" {
			t.Fatalf("unexpected AddedFSMounts: %+v", diff.AddedFSMounts)
		}
		if !slices.Equal(diff.AddedToolScopes, []string{"repo:read", "repo:write"}) {
			t.Fatalf("unexpected AddedToolScopes: %v", diff.AddedToolScopes)
		}
	})

	t.Run("update without escalations yields HasEscalations=false", func(t *testing.T) {
		diff := policy.DiffCapabilities(fullManifest, grantedMod)
		if diff.HasEscalations {
			t.Fatalf("expected no escalations, got: %+v", diff)
		}
	})

	t.Run("detects ro->rw mount upgrade, new scope, new domain, and invalid entries", func(t *testing.T) {
		roMod := grantedMod
		roMod.FS.Mounts = []policy.FSMount{{HostPath: "/tmp/w", GuestPath: "/work", Mode: "ro"}}
		roMod.EffectiveTools = policy.DefaultEffectiveToolsPolicy()

		man := fullManifest
		man.Capabilities.HTTP.Domains = append(slices.Clone(man.Capabilities.HTTP.Domains), "evil.com", "bad:host")
		man.Capabilities.Tools.Scopes = append(slices.Clone(man.Capabilities.Tools.Scopes), "*:bad")

		diff := policy.DiffCapabilities(man, roMod)
		if !diff.HasEscalations {
			t.Fatal("expected HasEscalations=true")
		}
		if !slices.Equal(diff.AddedHTTPDomains, []string{"evil.com"}) {
			t.Fatalf("unexpected AddedHTTPDomains: %v", diff.AddedHTTPDomains)
		}
		if len(diff.AddedFSMounts) != 1 || diff.AddedFSMounts[0].Mode != "rw" {
			t.Fatalf("expected /work rw mount escalation, got: %+v", diff.AddedFSMounts)
		}
		if !slices.Equal(diff.AddedToolScopes, []string{"repo:write"}) {
			t.Fatalf("expected repo:write in AddedToolScopes, got: %v", diff.AddedToolScopes)
		}
		if !slices.Equal(diff.InvalidEntries, []string{"*:bad", "bad:host"}) {
			t.Fatalf("unexpected InvalidEntries: %v", diff.InvalidEntries)
		}
	})
}

func TestDiscoveryPolicyParsingCloneAndValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, pubPath, err := bundle.GenerateKeyPair(dir, "k1")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("defaults when discovery section is omitted", func(t *testing.T) {
		raw := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
`, pubPath)
		pol, pErr := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{})
		if pErr != nil {
			t.Fatalf("ParseBytes: %v", pErr)
		}
		if pol.Discovery.Enabled || pol.Discovery.DefaultLimit != 5 || pol.Discovery.MaxLimit != 20 {
			t.Fatalf("unexpected discovery defaults: %+v", pol.Discovery)
		}
	})

	t.Run("parses discovery, module keywords, tool_keywords, and isolates via Clone", func(t *testing.T) {
		raw := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
discovery:
  enabled: true
  pinned_tools:
    - "quickjs_*"
    - "hello_hello_world"
  default_limit: 7
  max_limit: 30
modules:
  gitlab:
    bundle: "gitlab.mcpw"
    tags: ["git"]
    keywords: ["мердж", "репозиторий"]
    tool_keywords:
      get_merge_request_diffs: ["diff", "дифф"]
`, pubPath)
		pol, pErr := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{})
		if pErr != nil {
			t.Fatalf("ParseBytes: %v", pErr)
		}
		if !pol.Discovery.Enabled || pol.Discovery.DefaultLimit != 7 || pol.Discovery.MaxLimit != 30 {
			t.Fatalf("unexpected discovery config: %+v", pol.Discovery)
		}
		if !policy.MatchPinnedTool(pol.Discovery.PinnedTools, "quickjs_eval") || !policy.MatchPinnedTool(pol.Discovery.PinnedTools, "hello_hello_world") {
			t.Fatal("expected MatchPinnedTool to match configured globs")
		}
		if policy.MatchPinnedTool(pol.Discovery.PinnedTools, "gitlab_get_issue") {
			t.Fatal("unexpected MatchPinnedTool match for gitlab_get_issue")
		}

		cloned := pol.Clone()
		cloned.Discovery.PinnedTools[0] = "mutated"
		cloned.Modules["gitlab"].Keywords[0] = "mutated"
		cloned.Modules["gitlab"].ToolKeywords["get_merge_request_diffs"][0] = "mutated"

		if pol.Discovery.PinnedTools[0] != "quickjs_*" || pol.Modules["gitlab"].Keywords[0] != "мердж" || pol.Modules["gitlab"].ToolKeywords["get_merge_request_diffs"][0] != "diff" {
			t.Fatal("Clone did not deeply isolate Discovery or Keywords")
		}
	})

	t.Run("rejects invalid discovery limits and pinned_tools globs", func(t *testing.T) {
		cases := []struct {
			name string
			disc string
		}{
			{"empty pinned_tools", "discovery:\n  enabled: true\n  pinned_tools: [\"\"]\n"},
			{"bad glob", "discovery:\n  enabled: true\n  pinned_tools: [\"[bad\"]\n"},
			{"negative default_limit", "discovery:\n  default_limit: -1\n"},
			{"default_limit > max_limit", "discovery:\n  default_limit: 25\n  max_limit: 20\n"},
			{"max_limit > 100", "discovery:\n  max_limit: 101\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				raw := fmt.Sprintf("version: \"1\"\ntrusted_keys:\n  k1:\n    algorithm: ed25519\n    public_key_file: %q\n%s", pubPath, tc.disc)
				if _, pErr := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{}); pErr == nil {
					t.Fatalf("expected validation error for %s", tc.name)
				}
			})
		}
	})
}

func TestApprovalPolicyValidationInheritanceCloneAndRequiresApproval(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, pubPath, err := bundle.GenerateKeyPair(dir, "k1")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("TC-HITL-POL-01 validates approval_scopes and approval_tools patterns", func(t *testing.T) {
		validYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
defaults:
  tools:
    mode: "rw"
    approval_scopes: ["*:write", "write", "*:delete", "delete"]
    approval_tools: ["edit_note", "drop_*"]
modules:
  app:
    bundle: "app.mcpw"
    tools:
      approval_scopes: ["notes:write"]
      approval_tools: ["delete_*"]
`, pubPath)
		if _, pErr := policy.ParseBytes([]byte(validYAML), dir, policy.LoadOptions{}); pErr != nil {
			t.Fatalf("expected valid approval policy, got: %v", pErr)
		}

		badCases := []struct {
			name  string
			tools string
		}{
			{"defaults bad approval_scopes uppercase", "defaults:\n  tools:\n    approval_scopes: [\"Notes:Write\"]\n"},
			{"defaults empty approval_scopes pattern", "defaults:\n  tools:\n    approval_scopes: [\"\"]\n"},
			{"defaults invalid glob approval_scopes", "defaults:\n  tools:\n    approval_scopes: [\"[bad\"]\n"},
			{"defaults approval_tools slash", "defaults:\n  tools:\n    approval_tools: [\"a/b\"]\n"},
			{"defaults approval_tools whitespace", "defaults:\n  tools:\n    approval_tools: [\"edit note\"]\n"},
			{"defaults empty approval_tools pattern", "defaults:\n  tools:\n    approval_tools: [\"\"]\n"},
			{"defaults invalid glob approval_tools", "defaults:\n  tools:\n    approval_tools: [\"[bad\"]\n"},
			{"module bad approval_scopes", "modules:\n  app:\n    bundle: \"app.mcpw\"\n    tools:\n      approval_scopes: [\"BAD:SCOPE\"]\n"},
			{"module bad approval_tools", "modules:\n  app:\n    bundle: \"app.mcpw\"\n    tools:\n      approval_tools: [\"bad/tool\"]\n"},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				raw := fmt.Sprintf("version: \"1\"\ntrusted_keys:\n  k1:\n    algorithm: ed25519\n    public_key_file: %q\n%s", pubPath, tc.tools)
				if _, pErr := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{}); pErr == nil {
					t.Fatalf("expected validation error for %s", tc.name)
				}
			})
		}
	})

	t.Run("TC-HITL-POL-02 inheritance, explicit empty reset, nil vs empty Clone preservation, backward compat", func(t *testing.T) {
		raw := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
defaults:
  tools:
    mode: "rw"
    approval_scopes: ["*:write", "write"]
    approval_tools: ["edit_note"]
modules:
  inherit_mod:
    bundle: "inherit.mcpw"
  override_mod:
    bundle: "override.mcpw"
    tools:
      approval_scopes: ["billing:write"]
      approval_tools: ["charge_*"]
  reset_mod:
    bundle: "reset.mcpw"
    tools:
      approval_scopes: []
      approval_tools: []
`, pubPath)
		pol, pErr := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{})
		if pErr != nil {
			t.Fatalf("ParseBytes: %v", pErr)
		}

		// Inheritance (nil -> inherits defaults).
		inheritMod := pol.Modules["inherit_mod"]
		if inheritMod.Tools.ApprovalScopes != nil || inheritMod.Tools.ApprovalTools != nil {
			t.Fatalf("expected nil raw approval slices for inherit_mod, got %+v", inheritMod.Tools)
		}
		if !slices.Equal(inheritMod.EffectiveTools.ApprovalScopes, []string{"*:write", "write"}) {
			t.Fatalf("inherit_mod EffectiveTools.ApprovalScopes = %v", inheritMod.EffectiveTools.ApprovalScopes)
		}
		if !slices.Equal(inheritMod.EffectiveTools.ApprovalTools, []string{"edit_note"}) {
			t.Fatalf("inherit_mod EffectiveTools.ApprovalTools = %v", inheritMod.EffectiveTools.ApprovalTools)
		}

		// Explicit override.
		overrideMod := pol.Modules["override_mod"]
		if !slices.Equal(overrideMod.EffectiveTools.ApprovalScopes, []string{"billing:write"}) {
			t.Fatalf("override_mod EffectiveTools.ApprovalScopes = %v", overrideMod.EffectiveTools.ApprovalScopes)
		}
		if !slices.Equal(overrideMod.EffectiveTools.ApprovalTools, []string{"charge_*"}) {
			t.Fatalf("override_mod EffectiveTools.ApprovalTools = %v", overrideMod.EffectiveTools.ApprovalTools)
		}

		// Explicit reset ([] clears defaults).
		resetMod := pol.Modules["reset_mod"]
		if resetMod.Tools.ApprovalScopes == nil || len(resetMod.Tools.ApprovalScopes) != 0 {
			t.Fatalf("expected non-nil empty raw ApprovalScopes for reset_mod, got %#v", resetMod.Tools.ApprovalScopes)
		}
		if resetMod.EffectiveTools.ApprovalScopes == nil || len(resetMod.EffectiveTools.ApprovalScopes) != 0 {
			t.Fatalf("expected non-nil empty EffectiveTools.ApprovalScopes for reset_mod, got %#v", resetMod.EffectiveTools.ApprovalScopes)
		}
		if resetMod.EffectiveTools.ApprovalTools == nil || len(resetMod.EffectiveTools.ApprovalTools) != 0 {
			t.Fatalf("expected non-nil empty EffectiveTools.ApprovalTools for reset_mod, got %#v", resetMod.EffectiveTools.ApprovalTools)
		}
		if req, rule := resetMod.EffectiveTools.RequiresApproval("edit_note", []string{"notes:write"}); req || rule != "" {
			t.Fatalf("expected reset_mod RequiresApproval=false, got (%v, %q)", req, rule)
		}

		// Clone preserves nil vs non-nil empty AND isolates mutations.
		cloned := pol.Clone()
		if cloned.Modules["inherit_mod"].Tools.ApprovalScopes != nil {
			t.Fatal("Clone turned nil ApprovalScopes into non-nil")
		}
		if cloned.Modules["reset_mod"].Tools.ApprovalScopes == nil || len(cloned.Modules["reset_mod"].Tools.ApprovalScopes) != 0 {
			t.Fatal("Clone did not preserve non-nil empty ApprovalScopes")
		}
		if cloned.Modules["reset_mod"].EffectiveTools.ApprovalScopes == nil || len(cloned.Modules["reset_mod"].EffectiveTools.ApprovalScopes) != 0 {
			t.Fatal("Clone did not preserve non-nil empty EffectiveTools.ApprovalScopes")
		}
		cloned.Defaults.Tools.ApprovalScopes[0] = "mutated"
		cloned.Defaults.Tools.ApprovalTools[0] = "mutated"
		cloned.Defaults.EffectiveTools.ApprovalScopes[0] = "mutated"
		cloned.Defaults.EffectiveTools.ApprovalTools[0] = "mutated"
		cloned.Modules["override_mod"].EffectiveTools.ApprovalScopes[0] = "mutated"
		cloned.Modules["override_mod"].EffectiveTools.ApprovalTools[0] = "mutated"
		if pol.Defaults.Tools.ApprovalScopes[0] != "*:write" || pol.Defaults.Tools.ApprovalTools[0] != "edit_note" {
			t.Fatal("Clone did not isolate Defaults.Tools approval slices")
		}
		if pol.Defaults.EffectiveTools.ApprovalScopes[0] != "*:write" || pol.Defaults.EffectiveTools.ApprovalTools[0] != "edit_note" {
			t.Fatal("Clone did not isolate Defaults.EffectiveTools approval slices")
		}
		if pol.Modules["override_mod"].EffectiveTools.ApprovalScopes[0] != "billing:write" || pol.Modules["override_mod"].EffectiveTools.ApprovalTools[0] != "charge_*" {
			t.Fatal("Clone did not isolate module EffectiveTools approval slices")
		}

		// Backward compatibility when approval_* omitted.
		plainYAML := fmt.Sprintf("version: \"1\"\ntrusted_keys:\n  k1:\n    algorithm: ed25519\n    public_key_file: %q\nmodules:\n  plain:\n    bundle: \"plain.mcpw\"\n", pubPath)
		plainPol, plainErr := policy.ParseBytes([]byte(plainYAML), dir, policy.LoadOptions{})
		if plainErr != nil {
			t.Fatalf("ParseBytes plain: %v", plainErr)
		}
		if req, rule := plainPol.Modules["plain"].EffectiveTools.RequiresApproval("any_tool", []string{"notes:write"}); req || rule != "" {
			t.Fatalf("expected plain policy RequiresApproval=(false,\"\"), got (%v, %q)", req, rule)
		}
	})

	t.Run("TC-HITL-POL-03 RequiresApproval precedence, EvaluateTool deny priority, and ApplyReadOnlyOverride", func(t *testing.T) {
		raw := fmt.Sprintf(`version: "1"
trusted_keys:
  k1:
    algorithm: ed25519
    public_key_file: %q
defaults:
  tools:
    mode: "rw"
    denied_tools: ["forbidden_write"]
    denied_scopes: ["secrets:write"]
    approval_scopes: ["*:write", "write"]
    approval_tools: ["edit_note"]
modules:
  notes:
    bundle: "notes.mcpw"
`, pubPath)
		pol, pErr := policy.ParseBytes([]byte(raw), dir, policy.LoadOptions{})
		if pErr != nil {
			t.Fatalf("ParseBytes: %v", pErr)
		}
		eff := pol.Modules["notes"].EffectiveTools

		// Tool rule matches before scope rule.
		if req, rule := eff.RequiresApproval("edit_note", []string{"notes:write"}); !req || rule != "tool:edit_note" {
			t.Fatalf("expected (true, tool:edit_note), got (%v, %q)", req, rule)
		}
		if req, rule := eff.RequiresApproval("create_note", []string{"notes:write"}); !req || rule != "scope:*:write" {
			t.Fatalf("expected (true, scope:*:write), got (%v, %q)", req, rule)
		}
		if req, rule := eff.RequiresApproval("read_note", []string{"notes:read"}); req || rule != "" {
			t.Fatalf("expected (false, \"\"), got (%v, %q)", req, rule)
		}

		// Denied tools/scopes rejected by EvaluateTool regardless of approval_* rules.
		if dec := policy.EvaluateTool(abi.ToolSpec{Name: "forbidden_write", Scopes: []string{"notes:write"}}, eff); dec.Allowed || dec.Reason != "denied_tools" {
			t.Fatalf("expected denied_tools rejection, got %+v", dec)
		}
		if dec := policy.EvaluateTool(abi.ToolSpec{Name: "write_secret", Scopes: []string{"secrets:write"}}, eff); dec.Allowed || dec.Reason != "scope_denied" {
			t.Fatalf("expected scope_denied rejection, got %+v", dec)
		}

		// ApplyReadOnlyOverride preserves ApprovalScopes and ApprovalTools.
		pol.ApplyReadOnlyOverride()
		roEff := pol.Modules["notes"].EffectiveTools
		if !roEff.ReadOnlyOverride {
			t.Fatal("expected ReadOnlyOverride=true")
		}
		if !slices.Equal(roEff.ApprovalScopes, []string{"*:write", "write"}) || !slices.Equal(roEff.ApprovalTools, []string{"edit_note"}) {
			t.Fatalf("ApplyReadOnlyOverride dropped approval rules: %+v", roEff)
		}
		if req, rule := roEff.RequiresApproval("edit_note", []string{"notes:read"}); !req || rule != "tool:edit_note" {
			t.Fatalf("expected tool approval rule preserved under ReadOnlyOverride, got (%v, %q)", req, rule)
		}
	})
}
