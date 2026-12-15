package policy_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/bundle"
	"github.com/ikozinov/mcp-wasi/internal/policy"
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
