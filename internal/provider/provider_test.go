package provider_test

import (
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/policy"
	"github.com/ikozinov/mcp-wasi/internal/provider"
	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

func TestChainProviderAndScopedResolver(t *testing.T) {
	ctx := t.Context()
	t.Setenv("ENV_ONLY_KEY", "from-env")
	t.Setenv("SHARED_KEY", "env-shadowed")
	t.Setenv("OTHER_MODULE_SECRET", "other-secret-value")
	t.Setenv("MY_HIDDEN_SECRET", "hidden-token-12345")
	t.Setenv("MY_EXPOSED_SECRET", "exposed-hmac-12345")

	mapProv := &testutil.MapProvider{
		ProviderName: "map-first",
		Values: map[string]string{
			"SHARED_KEY": "from-map",
		},
	}
	envProv := provider.NewEnvProvider("host-env", "")
	chain := provider.NewChainProvider(nil, mapProv, envProv)

	// StaticConfigProvider refuses secrets.
	staticProv := provider.NewStaticConfigProvider("static", map[string]string{"K": "v"})
	if _, _, err := staticProv.Resolve(ctx, "K", provider.KindSecret); err == nil {
		t.Fatal("expected StaticConfigProvider to reject KindSecret")
	}

	modPolicy := policy.ModulePolicy{
		Config: map[string]policy.ConfigSpec{
			"CFG_FROM_MAP": {FromProvider: "SHARED_KEY"},
			"CFG_FROM_ENV": {FromProvider: "ENV_ONLY_KEY"},
			"CFG_STATIC":   {Value: "static-val"},
		},
		Secrets: map[string]policy.SecretSpec{
			"hidden_tok":  {FromProvider: "MY_HIDDEN_SECRET", ExposeToGuest: false},
			"exposed_tok": {FromProvider: "MY_EXPOSED_SECRET", ExposeToGuest: true},
		},
	}

	var loadedSecrets []string
	scoped := provider.NewScopedResolver("mod-a", modPolicy, chain, func(s string) {
		loadedSecrets = append(loadedSecrets, s)
	})

	initCfg, err := scoped.ResolveAllInitConfig(ctx)
	if err != nil {
		t.Fatalf("ResolveAllInitConfig: %v", err)
	}
	if initCfg["CFG_FROM_MAP"] != "from-map" || initCfg["CFG_FROM_ENV"] != "from-env" || initCfg["CFG_STATIC"] != "static-val" {
		t.Fatalf("unexpected resolved config: %+v", initCfg)
	}
	if initCfg["exposed_tok"] != "exposed-hmac-12345" {
		t.Fatalf("expected expose_to_guest secret in initCfg, got: %+v", initCfg)
	}
	if _, leaked := initCfg["hidden_tok"]; leaked {
		t.Fatal("Zero-Exposure secret must not appear in mcp_init config")
	}

	// config_get blocks cross-module and non-exposed secrets.
	if _, ok := scoped.ResolveGuestKey(ctx, "OTHER_MODULE_SECRET"); ok {
		t.Fatal("ScopedResolver must block undeclared cross-module key")
	}
	if _, ok := scoped.ResolveGuestKey(ctx, "hidden_tok"); ok {
		t.Fatal("ScopedResolver must block non-exposed secret from config_get")
	}
	if v, ok := scoped.ResolveGuestKey(ctx, "exposed_tok"); !ok || v != "exposed-hmac-12345" {
		t.Fatalf("expected exposed_tok via config_get, got %q, %v", v, ok)
	}

	// Host-side httpbridge resolves hidden secret cleanly.
	sec, err := scoped.ResolveSecret(ctx, "hidden_tok")
	if err != nil || sec != "hidden-token-12345" {
		t.Fatalf("ResolveSecret(hidden_tok) = %q, %v", sec, err)
	}
	if len(loadedSecrets) != 3 {
		t.Fatalf("expected 3 secret callback invocations (init + config_get + ResolveSecret), got %d", len(loadedSecrets))
	}
}
