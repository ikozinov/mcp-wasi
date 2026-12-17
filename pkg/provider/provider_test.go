package provider_test

import (
	"sync"
	"testing"

	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

func TestChainProviderAndScopedResolver(t *testing.T) {
	ctx := t.Context()
	t.Setenv("ENV_ONLY_KEY", "from-env")
	t.Setenv("SHARED_KEY", "env-shadowed")
	t.Setenv("OTHER_MODULE_SECRET", "other-secret-value")
	t.Setenv("MY_HIDDEN_SECRET", "hidden-token-12345")
	t.Setenv("MY_EXPOSED_SECRET", "exposed-hmac-12345")

	mapProv := provider.NewMapProvider("map-first", map[string]string{
		"SHARED_KEY": "from-map",
	})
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

func TestMapProviderAndBuildWithExtras(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	mp := provider.NewMapProvider("", map[string]string{
		"API_KEY": "secret-123",
	})
	if mp.Name() != "map" {
		t.Fatalf("unexpected default name: %q", mp.Name())
	}

	val, found, err := mp.Resolve(ctx, "API_KEY", provider.KindSecret)
	if err != nil || !found || string(val.Value) != "secret-123" {
		t.Fatalf("unexpected resolve: %+v, found=%v, err=%v", val, found, err)
	}
	// Wipe must not mutate stored map entry.
	val.Wipe()
	val2, found, err := mp.Resolve(ctx, "API_KEY", provider.KindConfig)
	if err != nil || !found || string(val2.Value) != "secret-123" {
		t.Fatalf("Wipe corrupted stored entry: %q, found=%v, err=%v", string(val2.Value), found, err)
	}

	mp.Set("NEW_KEY", "v2")
	if v, ok, _ := mp.Resolve(ctx, "NEW_KEY", provider.KindConfig); !ok || string(v.Value) != "v2" {
		t.Fatalf("Set failed: %v, %v", v, ok)
	}
	mp.Delete("NEW_KEY")
	if _, ok, _ := mp.Resolve(ctx, "NEW_KEY", provider.KindConfig); ok {
		t.Fatal("Delete did not remove key")
	}

	// Concurrent safety under -race.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				mp.Set("RACE", "val")
			} else {
				_, _, _ = mp.Resolve(ctx, "RACE", provider.KindSecret)
			}
		}(i)
	}
	wg.Wait()

	chain, err := provider.BuildWithExtras(nil, []provider.Provider{mp}, nil)
	if err != nil {
		t.Fatalf("BuildWithExtras: %v", err)
	}
	got, ok, err := chain.Resolve(ctx, "API_KEY", provider.KindSecret)
	if err != nil || !ok || string(got.Value) != "secret-123" {
		t.Fatalf("BuildWithExtras failed to query extra provider: %v, %v, %v", got, ok, err)
	}
}
