package guard_test

import (
	"testing"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

func TestFunctionRuleSet_CanonicalizationAndPolicy(t *testing.T) {
	t.Parallel()

	base := guard.FunctionRuleSet{
		Dialect: "snowflake",
		ImmutableWriteExact: map[string]struct{}{
			"system$cancel_all_queries": {},
			"nextval":                   {},
		},
		ImmutableWritePref: []string{"pg_advisory_"},
		ServerExact:        map[string]struct{}{"get_presigned_url": {}},
		ServerPref:         []string{"pg_read_"},
		SafeSystemPrefix:   "system$",
		SafeSystemExact: map[string]struct{}{
			"system$typeof": {},
		},
	}

	// Immutable write cannot be allowed via allow_functions.
	badCfg := guard.DefaultConfig()
	badCfg.AllowFunctions = []string{"PG_CATALOG.\"pg_advisory_lock\""}
	if _, err := base.Compile(badCfg); err == nil {
		t.Fatal("expected error when allow_functions attempts to override immutable write prefix")
	}

	cfg := guard.DefaultConfig()
	cfg.ExtraWriteFunctions = []string{"custom_audit_write"}
	cfg.ExtraServerFunctions = []string{"custom_slow_fn"}
	cfg.AllowFunctions = []string{"system$estimate_search_optimization_costs", "get_presigned_url"}

	compiled, err := base.Compile(cfg)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	qual, b := guard.CanonicalizeFuncName(`PG_CATALOG."pg_advisory_lock"`)
	if dec := compiled.Evaluate(qual, b); dec.Class != guard.ClassWrite {
		t.Fatalf("expected ClassWrite for quoted schema-qualified pg_advisory_lock, got: %+v", dec)
	}

	qual, b = guard.CanonicalizeFuncName("SYSTEM$TYPEOF")
	if dec := compiled.Evaluate(qual, b); dec.Class != guard.ClassRead {
		t.Fatalf("expected ClassRead for Zone 2 SYSTEM$TYPEOF, got: %+v", dec)
	}

	qual, b = guard.CanonicalizeFuncName("SYSTEM$ESTIMATE_SEARCH_OPTIMIZATION_COSTS")
	if dec := compiled.Evaluate(qual, b); dec.Class != guard.ClassRead {
		t.Fatalf("expected ClassRead for allow_functions Zone 3 override, got: %+v", dec)
	}

	qual, b = guard.CanonicalizeFuncName("SYSTEM$UNKNOWN_CUSTOM_FN")
	if dec := compiled.Evaluate(qual, b); dec.Class != guard.ClassUnclassified {
		t.Fatalf("expected ClassUnclassified for Zone 3 unknown SYSTEM$*, got: %+v", dec)
	}

	qual, b = guard.CanonicalizeFuncName("get_presigned_url")
	if dec := compiled.Evaluate(qual, b); dec.Class != guard.ClassRead {
		t.Fatalf("expected get_presigned_url allowed when listed in allow_functions, got: %+v", dec)
	}

	qual, b = guard.CanonicalizeFuncName("custom_slow_fn")
	if dec := compiled.Evaluate(qual, b); dec.Class != guard.ClassServerFunction {
		t.Fatalf("expected ClassServerFunction for extra_server_functions, got: %+v", dec)
	}

	qual, b = guard.CanonicalizeFuncName("custom_audit_write")
	if dec := compiled.Evaluate(qual, b); dec.Class != guard.ClassWrite {
		t.Fatalf("expected ClassWrite for extra_write_functions, got: %+v", dec)
	}
}
