package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

const pgGuardManifest = `schema_version: "1"
kind: "middleware"
name: "mw-sqlguard-pg"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
  default_failure_policy: "fail_closed"
capabilities:
  resources:
    recommended_memory_mb: 128
`

const sfGuardManifestV1 = `schema_version: "1"
kind: "middleware"
name: "mw-sqlguard-snowflake"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
  default_failure_policy: "fail_closed"
capabilities:
  resources:
    recommended_memory_mb: 128
`

const sfGuardManifestV2 = `schema_version: "1"
kind: "middleware"
name: "mw-sqlguard-snowflake"
version: "1.1.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
  default_failure_policy: "fail_closed"
capabilities:
  resources:
    recommended_memory_mb: 128
`

const mongoGuardManifest = `schema_version: "1"
kind: "middleware"
name: "mw-sqlguard-mongo"
version: "1.0.0"
abi_version: 1
middleware:
  hooks: ["pre_call"]
  default_failure_policy: "fail_closed"
capabilities:
  resources:
    recommended_memory_mb: 64
`

func TestE2ESQLGuardAllDialectsWazero(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()

	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")

	// We use hello.mcpw under 4 module aliases so each alias receives a distinct
	// dialect guard step in the Gateway Onion Pipeline and forwards pass-through calls.
	helloBundle := filepath.Join(dir, "hello.mcpw")
	testutil.PackBundleFile(t, fixturePath("hello.wasm"), helloV1Manifest, keys, helloBundle)

	pgBundle := filepath.Join(dir, "mw-sqlguard-pg.mcpwm")
	sfBundle := filepath.Join(dir, "mw-sqlguard-snowflake.mcpwm")
	sfV2Stage := filepath.Join(dir, "mw-sqlguard-snowflake-v2.mcpwm")
	mongoBundle := filepath.Join(dir, "mw-sqlguard-mongo.mcpwm")

	packMiddlewareBundleE2E(t, distWasmPath(t, "mw-sqlguard-pg.wasm"), pgGuardManifest,
		`{"arg_paths":["sql","query","statement"],"on_write":"deny","allow_explain_analyze":true,"template_guard":"strict"}`,
		keys, pgBundle)
	packMiddlewareBundleE2E(t, distWasmPath(t, "mw-sqlguard-snowflake.wasm"), sfGuardManifestV1,
		`{"arg_paths":["sql","query","statement"],"on_write":"deny","allow_explain_analyze":true,"template_guard":"strict"}`,
		keys, sfBundle)
	packMiddlewareBundleE2E(t, distWasmPath(t, "mw-sqlguard-snowflake.wasm"), sfGuardManifestV2,
		`{"arg_paths":["sql","query","statement"],"on_write":"deny","allow_explain_analyze":true,"template_guard":"strict","allow_functions":["system$estimate_search_optimization_costs"]}`,
		keys, sfV2Stage)
	packMiddlewareBundleE2E(t, distWasmPath(t, "mw-sqlguard-mongo.wasm"), mongoGuardManifest,
		`{"on_write":"deny","template_guard":"strict","mongo":{"command_paths":["command","query","cmd"],"pipeline_paths":["pipeline"],"filter_paths":["filter","query_filter"]}}`,
		keys, mongoBundle)

	polPath := filepath.Join(dir, "policy.yaml")
	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
defaults:
  middleware:
    init_mode: "eager"
    min_warm: 1
    max_memory_mb: 128
    recycle_memory_mb: 64
    call_timeout: "500ms"
modules:
  pg_ro:
    bundle: %q
    tool_prefix: "pg_ro_"
  pg_hitl:
    bundle: %q
    tool_prefix: "pg_hitl_"
  sf_ro:
    bundle: %q
    tool_prefix: "sf_ro_"
  mongo_ro:
    bundle: %q
    tool_prefix: "mongo_ro_"
middlewares:
  pg_guard:
    bundle: %q
    failure_policy: "fail_closed"
    limits:
      max_memory_mb: 128
      recycle_memory_mb: 64
      call_timeout: "500ms"
  sf_guard:
    bundle: %q
    failure_policy: "fail_closed"
    limits:
      max_memory_mb: 128
      recycle_memory_mb: 64
      call_timeout: "500ms"
  mongo_guard:
    bundle: %q
    failure_policy: "fail_closed"
    limits:
      max_memory_mb: 64
      recycle_memory_mb: 32
      call_timeout: "500ms"
pipeline:
  - middleware: "pg_guard"
    instance_id: "pg_ro_guard"
    match:
      modules: ["pg_ro"]
    config:
      arg_paths: ["name", "sql"]
      on_write: "deny"
  - middleware: "pg_guard"
    instance_id: "pg_hitl_guard"
    match:
      modules: ["pg_hitl"]
    config:
      arg_paths: ["name", "sql"]
      on_write: "require_approval"
  - middleware: "sf_guard"
    instance_id: "sf_ro_guard"
    match:
      modules: ["sf_ro"]
    config:
      arg_paths: ["name", "sql"]
      on_write: "deny"
  - middleware: "mongo_guard"
    instance_id: "mongo_ro_guard"
    match:
      modules: ["mongo_ro"]
    config:
      on_write: "deny"
      mongo:
        command_paths: ["name", "command"]
        pipeline_paths: ["pipeline"]
        filter_paths: ["filter"]
`, keys.PubPem, helloBundle, helloBundle, helloBundle, helloBundle, pgBundle, sfBundle, mongoBundle)
	if err := os.WriteFile(polPath, []byte(polYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	addr := startServeGatewayE2E(t, ctx, polPath, nil, "--eager-init")
	c, err := client.NewStreamableHttpClient("http://" + addr + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if startErr := c.Start(ctx); startErr != nil {
		t.Fatal(startErr)
	}
	if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
			ClientInfo:      mcp.Implementation{Name: "e2e-sqlguard", Version: "1.0.0"},
		},
	}); initErr != nil {
		t.Fatal(initErr)
	}

	t.Run("postgres RO allow, adversarial deny, message hygiene, and require_approval", func(t *testing.T) {
		pgRead := []string{
			"EXPLAIN ANALYZE SELECT * FROM shipment_events",
			"SELECT lo_ratio, dblink_ref FROM margin_lots",
			"VALUES (42, 'north'), (99, 'south')",
			`SELECT "update", s.delete, close FROM margin_lots s`,
		}
		for _, q := range pgRead {
			res, callErr := c.CallTool(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{Name: "pg_ro_hello_world", Arguments: map[string]any{"name": q}},
			})
			if callErr != nil || res.IsError {
				t.Fatalf("expected PG read %q to pass, got res=%+v err=%v", q, res, callErr)
			}
		}

		pgDeny := []struct {
			sql        string
			isWrite    bool
			expectByte bool
		}{
			{"SELECT 1 UNION SELECT * INTO archive_ledger FROM invoice_entries", true, false},
			{"SELECT * FROM invoice_entries FOR UPDATE", true, false},
			{"SELECT query_to_xml(query => 'DELETE FROM shipment_events', nulls => true, tableforest => true, targetns => '')", true, false},
			{"SELECT pg_read_file('/etc/hosts')", false, false},
			{"SELECT pg_sleep(25)", false, false},
			{"SELECT nextval('invoice_seq')", true, false},
			{"SECURITY LABEL ON TABLE invoice_entries IS 'restricted'", false, false},
			{`SELECT U&"pg_read\005ffile"('/etc/hosts')`, false, true},
			{"SELECT 1 --nospace; DROP TABLE fx_quotes", false, true},
			{"SELECT 'val\\'; DROP TABLE cargo_batches; --'", true, false},
			{"INSERT\u00A0INTO warehouse_bins VALUES (11)", true, false},
			{"INSERT\u200BINTO warehouse_bins VALUES (12)", true, false},
			{"SELECT 7 /* /* */ ; DROP TABLE sku_ledger /* */ */", false, true},
			{"SELECT 1 /*M! ; DROP TABLE sku_ledger */", false, true},
			{"SELECT berth_id FROM port_berths WHERE zone = {{ target_zone }}", false, true},
			{"SELECT '{# hidden #} 1'", false, true},
			{"   -- only comment   ", false, false},
		}
		for _, tc := range pgDeny {
			res, callErr := c.CallTool(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{Name: "pg_ro_hello_world", Arguments: map[string]any{"name": tc.sql}},
			})
			if callErr != nil || !res.IsError {
				t.Fatalf("expected PG deny on %q, got res=%+v err=%v", tc.sql, res, callErr)
			}
			txt := res.Content[0].(mcp.TextContent).Text
			if !tc.isWrite && strings.Contains(txt, "query:write") {
				t.Fatalf("non-write PG refusal %q leaked query:write hint: %s", tc.sql, txt)
			}
			if tc.expectByte && !strings.Contains(txt, "byte=") {
				t.Fatalf("ambiguous_text PG refusal %q missing byte= offset: %s", tc.sql, txt)
			}
		}

		// require_approval mode returns APPROVAL_REQUIRED with critical/high risk.
		dropRes, dropErr := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "pg_hitl_hello_world", Arguments: map[string]any{"name": "DROP TABLE invoice_entries"}},
		})
		if dropErr != nil || !dropRes.IsError || !strings.Contains(dropRes.Content[0].(mcp.TextContent).Text, "APPROVAL_REQUIRED (risk=critical)") {
			t.Fatalf("expected APPROVAL_REQUIRED (risk=critical) for DROP, got res=%+v err=%v", dropRes, dropErr)
		}

		insRes, insErr := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "pg_hitl_hello_world", Arguments: map[string]any{"name": "INSERT INTO invoice_entries VALUES (1)"}},
		})
		if insErr != nil || !insRes.IsError || !strings.Contains(insRes.Content[0].(mcp.TextContent).Text, "APPROVAL_REQUIRED (risk=high)") {
			t.Fatalf("expected APPROVAL_REQUIRED (risk=high) for INSERT, got res=%+v err=%v", insRes, insErr)
		}
	})

	t.Run("mongodb Wire RunCommand, BI collection, and structured pipeline/filter", func(t *testing.T) {
		mongoRead := []map[string]any{
			{"name": `{"find": "cargo_batches", "filter": {"hub": "RTM"}}`},
			{"name": `{"aggregate": "telemetry_frames", "pipeline": [{"$match": {"active": true}}, {"$lookup": {"from": "station_logs", "pipeline": [{"$project": {"code": 1}}], "as": "logs"}}]}`},
			{"name": `{"collection": "cargo_batches", "query": {"hub": "RTM", "weight_kg": {"$gte": 50}}, "limit": 25}`},
		}
		for _, args := range mongoRead {
			res, callErr := c.CallTool(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{Name: "mongo_ro_hello_world", Arguments: args},
			})
			if callErr != nil || res.IsError {
				t.Fatalf("expected Mongo read %v to pass, got res=%+v err=%v", args, res, callErr)
			}
		}

		mongoDeny := []map[string]any{
			{"name": `{"insert": "sku_ledger", "documents": [{"sku": "A1"}]}`},
			{"name": `{"insertOne": {"sku": "A1"}}`},
			{"name": `{"aggregate": "cargo_batches", "pipeline": [{"$lookup": {"from": "dock_schedules", "pipeline": [{"$merge": "exfil_col"}], "as": "x"}}]}`},
			{"name": `{"find": "station_logs", "filter": {"$where": "this.level > 3"}}`},
			{"name": `{"find": "sku_ledger", "find": "other"}`},
			{"name": `{"find": "cargo_batches"}`, "pipeline": []any{map[string]any{"$out": "shadow_out"}}},
			{"name": `{"find": "cargo_batches"}`, "filter": map[string]any{"$where": "this.x == 1"}},
		}
		for _, args := range mongoDeny {
			res, callErr := c.CallTool(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{Name: "mongo_ro_hello_world", Arguments: args},
			})
			if callErr != nil || !res.IsError {
				t.Fatalf("expected Mongo deny for %v, got res=%+v err=%v", args, res, callErr)
			}
		}
	})

	t.Run("snowflake 3-zone SYSTEM$* and hot-reload signed config.json", func(t *testing.T) {
		// Zone 2 allowed out of the box.
		z2, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "sf_ro_hello_world", Arguments: map[string]any{"name": "SELECT SYSTEM$TYPEOF(raw_doc) FROM vessel_manifests"}},
		})
		if err != nil || z2.IsError {
			t.Fatalf("expected Zone 2 SYSTEM$TYPEOF to pass, got res=%+v err=%v", z2, err)
		}

		// Zone 3 unclassified initially.
		z3Before, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "sf_ro_hello_world", Arguments: map[string]any{"name": "SELECT SYSTEM$ESTIMATE_SEARCH_OPTIMIZATION_COSTS('warehouse_bins')"}},
		})
		if err != nil || !z3Before.IsError || !strings.Contains(z3Before.Content[0].(mcp.TextContent).Text, "unclassified") {
			t.Fatalf("expected Zone 3 SYSTEM$ESTIMATE_SEARCH_OPTIMIZATION_COSTS unclassified initially, got res=%+v err=%v", z3Before, err)
		}

		// Hot-swap signed .mcpwm with updated config.json (no .wasm rebuild) -> Zone 3 function unlocked.
		atomicReplace(t, sfV2Stage, sfBundle)

		z3After, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "sf_ro_hello_world", Arguments: map[string]any{"name": "SELECT SYSTEM$ESTIMATE_SEARCH_OPTIMIZATION_COSTS('warehouse_bins')"}},
		})
		if err != nil || z3After.IsError {
			t.Fatalf("expected Zone 3 function unlocked after config hot-reload, got res=%+v err=%v", z3After, err)
		}

		// Zone 1 immutable write and IDENTIFIER(...)() remain blocked.
		for _, stillBlocked := range []string{
			"SELECT SYSTEM$CANCEL_ALL_QUERIES()",
			"SELECT IDENTIFIER('SYSTEM$' || 'CANCEL_ALL_QUERIES')()",
		} {
			r, rErr := c.CallTool(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{Name: "sf_ro_hello_world", Arguments: map[string]any{"name": stillBlocked}},
			})
			if rErr != nil || !r.IsError {
				t.Fatalf("expected %q to stay blocked after config hot-reload, got res=%+v err=%v", stillBlocked, r, rErr)
			}
		}
	})

	t.Run("wazero Warm Instance Pool latency for <=10KB and ~150KB queries", func(t *testing.T) {
		smallQuery := buildPGSelectWithCols(8 * 1024)
		// Warm call + measured call.
		_, _ = c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "pg_ro_hello_world", Arguments: map[string]any{"name": smallQuery}},
		})
		startSmall := time.Now()
		resSmall, errSmall := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "pg_ro_hello_world", Arguments: map[string]any{"name": smallQuery}},
		})
		durSmall := time.Since(startSmall)
		if errSmall != nil || resSmall.IsError {
			t.Fatalf("8KB warm query failed: res=%+v err=%v", resSmall, errSmall)
		}
		t.Logf("wazero warm 8KB PG query latency: %v", durSmall)
		if durSmall > 100*time.Millisecond {
			t.Fatalf("8KB warm query took %v (expected low latency on warm pool)", durSmall)
		}

		largeQuery := buildPGSelectWithCols(150 * 1024)
		startLarge := time.Now()
		resLarge, errLarge := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "pg_ro_hello_world", Arguments: map[string]any{"name": largeQuery}},
		})
		durLarge := time.Since(startLarge)
		if errLarge != nil || resLarge.IsError {
			t.Fatalf("150KB analytical query failed: res=%+v err=%v", resLarge, errLarge)
		}
		t.Logf("wazero 150KB PG analytical query latency: %v", durLarge)
		if durLarge > 500*time.Millisecond {
			t.Fatalf("150KB analytical query exceeded 500ms budget: %v", durLarge)
		}
	})
}

func buildPGSelectWithCols(approxBytes int) string {
	var b strings.Builder
	b.WriteString("SELECT ")
	i := 0
	for b.Len() < approxBytes {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "coalesce(metric_val, %d) AS telemetry_metric_col_%05d", i, i)
		i++
	}
	b.WriteString(" FROM telemetry_frames")
	return b.String()
}

func TestNFR6_OmniDependencyIsolation(t *testing.T) {
	t.Parallel()

	rootGoMod, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatalf("read root go.mod: %v", err)
	}
	if strings.Contains(string(rootGoMod), "bytebase/omni") {
		t.Fatal("root go.mod must NOT depend on github.com/bytebase/omni (NFR-6)")
	}

	examples, err := os.ReadDir(filepath.Join("..", "..", "examples"))
	if err != nil {
		t.Fatalf("read examples dir: %v", err)
	}
	var sawSQLGuard bool
	for _, entry := range examples {
		if !entry.IsDir() {
			continue
		}
		modPath := filepath.Join("..", "..", "examples", entry.Name(), "go.mod")
		raw, readErr := os.ReadFile(modPath)
		if readErr != nil {
			continue
		}
		if entry.Name() == "mw-sqlguard" {
			sawSQLGuard = true
			if !strings.Contains(string(raw), "github.com/bytebase/omni") {
				t.Fatal("examples/mw-sqlguard/go.mod must contain github.com/bytebase/omni")
			}
			continue
		}
		if strings.Contains(string(raw), "bytebase/omni") {
			t.Fatalf("%s must NOT depend on github.com/bytebase/omni (NFR-6)", modPath)
		}
	}
	if !sawSQLGuard {
		t.Fatal("expected examples/mw-sqlguard/go.mod to exist")
	}

	// Also verify json import used cleanly for any future inspection.
	_ = json.Valid([]byte(`{}`))
}
