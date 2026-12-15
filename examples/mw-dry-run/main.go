package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ikozinov/mcp-wasi/sdk/middleware"
)

type dryRunConfig struct {
	Enabled *bool  `json:"enabled"`
	Prefix  string `json:"prefix"`
}

func newDryRunMiddleware() *middleware.Middleware {
	enabled := true
	prefix := "[DRY-RUN] "

	mw := middleware.New(
		"mw-dry-run",
		"1.0.0",
		"Intercepts tool calls when enabled and returns a structured dry-run execution plan without running the target tool.",
	)

	mw.OnInit(func(_ string, rawCfg json.RawMessage) error {
		enabled = true
		prefix = "[DRY-RUN] "
		if len(rawCfg) == 0 || string(rawCfg) == "null" {
			return nil
		}
		var cfg dryRunConfig
		if err := json.Unmarshal(rawCfg, &cfg); err != nil {
			return fmt.Errorf("invalid mw-dry-run config JSON: %w", err)
		}
		if cfg.Enabled != nil {
			enabled = *cfg.Enabled
		}
		if cfg.Prefix != "" {
			prefix = cfg.Prefix
		}
		return nil
	})

	mw.OnPreCall(func(env middleware.CallEnvelope) middleware.Verdict {
		if !enabled {
			return middleware.Continue()
		}

		argsSummary := strings.TrimSpace(string(env.Args))
		if argsSummary == "" {
			argsSummary = "{}"
		}
		plan := map[string]any{
			"dry_run":          true,
			"call_id":          env.CallID,
			"module_id":        env.ModuleID,
			"tool":             env.Tool,
			"raw_tool":         env.RawTool,
			"effective_scopes": env.EffectiveScopes,
			"arguments":        json.RawMessage(argsSummary),
		}
		rawPlan, err := json.Marshal(plan)
		if err != nil {
			rawPlan = fmt.Appendf(nil, `{"dry_run":true,"tool":%q}`, env.Tool)
		}

		v := middleware.RespondText(prefix + string(rawPlan))
		v.Effects = &middleware.Effects{
			Audit: map[string]string{
				"dry_run": "true",
				"tool":    env.Tool,
				"module":  env.ModuleID,
			},
		}
		return v
	})

	return mw
}

func init() {
	middleware.SetDefault(newDryRunMiddleware())
}

func main() {}
