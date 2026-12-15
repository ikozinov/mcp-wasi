// Package shell adapts pure guard.Classifier implementations to sdk/middleware.
package shell

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

// OnWriteMode controls how the middleware shell reacts to verified write operations.
type OnWriteMode string

const (
	OnWriteDeny            OnWriteMode = "deny"
	OnWriteRequireApproval OnWriteMode = "require_approval"
	OnWriteAllowIfScope    OnWriteMode = "allow_if_scope"
)

// MongoConfig configures MongoDB argument extraction and additive denylists.
type MongoConfig struct {
	CommandPaths        []string `json:"command_paths"`
	PipelinePaths       []string `json:"pipeline_paths"`
	FilterPaths         []string `json:"filter_paths"`
	ExtraDeniedStages   []string `json:"extra_denied_stages"`
	ExtraDeniedCommands []string `json:"extra_denied_commands"`
}

// Config is the signed config.json / policy.yaml schema for mw-sqlguard-*.
type Config struct {
	ArgPaths                []string                `json:"arg_paths"`
	OnWrite                 OnWriteMode             `json:"on_write"`
	WriteScopes             []string                `json:"write_scopes"`
	AllowMultiRead          bool                    `json:"allow_multi_read"`
	AllowMultiWrite         bool                    `json:"allow_multi_write"`
	AllowExplainAnalyze     bool                    `json:"allow_explain_analyze"`
	TemplateGuard           guard.TemplateGuardMode `json:"template_guard"`
	Limits                  guard.Limits            `json:"limits"`
	ExtraWriteFunctions     []string                `json:"extra_write_functions"`
	ExtraServerFunctions    []string                `json:"extra_server_functions"`
	ExtraNestedSQLFunctions map[string]int          `json:"extra_nested_sql_functions"`
	AllowFunctions          []string                `json:"allow_functions"`
	Mongo                   MongoConfig             `json:"mongo"`
}

// DefaultSQLConfig returns safe strict read-only defaults for SQL guard bundles.
func DefaultSQLConfig() Config {
	return Config{
		ArgPaths:            []string{"sql", "query", "statement"},
		OnWrite:             OnWriteDeny,
		AllowExplainAnalyze: true,
		TemplateGuard:       guard.TemplateGuardStrict,
		Limits:              guard.DefaultLimits(),
		Mongo: MongoConfig{
			CommandPaths:  []string{"command", "query", "cmd"},
			PipelinePaths: []string{"pipeline"},
			FilterPaths:   []string{"filter", "query_filter"},
		},
	}
}

// DefaultMongoConfig returns safe strict read-only defaults for mw-sqlguard-mongo.
func DefaultMongoConfig() Config {
	cfg := DefaultSQLConfig()
	cfg.ArgPaths = nil
	return cfg
}

// ToGuardConfig projects shell Config into the mode-less classifier guard.Config.
func (c Config) ToGuardConfig() guard.Config {
	return guard.Config{
		AllowMultiRead:           c.AllowMultiRead,
		AllowMultiWrite:          c.AllowMultiWrite,
		AllowExplainAnalyze:      c.AllowExplainAnalyze,
		TemplateGuard:            c.TemplateGuard,
		Limits:                   c.Limits.WithDefaults(),
		ExtraWriteFunctions:      c.ExtraWriteFunctions,
		ExtraServerFunctions:     c.ExtraServerFunctions,
		ExtraNestedSQLFunctions:  c.ExtraNestedSQLFunctions,
		AllowFunctions:           c.AllowFunctions,
		ExtraDeniedMongoStages:   c.Mongo.ExtraDeniedStages,
		ExtraDeniedMongoCommands: c.Mongo.ExtraDeniedCommands,
	}
}

// DecodeAndValidateConfig decodes raw JSON on top of defaultCfg using strict unknown-field checking.
func DecodeAndValidateConfig(rawCfg json.RawMessage, defaultCfg Config, classifier guard.Classifier) (Config, error) {
	cfg := cloneConfig(defaultCfg)
	if len(bytes.TrimSpace(rawCfg)) > 0 && string(bytes.TrimSpace(rawCfg)) != "null" {
		dec := json.NewDecoder(bytes.NewReader(rawCfg))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return Config{}, fmt.Errorf("invalid sqlguard config JSON: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return Config{}, errors.New("invalid sqlguard config JSON: trailing tokens")
		}
	}

	if err := validateShellConfig(&cfg, classifier); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func validateShellConfig(cfg *Config, classifier guard.Classifier) error {
	if cfg.OnWrite == "" {
		cfg.OnWrite = OnWriteDeny
	}
	switch cfg.OnWrite {
	case OnWriteDeny, OnWriteRequireApproval, OnWriteAllowIfScope:
	default:
		return fmt.Errorf("invalid on_write mode %q (expected deny, require_approval, or allow_if_scope)", cfg.OnWrite)
	}

	if cfg.OnWrite == OnWriteAllowIfScope && len(nonEmptyTrimmed(cfg.WriteScopes)) == 0 {
		return errors.New("write_scopes must be non-empty when on_write is allow_if_scope")
	}

	if cfg.TemplateGuard == "" {
		cfg.TemplateGuard = guard.TemplateGuardStrict
	}
	switch cfg.TemplateGuard {
	case guard.TemplateGuardStrict, guard.TemplateGuardUnquoted, guard.TemplateGuardOff:
	default:
		return fmt.Errorf("invalid template_guard %q (expected strict, unquoted, or off)", cfg.TemplateGuard)
	}

	if err := validateLimits(cfg.Limits); err != nil {
		return err
	}

	return validateClassifierConfig(cfg, classifier)
}

func validateClassifierConfig(cfg *Config, classifier guard.Classifier) error {
	if classifier == nil {
		return nil
	}
	if classifier.Dialect() == "mongo" {
		if len(nonEmptyTrimmed(cfg.Mongo.CommandPaths)) == 0 &&
			len(nonEmptyTrimmed(cfg.Mongo.PipelinePaths)) == 0 &&
			len(nonEmptyTrimmed(cfg.Mongo.FilterPaths)) == 0 {
			return errors.New("mongo config requires at least one of command_paths, pipeline_paths, or filter_paths")
		}
	} else if len(nonEmptyTrimmed(cfg.ArgPaths)) == 0 {
		return errors.New("arg_paths must be non-empty")
	}
	return classifier.ValidateConfig(cfg.ToGuardConfig())
}

func validateLimits(l guard.Limits) error {
	checks := []struct {
		name string
		val  int
		max  int
	}{
		{"max_query_bytes", l.MaxQueryBytes, guard.HardMaxQueryBytes},
		{"max_paren_depth", l.MaxParenDepth, guard.HardMaxParenDepth},
		{"max_ast_depth", l.MaxASTDepth, guard.HardMaxASTDepth},
		{"max_ast_nodes", l.MaxASTNodes, guard.HardMaxASTNodes},
		{"max_nested_sql_depth", l.MaxNestedSQLDepth, guard.HardMaxNestedSQLDepth},
		{"max_json_depth", l.MaxJSONDepth, guard.HardMaxJSONDepth},
		{"max_pipeline_stages", l.MaxPipelineStages, guard.HardMaxPipelineStages},
	}
	for _, c := range checks {
		if c.val <= 0 {
			return fmt.Errorf("limits.%s must be > 0 (got %d)", c.name, c.val)
		}
		if c.val > c.max {
			return fmt.Errorf("limits.%s=%d exceeds hard cap %d", c.name, c.val, c.max)
		}
	}
	return nil
}

func nonEmptyTrimmed(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func cloneConfig(c Config) Config {
	out := c
	if c.ArgPaths != nil {
		out.ArgPaths = append([]string(nil), c.ArgPaths...)
	}
	if c.WriteScopes != nil {
		out.WriteScopes = append([]string(nil), c.WriteScopes...)
	}
	if c.ExtraWriteFunctions != nil {
		out.ExtraWriteFunctions = append([]string(nil), c.ExtraWriteFunctions...)
	}
	if c.ExtraServerFunctions != nil {
		out.ExtraServerFunctions = append([]string(nil), c.ExtraServerFunctions...)
	}
	if c.AllowFunctions != nil {
		out.AllowFunctions = append([]string(nil), c.AllowFunctions...)
	}
	if c.ExtraNestedSQLFunctions != nil {
		out.ExtraNestedSQLFunctions = maps.Clone(c.ExtraNestedSQLFunctions)
	}
	if c.Mongo.CommandPaths != nil {
		out.Mongo.CommandPaths = append([]string(nil), c.Mongo.CommandPaths...)
	}
	if c.Mongo.PipelinePaths != nil {
		out.Mongo.PipelinePaths = append([]string(nil), c.Mongo.PipelinePaths...)
	}
	if c.Mongo.FilterPaths != nil {
		out.Mongo.FilterPaths = append([]string(nil), c.Mongo.FilterPaths...)
	}
	if c.Mongo.ExtraDeniedStages != nil {
		out.Mongo.ExtraDeniedStages = append([]string(nil), c.Mongo.ExtraDeniedStages...)
	}
	if c.Mongo.ExtraDeniedCommands != nil {
		out.Mongo.ExtraDeniedCommands = append([]string(nil), c.Mongo.ExtraDeniedCommands...)
	}
	return out
}
