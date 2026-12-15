// Package snowflake implements the Snowflake AST allowlist and function classifier on bytebase/omni/snowflake.
package snowflake

import "github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"

// WriteKeywords returns all leading keywords recognized as Snowflake write/DDL/DCL/TCL/stage/session statements.
func WriteKeywords() []string {
	out := make([]string, 0, len(sfWriteKeywords))
	for kw := range sfWriteKeywords {
		out = append(out, kw)
	}
	return out
}

// IsWriteKeyword reports whether upperKW is a Snowflake write/DDL/DCL/TCL/stage/session leading keyword.
func IsWriteKeyword(upperKW string) bool {
	_, ok := sfWriteKeywords[upperKW]
	return ok
}

var sfWriteKeywords = map[string]struct{}{
	"INSERT":   {},
	"UPDATE":   {},
	"DELETE":   {},
	"MERGE":    {},
	"CREATE":   {},
	"ALTER":    {},
	"DROP":     {},
	"UNDROP":   {},
	"TRUNCATE": {},
	"GRANT":    {},
	"REVOKE":   {},
	"COPY":     {},
	"UNLOAD":   {},
	"PUT":      {},
	"GET":      {},
	"REMOVE":   {},
	"RM":       {},
	"CALL":     {},
	"EXECUTE":  {},
	"USE":      {},
	"SET":      {},
	"UNSET":    {},
	"BEGIN":    {},
	"COMMIT":   {},
	"ROLLBACK": {},
	"COMMENT":  {},
	"SWAP":     {},
}

var allowedShowObjectClasses = map[string]struct{}{
	"TABLES":       {},
	"VIEWS":        {},
	"OBJECTS":      {},
	"SCHEMAS":      {},
	"DATABASES":    {},
	"COLUMNS":      {},
	"WAREHOUSES":   {},
	"ROLES":        {},
	"GRANTS":       {},
	"PARAMETERS":   {},
	"STAGES":       {},
	"FUNCTIONS":    {},
	"PROCEDURES":   {},
	"STREAMS":      {},
	"TASKS":        {},
	"PIPES":        {},
	"SEQUENCES":    {},
	"FILE FORMATS": {},
	"TAGS":         {},
	"USERS":        {},
}

func baseFunctionRuleSet() guard.FunctionRuleSet {
	return guard.FunctionRuleSet{
		Dialect: "snowflake",
		ImmutableWriteExact: map[string]struct{}{
			"system$cancel_all_queries":             {},
			"system$cancel_query":                   {},
			"system$abort_transaction":              {},
			"system$abort_session":                  {},
			"system$pipe_force_resume":              {},
			"system$pipe_refresh":                   {},
			"system$task_dependents_enable":         {},
			"system$set_return_value":               {},
			"system$send_email":                     {},
			"system$send_snowflake_notification":    {},
			"system$authorize_privatelink":          {},
			"system$revoke_privatelink":             {},
			"system$enable_behavior_change_bundle":  {},
			"system$disable_behavior_change_bundle": {},
			"system$global_account_set_parameter":   {},
		},
		ServerExact: map[string]struct{}{
			"system$wait":       {},
			"get_presigned_url": {},
		},
		SafeSystemPrefix: "system$",
		SafeSystemExact: map[string]struct{}{
			"system$typeof":                      {},
			"system$clustering_information":      {},
			"system$clustering_depth":            {},
			"system$clustering_ratio":            {},
			"system$explain_plan_json":           {},
			"system$explain_template_tsv":        {},
			"system$get_tag":                     {},
			"system$get_tag_on_current_column":   {},
			"system$get_tag_on_current_table":    {},
			"system$pipe_status":                 {},
			"system$stream_has_data":             {},
			"system$whitelist":                   {},
			"system$whitelist_privatelink":       {},
			"system$allowlist":                   {},
			"system$allowlist_privatelink":       {},
			"system$current_user_task_name":      {},
			"system$get_snowflake_platform_info": {},
		},
	}
}
