// Package guard implements the mode-less query classification core for mw-sqlguard.
package guard

import (
	"fmt"
	"strings"
)

// FunctionRuleSet holds canonicalized immutable and configurable function policies for a SQL dialect.
type FunctionRuleSet struct {
	Dialect             string
	ImmutableWriteExact map[string]struct{}
	ImmutableWritePref  []string
	ServerExact         map[string]struct{}
	ServerPref          []string
	NestedSQLArgIndex   map[string]int
	SafeSystemPrefix    string
	SafeSystemExact     map[string]struct{}

	extraWrite  map[string]struct{}
	extraServer map[string]struct{}
	extraNested map[string]int
	allowed     map[string]struct{}
}

// Compile applies config extensions and allow_functions, rejecting attempts to weaken immutable write rules.
func (r FunctionRuleSet) Compile(cfg Config) (FunctionRuleSet, error) {
	out := r
	out.extraWrite = buildFuncSet(cfg.ExtraWriteFunctions)
	out.extraServer = buildFuncSet(cfg.ExtraServerFunctions)

	nested, err := buildNestedMap(cfg.ExtraNestedSQLFunctions)
	if err != nil {
		return FunctionRuleSet{}, err
	}
	out.extraNested = nested

	allowed, err := out.buildAllowedSet(cfg.AllowFunctions)
	if err != nil {
		return FunctionRuleSet{}, err
	}
	out.allowed = allowed
	return out, nil
}

func buildFuncSet(names []string) map[string]struct{} {
	set := make(map[string]struct{}, len(names))
	for _, fn := range names {
		qual, base := CanonicalizeFuncName(fn)
		if qual != "" {
			set[qual] = struct{}{}
		}
		if base != "" {
			set[base] = struct{}{}
		}
	}
	return set
}

func buildNestedMap(src map[string]int) (map[string]int, error) {
	nested := make(map[string]int, len(src))
	for fn, idx := range src {
		if idx < 0 {
			return nil, fmt.Errorf("extra_nested_sql_functions[%q] index must be >= 0", fn)
		}
		qual, base := CanonicalizeFuncName(fn)
		if qual != "" {
			nested[qual] = idx
		}
		if base != "" {
			nested[base] = idx
		}
	}
	return nested, nil
}

func (r FunctionRuleSet) buildAllowedSet(names []string) (map[string]struct{}, error) {
	allowed := make(map[string]struct{}, len(names))
	for _, fn := range names {
		qual, base := CanonicalizeFuncName(fn)
		if qual == "" && base == "" {
			continue
		}
		if r.isImmutableWrite(qual, base) {
			return nil, fmt.Errorf("allow_functions cannot override immutable write function %q", fn)
		}
		if qual != "" {
			allowed[qual] = struct{}{}
		}
		if base != "" {
			allowed[base] = struct{}{}
		}
	}
	return allowed, nil
}

// CanonicalizeFuncName strips quoting/whitespace, lowercases, and returns (qualifiedName, baseName).
func CanonicalizeFuncName(raw string) (string, string) {
	parts := splitFuncParts(raw)
	if len(parts) == 0 {
		return "", ""
	}
	for i, p := range parts {
		parts[i] = strings.ToLower(stripIdentQuotes(p))
	}
	filtered := parts[:0]
	for _, p := range parts {
		if p != "" {
			filtered = append(filtered, p)
		}
	}
	if len(filtered) == 0 {
		return "", ""
	}
	qual := strings.Join(filtered, ".")
	base := filtered[len(filtered)-1]
	return qual, base
}

func splitFuncParts(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var parts []string
	var cur strings.Builder
	var quote byte
	for i := range len(trimmed) {
		ch := trimmed[i]
		if quote != 0 {
			cur.WriteByte(ch)
			if (quote == '[' && ch == ']') || (quote != '[' && ch == quote) {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '`' || ch == '[' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == '.' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	parts = append(parts, cur.String())
	return parts
}

func stripIdentQuotes(s string) string {
	t := strings.TrimSpace(s)
	if len(t) >= 2 {
		if (t[0] == '"' && t[len(t)-1] == '"') ||
			(t[0] == '`' && t[len(t)-1] == '`') ||
			(t[0] == '[' && t[len(t)-1] == ']') {
			t = t[1 : len(t)-1]
		}
	}
	return strings.TrimSpace(t)
}

func (r FunctionRuleSet) isImmutableWrite(qual, base string) bool {
	if _, ok := r.ImmutableWriteExact[qual]; ok {
		return true
	}
	if _, ok := r.ImmutableWriteExact[base]; ok {
		return true
	}
	for _, pref := range r.ImmutableWritePref {
		if strings.HasPrefix(base, pref) || strings.HasPrefix(qual, pref) {
			return true
		}
	}
	return false
}

func (r FunctionRuleSet) isAllowed(qual, base string) bool {
	if _, ok := r.allowed[qual]; ok {
		return true
	}
	_, ok := r.allowed[base]
	return ok
}

// NestedSQLIndex returns (argIndex, true) when the function executes embedded SQL text.
func (r FunctionRuleSet) NestedSQLIndex(qual, base string) (int, bool) {
	if idx, ok := r.extraNested[qual]; ok {
		return idx, true
	}
	if idx, ok := r.extraNested[base]; ok {
		return idx, true
	}
	if idx, ok := r.NestedSQLArgIndex[qual]; ok {
		return idx, true
	}
	if idx, ok := r.NestedSQLArgIndex[base]; ok {
		return idx, true
	}
	return -1, false
}

// Evaluate classifies a canonicalized function name without nested SQL inspection.
func (r FunctionRuleSet) Evaluate(qual, base string) Decision {
	if r.isImmutableWrite(qual, base) {
		return Decision{
			Dialect:       r.Dialect,
			Class:         ClassWrite,
			ReasonCode:    ReasonWriteToken,
			SubReason:     "write_function",
			ByteOffset:    -1,
			Message:       fmt.Sprintf("state-mutating function %q is disallowed in read-only mode", qual),
			DetectedKinds: []string{"func:" + qual},
		}
	}

	if _, ok := r.extraWrite[qual]; ok {
		return extraWriteFuncDecision(r.Dialect, qual)
	}
	if _, ok := r.extraWrite[base]; ok {
		return extraWriteFuncDecision(r.Dialect, qual)
	}

	if r.isAllowed(qual, base) {
		return Decision{Dialect: r.Dialect, Class: ClassRead, ReasonCode: ReasonRead, ByteOffset: -1}
	}

	if r.isServerFunc(qual, base) {
		return Decision{
			Dialect:       r.Dialect,
			Class:         ClassServerFunction,
			ReasonCode:    ReasonServerFunction,
			SubReason:     "server_function",
			ByteOffset:    -1,
			Message:       fmt.Sprintf("server-side function %q is blocked by read-only safety policy", qual),
			Advice:        "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			DetectedKinds: []string{"server_func:" + qual},
		}
	}

	if r.SafeSystemPrefix != "" && strings.HasPrefix(base, r.SafeSystemPrefix) {
		if _, safe := r.SafeSystemExact[base]; safe {
			return Decision{Dialect: r.Dialect, Class: ClassRead, ReasonCode: ReasonRead, ByteOffset: -1}
		}
		return Decision{
			Dialect:       r.Dialect,
			Class:         ClassUnclassified,
			ReasonCode:    ReasonUnclassified,
			SubReason:     "unknown_system_function",
			ByteOffset:    -1,
			Message:       fmt.Sprintf("unclassified system function %q cannot be verified as read-only", qual),
			Advice:        "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			DetectedKinds: []string{"unknown_system_func:" + qual},
		}
	}

	return Decision{Dialect: r.Dialect, Class: ClassRead, ReasonCode: ReasonRead, ByteOffset: -1}
}

func (r FunctionRuleSet) isServerFunc(qual, base string) bool {
	if _, ok := r.extraServer[qual]; ok {
		return true
	}
	if _, ok := r.extraServer[base]; ok {
		return true
	}
	if _, ok := r.ServerExact[qual]; ok {
		return true
	}
	if _, ok := r.ServerExact[base]; ok {
		return true
	}
	for _, pref := range r.ServerPref {
		if strings.HasPrefix(base, pref) || strings.HasPrefix(qual, pref) {
			return true
		}
	}
	return false
}

func extraWriteFuncDecision(dialect, qual string) Decision {
	return Decision{
		Dialect:       dialect,
		Class:         ClassWrite,
		ReasonCode:    ReasonWriteToken,
		SubReason:     "extra_write_function",
		ByteOffset:    -1,
		Message:       fmt.Sprintf("configured write function %q is disallowed in read-only mode", qual),
		DetectedKinds: []string{"func:" + qual},
	}
}

// NestedArg represents an argument extracted from an AST FuncCall node for nested SQL inspection.
type NestedArg struct {
	Name      string
	IsLiteral bool
	StrValue  string
}

// EvaluateNestedSQLCall enforces nested-SQL rules on wrapper functions (query_to_xml, crosstab, etc.).
func EvaluateNestedSQLCall(
	dialect, funcName string,
	sqlArgIndex int,
	args []NestedArg,
	ctx *SQLContext,
) Decision {
	if ctx.OuterHasBackslash {
		return Decision{
			Dialect:       dialect,
			Class:         ClassServerFunction,
			ReasonCode:    ReasonServerFunction,
			SubReason:     "nested_sql_backslash",
			ByteOffset:    -1,
			Message:       fmt.Sprintf("nested SQL wrapper %q is disallowed when outer query contains '\\'", funcName),
			Advice:        "remove backslash escapes from queries invoking SQL wrapper functions",
			DetectedKinds: []string{"nested_sql:" + funcName},
		}
	}

	maxDepth := ctx.Config.Limits.MaxNestedSQLDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxNestedSQLDepth
	}
	if ctx.NestedDepth >= maxDepth {
		return Decision{
			Dialect:       dialect,
			Class:         ClassServerFunction,
			ReasonCode:    ReasonServerFunction,
			SubReason:     "nested_sql_depth_exceeded",
			ByteOffset:    -1,
			Message:       fmt.Sprintf("nested SQL depth exceeds max_nested_sql_depth=%d in %q", maxDepth, funcName),
			Advice:        "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			DetectedKinds: []string{"nested_sql:" + funcName},
		}
	}

	arg, found := pickNestedSQLArg(args, sqlArgIndex)
	if !found || !arg.IsLiteral {
		return Decision{
			Dialect:       dialect,
			Class:         ClassServerFunction,
			ReasonCode:    ReasonServerFunction,
			SubReason:     "dynamic_nested_sql",
			ByteOffset:    -1,
			Message:       fmt.Sprintf("nested SQL argument to %q must be a static string literal", funcName),
			Advice:        "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			DetectedKinds: []string{"nested_sql:" + funcName},
		}
	}

	innerDec := ctx.CheckNestedSQL(arg.StrValue)
	if innerDec.Class == ClassRead && !innerDec.MultiStatement {
		return Decision{Dialect: dialect, Class: ClassRead, ReasonCode: ReasonRead, ByteOffset: -1}
	}
	if innerDec.Class == ClassWrite {
		return Decision{
			Dialect:       dialect,
			Class:         ClassWrite,
			ReasonCode:    ReasonWriteToken,
			SubReason:     "nested_sql_write",
			ByteOffset:    -1,
			Message:       fmt.Sprintf("nested SQL inside %q contains write operation (%s)", funcName, innerDec.Message),
			DetectedKinds: append([]string{"nested_sql:" + funcName}, innerDec.DetectedKinds...),
		}
	}

	subReason := "nested_sql_rejected"
	if innerDec.SubReason == "nested_sql_depth_exceeded" {
		subReason = innerDec.SubReason
	}
	return Decision{
		Dialect:       dialect,
		Class:         ClassServerFunction,
		ReasonCode:    ReasonServerFunction,
		SubReason:     subReason,
		ByteOffset:    -1,
		Message:       fmt.Sprintf("nested SQL inside %q could not be verified as single read-only statement (%s)", funcName, innerDec.ReasonCode),
		Advice:        "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		DetectedKinds: []string{"nested_sql:" + funcName},
	}
}

func pickNestedSQLArg(args []NestedArg, sqlArgIndex int) (NestedArg, bool) {
	for _, a := range args {
		name := strings.ToLower(stripIdentQuotes(a.Name))
		if name == "query" || name == "sql" || name == "source_sql" {
			return a, true
		}
	}
	positional := make([]NestedArg, 0, len(args))
	for _, a := range args {
		if a.Name == "" {
			positional = append(positional, a)
		}
	}
	if sqlArgIndex >= 0 && sqlArgIndex < len(positional) {
		return positional[sqlArgIndex], true
	}
	return NestedArg{}, false
}
