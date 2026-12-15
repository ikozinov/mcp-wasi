package snowflake

import (
	"fmt"
	"strings"

	sfast "github.com/bytebase/omni/snowflake/ast"
	sfparser "github.com/bytebase/omni/snowflake/parser"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

// StatementCategory classifies every concrete statement node type in omni/snowflake/ast.
type StatementCategory string

const (
	StmtRead         StatementCategory = "read"
	StmtWrite        StatementCategory = "write"
	StmtUnclassified StatementCategory = "unclassified"
)

// Dialect implements guard.SQLDialect for Snowflake using bytebase/omni/snowflake.
type Dialect struct{}

// NewClassifier creates the 4-stage Snowflake SQL classifier.
func NewClassifier() *guard.SQLPipeline {
	return guard.NewSQLPipeline(Dialect{})
}

// Dialect returns "snowflake".
func (Dialect) Dialect() string { return "snowflake" }

// IsWriteKeyword reports whether upperKW is a Snowflake write leading keyword.
func (Dialect) IsWriteKeyword(upperKW string) bool { return IsWriteKeyword(upperKW) }

// WriteKeywords returns all Snowflake write leading keywords.
func (Dialect) WriteKeywords() []string { return WriteKeywords() }

// ValidateConfig validates Snowflake function allow/deny lists against immutable rules.
func (Dialect) ValidateConfig(cfg guard.Config) error {
	_, err := baseFunctionRuleSet().Compile(cfg)
	return err
}

// AnalyzeStatement parses stmtSQL with omni/snowflake/parser and enforces strict AST allowlist + FuncCall rules.
func (Dialect) AnalyzeStatement(stmtSQL string, ctx *guard.SQLContext) guard.Decision {
	rules, err := baseFunctionRuleSet().Compile(ctx.Config)
	if err != nil {
		return guard.Decision{
			Dialect:    "snowflake",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  "invalid_function_rules",
			ByteOffset: -1,
			Message:    err.Error(),
		}
	}

	file, parseErr := sfparser.Parse(stmtSQL)
	if parseErr != nil || file == nil || len(file.Stmts) == 0 {
		if stripped, changed := stripWindowNullsModifier(stmtSQL); changed {
			if retryFile, retryErr := sfparser.Parse(stripped); retryErr == nil && retryFile != nil && len(retryFile.Stmts) > 0 {
				file = retryFile
				parseErr = nil
			}
		}
	}
	if parseErr != nil || file == nil || len(file.Stmts) == 0 {
		return parseFailureDecision(stmtSQL, ctx.LeadingKeyword, parseErr)
	}
	if len(file.Stmts) > 1 {
		return guard.Decision{
			Dialect:        "snowflake",
			Class:          guard.ClassAmbiguousText,
			ReasonCode:     guard.ReasonMultiStatement,
			SubReason:      "ast_multi_statement",
			ByteOffset:     -1,
			Message:        fmt.Sprintf("parser produced %d statements inside a single statement slice", len(file.Stmts)),
			Advice:         "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			StatementCount: len(file.Stmts),
			MultiStatement: true,
		}
	}

	root := file.Stmts[0]
	if root == nil {
		return parseFailureDecision(stmtSQL, ctx.LeadingKeyword, nil)
	}

	return evaluateTopLevelNode(root, rules, ctx)
}

func parseFailureDecision(stmtSQL, leadingKW string, err error) guard.Decision {
	if IsWriteKeyword(leadingKW) {
		return guard.Decision{
			Dialect:       "snowflake",
			Class:         guard.ClassWrite,
			ReasonCode:    guard.ReasonWriteToken,
			SubReason:     "parse_error_write_keyword",
			ByteOffset:    -1,
			Message:       fmt.Sprintf("statement starting with write keyword %q could not be parsed as read-only", leadingKW),
			DetectedKinds: []string{"kw:" + leadingKW},
		}
	}
	if hasTrailingLockingClause(stmtSQL) {
		return guard.Decision{
			Dialect:       "snowflake",
			Class:         guard.ClassWrite,
			ReasonCode:    guard.ReasonWriteStatement,
			SubReason:     "locking_clause",
			ByteOffset:    -1,
			Message:       "row-locking clause (FOR UPDATE / FOR SHARE) is disallowed in read-only mode",
			DetectedKinds: []string{"SelectStmt:LockingClause"},
		}
	}
	detail := "syntax error"
	if err != nil {
		detail = err.Error()
	}
	return guard.Decision{
		Dialect:    "snowflake",
		Class:      guard.ClassUnclassified,
		ReasonCode: guard.ReasonUnclassified,
		SubReason:  "parse_error",
		ByteOffset: -1,
		Message:    fmt.Sprintf("failed to parse Snowflake statement (%s)", detail),
		Advice:     "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
	}
}

func hasTrailingLockingClause(stmtSQL string) bool {
	tokens := scanUpperTokensOutsideLiterals(stmtSQL)
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i] != "FOR" {
			continue
		}
		next := tokens[i+1]
		if next == "UPDATE" || next == "SHARE" {
			return true
		}
		if i+3 < len(tokens) && next == "NO" && tokens[i+2] == "KEY" && tokens[i+3] == "UPDATE" {
			return true
		}
		if i+2 < len(tokens) && next == "KEY" && tokens[i+2] == "SHARE" {
			return true
		}
	}
	return false
}

func scanUpperTokensOutsideLiterals(sql string) []string {
	toks := tokenizeSQLSpan(sql)
	out := make([]string, 0, len(toks))
	for _, t := range toks {
		if t.isWord {
			out = append(out, t.upper)
		}
	}
	return out
}

type sqlSpanToken struct {
	start  int
	end    int
	upper  string
	isWord bool
}

func tokenizeSQLSpan(sql string) []sqlSpanToken {
	var toks []sqlSpanToken
	i := 0
	for i < len(sql) {
		b := sql[i]
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' {
			i++
			continue
		}
		if next, ok := skipCommentSpan(sql, i); ok {
			i = next
			continue
		}
		if b == '\'' || b == '"' {
			i = skipQuotedToken(sql, i, b)
			continue
		}
		if isWordStart(b) {
			s := i
			i++
			for i < len(sql) && isWordCont(sql[i]) {
				i++
			}
			toks = append(toks, sqlSpanToken{start: s, end: i, upper: strings.ToUpper(sql[s:i]), isWord: true})
			continue
		}
		toks = append(toks, sqlSpanToken{start: i, end: i + 1, upper: sql[i : i+1]})
		i++
	}
	return toks
}

func skipCommentSpan(sql string, i int) (int, bool) {
	if i+1 >= len(sql) {
		return i, false
	}
	if sql[i] == '-' && sql[i+1] == '-' {
		i += 2
		for i < len(sql) && sql[i] != '\n' {
			i++
		}
		return i, true
	}
	if sql[i] == '/' && sql[i+1] == '*' {
		i += 2
		for i+1 < len(sql) && (sql[i] != '*' || sql[i+1] != '/') {
			i++
		}
		if i+1 < len(sql) {
			return i + 2, true
		}
		return len(sql), true
	}
	return i, false
}

func skipQuotedToken(sql string, pos int, quote byte) int {
	pos++
	for pos < len(sql) {
		if sql[pos] == quote {
			if pos+1 < len(sql) && sql[pos+1] == quote {
				pos += 2
				continue
			}
			return pos + 1
		}
		pos++
	}
	return pos
}

func isWordStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isWordCont(b byte) bool {
	return isWordStart(b) || (b >= '0' && b <= '9') || b == '$'
}

// stripWindowNullsModifier removes Snowflake window-function IGNORE/RESPECT NULLS
// modifiers appearing immediately between ')' and 'OVER' outside quotes/comments,
// allowing omni/snowflake to AST-parse queries like `last_value(x) IGNORE NULLS OVER (...)`.
func stripWindowNullsModifier(sql string) (string, bool) {
	toks := tokenizeSQLSpan(sql)
	var removeRanges [][2]int
	for idx := 0; idx+3 < len(toks); idx++ {
		if toks[idx].upper == ")" &&
			(toks[idx+1].upper == "IGNORE" || toks[idx+1].upper == "RESPECT") &&
			toks[idx+2].upper == "NULLS" &&
			toks[idx+3].upper == "OVER" {
			removeRanges = append(removeRanges, [2]int{toks[idx+1].start, toks[idx+2].end})
		}
	}
	if len(removeRanges) == 0 {
		return sql, false
	}

	var b strings.Builder
	b.Grow(len(sql))
	prev := 0
	for _, r := range removeRanges {
		b.WriteString(sql[prev:r[0]])
		prev = r[1]
	}
	b.WriteString(sql[prev:])
	return b.String(), true
}

func evaluateTopLevelNode(root sfast.Node, rules guard.FunctionRuleSet, ctx *guard.SQLContext) guard.Decision {
	typeName := shortNodeType(root)
	switch ClassifyStatementTag(root.Tag()) {
	case StmtWrite:
		return guard.Decision{
			Dialect:       "snowflake",
			Class:         guard.ClassWrite,
			ReasonCode:    guard.ReasonWriteStatement,
			SubReason:     typeName,
			ByteOffset:    -1,
			Message:       fmt.Sprintf("statement type %s is disallowed in read-only mode", typeName),
			DetectedKinds: []string{typeName},
		}
	case StmtUnclassified:
		return guard.Decision{
			Dialect:       "snowflake",
			Class:         guard.ClassUnclassified,
			ReasonCode:    guard.ReasonUnclassified,
			SubReason:     typeName,
			ByteOffset:    -1,
			Message:       fmt.Sprintf("statement type %s is not in the Snowflake read-only allowlist", typeName),
			Advice:        "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			DetectedKinds: []string{typeName},
		}
	case StmtRead:
		return inspectReadStatement(root, rules, ctx)
	default:
		return guard.Decision{
			Dialect:    "snowflake",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  typeName,
			ByteOffset: -1,
			Message:    fmt.Sprintf("statement type %s is unclassified", typeName),
			Advice:     "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		}
	}
}

func inspectReadStatement(root sfast.Node, rules guard.FunctionRuleSet, ctx *guard.SQLContext) guard.Decision {
	switch n := root.(type) {
	case *sfast.ShowStmt:
		return inspectShowStmt(n)
	case *sfast.ExplainStmt:
		return inspectExplainStmt(n, rules, ctx)
	default:
		return walkAST(root, rules, ctx)
	}
}

func inspectShowStmt(st *sfast.ShowStmt) guard.Decision {
	if st == nil {
		return guard.Decision{
			Dialect:    "snowflake",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  "ShowStmt",
			ByteOffset: -1,
			Message:    "nil ShowStmt",
			Advice:     "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		}
	}
	if st.IsGrants {
		return guard.Decision{Dialect: "snowflake", Class: guard.ClassRead, ReasonCode: guard.ReasonRead, ByteOffset: -1}
	}
	classUpper := strings.ToUpper(strings.TrimSpace(st.ObjectClass))
	if _, ok := allowedShowObjectClasses[classUpper]; ok {
		return guard.Decision{Dialect: "snowflake", Class: guard.ClassRead, ReasonCode: guard.ReasonRead, ByteOffset: -1}
	}
	return guard.Decision{
		Dialect:       "snowflake",
		Class:         guard.ClassUnclassified,
		ReasonCode:    guard.ReasonUnclassified,
		SubReason:     "unrecognized_show_statement",
		ByteOffset:    -1,
		Message:       fmt.Sprintf("SHOW %s is not in the Snowflake read-only SHOW allowlist", st.ObjectClass),
		Advice:        "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		DetectedKinds: []string{"ShowStmt:" + classUpper},
	}
}

func inspectExplainStmt(ex *sfast.ExplainStmt, rules guard.FunctionRuleSet, ctx *guard.SQLContext) guard.Decision {
	if ex == nil || ex.Stmt == nil {
		return guard.Decision{
			Dialect:    "snowflake",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  "ExplainStmt",
			ByteOffset: -1,
			Message:    "EXPLAIN statement missing inner statement",
			Advice:     "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		}
	}
	return evaluateTopLevelNode(ex.Stmt, rules, ctx)
}

func walkAST(root sfast.Node, rules guard.FunctionRuleSet, ctx *guard.SQLContext) guard.Decision {
	maxDepth := ctx.Config.Limits.MaxASTDepth
	if maxDepth <= 0 {
		maxDepth = guard.DefaultMaxASTDepth
	}
	maxNodes := ctx.Config.Limits.MaxASTNodes
	if maxNodes <= 0 {
		maxNodes = guard.DefaultMaxASTNodes
	}

	w := &sfASTWalker{
		rules:    rules,
		ctx:      ctx,
		maxDepth: maxDepth,
		maxNodes: maxNodes,
		decision: guard.Decision{
			Dialect:    "snowflake",
			Class:      guard.ClassRead,
			ReasonCode: guard.ReasonRead,
			ByteOffset: -1,
		},
	}
	sfast.Walk(w, root)
	return w.decision
}

type sfASTWalker struct {
	rules    guard.FunctionRuleSet
	ctx      *guard.SQLContext
	maxDepth int
	maxNodes int
	depth    int
	nodes    int
	aborted  bool
	decision guard.Decision
}

func (w *sfASTWalker) Visit(node sfast.Node) sfast.Visitor {
	if node == nil {
		if w.depth > 0 {
			w.depth--
		}
		return nil
	}
	if w.aborted {
		return nil
	}
	w.depth++
	w.nodes++
	if w.depth > w.maxDepth || w.nodes > w.maxNodes {
		w.aborted = true
		w.decision = guard.CombineDecisions(w.decision, guard.Decision{
			Dialect:    "snowflake",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  "ast_budget_exceeded",
			ByteOffset: -1,
			Message:    fmt.Sprintf("AST traversal exceeded budget (depth=%d/%d, nodes=%d/%d)", w.depth, w.maxDepth, w.nodes, w.maxNodes),
			Advice:     "simplify query and send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		})
		return nil
	}

	switch n := node.(type) {
	case *sfast.FuncCallExpr:
		w.checkFuncCall(n)
	default:
		if isStatementTag(node.Tag()) {
			tname := shortNodeType(node)
			switch ClassifyStatementTag(node.Tag()) {
			case StmtWrite:
				w.decision = guard.CombineDecisions(w.decision, guard.Decision{
					Dialect:       "snowflake",
					Class:         guard.ClassWrite,
					ReasonCode:    guard.ReasonWriteStatement,
					SubReason:     "nested_write_statement",
					ByteOffset:    -1,
					Message:       fmt.Sprintf("nested write statement %s is disallowed", tname),
					DetectedKinds: []string{tname},
				})
			case StmtUnclassified:
				w.decision = guard.CombineDecisions(w.decision, guard.Decision{
					Dialect:       "snowflake",
					Class:         guard.ClassUnclassified,
					ReasonCode:    guard.ReasonUnclassified,
					SubReason:     tname,
					ByteOffset:    -1,
					Message:       fmt.Sprintf("nested statement %s is not in read-only allowlist", tname),
					Advice:        "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
					DetectedKinds: []string{tname},
				})
			case StmtRead:
			}
		}
	}
	return w
}

func (w *sfASTWalker) checkFuncCall(fc *sfast.FuncCallExpr) {
	if isComputedFuncName(fc.Name) {
		w.decision = guard.CombineDecisions(w.decision, guard.Decision{
			Dialect:       "snowflake",
			Class:         guard.ClassUnclassified,
			ReasonCode:    guard.ReasonUnclassified,
			SubReason:     "computed_function_name",
			ByteOffset:    -1,
			Message:       "computed function call IDENTIFIER(...) is disallowed in read-only mode",
			Advice:        "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			DetectedKinds: []string{"computed_func"},
		})
		return
	}

	rawName := extractObjectName(fc.Name)
	if rawName == "" {
		return
	}
	qual, base := guard.CanonicalizeFuncName(rawName)
	if idx, isNested := w.rules.NestedSQLIndex(qual, base); isNested {
		args := extractSFNestedArgs(fc.Args)
		dec := guard.EvaluateNestedSQLCall("snowflake", qual, idx, args, w.ctx)
		w.decision = guard.CombineDecisions(w.decision, dec)
		return
	}
	dec := w.rules.Evaluate(qual, base)
	w.decision = guard.CombineDecisions(w.decision, dec)
}

func isComputedFuncName(name sfast.ObjectName) bool {
	for _, part := range []string{name.Database.Name, name.Schema.Name, name.Name.Name} {
		upper := strings.ToUpper(strings.TrimSpace(part))
		if upper == "IDENTIFIER" || strings.HasPrefix(upper, "IDENTIFIER(") {
			return true
		}
	}
	return false
}

func extractObjectName(name sfast.ObjectName) string {
	var parts []string
	for _, ident := range []sfast.Ident{name.Database, name.Schema, name.Name} {
		if ident.Name != "" {
			parts = append(parts, ident.Name)
		}
	}
	return strings.Join(parts, ".")
}

func extractSFNestedArgs(args []sfast.Node) []guard.NestedArg {
	if len(args) == 0 {
		return nil
	}
	out := make([]guard.NestedArg, 0, len(args))
	for _, item := range args {
		var name string
		expr := item
		if ca, ok := item.(*sfast.CallArg); ok && ca != nil {
			name = ca.Name.Name
			expr = ca.Value
		}
		strVal, isLit := sfStringLiteral(expr)
		out = append(out, guard.NestedArg{
			Name:      name,
			IsLiteral: isLit,
			StrValue:  strVal,
		})
	}
	return out
}

func sfStringLiteral(node sfast.Node) (string, bool) {
	lit, ok := node.(*sfast.Literal)
	if !ok || lit == nil {
		return "", false
	}
	if lit.Kind != sfast.LitString {
		return "", false
	}
	return unquoteSFString(lit.Value), true
}

func unquoteSFString(raw string) string {
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return strings.ReplaceAll(raw[1:len(raw)-1], "''", "'")
	}
	if len(raw) >= 4 && strings.HasPrefix(raw, "$$") && strings.HasSuffix(raw, "$$") {
		return raw[2 : len(raw)-2]
	}
	return raw
}

func shortNodeType(n sfast.Node) string {
	s := fmt.Sprintf("%T", n)
	if _, after, ok := strings.CutLast(s, "."); ok {
		return after
	}
	return s
}

func isStatementTag(tag sfast.NodeTag) bool {
	_, ok := sfStatementTags[tag]
	return ok
}

// ClassifyStatementTag maps every statement NodeTag in omni/snowflake/ast to its category.
func ClassifyStatementTag(tag sfast.NodeTag) StatementCategory {
	if cat, ok := sfStatementTags[tag]; ok {
		return cat
	}
	return StmtUnclassified
}

// sfStatementTags exhaustively classifies every statement NodeTag in omni/snowflake/ast.
var sfStatementTags = map[sfast.NodeTag]StatementCategory{
	sfast.T_SelectStmt:       StmtRead,
	sfast.T_SetOperationStmt: StmtRead,
	sfast.T_ShowStmt:         StmtRead,
	sfast.T_DescribeStmt:     StmtRead,
	sfast.T_ExplainStmt:      StmtRead,

	sfast.T_ListStmt:       StmtUnclassified,
	sfast.T_ResultScanStmt: StmtUnclassified,

	sfast.T_CreateTableStmt:            StmtWrite,
	sfast.T_CreateDatabaseStmt:         StmtWrite,
	sfast.T_AlterDatabaseStmt:          StmtWrite,
	sfast.T_DropDatabaseStmt:           StmtWrite,
	sfast.T_UndropDatabaseStmt:         StmtWrite,
	sfast.T_CreateSchemaStmt:           StmtWrite,
	sfast.T_AlterSchemaStmt:            StmtWrite,
	sfast.T_DropSchemaStmt:             StmtWrite,
	sfast.T_UndropSchemaStmt:           StmtWrite,
	sfast.T_DropStmt:                   StmtWrite,
	sfast.T_UndropStmt:                 StmtWrite,
	sfast.T_InsertStmt:                 StmtWrite,
	sfast.T_InsertMultiStmt:            StmtWrite,
	sfast.T_UpdateStmt:                 StmtWrite,
	sfast.T_DeleteStmt:                 StmtWrite,
	sfast.T_MergeStmt:                  StmtWrite,
	sfast.T_CreateViewStmt:             StmtWrite,
	sfast.T_CreateMaterializedViewStmt: StmtWrite,
	sfast.T_AlterViewStmt:              StmtWrite,
	sfast.T_AlterMaterializedViewStmt:  StmtWrite,
	sfast.T_AlterTableStmt:             StmtWrite,
	sfast.T_GrantStmt:                  StmtWrite,
	sfast.T_RevokeStmt:                 StmtWrite,
	sfast.T_UseStmt:                    StmtWrite,
	sfast.T_SetStmt:                    StmtWrite,
	sfast.T_UnsetStmt:                  StmtWrite,
	sfast.T_CommentStmt:                StmtWrite,
	sfast.T_TruncateStmt:               StmtWrite,
	sfast.T_CopyIntoTableStmt:          StmtWrite,
	sfast.T_CopyIntoLocationStmt:       StmtWrite,
	sfast.T_CopyFilesStmt:              StmtWrite,
	sfast.T_PutStmt:                    StmtWrite,
	sfast.T_GetStmt:                    StmtWrite,
	sfast.T_RemoveStmt:                 StmtWrite,
	sfast.T_CreateStageStmt:            StmtWrite,
	sfast.T_AlterStageStmt:             StmtWrite,
	sfast.T_CreateFileFormatStmt:       StmtWrite,
	sfast.T_AlterFileFormatStmt:        StmtWrite,
	sfast.T_CreateIntegrationStmt:      StmtWrite,
	sfast.T_AlterIntegrationStmt:       StmtWrite,
	sfast.T_CreateReplicationGroupStmt: StmtWrite,
	sfast.T_AlterReplicationGroupStmt:  StmtWrite,
	sfast.T_CreateAccountStmt:          StmtWrite,
	sfast.T_AlterAccountStmt:           StmtWrite,
	sfast.T_CreateShareStmt:            StmtWrite,
	sfast.T_AlterShareStmt:             StmtWrite,
	sfast.T_CreateTagStmt:              StmtWrite,
	sfast.T_AlterTagStmt:               StmtWrite,
	sfast.T_CreateSemanticViewStmt:     StmtWrite,
	sfast.T_AlterSemanticViewStmt:      StmtWrite,
	sfast.T_CreateDatasetStmt:          StmtWrite,
	sfast.T_AlterDatasetStmt:           StmtWrite,
	sfast.T_CreatePipeStmt:             StmtWrite,
	sfast.T_AlterPipeStmt:              StmtWrite,
	sfast.T_CreateStreamStmt:           StmtWrite,
	sfast.T_AlterStreamStmt:            StmtWrite,
	sfast.T_CreateTaskStmt:             StmtWrite,
	sfast.T_AlterTaskStmt:              StmtWrite,
	sfast.T_CreateAlertStmt:            StmtWrite,
	sfast.T_AlterAlertStmt:             StmtWrite,
	sfast.T_CreateRoutineStmt:          StmtWrite,
	sfast.T_CreateAiFunctionStmt:       StmtWrite,
	sfast.T_AlterRoutineStmt:           StmtWrite,
	sfast.T_BeginStmt:                  StmtWrite,
	sfast.T_CommitStmt:                 StmtWrite,
	sfast.T_RollbackStmt:               StmtWrite,
	sfast.T_CreateDynamicTableStmt:     StmtWrite,
	sfast.T_AlterDynamicTableStmt:      StmtWrite,
	sfast.T_CreateExternalTableStmt:    StmtWrite,
	sfast.T_AlterExternalTableStmt:     StmtWrite,
	sfast.T_CreateEventTableStmt:       StmtWrite,
	sfast.T_CreateSequenceStmt:         StmtWrite,
	sfast.T_AlterSequenceStmt:          StmtWrite,
	sfast.T_CreateWarehouseStmt:        StmtWrite,
	sfast.T_AlterWarehouseStmt:         StmtWrite,
	sfast.T_CreateNetworkRuleStmt:      StmtWrite,
	sfast.T_AlterNetworkRuleStmt:       StmtWrite,
	sfast.T_AlterSessionStmt:           StmtWrite,
	sfast.T_CreateRoleStmt:             StmtWrite,
	sfast.T_CreateUserStmt:             StmtWrite,
	sfast.T_CreatePolicyStmt:           StmtWrite,
	sfast.T_AlterRoleStmt:              StmtWrite,
	sfast.T_AlterUserStmt:              StmtWrite,
	sfast.T_AlterPolicyStmt:            StmtWrite,
	sfast.T_CallStmt:                   StmtWrite,
	sfast.T_ExecuteImmediateStmt:       StmtWrite,
	sfast.T_ExecuteTaskStmt:            StmtWrite,
	sfast.T_ExecuteAlertStmt:           StmtWrite,
	sfast.T_ScriptBlockStmt:            StmtWrite,
	sfast.T_ScriptAssignStmt:           StmtWrite,
	sfast.T_ScriptLetStmt:              StmtWrite,
	sfast.T_ScriptIfStmt:               StmtWrite,
	sfast.T_ScriptCaseStmt:             StmtWrite,
	sfast.T_ScriptForStmt:              StmtWrite,
	sfast.T_ScriptWhileStmt:            StmtWrite,
	sfast.T_ScriptRepeatStmt:           StmtWrite,
	sfast.T_ScriptLoopStmt:             StmtWrite,
	sfast.T_ScriptBreakStmt:            StmtWrite,
	sfast.T_ScriptContinueStmt:         StmtWrite,
	sfast.T_ScriptReturnStmt:           StmtWrite,
	sfast.T_ScriptOpenStmt:             StmtWrite,
	sfast.T_ScriptFetchStmt:            StmtWrite,
	sfast.T_ScriptCloseStmt:            StmtWrite,
	sfast.T_ScriptRaiseStmt:            StmtWrite,
	sfast.T_ObjectStmt:                 StmtWrite,
}
