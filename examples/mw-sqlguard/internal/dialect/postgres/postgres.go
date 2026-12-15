package postgres

import (
	"fmt"
	"strings"

	pgast "github.com/bytebase/omni/pg/ast"
	pgparser "github.com/bytebase/omni/pg/parser"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

// StatementCategory classifies every concrete statement node type in omni/pg/ast.
type StatementCategory string

const (
	StmtRead         StatementCategory = "read"
	StmtWrite        StatementCategory = "write"
	StmtUnclassified StatementCategory = "unclassified"
)

// Dialect implements guard.SQLDialect for PostgreSQL using bytebase/omni/pg.
type Dialect struct{}

// NewClassifier creates the 4-stage PostgreSQL SQL classifier.
func NewClassifier() *guard.SQLPipeline {
	return guard.NewSQLPipeline(Dialect{})
}

// Dialect returns "postgres".
func (Dialect) Dialect() string { return "postgres" }

// IsWriteKeyword reports whether upperKW is a PG write leading keyword.
func (Dialect) IsWriteKeyword(upperKW string) bool { return IsWriteKeyword(upperKW) }

// WriteKeywords returns all PG write leading keywords.
func (Dialect) WriteKeywords() []string { return WriteKeywords() }

// ValidateConfig validates PG function allow/deny lists against immutable rules.
func (Dialect) ValidateConfig(cfg guard.Config) error {
	_, err := baseFunctionRuleSet().Compile(cfg)
	return err
}

// AnalyzeStatement parses stmtSQL with omni/pg/parser and enforces strict AST allowlist + FuncCall rules.
func (Dialect) AnalyzeStatement(stmtSQL string, ctx *guard.SQLContext) guard.Decision {
	rules, err := baseFunctionRuleSet().Compile(ctx.Config)
	if err != nil {
		return guard.Decision{
			Dialect:    "postgres",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  "invalid_function_rules",
			ByteOffset: -1,
			Message:    err.Error(),
		}
	}

	list, parseErr := pgparser.Parse(stmtSQL)
	if parseErr != nil || list == nil || len(list.Items) == 0 {
		return parseFailureDecision(ctx.LeadingKeyword, parseErr)
	}
	if len(list.Items) > 1 {
		return guard.Decision{
			Dialect:        "postgres",
			Class:          guard.ClassAmbiguousText,
			ReasonCode:     guard.ReasonMultiStatement,
			SubReason:      "ast_multi_statement",
			ByteOffset:     -1,
			Message:        fmt.Sprintf("parser produced %d statements inside a single statement slice", len(list.Items)),
			Advice:         "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			StatementCount: len(list.Items),
			MultiStatement: true,
		}
	}

	root := unwrapRawStmt(list.Items[0])
	if root == nil {
		return parseFailureDecision(ctx.LeadingKeyword, nil)
	}

	return evaluateTopLevelNode(root, rules, ctx)
}

func parseFailureDecision(leadingKW string, err error) guard.Decision {
	if IsWriteKeyword(leadingKW) {
		return guard.Decision{
			Dialect:       "postgres",
			Class:         guard.ClassWrite,
			ReasonCode:    guard.ReasonWriteToken,
			SubReason:     "parse_error_write_keyword",
			ByteOffset:    -1,
			Message:       fmt.Sprintf("statement starting with write keyword %q could not be parsed as read-only", leadingKW),
			DetectedKinds: []string{"kw:" + leadingKW},
		}
	}
	detail := "syntax error"
	if err != nil {
		detail = err.Error()
	}
	return guard.Decision{
		Dialect:    "postgres",
		Class:      guard.ClassUnclassified,
		ReasonCode: guard.ReasonUnclassified,
		SubReason:  "parse_error",
		ByteOffset: -1,
		Message:    fmt.Sprintf("failed to parse PostgreSQL statement (%s)", detail),
		Advice:     "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
	}
}

func unwrapRawStmt(n pgast.Node) pgast.Node {
	if raw, ok := n.(*pgast.RawStmt); ok && raw != nil {
		return raw.Stmt
	}
	return n
}

func evaluateTopLevelNode(root pgast.Node, rules guard.FunctionRuleSet, ctx *guard.SQLContext) guard.Decision {
	typeName := shortNodeType(root)
	cat := ClassifyStatementTag(root.Tag())
	switch cat {
	case StmtWrite:
		return guard.Decision{
			Dialect:       "postgres",
			Class:         guard.ClassWrite,
			ReasonCode:    guard.ReasonWriteStatement,
			SubReason:     typeName,
			ByteOffset:    -1,
			Message:       fmt.Sprintf("statement type %s is disallowed in read-only mode", typeName),
			DetectedKinds: []string{typeName},
		}
	case StmtUnclassified:
		return guard.Decision{
			Dialect:       "postgres",
			Class:         guard.ClassUnclassified,
			ReasonCode:    guard.ReasonUnclassified,
			SubReason:     typeName,
			ByteOffset:    -1,
			Message:       fmt.Sprintf("statement type %s is not in the PostgreSQL read-only allowlist", typeName),
			Advice:        "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			DetectedKinds: []string{typeName},
		}
	case StmtRead:
		return inspectReadStatement(root, rules, ctx)
	default:
		return guard.Decision{
			Dialect:    "postgres",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  typeName,
			ByteOffset: -1,
			Message:    fmt.Sprintf("statement type %s is unclassified", typeName),
			Advice:     "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		}
	}
}

func inspectReadStatement(root pgast.Node, rules guard.FunctionRuleSet, ctx *guard.SQLContext) guard.Decision {
	if ex, ok := root.(*pgast.ExplainStmt); ok {
		return inspectExplainStmt(ex, rules, ctx)
	}
	return walkAST(root, rules, ctx)
}

func inspectExplainStmt(ex *pgast.ExplainStmt, rules guard.FunctionRuleSet, ctx *guard.SQLContext) guard.Decision {
	if ex.Query == nil {
		return guard.Decision{
			Dialect:    "postgres",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  "ExplainStmt",
			ByteOffset: -1,
			Message:    "EXPLAIN statement missing inner query",
			Advice:     "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		}
	}

	innerDec := evaluateTopLevelNode(unwrapRawStmt(ex.Query), rules, ctx)
	if innerDec.Class != guard.ClassRead {
		return innerDec
	}

	if hasExplainAnalyze(ex.Options) && !ctx.Config.AllowExplainAnalyze {
		return guard.Decision{
			Dialect:       "postgres",
			Class:         guard.ClassUnclassified,
			ReasonCode:    guard.ReasonUnclassified,
			SubReason:     "explain_analyze_disallowed",
			ByteOffset:    -1,
			Message:       "EXPLAIN ANALYZE is disabled by policy",
			Advice:        "use EXPLAIN without ANALYZE or send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			DetectedKinds: []string{"ExplainStmt:ANALYZE"},
		}
	}
	return guard.Decision{Dialect: "postgres", Class: guard.ClassRead, ReasonCode: guard.ReasonRead, ByteOffset: -1}
}

func hasExplainAnalyze(opts *pgast.List) bool {
	if opts == nil {
		return false
	}
	for _, item := range opts.Items {
		de, ok := item.(*pgast.DefElem)
		if !ok || de == nil {
			continue
		}
		if strings.EqualFold(de.Defname, "analyze") {
			if b, okB := de.Arg.(*pgast.Boolean); okB && b != nil {
				return b.Boolval
			}
			return true
		}
	}
	return false
}

func walkAST(root pgast.Node, rules guard.FunctionRuleSet, ctx *guard.SQLContext) guard.Decision {
	maxDepth := ctx.Config.Limits.MaxASTDepth
	if maxDepth <= 0 {
		maxDepth = guard.DefaultMaxASTDepth
	}
	maxNodes := ctx.Config.Limits.MaxASTNodes
	if maxNodes <= 0 {
		maxNodes = guard.DefaultMaxASTNodes
	}

	w := &pgASTWalker{
		rules:    rules,
		ctx:      ctx,
		maxDepth: maxDepth,
		maxNodes: maxNodes,
		decision: guard.Decision{
			Dialect:    "postgres",
			Class:      guard.ClassRead,
			ReasonCode: guard.ReasonRead,
			ByteOffset: -1,
		},
	}
	pgast.Walk(w, root)
	return w.decision
}

type pgASTWalker struct {
	rules    guard.FunctionRuleSet
	ctx      *guard.SQLContext
	maxDepth int
	maxNodes int
	depth    int
	nodes    int
	aborted  bool
	decision guard.Decision
}

func (w *pgASTWalker) Visit(node pgast.Node) pgast.Visitor {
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
			Dialect:    "postgres",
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
	case *pgast.SelectStmt:
		w.checkSelectStmt(n)
	case *pgast.FuncCall:
		w.checkFuncCall(n)
	default:
		if isStatementTag(node.Tag()) {
			tname := shortNodeType(node)
			switch ClassifyStatementTag(node.Tag()) {
			case StmtWrite:
				w.decision = guard.CombineDecisions(w.decision, guard.Decision{
					Dialect:       "postgres",
					Class:         guard.ClassWrite,
					ReasonCode:    guard.ReasonWriteStatement,
					SubReason:     "writable_cte",
					ByteOffset:    -1,
					Message:       fmt.Sprintf("nested write statement %s is disallowed", tname),
					DetectedKinds: []string{tname},
				})
			case StmtUnclassified:
				w.decision = guard.CombineDecisions(w.decision, guard.Decision{
					Dialect:       "postgres",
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

func (w *pgASTWalker) checkSelectStmt(sel *pgast.SelectStmt) {
	if sel.IntoClause != nil {
		w.decision = guard.CombineDecisions(w.decision, guard.Decision{
			Dialect:       "postgres",
			Class:         guard.ClassWrite,
			ReasonCode:    guard.ReasonWriteStatement,
			SubReason:     "select_into",
			ByteOffset:    -1,
			Message:       "SELECT ... INTO creates a relation and is disallowed in read-only mode",
			DetectedKinds: []string{"SelectStmt:IntoClause"},
		})
	}
	if sel.LockingClause != nil && len(sel.LockingClause.Items) > 0 {
		w.decision = guard.CombineDecisions(w.decision, guard.Decision{
			Dialect:       "postgres",
			Class:         guard.ClassWrite,
			ReasonCode:    guard.ReasonWriteStatement,
			SubReason:     "locking_clause",
			ByteOffset:    -1,
			Message:       "row-locking clause (FOR UPDATE / FOR SHARE) is disallowed in read-only mode",
			DetectedKinds: []string{"SelectStmt:LockingClause"},
		})
	}
}

func (w *pgASTWalker) checkFuncCall(fc *pgast.FuncCall) {
	rawName := extractFuncName(fc.Funcname)
	if rawName == "" {
		return
	}
	qual, base := guard.CanonicalizeFuncName(rawName)
	if idx, isNested := w.rules.NestedSQLIndex(qual, base); isNested {
		args := extractPGNestedArgs(fc.Args)
		dec := guard.EvaluateNestedSQLCall("postgres", qual, idx, args, w.ctx)
		w.decision = guard.CombineDecisions(w.decision, dec)
		if base == "crosstab" && countPositionalArgs(args) >= 2 {
			dec2 := guard.EvaluateNestedSQLCall("postgres", qual, 1, args, w.ctx)
			w.decision = guard.CombineDecisions(w.decision, dec2)
		}
		return
	}
	dec := w.rules.Evaluate(qual, base)
	w.decision = guard.CombineDecisions(w.decision, dec)
}

func countPositionalArgs(args []guard.NestedArg) int {
	n := 0
	for _, a := range args {
		if a.Name == "" {
			n++
		}
	}
	return n
}

func extractFuncName(list *pgast.List) string {
	if list == nil || len(list.Items) == 0 {
		return ""
	}
	parts := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		if s, ok := item.(*pgast.String); ok && s != nil {
			parts = append(parts, s.Str)
		}
	}
	return strings.Join(parts, ".")
}

func extractPGNestedArgs(list *pgast.List) []guard.NestedArg {
	if list == nil || len(list.Items) == 0 {
		return nil
	}
	out := make([]guard.NestedArg, 0, len(list.Items))
	for _, item := range list.Items {
		var name string
		expr := item
		if na, ok := item.(*pgast.NamedArgExpr); ok && na != nil {
			name = na.Name
			expr = na.Arg
		}
		strVal, isLit := pgStringLiteral(expr)
		out = append(out, guard.NestedArg{
			Name:      name,
			IsLiteral: isLit,
			StrValue:  strVal,
		})
	}
	return out
}

func pgStringLiteral(node pgast.Node) (string, bool) {
	c, ok := node.(*pgast.A_Const)
	if !ok || c == nil || c.Isnull {
		return "", false
	}
	s, ok := c.Val.(*pgast.String)
	if !ok || s == nil {
		return "", false
	}
	return s.Str, true
}

func shortNodeType(n pgast.Node) string {
	s := fmt.Sprintf("%T", n)
	if _, after, ok := strings.CutLast(s, "."); ok {
		return after
	}
	return s
}

func isStatementTag(tag pgast.NodeTag) bool {
	_, ok := pgStatementTags[tag]
	return ok
}

// ClassifyStatementTag maps every statement NodeTag in omni/pg/ast to its category.
func ClassifyStatementTag(tag pgast.NodeTag) StatementCategory {
	if cat, ok := pgStatementTags[tag]; ok {
		return cat
	}
	return StmtUnclassified
}

// pgStatementTags exhaustively classifies every statement NodeTag in omni/pg/ast.
var pgStatementTags = map[pgast.NodeTag]StatementCategory{
	pgast.T_SelectStmt:       StmtRead,
	pgast.T_ExplainStmt:      StmtRead,
	pgast.T_VariableShowStmt: StmtRead,

	pgast.T_RawStmt:      StmtUnclassified,
	pgast.T_ReturnStmt:   StmtUnclassified,
	pgast.T_SecLabelStmt: StmtUnclassified,

	pgast.T_InsertStmt:                   StmtWrite,
	pgast.T_DeleteStmt:                   StmtWrite,
	pgast.T_UpdateStmt:                   StmtWrite,
	pgast.T_MergeStmt:                    StmtWrite,
	pgast.T_CreateSchemaStmt:             StmtWrite,
	pgast.T_AlterTableStmt:               StmtWrite,
	pgast.T_ReplicaIdentityStmt:          StmtWrite,
	pgast.T_AlterTableMoveAllStmt:        StmtWrite,
	pgast.T_AlterCollationStmt:           StmtWrite,
	pgast.T_AlterDomainStmt:              StmtWrite,
	pgast.T_GrantStmt:                    StmtWrite,
	pgast.T_GrantRoleStmt:                StmtWrite,
	pgast.T_AlterDefaultPrivilegesStmt:   StmtWrite,
	pgast.T_CopyStmt:                     StmtWrite,
	pgast.T_VariableSetStmt:              StmtWrite,
	pgast.T_CreateStmt:                   StmtWrite,
	pgast.T_CreateTableSpaceStmt:         StmtWrite,
	pgast.T_DropTableSpaceStmt:           StmtWrite,
	pgast.T_AlterTableSpaceOptionsStmt:   StmtWrite,
	pgast.T_CreateExtensionStmt:          StmtWrite,
	pgast.T_AlterExtensionStmt:           StmtWrite,
	pgast.T_AlterExtensionContentsStmt:   StmtWrite,
	pgast.T_CreateFdwStmt:                StmtWrite,
	pgast.T_AlterFdwStmt:                 StmtWrite,
	pgast.T_CreateForeignServerStmt:      StmtWrite,
	pgast.T_AlterForeignServerStmt:       StmtWrite,
	pgast.T_CreateForeignTableStmt:       StmtWrite,
	pgast.T_CreateUserMappingStmt:        StmtWrite,
	pgast.T_AlterUserMappingStmt:         StmtWrite,
	pgast.T_DropUserMappingStmt:          StmtWrite,
	pgast.T_ImportForeignSchemaStmt:      StmtWrite,
	pgast.T_CreatePolicyStmt:             StmtWrite,
	pgast.T_AlterPolicyStmt:              StmtWrite,
	pgast.T_CreateAmStmt:                 StmtWrite,
	pgast.T_CreateTrigStmt:               StmtWrite,
	pgast.T_CreateEventTrigStmt:          StmtWrite,
	pgast.T_AlterEventTrigStmt:           StmtWrite,
	pgast.T_CreatePLangStmt:              StmtWrite,
	pgast.T_CreateRoleStmt:               StmtWrite,
	pgast.T_AlterRoleStmt:                StmtWrite,
	pgast.T_AlterRoleSetStmt:             StmtWrite,
	pgast.T_DropRoleStmt:                 StmtWrite,
	pgast.T_CreateSeqStmt:                StmtWrite,
	pgast.T_AlterSeqStmt:                 StmtWrite,
	pgast.T_DefineStmt:                   StmtWrite,
	pgast.T_CreateDomainStmt:             StmtWrite,
	pgast.T_CreateOpClassStmt:            StmtWrite,
	pgast.T_CreateOpFamilyStmt:           StmtWrite,
	pgast.T_AlterOpFamilyStmt:            StmtWrite,
	pgast.T_DropStmt:                     StmtWrite,
	pgast.T_TruncateStmt:                 StmtWrite,
	pgast.T_CommentStmt:                  StmtWrite,
	pgast.T_DeclareCursorStmt:            StmtWrite,
	pgast.T_ClosePortalStmt:              StmtWrite,
	pgast.T_FetchStmt:                    StmtWrite,
	pgast.T_IndexStmt:                    StmtWrite,
	pgast.T_CreateStatsStmt:              StmtWrite,
	pgast.T_AlterStatsStmt:               StmtWrite,
	pgast.T_CreateFunctionStmt:           StmtWrite,
	pgast.T_AlterFunctionStmt:            StmtWrite,
	pgast.T_DoStmt:                       StmtWrite,
	pgast.T_CallStmt:                     StmtWrite,
	pgast.T_RenameStmt:                   StmtWrite,
	pgast.T_AlterObjectDependsStmt:       StmtWrite,
	pgast.T_AlterObjectSchemaStmt:        StmtWrite,
	pgast.T_AlterOwnerStmt:               StmtWrite,
	pgast.T_AlterOperatorStmt:            StmtWrite,
	pgast.T_AlterTypeStmt:                StmtWrite,
	pgast.T_RuleStmt:                     StmtWrite,
	pgast.T_NotifyStmt:                   StmtWrite,
	pgast.T_ListenStmt:                   StmtWrite,
	pgast.T_UnlistenStmt:                 StmtWrite,
	pgast.T_TransactionStmt:              StmtWrite,
	pgast.T_CompositeTypeStmt:            StmtWrite,
	pgast.T_CreateEnumStmt:               StmtWrite,
	pgast.T_CreateRangeStmt:              StmtWrite,
	pgast.T_AlterEnumStmt:                StmtWrite,
	pgast.T_ViewStmt:                     StmtWrite,
	pgast.T_LoadStmt:                     StmtWrite,
	pgast.T_CreatedbStmt:                 StmtWrite,
	pgast.T_AlterDatabaseStmt:            StmtWrite,
	pgast.T_AlterDatabaseRefreshCollStmt: StmtWrite,
	pgast.T_AlterDatabaseSetStmt:         StmtWrite,
	pgast.T_DropdbStmt:                   StmtWrite,
	pgast.T_AlterSystemStmt:              StmtWrite,
	pgast.T_ClusterStmt:                  StmtWrite,
	pgast.T_VacuumStmt:                   StmtWrite,
	pgast.T_CreateTableAsStmt:            StmtWrite,
	pgast.T_RefreshMatViewStmt:           StmtWrite,
	pgast.T_CheckPointStmt:               StmtWrite,
	pgast.T_DiscardStmt:                  StmtWrite,
	pgast.T_LockStmt:                     StmtWrite,
	pgast.T_ConstraintsSetStmt:           StmtWrite,
	pgast.T_ReindexStmt:                  StmtWrite,
	pgast.T_CreateConversionStmt:         StmtWrite,
	pgast.T_CreateCastStmt:               StmtWrite,
	pgast.T_CreateTransformStmt:          StmtWrite,
	pgast.T_PrepareStmt:                  StmtWrite,
	pgast.T_ExecuteStmt:                  StmtWrite,
	pgast.T_DeallocateStmt:               StmtWrite,
	pgast.T_DropOwnedStmt:                StmtWrite,
	pgast.T_ReassignOwnedStmt:            StmtWrite,
	pgast.T_AlterTSDictionaryStmt:        StmtWrite,
	pgast.T_AlterTSConfigurationStmt:     StmtWrite,
	pgast.T_CreatePublicationStmt:        StmtWrite,
	pgast.T_AlterPublicationStmt:         StmtWrite,
	pgast.T_CreateSubscriptionStmt:       StmtWrite,
	pgast.T_AlterSubscriptionStmt:        StmtWrite,
	pgast.T_DropSubscriptionStmt:         StmtWrite,
}
