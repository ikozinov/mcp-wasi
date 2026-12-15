package guard

import "fmt"

// SQLPipeline implements Classifier by running Stages 0..4 over a SQLDialect.
type SQLPipeline struct {
	dialect SQLDialect
}

// NewSQLPipeline wraps a SQLDialect into the 4-stage Classifier.
func NewSQLPipeline(d SQLDialect) *SQLPipeline {
	return &SQLPipeline{dialect: d}
}

// Dialect returns the dialect identifier.
func (p *SQLPipeline) Dialect() string {
	return p.dialect.Dialect()
}

// ValidateConfig validates dialect-specific function and policy configuration.
func (p *SQLPipeline) ValidateConfig(cfg Config) error {
	return p.dialect.ValidateConfig(cfg)
}

// Classify executes Stages 0..4 over target.Text and never panics.
func (p *SQLPipeline) Classify(target Target, cfg Config) Decision {
	if target.Kind != TargetSQL {
		return Decision{
			Dialect:    p.dialect.Dialect(),
			Class:      ClassUnclassified,
			ReasonCode: ReasonUnclassified,
			SubReason:  "unsupported_target_kind",
			ByteOffset: -1,
			Message:    fmt.Sprintf("unsupported target kind %q for SQL classifier", target.Kind),
			Advice:     "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		}
	}
	return p.classifySQL(target.Text, cfg, false, 0)
}

func (p *SQLPipeline) classifySQL(sql string, cfg Config, outerHasBackslash bool, nestedDepth int) (out Decision) {
	dialectName := p.dialect.Dialect()
	defer func() {
		if r := recover(); r != nil {
			out = Decision{
				Dialect:    dialectName,
				Class:      ClassUnclassified,
				ReasonCode: ReasonUnclassified,
				SubReason:  "internal_panic_recovered",
				ByteOffset: -1,
				Message:    fmt.Sprintf("statement analyzer recovered from unexpected parser state (%v)", r),
				Advice:     "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			}
		}
	}()

	if dec, rejected := CheckInputBudget(dialectName, sql, cfg.Limits); rejected {
		return dec
	}

	preDec, hasBackslash, rejected := RunPreCheck(dialectName, sql, cfg, p.dialect.IsWriteKeyword)
	if rejected {
		return preDec
	}

	effectiveBackslash := outerHasBackslash || hasBackslash
	split := SplitStatements(sql)
	if emptyDec, terminal := EmptyOrSplitDecision(dialectName, split); terminal {
		return emptyDec
	}

	return p.analyzeSplitStatements(split, cfg, effectiveBackslash, nestedDepth)
}

func (p *SQLPipeline) analyzeSplitStatements(
	split SplitResult,
	cfg Config,
	effectiveBackslash bool,
	nestedDepth int,
) Decision {
	dialectName := p.dialect.Dialect()
	stmtCount := len(split.Statements)
	multi := stmtCount > 1

	combined := Decision{}
	for _, st := range split.Statements {
		ctx := &SQLContext{
			Config:            cfg,
			OuterHasBackslash: effectiveBackslash,
			NestedDepth:       nestedDepth,
			LeadingKeyword:    st.LeadingKeyword,
			CheckNestedSQL: func(innerSQL string) Decision {
				return p.classifySQL(innerSQL, cfg, effectiveBackslash, nestedDepth+1)
			},
		}
		stmtDec := p.dialect.AnalyzeStatement(st.SQL, ctx)
		if stmtDec.Dialect == "" {
			stmtDec.Dialect = dialectName
		}
		if stmtDec.ByteOffset == 0 && stmtDec.Class == ClassRead {
			stmtDec.ByteOffset = -1
		}
		combined = CombineDecisions(combined, stmtDec)
	}

	combined.StatementCount = stmtCount
	combined.MultiStatement = multi

	if multi && combined.Class == ClassRead && !cfg.AllowMultiRead {
		return Decision{
			Dialect:        dialectName,
			Class:          ClassAmbiguousText,
			ReasonCode:     ReasonMultiStatement,
			SubReason:      "multi_statement",
			ByteOffset:     -1,
			Message:        fmt.Sprintf("multiple SQL statements (%d) are disallowed; only a single statement is allowed", stmtCount),
			Advice:         "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
			StatementCount: stmtCount,
			MultiStatement: true,
		}
	}

	return combined
}
