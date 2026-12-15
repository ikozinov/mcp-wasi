package shell

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ikozinov/mcp-wasi/sdk/middleware"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

// NewMiddleware constructs a WASI Reactor Middleware wrapping a pure guard.Classifier.
func NewMiddleware(
	name, version, description string,
	classifier guard.Classifier,
	defaultCfg Config,
) *middleware.Middleware {
	var (
		mu  sync.RWMutex
		cfg = cloneConfig(defaultCfg)
	)

	mw := middleware.New(name, version, description)

	mw.OnInit(func(_ string, rawCfg json.RawMessage) error {
		parsed, err := DecodeAndValidateConfig(rawCfg, defaultCfg, classifier)
		if err != nil {
			return err
		}
		mu.Lock()
		cfg = parsed
		mu.Unlock()
		return nil
	})

	mw.OnPreCall(func(env middleware.CallEnvelope) middleware.Verdict {
		mu.RLock()
		activeCfg := cfg
		mu.RUnlock()

		return evaluatePreCall(classifier, activeCfg, env)
	})

	return mw
}

func evaluatePreCall(classifier guard.Classifier, cfg Config, env middleware.CallEnvelope) middleware.Verdict {
	dialect := classifier.Dialect()
	targets, err := ExtractTargets(env.Args, dialect, cfg)
	if err != nil {
		sub := "invalid_query_argument"
		if extErr, ok := errors.AsType[ExtractionError](err); ok {
			sub = extErr.SubReason
		}
		dec := guard.Decision{
			Dialect:    dialect,
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  sub,
			ByteOffset: -1,
			Message:    err.Error(),
			Advice:     safeReadAdvice(dialect),
		}
		v := middleware.Deny(formatDenyMessage(dec, cfg))
		v.Effects = buildAuditEffects(dec, middleware.ActionDeny)
		return v
	}

	gCfg := cfg.ToGuardConfig()
	var combined guard.Decision
	for _, target := range targets {
		dec := classifier.Classify(target, gCfg)
		if dec.Dialect == "" {
			dec.Dialect = dialect
		}
		combined = guard.CombineDecisions(combined, dec)
	}

	return mapDecisionToVerdict(combined, cfg, env)
}

func mapDecisionToVerdict(dec guard.Decision, cfg Config, env middleware.CallEnvelope) middleware.Verdict {
	switch dec.Class {
	case guard.ClassRead:
		if dec.MultiStatement && !cfg.AllowMultiRead {
			multiDec := dec
			multiDec.Class = guard.ClassAmbiguousText
			multiDec.ReasonCode = guard.ReasonMultiStatement
			if multiDec.SubReason == "" {
				multiDec.SubReason = "multi_statement"
			}
			if multiDec.Message == "" {
				multiDec.Message = fmt.Sprintf("multiple statements (%d) are disallowed", dec.StatementCount)
			}
			return denyVerdict(multiDec, cfg)
		}
		v := middleware.Continue()
		v.Effects = buildAuditEffects(dec, middleware.ActionContinue)
		return v

	case guard.ClassWrite:
		return mapWriteDecision(dec, cfg, env)

	case guard.ClassServerFunction, guard.ClassAmbiguousText, guard.ClassUnclassified, guard.ClassEmpty:
		return denyVerdict(dec, cfg)

	default:
		fallback := dec
		fallback.Class = guard.ClassUnclassified
		fallback.ReasonCode = guard.ReasonUnclassified
		return denyVerdict(fallback, cfg)
	}
}

func mapWriteDecision(dec guard.Decision, cfg Config, env middleware.CallEnvelope) middleware.Verdict {
	if dec.MultiStatement && !cfg.AllowMultiWrite {
		multiDec := dec
		multiDec.SubReason = "multi_statement_write"
		multiDec.Message = fmt.Sprintf("multiple statements (%d) containing write operations are disallowed (%s)", dec.StatementCount, dec.Message)
		return denyVerdict(multiDec, cfg)
	}

	switch cfg.OnWrite {
	case OnWriteAllowIfScope:
		if hasAnyScope(env.EffectiveScopes, cfg.WriteScopes) {
			v := middleware.Continue()
			v.Effects = buildAuditEffects(dec, middleware.ActionContinue)
			return v
		}
		return denyVerdict(dec, cfg)

	case OnWriteRequireApproval:
		reason := formatApprovalReason(dec)
		ctx := middleware.ApprovalContext{
			RiskLevel: classifyApprovalRisk(dec),
			Summary:   fmt.Sprintf("%s write query requires approval (%s)", dec.Dialect, dec.ReasonCode),
			Details: map[string]string{
				"dialect":     dec.Dialect,
				"class":       string(dec.Class),
				"reason_code": dec.ReasonCode,
				"sub_reason":  dec.SubReason,
				"detected":    strings.Join(dec.DetectedKinds, ","),
				"tool":        env.Tool,
			},
		}
		v := middleware.RequireApproval(reason, ctx)
		v.Effects = buildAuditEffects(dec, middleware.ActionRequireApproval)
		return v

	case OnWriteDeny:
		return denyVerdict(dec, cfg)

	default:
		return denyVerdict(dec, cfg)
	}
}

func denyVerdict(dec guard.Decision, cfg Config) middleware.Verdict {
	v := middleware.Deny(formatDenyMessage(dec, cfg))
	v.Effects = buildAuditEffects(dec, middleware.ActionDeny)
	return v
}

func buildAuditEffects(dec guard.Decision, action string) *middleware.Effects {
	return &middleware.Effects{
		Audit: map[string]string{
			"sqlguard_dialect":    dec.Dialect,
			"sqlguard_class":      string(dec.Class),
			"sqlguard_reason":     dec.ReasonCode,
			"sqlguard_action":     action,
			"sqlguard_stmt_count": strconv.Itoa(dec.StatementCount),
		},
	}
}

func formatDenyMessage(dec guard.Decision, cfg Config) string {
	if dec.Class == guard.ClassWrite &&
		(dec.ReasonCode == guard.ReasonWriteStatement || dec.ReasonCode == guard.ReasonWriteToken) {
		if dec.MultiStatement && !cfg.AllowMultiWrite {
			return fmt.Sprintf("read-only guard blocked multi-statement query (%s): %s", dec.ReasonCode, dec.Message)
		}
		base := fmt.Sprintf("write operation denied by policy (%s): %s", dec.ReasonCode, dec.Message)
		if cfg.OnWrite == OnWriteAllowIfScope && len(cfg.WriteScopes) > 0 {
			return fmt.Sprintf("%s (grant %s scope in policy.yaml to allow single-statement write operations)", base, cfg.WriteScopes[0])
		}
		return base
	}

	var b strings.Builder
	fmt.Fprintf(&b, "guard could not verify request as safe read-only (%s", dec.ReasonCode)
	if dec.SubReason != "" {
		b.WriteString("/")
		b.WriteString(dec.SubReason)
	}
	b.WriteString(")")
	if dec.Class == guard.ClassAmbiguousText && dec.ByteOffset >= 0 {
		fmt.Fprintf(&b, " at byte=%d", dec.ByteOffset)
	}
	if dec.Message != "" {
		b.WriteString(": ")
		b.WriteString(dec.Message)
	}
	advice := dec.Advice
	if advice == "" {
		advice = safeReadAdvice(dec.Dialect)
	}
	if advice != "" {
		b.WriteString("; ")
		b.WriteString(advice)
	}
	return b.String()
}

func formatApprovalReason(dec guard.Decision) string {
	return fmt.Sprintf("%s write operation requires approval (%s): %s", dec.Dialect, dec.ReasonCode, dec.Message)
}

func classifyApprovalRisk(dec guard.Decision) string {
	joined := strings.ToUpper(dec.Message + " " + strings.Join(dec.DetectedKinds, " "))
	for _, crit := range []string{
		"DROP", "TRUNCATE", "GRANT", "REVOKE", "ALTER", "COPY", "PUT", "GET",
		"UNLOAD", "EXECUTE", "USE", "SET", "CREATE", "VACUUM", "REASSIGN",
		"DROPDATABASE", "CREATEUSER", "SHUTDOWN", "KILLOP", "APPLYOPS", "EVAL", "MAPREDUCE",
	} {
		if strings.Contains(joined, crit) {
			return "critical"
		}
	}
	return "high"
}

func safeReadAdvice(dialect string) string {
	if dialect == "mongo" {
		return "send a single read-only MongoDB command, BI query document, or read-only aggregation pipeline"
	}
	return "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)"
}

func hasAnyScope(effective, required []string) bool {
	for _, req := range required {
		if slices.Contains(effective, req) {
			return true
		}
	}
	return false
}
