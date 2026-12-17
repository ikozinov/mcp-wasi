package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

// ApprovalMode specifies the decision outcome returned by an ApprovalHandler or ApprovalGrant.
type ApprovalMode string

const (
	ApprovalModeApprove ApprovalMode = "approve"
	ApprovalModeReject  ApprovalMode = "reject"
	ApprovalModeDefer   ApprovalMode = "defer"
	ApprovalModeDryRun  ApprovalMode = "dry_run"
)

// ApprovalRequest describes an intercepted tool call or middleware failure requiring approval.
type ApprovalRequest struct {
	CallID          string
	SessionID       string
	InstanceID      string
	ModuleID        string
	Tool            string
	RawTool         string
	Reason          string
	Args            json.RawMessage
	StepFingerprint string
	Approval        *abi.MWApprovalContext
	Meta            abi.MWCallMeta
}

// ApprovalDecision is returned by an ApprovalHandler.
type ApprovalDecision struct {
	Approved   bool         // legacy compatibility: Mode=="" && Approved => ApprovalModeApprove
	Mode       ApprovalMode // preferred over Approved when non-empty
	Code       string       // e.g. "APPROVAL_REQUIRED", "APPROVAL_REJECTED", "APPROVAL_PENDING"
	Message    string
	ApprovedBy string
}

// EffectiveMode resolves the normalized ApprovalMode for d, preserving legacy Approved bool semantics.
func (d ApprovalDecision) EffectiveMode() ApprovalMode {
	if d.Mode != "" {
		return d.Mode
	}
	if d.Approved {
		return ApprovalModeApprove
	}
	return ApprovalModeReject
}

// PendingApproval is a restart-safe checkpoint returned when an ApprovalHandler
// defers decision via ApprovalModeDefer.
type PendingApproval struct {
	CallID             string                 `json:"call_id"`
	SessionID          string                 `json:"session_id,omitempty"`
	ModuleID           string                 `json:"module_id"`
	Tool               string                 `json:"tool"`
	RawTool            string                 `json:"raw_tool"`
	StepInstanceID     string                 `json:"step_instance_id"`
	StepFingerprint    string                 `json:"step_fingerprint"`
	CanonicalArgs      json.RawMessage        `json:"canonical_args"`
	PendingMutatedArgs json.RawMessage        `json:"pending_mutated_args,omitempty"`
	ArgsSHA256         string                 `json:"args_sha256"`
	Reason             string                 `json:"reason,omitempty"`
	Approval           *abi.MWApprovalContext `json:"approval,omitempty"`
	Meta               abi.MWCallMeta         `json:"meta"`
}

// ApprovalGrant resumes a deferred HITL call with cryptographic binding to the
// exact tool, canonical arguments, and middleware step fingerprint.
type ApprovalGrant struct {
	StepInstanceID  string       `json:"step_instance_id"`
	StepFingerprint string       `json:"step_fingerprint"`
	Tool            string       `json:"tool"`
	ArgsSHA256      string       `json:"args_sha256"`
	Mode            ApprovalMode `json:"mode"`
	ApprovedBy      string       `json:"approved_by,omitempty"`
}

// ArgsSHA256 returns the lowercase hex SHA-256 digest of CanonicalJSON(raw).
func ArgsSHA256(raw json.RawMessage) string {
	sum := sha256.Sum256(CanonicalJSON(raw))
	return hex.EncodeToString(sum[:])
}

// ApprovalHandler decides whether a gated tool call may proceed (HITL / policy hook).
type ApprovalHandler interface {
	RequestApproval(ctx context.Context, req ApprovalRequest) (ApprovalDecision, error)
}

// FailClosedApprovalHandler is the default Core ApprovalHandler that rejects
// gated calls with a structured APPROVAL_REQUIRED error and risk summary.
type FailClosedApprovalHandler struct{}

// RequestApproval always rejects with Code="APPROVAL_REQUIRED".
func (FailClosedApprovalHandler) RequestApproval(_ context.Context, req ApprovalRequest) (ApprovalDecision, error) {
	summary := req.Reason
	risk := ""
	if req.Approval != nil {
		if req.Approval.Summary != "" {
			summary = req.Approval.Summary
		}
		risk = req.Approval.RiskLevel
	}
	if summary == "" {
		summary = "tool execution requires human approval"
	}
	msg := "APPROVAL_REQUIRED: " + summary
	if risk != "" {
		msg = fmt.Sprintf("APPROVAL_REQUIRED (risk=%s): %s", risk, summary)
	}
	return ApprovalDecision{
		Approved: false,
		Code:     "APPROVAL_REQUIRED",
		Message:  msg,
	}, nil
}

// AuditEvent captures the final outcome, merged middleware audit tags, and alerts for a call.
type AuditEvent struct {
	EventType     string
	CallID        string
	SessionID     string
	InstanceID    string
	ModuleID      string
	Tool          string
	RawTool       string
	CallOrigin    string
	DurationMS    int64
	IsError       bool
	Error         string
	TenantID      string
	Subject       string
	ModelTier     string
	Taints        []string
	EscalateModel string
	Tags          map[string]string
}

// AuditSink persists structured middleware audit events and alerts.
type AuditSink interface {
	Record(ctx context.Context, event AuditEvent)
}

// SlogAuditSink is the default Core AuditSink writing structured logs via *slog.Logger.
type SlogAuditSink struct {
	Logger *slog.Logger
}

// Record logs the AuditEvent using InfoContext or WarnContext.
func (s SlogAuditSink) Record(ctx context.Context, ev AuditEvent) {
	logger := s.Logger
	if logger == nil {
		return
	}
	attrs := []any{
		"event", ev.EventType,
		"call_id", ev.CallID,
		"session_id", ev.SessionID,
		"module", ev.ModuleID,
		"tool", ev.Tool,
		"call_origin", ev.CallOrigin,
		"duration_ms", ev.DurationMS,
		"is_error", ev.IsError,
	}
	if ev.InstanceID != "" {
		attrs = append(attrs, "instance_id", ev.InstanceID)
	}
	if ev.TenantID != "" {
		attrs = append(attrs, "tenant_id", ev.TenantID)
	}
	if ev.ModelTier != "" {
		attrs = append(attrs, "model_tier", ev.ModelTier)
	}
	if len(ev.Taints) > 0 {
		attrs = append(attrs, "taints", strings.Join(ev.Taints, ","))
	}
	if ev.EscalateModel != "" {
		attrs = append(attrs, "escalate_model", ev.EscalateModel)
	}
	if len(ev.Tags) > 0 {
		attrs = append(attrs, "audit_tags", ev.Tags)
	}
	if ev.Error != "" {
		attrs = append(attrs, "error", ev.Error)
	}
	if ev.EventType == "middleware_alert" || ev.IsError {
		logger.WarnContext(ctx, "middleware audit", attrs...)
		return
	}
	logger.InfoContext(ctx, "middleware audit", attrs...)
}

// StepFingerprint identifies one active middleware step's revision and effective config.
type StepFingerprint struct {
	InstanceID  string `json:"instance_id"`
	Fingerprint string `json:"fingerprint"`
}

// CacheKeyInput contains all dimensions required to build a deterministic ResponseCache key.
type CacheKeyInput struct {
	ModuleID         string
	RawTool          string
	Args             json.RawMessage
	EffectiveScopes  []string
	Meta             abi.MWCallMeta
	StepFingerprints []StepFingerprint
}

// BuildCacheKey computes a deterministic SHA-256 cache key incorporating tool identity,
// canonical arguments, granted scopes, caller context, taints, and all active middleware fingerprints.
func BuildCacheKey(in CacheKeyInput) string {
	canonArgs := CanonicalJSON(in.Args)
	scopes := slices.Clone(in.EffectiveScopes)
	slices.Sort(scopes)
	taints := slices.Clone(in.Meta.Taints)
	slices.Sort(taints)

	payload := struct {
		ModuleID   string            `json:"module_id"`
		RawTool    string            `json:"raw_tool"`
		Args       json.RawMessage   `json:"args"`
		Scopes     []string          `json:"scopes"`
		TenantID   string            `json:"tenant_id"`
		ModelTier  string            `json:"model_tier"`
		Taints     []string          `json:"taints"`
		Middleware []StepFingerprint `json:"middleware"`
	}{
		ModuleID:   in.ModuleID,
		RawTool:    in.RawTool,
		Args:       canonArgs,
		Scopes:     scopes,
		TenantID:   in.Meta.TenantID,
		ModelTier:  in.Meta.ModelTier,
		Taints:     taints,
		Middleware: in.StepFingerprints,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// CanonicalJSON returns a deterministic canonical JSON representation of raw.
// Empty or null inputs normalize to `{}`.
func CanonicalJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage(`{}`)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return raw
	}
	out, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return json.RawMessage(out)
}

// ResponseCache provides pluggable caching of successful tool call responses.
type ResponseCache interface {
	Get(ctx context.Context, key string) (abi.CallToolResponse, bool)
	Set(ctx context.Context, key string, resp abi.CallToolResponse, ttlSeconds int)
}

// NoopCache is the default Core ResponseCache (always misses).
type NoopCache struct{}

// Get always returns false.
func (NoopCache) Get(_ context.Context, _ string) (abi.CallToolResponse, bool) {
	return abi.CallToolResponse{}, false
}

// Set is a no-op.
func (NoopCache) Set(_ context.Context, _ string, _ abi.CallToolResponse, _ int) {}

// SpillRequest describes a response marked with hints.spill_to_work.
type SpillRequest struct {
	CallID    string
	SessionID string
	ModuleID  string
	Tool      string
	Response  abi.CallToolResponse
}

// WorkspaceSpillStore offloads oversized tool responses to workspace/resource storage.
type WorkspaceSpillStore interface {
	Spill(ctx context.Context, req SpillRequest) (abi.CallToolResponse, error)
}

// NoopSpillStore is the default Core WorkspaceSpillStore that logs a warning and
// passes the response through unchanged when spill_to_work is requested.
type NoopSpillStore struct {
	Logger *slog.Logger
}

// Spill logs a warning that WorkspaceSpillStore is not configured and returns req.Response unchanged.
func (s NoopSpillStore) Spill(ctx context.Context, req SpillRequest) (abi.CallToolResponse, error) {
	if s.Logger != nil {
		s.Logger.WarnContext(ctx, "spill_to_work hint ignored: WorkspaceSpillStore is not configured",
			"call_id", req.CallID,
			"module", req.ModuleID,
			"tool", req.Tool,
		)
	}
	return req.Response, nil
}
