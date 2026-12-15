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

	"github.com/ikozinov/mcp-wasi/internal/abi"
)

// Middleware is the unified host-side interceptor interface implemented by both
// signed Wasm bundles (MiddlewareSlot) and built-in Go middlewares (builtin:*).
type Middleware interface {
	Name() string
	InstanceID() string
	Hooks() []string
	HasHook(hook string) bool
	Fingerprint() string
	FilterTools(ctx context.Context, req abi.MWFilterToolsRequest) (abi.MWFilterToolsResponse, error)
	PreCall(ctx context.Context, env abi.MWCallEnvelope) (abi.MWVerdict, error)
	PostCall(ctx context.Context, env abi.MWCallEnvelope) (abi.MWVerdict, error)
	EnsureLatest(ctx context.Context) (updated bool, err error)
	Close(ctx context.Context) error
}

// ApprovalRequest describes an intercepted tool call or middleware failure requiring approval.
type ApprovalRequest struct {
	CallID     string
	SessionID  string
	InstanceID string
	ModuleID   string
	Tool       string
	RawTool    string
	Reason     string
	Approval   *abi.MWApprovalContext
	Meta       abi.MWCallMeta
}

// ApprovalDecision is returned by an ApprovalHandler.
type ApprovalDecision struct {
	Approved bool
	Code     string // e.g. "APPROVAL_REQUIRED" or "APPROVAL_REJECTED"
	Message  string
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
	InstanceID  string
	Fingerprint string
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
	canonArgs := canonicalJSON(in.Args)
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

func canonicalJSON(raw json.RawMessage) json.RawMessage {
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
