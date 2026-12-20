package middleware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/runtime"
	"github.com/ikozinov/mcp-wasi/internal/updater"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	pkgmw "github.com/ikozinov/mcp-wasi/pkg/middleware"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

const (
	maxAuditKeys      = 64
	maxAuditValueSize = 1024

	// PolicyHITLStepInstanceID is the fixed StepInstanceID for the built-in declarative policy HITL gate.
	PolicyHITLStepInstanceID = "policy:hitl"
)

// ToolInvoker executes the target .mcpw tool after pre_call middleware succeeds.
type ToolInvoker func(ctx context.Context, finalArgs json.RawMessage) (abi.CallToolResponse, error)

// CallRequest carries tool metadata, caller meta, session ID, and arguments into Engine.ExecuteCall.
type CallRequest struct {
	CallID             string
	SessionID          string
	ModuleID           string
	Tool               string
	RawTool            string
	EffectiveScopes    []string
	Tags               []string
	Args               json.RawMessage
	Meta               abi.MWCallMeta
	SpillRule          pkgmw.SpillRule
	ApprovalGrant      *pkgmw.ApprovalGrant
	PolicyApprovalRule string
	DryRun             bool
}

// CallResult is returned by Engine.ExecuteCall.
type CallResult struct {
	Response        abi.CallToolResponse
	Artifacts       []pkgmw.PersistedArtifact
	SpillWarning    string
	CallOrigin      string
	EscalateModel   string
	AuditTags       map[string]string
	DurationMS      int64
	PendingApproval *pkgmw.PendingApproval
}

// EngineConfig configures the middleware Onion Pipeline Engine.
type EngineConfig struct {
	Policy              *policy.Policy
	ApprovalHandler     pkgmw.ApprovalHandler
	AuditSink           pkgmw.AuditSink
	ResponseCache       pkgmw.ResponseCache
	WorkspaceSpillStore pkgmw.WorkspaceSpillStore
	CompilationCache    *runtime.CompilationCache
	Trigger             updater.UpdateTrigger
	Logger              *slog.Logger
}

type pipelineStep struct {
	pol policy.PipelineStepPolicy
	mw  Middleware
}

// Engine executes ordered middleware steps across filter_tools, pre_call, and post_call.
type Engine struct {
	steps    []pipelineStep
	store    *StateStore
	stateCfg policy.EffectiveStatePolicy
	approval pkgmw.ApprovalHandler
	audit    pkgmw.AuditSink
	cache    pkgmw.ResponseCache
	spill    pkgmw.WorkspaceSpillStore
	logger   *slog.Logger
	callSeq  atomic.Uint64
}

// NewEngine builds and cold-start verifies all enabled middleware steps from cfg.Policy.
func NewEngine(ctx context.Context, cfg EngineConfig) (*Engine, error) {
	if cfg.Policy == nil {
		return nil, errors.New("policy is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	approval := cfg.ApprovalHandler
	if approval == nil {
		approval = pkgmw.FailClosedApprovalHandler{}
	}
	audit := cfg.AuditSink
	if audit == nil {
		audit = pkgmw.SlogAuditSink{Logger: logger}
	}
	cache := cfg.ResponseCache
	if cache == nil {
		cache = pkgmw.NoopCache{}
	}
	spill := cfg.WorkspaceSpillStore
	if spill == nil {
		spill = pkgmw.NoopSpillStore{Logger: logger}
	}

	e := &Engine{
		store:    NewStateStore(cfg.Policy.Context.EffectiveState),
		stateCfg: cfg.Policy.Context.EffectiveState,
		approval: approval,
		audit:    audit,
		cache:    cache,
		spill:    spill,
		logger:   logger,
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = e.Close(context.WithoutCancel(ctx))
		}
	}()

	for _, stepPol := range cfg.Policy.Pipeline {
		if !stepPol.IsEnabled() {
			continue
		}
		def, ok := cfg.Policy.Middlewares[stepPol.Middleware]
		if !ok {
			return nil, fmt.Errorf("pipeline middleware %q not found", stepPol.Middleware)
		}
		mw, err := buildStepMiddleware(ctx, cfg, stepPol, def, logger)
		if err != nil {
			return nil, err
		}
		e.steps = append(e.steps, pipelineStep{pol: stepPol, mw: mw})
	}

	cleanupOnErr = false
	return e, nil
}

func buildStepMiddleware(
	ctx context.Context,
	cfg EngineConfig,
	stepPol policy.PipelineStepPolicy,
	def policy.MiddlewareDefPolicy,
	logger *slog.Logger,
) (Middleware, error) {
	if def.Builtin != "" {
		return NewBuiltin(def.Builtin, stepPol.EffectiveInstanceID, stepPol.Config, def.Config)
	}
	slot := NewMiddlewareSlot(SlotConfig{
		InstanceID:       stepPol.EffectiveInstanceID,
		MiddlewareID:     stepPol.Middleware,
		BundlePath:       def.Bundle,
		TrustedKeys:      cfg.Policy.ResolvedKeys,
		Limits:           def.EffectiveLimits,
		MWDefConfig:      def.Config,
		StepConfig:       stepPol.Config,
		CompilationCache: cfg.CompilationCache,
		Trigger:          cfg.Trigger,
		Logger:           logger,
	})
	if err := slot.LoadInitial(ctx); err != nil {
		return nil, err
	}
	return slot, nil
}

// HasFilterTools reports whether any enabled pipeline step declares filter_tools.
func (e *Engine) HasFilterTools() bool {
	for _, s := range e.steps {
		if s.mw.HasHook(abi.MWHookFilterTools) {
			return true
		}
	}
	return false
}

// EnsureAllLatest checks all middleware slots for in-place bundle updates.
// Returns true if any updated middleware declares filter_tools.
func (e *Engine) EnsureAllLatest(ctx context.Context) bool {
	filterChanged := false
	for _, s := range e.steps {
		updated, err := s.mw.EnsureLatest(ctx)
		if err != nil {
			e.logger.WarnContext(ctx, "middleware EnsureLatest failed",
				"instance_id", s.pol.EffectiveInstanceID,
				"error", err.Error(),
			)
			continue
		}
		if updated {
			filterChanged = true
		}
	}
	return filterChanged
}

// HotSwapMiddlewareBytes atomically validates and swaps all pipeline slots matching middlewareID.
func (e *Engine) HotSwapMiddlewareBytes(ctx context.Context, middlewareID string, bundleBytes []byte) (bool, error) {
	var matching []*MiddlewareSlot
	for _, s := range e.steps {
		if s.pol.Middleware != middlewareID {
			continue
		}
		slot, ok := s.mw.(*MiddlewareSlot)
		if !ok {
			return false, fmt.Errorf("middleware %q step %q is not a .mcpwm bundle slot", middlewareID, s.pol.EffectiveInstanceID)
		}
		matching = append(matching, slot)
	}
	if len(matching) == 0 {
		return false, fmt.Errorf("no active pipeline steps use middleware %q", middlewareID)
	}

	filterChanged := false
	for _, slot := range matching {
		fc, err := slot.HotSwapBytes(ctx, bundleBytes)
		if err != nil {
			return false, err
		}
		if fc {
			filterChanged = true
		}
	}
	return filterChanged, nil
}

// CleanupSession deletes all middleware state and taints for sessionID.
func (e *Engine) CleanupSession(sessionID string) {
	if sessionID != "" {
		e.store.DeleteSession(sessionID)
	}
}

// Close drains and closes all middleware slots.
func (e *Engine) Close(ctx context.Context) error {
	var firstErr error
	for _, s := range e.steps {
		if err := s.mw.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// FilterTools runs all matching filter_tools hooks in pipeline order.
func (e *Engine) FilterTools(
	ctx context.Context,
	sessionID string,
	meta abi.MWCallMeta,
	baseTools []abi.MWExposedTool,
) []abi.MWExposedTool {
	if len(e.steps) == 0 || len(baseTools) == 0 {
		return baseTools
	}
	activeStore, sid := e.sessionStore(sessionID)
	current := slices.Clone(baseTools)

	for _, step := range e.steps {
		if !step.mw.HasHook(abi.MWHookFilterTools) || len(step.pol.Match.Args) > 0 {
			continue
		}
		current = e.applyFilterStep(ctx, activeStore, sid, meta, step, current)
	}
	return current
}

func (e *Engine) applyFilterStep(
	ctx context.Context,
	activeStore *StateStore,
	sid string,
	meta abi.MWCallMeta,
	step pipelineStep,
	tools []abi.MWExposedTool,
) []abi.MWExposedTool {
	_, taints := activeStore.Snapshot(sid, step.pol.EffectiveInstanceID)
	stepMeta := mergeMetaTaints(meta, taints)

	matched := make([]abi.MWExposedTool, 0, len(tools))
	matchedNames := make(map[string]struct{}, len(tools))
	for _, t := range tools {
		info := policy.MatchToolInfo{
			ExposedName:     t.Name,
			RawName:         t.RawName,
			ModuleID:        t.ModuleID,
			EffectiveScopes: t.EffectiveScopes,
			Tags:            t.Tags,
		}
		if policy.MatchStepForCatalog(step.pol, stepMeta, info) {
			matched = append(matched, t)
			matchedNames[t.Name] = struct{}{}
		}
	}
	if len(matched) == 0 {
		return tools
	}

	mwState, _ := activeStore.Snapshot(sid, step.pol.EffectiveInstanceID)
	resp, err := step.mw.FilterTools(ctx, abi.MWFilterToolsRequest{
		Meta:    stepMeta,
		MWState: mwState,
		Tools:   matched,
	})
	if err == nil {
		err = validateFilterPatches(resp.Patches, matchedNames)
	}
	if err == nil {
		err = applyEffects(activeStore, sid, step.pol.EffectiveInstanceID, resp.Effects, nil, nil)
	}
	if err != nil {
		return e.handleFilterFailure(ctx, step, err, tools, matchedNames)
	}
	return applyFilterPatches(tools, matchedNames, resp.Patches)
}

func (e *Engine) handleFilterFailure(
	ctx context.Context,
	step pipelineStep,
	err error,
	tools []abi.MWExposedTool,
	matchedNames map[string]struct{},
) []abi.MWExposedTool {
	e.recordAlert(ctx, "", "", step.pol.EffectiveInstanceID, "", "", "", err.Error())
	if step.pol.EffectiveFailurePolicy == policy.FailurePolicyFailOpen {
		return tools
	}
	// fail_closed or require_approval: hide all matched tools so unfiltered catalog never leaks.
	out := make([]abi.MWExposedTool, 0, len(tools))
	for _, t := range tools {
		if _, isMatched := matchedNames[t.Name]; isMatched {
			continue
		}
		out = append(out, t)
	}
	return out
}

func validateFilterPatches(patches []abi.MWToolPatch, matchedNames map[string]struct{}) error {
	for _, p := range patches {
		if _, ok := matchedNames[p.Name]; !ok {
			return fmt.Errorf("filter_tools patch targets unmatched tool %q", p.Name)
		}
		if len(p.InputSchema) > 0 && !isValidJSONObject(p.InputSchema) {
			return fmt.Errorf("filter_tools patch for %q has invalid input_schema JSON object", p.Name)
		}
	}
	return nil
}

func applyFilterPatches(
	tools []abi.MWExposedTool,
	matchedNames map[string]struct{},
	patches []abi.MWToolPatch,
) []abi.MWExposedTool {
	if len(patches) == 0 {
		return tools
	}
	patchMap := make(map[string]abi.MWToolPatch, len(patches))
	for _, p := range patches {
		patchMap[p.Name] = p
	}
	out := make([]abi.MWExposedTool, 0, len(tools))
	for _, t := range tools {
		p, ok := patchMap[t.Name]
		if !ok {
			out = append(out, t)
			continue
		}
		if _, isMatched := matchedNames[t.Name]; !isMatched {
			out = append(out, t)
			continue
		}
		if p.Hide {
			continue
		}
		if p.Description != nil {
			t.Description = *p.Description
		}
		if len(p.InputSchema) > 0 {
			t.InputSchema = slices.Clone(p.InputSchema)
		}
		if p.Annotations != nil {
			t.Annotations = p.Annotations
		}
		out = append(out, t)
	}
	return out
}

type preCallMiddlewaresCtxKey struct{}

// PreCallMiddlewaresFromContext returns the host-verified pre_call middlewares that
// succeeded and allowed the current tool call inside Engine.ExecuteCall.
func PreCallMiddlewaresFromContext(ctx context.Context) []abi.AppliedMiddleware {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(preCallMiddlewaresCtxKey{}).([]abi.AppliedMiddleware)
	return slices.Clone(v)
}

func withPreCallMiddlewares(ctx context.Context, applied []abi.AppliedMiddleware) context.Context {
	if len(applied) == 0 {
		return ctx
	}
	return context.WithValue(ctx, preCallMiddlewaresCtxKey{}, slices.Clone(applied))
}

type callExecutionState struct {
	callID           string
	sid              string
	store            *StateStore
	req              CallRequest
	toolInfo         policy.MatchToolInfo
	currentArgs      json.RawMessage
	entered          []pipelineStep
	appliedPreCall   []abi.AppliedMiddleware
	fingerprints     []pkgmw.StepFingerprint
	auditTags        map[string]string
	hints            abi.MWHints
	hasHints         bool
	resp             abi.CallToolResponse
	spilledArtifacts []pkgmw.PersistedArtifact
	spillWarning     string
	callOrigin       string
	durationMS       int64
	shortCircuit     bool
	cacheKey         string
	dryRun           bool
	grantUsed        bool
	pendingApproval  *pkgmw.PendingApproval
}

// ExecuteCall runs the full Onion Pipeline (pre_call -> cache/tool -> post_call unwind -> hints/audit).
func (e *Engine) ExecuteCall(ctx context.Context, req CallRequest, invoker ToolInvoker) CallResult {
	activeStore, sid := e.sessionStore(req.SessionID)
	callID := req.CallID
	if callID == "" {
		callID = fmt.Sprintf("call-%d", e.callSeq.Add(1))
	}

	st := &callExecutionState{
		callID:      callID,
		sid:         sid,
		store:       activeStore,
		req:         req,
		currentArgs: pkgmw.CanonicalJSON(req.Args),
		auditTags:   make(map[string]string),
		dryRun:      req.DryRun,
		toolInfo: policy.MatchToolInfo{
			ExposedName:     req.Tool,
			RawName:         req.RawTool,
			ModuleID:        req.ModuleID,
			EffectiveScopes: req.EffectiveScopes,
			Tags:            req.Tags,
		},
	}

	e.runPreCallPhase(ctx, st)
	if !st.shortCircuit {
		e.invokeToolOrCache(ctx, st, invoker)
	}
	e.runPostCallPhase(ctx, st)
	e.applyFinalHintsAndAudit(ctx, st)

	return CallResult{
		Response:        st.resp,
		Artifacts:       st.spilledArtifacts,
		SpillWarning:    st.spillWarning,
		CallOrigin:      st.callOrigin,
		EscalateModel:   st.hints.EscalateModel,
		AuditTags:       maps.Clone(st.auditTags),
		DurationMS:      st.durationMS,
		PendingApproval: st.pendingApproval,
	}
}

func (e *Engine) runPreCallPhase(ctx context.Context, st *callExecutionState) {
	for _, step := range e.steps {
		if _, err := step.mw.EnsureLatest(ctx); err != nil {
			e.logger.WarnContext(ctx, "middleware EnsureLatest failed", "instance_id", step.pol.EffectiveInstanceID, "error", err.Error())
		}

		taints := st.store.Taints(st.sid)
		meta := mergeMetaTaints(st.req.Meta, taints)
		if !policy.MatchStep(step.pol, meta, st.toolInfo, st.currentArgs) {
			continue
		}

		st.fingerprints = append(st.fingerprints, pkgmw.StepFingerprint{
			InstanceID:  step.pol.EffectiveInstanceID,
			Fingerprint: step.mw.Fingerprint(),
		})

		if !step.mw.HasHook(abi.MWHookPreCall) {
			st.entered = append(st.entered, step)
			continue
		}

		if stop := e.executePreCallStep(ctx, st, step, meta); stop {
			st.shortCircuit = true
			return
		}
	}
	if st.req.PolicyApprovalRule != "" {
		if stop := e.runPolicyHITLGate(ctx, st); stop {
			st.shortCircuit = true
		}
	}
}

func policyHITLFingerprint(moduleID, rawTool, rule string) string {
	sum := sha256.Sum256([]byte("policy:hitl:v1:" + moduleID + ":" + rawTool + ":" + rule))
	return hex.EncodeToString(sum[:])
}

func policyHITLRiskLevel(rule string) string {
	if strings.Contains(rule, "delete") || strings.Contains(rule, "admin") {
		return "high"
	}
	return "medium"
}

func (e *Engine) runPolicyHITLGate(ctx context.Context, st *callExecutionState) bool {
	rule := st.req.PolicyApprovalRule
	stepFP := policyHITLFingerprint(st.req.ModuleID, st.req.RawTool, rule)
	st.fingerprints = append(st.fingerprints, pkgmw.StepFingerprint{
		InstanceID:  PolicyHITLStepInstanceID,
		Fingerprint: stepFP,
	})
	st.auditTags["policy_hitl_rule"] = rule

	if grant := st.req.ApprovalGrant; grant != nil && !st.grantUsed {
		return e.consumePolicyHITLGrant(ctx, st, stepFP, grant)
	}

	meta := mergeMetaTaints(st.req.Meta, st.store.Taints(st.sid))
	reason := fmt.Sprintf("policy requires approval for %s (%s)", st.req.Tool, rule)
	approvalCtx := &abi.MWApprovalContext{
		RiskLevel: policyHITLRiskLevel(rule),
		Summary:   reason,
		Details: map[string]string{
			"gate":      PolicyHITLStepInstanceID,
			"module_id": st.req.ModuleID,
			"raw_tool":  st.req.RawTool,
			"rule":      rule,
		},
	}

	dec, appErr := e.approval.RequestApproval(ctx, pkgmw.ApprovalRequest{
		CallID:          st.callID,
		SessionID:       st.req.SessionID,
		InstanceID:      PolicyHITLStepInstanceID,
		ModuleID:        st.req.ModuleID,
		Tool:            st.req.Tool,
		RawTool:         st.req.RawTool,
		Reason:          reason,
		Args:            slices.Clone(st.currentArgs),
		StepFingerprint: stepFP,
		Approval:        approvalCtx,
		Meta:            meta,
	})
	if appErr != nil {
		st.auditTags["policy_hitl"] = "rejected"
		st.resp, st.callOrigin = approvalFailureResponse(dec, appErr)
		return true
	}

	switch dec.EffectiveMode() {
	case pkgmw.ApprovalModeApprove:
		st.auditTags["policy_hitl"] = "approved"
		recordApprovedBy(st.auditTags, dec.ApprovedBy, pkgmw.ApprovalModeApprove)
		return false

	case pkgmw.ApprovalModeDryRun:
		st.dryRun = true
		st.auditTags["dry_run"] = "true"
		st.auditTags["policy_hitl"] = "dry_run"
		recordApprovedBy(st.auditTags, dec.ApprovedBy, pkgmw.ApprovalModeDryRun)
		return false

	case pkgmw.ApprovalModeDefer:
		canon := pkgmw.CanonicalJSON(st.currentArgs)
		st.auditTags["policy_hitl"] = "pending"
		st.pendingApproval = &pkgmw.PendingApproval{
			CallID:          st.callID,
			SessionID:       st.req.SessionID,
			ModuleID:        st.req.ModuleID,
			Tool:            st.req.Tool,
			RawTool:         st.req.RawTool,
			StepInstanceID:  PolicyHITLStepInstanceID,
			StepFingerprint: stepFP,
			CanonicalArgs:   canon,
			ArgsSHA256:      pkgmw.ArgsSHA256(canon),
			Reason:          reason,
			Approval:        approvalCtx,
			Meta:            meta,
		}
		st.resp = buildPendingApprovalResponse(dec.Message, reason)
		st.callOrigin = abi.MWOriginApprovalPending
		return true

	case pkgmw.ApprovalModeReject:
		st.auditTags["policy_hitl"] = "rejected"
		st.resp, st.callOrigin = approvalFailureResponse(dec, nil)
		return true

	default:
		st.auditTags["policy_hitl"] = "rejected"
		st.resp, st.callOrigin = approvalFailureResponse(dec, nil)
		return true
	}
}

func (e *Engine) consumePolicyHITLGrant(
	ctx context.Context,
	st *callExecutionState,
	stepFP string,
	grant *pkgmw.ApprovalGrant,
) bool {
	if mismatch := verifyPolicyHITLGrant(st.req.Tool, st.currentArgs, stepFP, grant); mismatch != "" {
		msg := "APPROVAL_GRANT_MISMATCH: " + mismatch
		e.recordAlert(ctx, st.callID, st.req.SessionID, PolicyHITLStepInstanceID, st.req.ModuleID, st.req.Tool, st.req.RawTool, msg)
		st.auditTags["policy_hitl"] = "rejected"
		st.resp = makeErrorToolResponse(msg)
		st.callOrigin = abi.MWOriginApprovalRejected
		return true
	}

	st.grantUsed = true
	switch grant.Mode {
	case pkgmw.ApprovalModeApprove:
		st.auditTags["policy_hitl"] = "approved"
		recordApprovedBy(st.auditTags, grant.ApprovedBy, pkgmw.ApprovalModeApprove)
		return false

	case pkgmw.ApprovalModeDryRun:
		st.dryRun = true
		st.auditTags["dry_run"] = "true"
		st.auditTags["policy_hitl"] = "dry_run"
		recordApprovedBy(st.auditTags, grant.ApprovedBy, pkgmw.ApprovalModeDryRun)
		return false

	case pkgmw.ApprovalModeReject:
		st.auditTags["policy_hitl"] = "rejected"
		recordApprovedBy(st.auditTags, grant.ApprovedBy, pkgmw.ApprovalModeReject)
		st.resp = makeErrorToolResponse("APPROVAL_REJECTED: tool execution rejected by approval grant")
		st.callOrigin = abi.MWOriginApprovalRejected
		return true

	case pkgmw.ApprovalModeDefer:
		return e.rejectPolicyHITLGrantMode(ctx, st, grant.Mode)

	default:
		return e.rejectPolicyHITLGrantMode(ctx, st, grant.Mode)
	}
}

func (e *Engine) rejectPolicyHITLGrantMode(ctx context.Context, st *callExecutionState, mode pkgmw.ApprovalMode) bool {
	msg := fmt.Sprintf("APPROVAL_GRANT_MISMATCH: unsupported grant mode %q", mode)
	e.recordAlert(ctx, st.callID, st.req.SessionID, PolicyHITLStepInstanceID, st.req.ModuleID, st.req.Tool, st.req.RawTool, msg)
	st.auditTags["policy_hitl"] = "rejected"
	st.resp = makeErrorToolResponse(msg)
	st.callOrigin = abi.MWOriginApprovalRejected
	return true
}

func verifyPolicyHITLGrant(tool string, currentArgs json.RawMessage, stepFP string, grant *pkgmw.ApprovalGrant) string {
	if grant.StepInstanceID != PolicyHITLStepInstanceID {
		return fmt.Sprintf("step instance mismatch (grant=%q, expected=%q)", grant.StepInstanceID, PolicyHITLStepInstanceID)
	}
	if grant.Tool != tool {
		return fmt.Sprintf("tool mismatch (grant=%q, actual=%q)", grant.Tool, tool)
	}
	if subtle.ConstantTimeCompare([]byte(grant.StepFingerprint), []byte(stepFP)) != 1 {
		return "policy step fingerprint mismatch"
	}
	actualSHA := pkgmw.ArgsSHA256(currentArgs)
	if subtle.ConstantTimeCompare([]byte(grant.ArgsSHA256), []byte(actualSHA)) != 1 {
		return "arguments SHA-256 mismatch"
	}
	return ""
}

func (e *Engine) executePreCallStep(
	ctx context.Context,
	st *callExecutionState,
	step pipelineStep,
	meta abi.MWCallMeta,
) bool {
	mwState, _ := st.store.Snapshot(st.sid, step.pol.EffectiveInstanceID)
	env := abi.MWCallEnvelope{
		CallID:          st.callID,
		Tool:            st.req.Tool,
		ModuleID:        st.req.ModuleID,
		RawTool:         st.req.RawTool,
		EffectiveScopes: slices.Clone(st.req.EffectiveScopes),
		Tags:            slices.Clone(st.req.Tags),
		Args:            slices.Clone(st.currentArgs),
		Meta:            meta,
		MWState:         mwState,
	}

	verdict, err := step.mw.PreCall(ctx, env)
	if err == nil {
		err = validatePreCallVerdict(verdict)
	}
	if err == nil {
		err = applyEffects(st.store, st.sid, step.pol.EffectiveInstanceID, verdict.Effects, st.auditTags, &st.hints)
		if verdict.Effects != nil && verdict.Effects.Hints != nil {
			st.hasHints = true
		}
	}
	if err != nil {
		return e.handlePreCallError(ctx, st, step, meta, err)
	}

	return e.applyPreCallVerdict(ctx, st, step, meta, verdict)
}

func (e *Engine) handlePreCallError(
	ctx context.Context,
	st *callExecutionState,
	step pipelineStep,
	meta abi.MWCallMeta,
	err error,
) bool {
	e.recordAlert(ctx, st.callID, st.req.SessionID, step.pol.EffectiveInstanceID, st.req.ModuleID, st.req.Tool, st.req.RawTool, err.Error())
	switch step.pol.EffectiveFailurePolicy {
	case policy.FailurePolicyFailOpen:
		return false
	case policy.FailurePolicyRequireApproval:
		reason := fmt.Sprintf("middleware %s failed: %v", step.pol.EffectiveInstanceID, err)
		return e.resolveApprovalGate(ctx, st, step, meta, reason, nil, nil, false)
	default:
		msg := fmt.Sprintf("middleware %q failed (fail_closed): %v", step.pol.EffectiveInstanceID, err)
		st.resp = makeErrorToolResponse(msg)
		st.callOrigin = abi.MWOriginMWError
		return true
	}
}

func (e *Engine) applyPreCallVerdict(
	ctx context.Context,
	st *callExecutionState,
	step pipelineStep,
	meta abi.MWCallMeta,
	verdict abi.MWVerdict,
) bool {
	switch verdict.Action {
	case abi.MWActionContinue:
		if len(verdict.MutatedArgs) > 0 {
			st.currentArgs = pkgmw.CanonicalJSON(verdict.MutatedArgs)
		}
		st.entered = append(st.entered, step)
		st.appliedPreCall = append(st.appliedPreCall, abi.AppliedMiddleware{
			Name:          step.mw.Name(),
			InstanceID:    step.pol.EffectiveInstanceID,
			FailurePolicy: step.pol.EffectiveFailurePolicy,
		})
		return false

	case abi.MWActionDeny:
		msg := verdict.Reason
		if msg == "" {
			msg = fmt.Sprintf("tool call denied by middleware %q", step.pol.EffectiveInstanceID)
		}
		st.resp = makeErrorToolResponse(msg)
		st.callOrigin = abi.MWOriginDeny
		return true

	case abi.MWActionRespond:
		st.resp = buildRespondToolResponse(verdict)
		st.callOrigin = abi.MWOriginRespond
		return true

	case abi.MWActionRequireApproval:
		return e.resolveApprovalGate(ctx, st, step, meta, verdict.Reason, verdict.Approval, verdict.MutatedArgs, true)

	default:
		st.resp = makeErrorToolResponse(fmt.Sprintf("unexpected middleware action %q", verdict.Action))
		st.callOrigin = abi.MWOriginMWError
		return true
	}
}

func (e *Engine) resolveApprovalGate(
	ctx context.Context,
	st *callExecutionState,
	step pipelineStep,
	meta abi.MWCallMeta,
	reason string,
	approvalCtx *abi.MWApprovalContext,
	pendingMutatedArgs json.RawMessage,
	fromVerdict bool,
) bool {
	if grant := st.req.ApprovalGrant; grant != nil && !st.grantUsed && step.pol.EffectiveInstanceID == grant.StepInstanceID {
		return e.consumeApprovalGrant(ctx, st, step, grant, pendingMutatedArgs, fromVerdict)
	}

	dec, appErr := e.approval.RequestApproval(ctx, pkgmw.ApprovalRequest{
		CallID:          st.callID,
		SessionID:       st.req.SessionID,
		InstanceID:      step.pol.EffectiveInstanceID,
		ModuleID:        st.req.ModuleID,
		Tool:            st.req.Tool,
		RawTool:         st.req.RawTool,
		Reason:          reason,
		Args:            slices.Clone(st.currentArgs),
		StepFingerprint: step.mw.Fingerprint(),
		Approval:        approvalCtx,
		Meta:            meta,
	})
	if appErr != nil {
		st.resp, st.callOrigin = approvalFailureResponse(dec, appErr)
		return true
	}

	switch dec.EffectiveMode() {
	case pkgmw.ApprovalModeApprove:
		recordApprovedBy(st.auditTags, dec.ApprovedBy, pkgmw.ApprovalModeApprove)
		acceptApprovalStep(st, step, pendingMutatedArgs, fromVerdict)
		return false

	case pkgmw.ApprovalModeDryRun:
		st.dryRun = true
		st.auditTags["dry_run"] = "true"
		recordApprovedBy(st.auditTags, dec.ApprovedBy, pkgmw.ApprovalModeDryRun)
		acceptApprovalStep(st, step, pendingMutatedArgs, fromVerdict)
		return false

	case pkgmw.ApprovalModeDefer:
		canon := pkgmw.CanonicalJSON(st.currentArgs)
		st.pendingApproval = &pkgmw.PendingApproval{
			CallID:             st.callID,
			SessionID:          st.req.SessionID,
			ModuleID:           st.req.ModuleID,
			Tool:               st.req.Tool,
			RawTool:            st.req.RawTool,
			StepInstanceID:     step.pol.EffectiveInstanceID,
			StepFingerprint:    step.mw.Fingerprint(),
			CanonicalArgs:      canon,
			PendingMutatedArgs: slices.Clone(pendingMutatedArgs),
			ArgsSHA256:         pkgmw.ArgsSHA256(canon),
			Reason:             reason,
			Approval:           approvalCtx,
			Meta:               meta,
		}
		st.resp = buildPendingApprovalResponse(dec.Message, reason)
		st.callOrigin = abi.MWOriginApprovalPending
		return true

	case pkgmw.ApprovalModeReject:
		st.resp, st.callOrigin = approvalFailureResponse(dec, nil)
		return true

	default:
		st.resp, st.callOrigin = approvalFailureResponse(dec, nil)
		return true
	}
}

func (e *Engine) consumeApprovalGrant(
	ctx context.Context,
	st *callExecutionState,
	step pipelineStep,
	grant *pkgmw.ApprovalGrant,
	pendingMutatedArgs json.RawMessage,
	fromVerdict bool,
) bool {
	if mismatch := verifyApprovalGrant(st.req.Tool, st.currentArgs, step.mw.Fingerprint(), grant); mismatch != "" {
		msg := "APPROVAL_GRANT_MISMATCH: " + mismatch
		e.recordAlert(ctx, st.callID, st.req.SessionID, step.pol.EffectiveInstanceID, st.req.ModuleID, st.req.Tool, st.req.RawTool, msg)
		st.resp = makeErrorToolResponse(msg)
		st.callOrigin = abi.MWOriginApprovalRejected
		return true
	}

	st.grantUsed = true
	recordApprovedBy(st.auditTags, grant.ApprovedBy, grant.Mode)
	if grant.Mode == pkgmw.ApprovalModeDryRun {
		st.dryRun = true
		st.auditTags["dry_run"] = "true"
	}
	acceptApprovalStep(st, step, pendingMutatedArgs, fromVerdict)
	return false
}

func verifyApprovalGrant(tool string, currentArgs json.RawMessage, stepFP string, grant *pkgmw.ApprovalGrant) string {
	if grant.Tool != tool {
		return fmt.Sprintf("tool mismatch (grant=%q, actual=%q)", grant.Tool, tool)
	}
	if subtle.ConstantTimeCompare([]byte(grant.StepFingerprint), []byte(stepFP)) != 1 {
		return "middleware step fingerprint mismatch"
	}
	actualSHA := pkgmw.ArgsSHA256(currentArgs)
	if subtle.ConstantTimeCompare([]byte(grant.ArgsSHA256), []byte(actualSHA)) != 1 {
		return "arguments SHA-256 mismatch"
	}
	if grant.Mode != pkgmw.ApprovalModeApprove && grant.Mode != pkgmw.ApprovalModeDryRun {
		return fmt.Sprintf("unsupported grant mode %q", grant.Mode)
	}
	return ""
}

func recordApprovedBy(auditTags map[string]string, approvedBy string, mode pkgmw.ApprovalMode) {
	if approvedBy != "" {
		auditTags["approved_by"] = approvedBy
	}
	auditTags["approval_mode"] = string(mode)
}

func acceptApprovalStep(st *callExecutionState, step pipelineStep, pendingMutatedArgs json.RawMessage, fromVerdict bool) {
	if !fromVerdict {
		return
	}
	if len(pendingMutatedArgs) > 0 {
		st.currentArgs = pkgmw.CanonicalJSON(pendingMutatedArgs)
	}
	st.entered = append(st.entered, step)
	st.appliedPreCall = append(st.appliedPreCall, abi.AppliedMiddleware{
		Name:          step.mw.Name(),
		InstanceID:    step.pol.EffectiveInstanceID,
		FailurePolicy: step.pol.EffectiveFailurePolicy,
	})
}

func buildPendingApprovalResponse(decMsg, reason string) abi.CallToolResponse {
	msg := decMsg
	if msg == "" {
		if reason != "" {
			msg = "APPROVAL_PENDING: " + reason
		} else {
			msg = "APPROVAL_PENDING: tool execution paused awaiting human approval"
		}
	}
	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{Type: "text", Text: msg}},
		IsError: false,
	}
}

func (e *Engine) invokeToolOrCache(ctx context.Context, st *callExecutionState, invoker ToolInvoker) {
	if st.dryRun {
		st.auditTags["dry_run"] = "true"
		st.callOrigin = abi.MWOriginRespond
		st.resp = buildDryRunPlanResponse(st.req.ModuleID, st.req.Tool, st.req.RawTool, st.currentArgs)
		return
	}
	taints := st.store.Taints(st.sid)
	meta := mergeMetaTaints(st.req.Meta, taints)
	st.cacheKey = pkgmw.BuildCacheKey(pkgmw.CacheKeyInput{
		ModuleID:         st.req.ModuleID,
		RawTool:          st.req.RawTool,
		Args:             st.currentArgs,
		EffectiveScopes:  st.req.EffectiveScopes,
		Meta:             meta,
		StepFingerprints: st.fingerprints,
	})

	if cached, hit := e.cache.Get(ctx, st.cacheKey); hit {
		st.resp = cloneCallToolResponse(cached)
		st.callOrigin = abi.MWOriginRespond
		return
	}

	start := time.Now()
	toolCtx := withPreCallMiddlewares(ctx, st.appliedPreCall)
	resp, err := invoker(toolCtx, st.currentArgs)
	st.durationMS = time.Since(start).Milliseconds()
	st.callOrigin = abi.MWOriginTool
	if err != nil {
		st.resp = makeErrorToolResponse(err.Error())
		return
	}
	st.resp = resp
}

func (e *Engine) runPostCallPhase(ctx context.Context, st *callExecutionState) {
	for _, step := range slices.Backward(st.entered) {
		if !step.mw.HasHook(abi.MWHookPostCall) {
			continue
		}

		mwState, taints := st.store.Snapshot(st.sid, step.pol.EffectiveInstanceID)
		meta := mergeMetaTaints(st.req.Meta, taints)
		env := abi.MWCallEnvelope{
			CallID:          st.callID,
			Tool:            st.req.Tool,
			ModuleID:        st.req.ModuleID,
			RawTool:         st.req.RawTool,
			EffectiveScopes: slices.Clone(st.req.EffectiveScopes),
			Tags:            slices.Clone(st.req.Tags),
			Args:            slices.Clone(st.currentArgs),
			Content:         slices.Clone(st.resp.Content),
			Artifacts:       buildMWArtifactMeta(st.resp.Artifacts),
			IsError:         st.resp.IsError,
			Error:           st.resp.Error,
			DurationMS:      st.durationMS,
			CallOrigin:      st.callOrigin,
			Meta:            meta,
			MWState:         mwState,
		}

		verdict, err := step.mw.PostCall(ctx, env)
		if err == nil {
			err = validatePostCallVerdict(verdict)
		}
		if err == nil {
			err = applyEffects(st.store, st.sid, step.pol.EffectiveInstanceID, verdict.Effects, st.auditTags, &st.hints)
			if verdict.Effects != nil && verdict.Effects.Hints != nil {
				st.hasHints = true
			}
		}
		if err != nil {
			e.handlePostCallError(ctx, st, step, err)
			continue
		}
		applyPostCallVerdict(st, step, verdict)
	}
}

func (e *Engine) handlePostCallError(ctx context.Context, st *callExecutionState, step pipelineStep, err error) {
	e.recordAlert(ctx, st.callID, st.req.SessionID, step.pol.EffectiveInstanceID, st.req.ModuleID, st.req.Tool, st.req.RawTool, err.Error())
	if step.pol.EffectiveFailurePolicy == policy.FailurePolicyFailOpen {
		return
	}
	msg := fmt.Sprintf("post_call middleware %q failed (%s): %v", step.pol.EffectiveInstanceID, step.pol.EffectiveFailurePolicy, err)
	st.resp = makeErrorToolResponse(msg)
}

func applyPostCallVerdict(st *callExecutionState, step pipelineStep, verdict abi.MWVerdict) {
	switch verdict.Action {
	case abi.MWActionContinue:
		if verdict.MutatedContent != nil {
			st.resp.Content = slices.Clone(verdict.MutatedContent)
		}
		if verdict.MutatedIsError != nil {
			st.resp.IsError = *verdict.MutatedIsError
		}
		if verdict.MutatedError != nil {
			st.resp.Error = *verdict.MutatedError
		}
	case abi.MWActionDeny:
		msg := verdict.Reason
		if msg == "" {
			msg = fmt.Sprintf("response denied by post_call middleware %q", step.pol.EffectiveInstanceID)
		}
		st.resp = makeErrorToolResponse(msg)
	case abi.MWActionRespond:
		st.resp = buildRespondToolResponse(verdict)
	}
}

func (e *Engine) applyFinalHintsAndAudit(ctx context.Context, st *callExecutionState) {
	if st.pendingApproval != nil {
		finalTaints := st.store.Taints(st.sid)
		e.audit.Record(ctx, pkgmw.AuditEvent{
			EventType:     "approval_pending",
			CallID:        st.callID,
			SessionID:     st.req.SessionID,
			InstanceID:    st.pendingApproval.StepInstanceID,
			ModuleID:      st.req.ModuleID,
			Tool:          st.req.Tool,
			RawTool:       st.req.RawTool,
			CallOrigin:    abi.MWOriginApprovalPending,
			DurationMS:    st.durationMS,
			IsError:       false,
			TenantID:      st.req.Meta.TenantID,
			Subject:       st.req.Meta.Subject,
			ModelTier:     st.req.Meta.ModelTier,
			Taints:        mergeMetaTaints(st.req.Meta, finalTaints).Taints,
			EscalateModel: st.hints.EscalateModel,
			Tags:          st.auditTags,
		})
		return
	}

	if st.resp.IsError {
		st.resp.Artifacts = nil
	} else {
		if st.hasHints && st.hints.Cacheable != nil && *st.hints.Cacheable &&
			st.callOrigin == abi.MWOriginTool && st.cacheKey != "" {
			e.cache.Set(ctx, st.cacheKey, cloneCallToolResponse(st.resp), st.hints.TTLSeconds)
		}
		e.applySpill(ctx, st)
	}

	if len(e.steps) == 0 && len(st.auditTags) == 0 && st.hints.EscalateModel == "" {
		return
	}

	finalTaints := st.store.Taints(st.sid)
	e.audit.Record(ctx, pkgmw.AuditEvent{
		EventType:     "tool_call",
		CallID:        st.callID,
		SessionID:     st.req.SessionID,
		ModuleID:      st.req.ModuleID,
		Tool:          st.req.Tool,
		RawTool:       st.req.RawTool,
		CallOrigin:    st.callOrigin,
		DurationMS:    st.durationMS,
		IsError:       st.resp.IsError,
		Error:         st.resp.Error,
		TenantID:      st.req.Meta.TenantID,
		Subject:       st.req.Meta.Subject,
		ModelTier:     st.req.Meta.ModelTier,
		Taints:        mergeMetaTaints(st.req.Meta, finalTaints).Taints,
		EscalateModel: st.hints.EscalateModel,
		Tags:          st.auditTags,
	})
}

func (e *Engine) recordAlert(ctx context.Context, callID, sessionID, instanceID, moduleID, tool, rawTool, errMsg string) {
	e.audit.Record(ctx, pkgmw.AuditEvent{
		EventType:  "middleware_alert",
		CallID:     callID,
		SessionID:  sessionID,
		InstanceID: instanceID,
		ModuleID:   moduleID,
		Tool:       tool,
		RawTool:    rawTool,
		IsError:    true,
		Error:      errMsg,
	})
}

func (e *Engine) sessionStore(sessionID string) (*StateStore, string) {
	if sessionID == "" {
		return NewStateStore(e.stateCfg), "__ephemeral__"
	}
	return e.store, sessionID
}

func validatePreCallVerdict(v abi.MWVerdict) error {
	switch v.Action {
	case abi.MWActionContinue, abi.MWActionDeny, abi.MWActionRequireApproval, abi.MWActionRespond:
	default:
		return fmt.Errorf("invalid pre_call verdict action %q", v.Action)
	}
	if len(v.MutatedArgs) > 0 && !isValidJSONObject(v.MutatedArgs) {
		return errors.New("mutated_args must be a valid JSON object")
	}
	return validateEffects(v.Effects)
}

func validatePostCallVerdict(v abi.MWVerdict) error {
	switch v.Action {
	case abi.MWActionContinue, abi.MWActionDeny, abi.MWActionRespond:
	case abi.MWActionRequireApproval:
		return errors.New("require_approval is forbidden in post_call")
	default:
		return fmt.Errorf("invalid post_call verdict action %q", v.Action)
	}
	return validateEffects(v.Effects)
}

func validateEffects(eff *abi.MWEffects) error {
	if eff == nil {
		return nil
	}
	if len(eff.Audit) > maxAuditKeys {
		return fmt.Errorf("effects.audit exceeds max %d keys", maxAuditKeys)
	}
	for k, v := range eff.Audit {
		if len(v) > maxAuditValueSize {
			return fmt.Errorf("effects.audit value for key %q exceeds %d bytes", k, maxAuditValueSize)
		}
	}
	return nil
}

func applyEffects(
	store *StateStore,
	sessionID, instanceID string,
	eff *abi.MWEffects,
	auditDst map[string]string,
	hintsDst *abi.MWHints,
) error {
	if eff == nil {
		return nil
	}
	if err := validateEffects(eff); err != nil {
		return err
	}
	if len(eff.StatePatch) > 0 {
		if err := store.ApplyPatch(sessionID, instanceID, eff.StatePatch); err != nil {
			return err
		}
	}
	if len(eff.AddTaints) > 0 {
		if _, err := store.AddTaints(sessionID, eff.AddTaints); err != nil {
			return err
		}
	}
	if auditDst != nil && len(eff.Audit) > 0 {
		maps.Copy(auditDst, eff.Audit)
	}
	if hintsDst != nil && eff.Hints != nil {
		mergeHints(hintsDst, eff.Hints)
	}
	return nil
}

func mergeHints(dst, src *abi.MWHints) {
	if src.Cacheable != nil {
		v := *src.Cacheable
		dst.Cacheable = &v
	}
	if src.TTLSeconds > 0 {
		dst.TTLSeconds = src.TTLSeconds
	}
	if src.SpillToWork {
		dst.SpillToWork = true
	}
	if src.EscalateModel != "" {
		dst.EscalateModel = src.EscalateModel
	}
}

func mergeMetaTaints(meta abi.MWCallMeta, storeTaints []string) abi.MWCallMeta {
	if len(storeTaints) == 0 && len(meta.Taints) == 0 {
		return meta
	}
	seen := make(map[string]struct{}, len(meta.Taints)+len(storeTaints))
	merged := make([]string, 0, len(meta.Taints)+len(storeTaints))
	for _, t := range meta.Taints {
		if t == "" {
			continue
		}
		if _, ok := seen[t]; !ok {
			seen[t] = struct{}{}
			merged = append(merged, t)
		}
	}
	for _, t := range storeTaints {
		if t == "" {
			continue
		}
		if _, ok := seen[t]; !ok {
			seen[t] = struct{}{}
			merged = append(merged, t)
		}
	}
	slices.Sort(merged)
	meta.Taints = merged
	return meta
}

func approvalFailureResponse(dec pkgmw.ApprovalDecision, err error) (abi.CallToolResponse, string) {
	if err != nil {
		return makeErrorToolResponse("approval handler error: " + err.Error()), abi.MWOriginApprovalRejected
	}
	msg := dec.Message
	if msg == "" {
		msg = "APPROVAL_REQUIRED: tool execution requires human approval"
	}
	origin := abi.MWOriginApprovalRejected
	if dec.Code == "APPROVAL_REQUIRED" || strings.HasPrefix(msg, "APPROVAL_REQUIRED") {
		origin = abi.MWOriginApprovalRequired
	}
	return makeErrorToolResponse(msg), origin
}

func buildRespondToolResponse(v abi.MWVerdict) abi.CallToolResponse {
	isErr := false
	if v.MutatedIsError != nil {
		isErr = *v.MutatedIsError
	}
	errMsg := ""
	if v.MutatedError != nil {
		errMsg = *v.MutatedError
	}
	content := slices.Clone(v.MutatedContent)
	if len(content) == 0 && errMsg != "" {
		content = []abi.ContentBlock{{Type: "text", Text: errMsg}}
	}
	return abi.CallToolResponse{
		Content: content,
		IsError: isErr,
		Error:   errMsg,
	}
}

func buildDryRunPlanResponse(moduleID, tool, rawTool string, args json.RawMessage) abi.CallToolResponse {
	plan, _ := json.Marshal(struct {
		DryRun    bool            `json:"dry_run"`
		ModuleID  string          `json:"module_id"`
		Tool      string          `json:"tool"`
		RawTool   string          `json:"raw_tool"`
		Arguments json.RawMessage `json:"arguments"`
	}{
		DryRun:    true,
		ModuleID:  moduleID,
		Tool:      tool,
		RawTool:   rawTool,
		Arguments: args,
	})
	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{Type: "text", Text: string(plan)}},
		IsError: false,
	}
}

func makeErrorToolResponse(msg string) abi.CallToolResponse {
	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{Type: "text", Text: msg}},
		IsError: true,
		Error:   msg,
	}
}

func isValidJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var obj map[string]any
	return json.Unmarshal(trimmed, &obj) == nil && obj != nil
}

func (e *Engine) applySpill(ctx context.Context, st *callExecutionState) {
	rule := st.req.SpillRule
	if st.hasHints && st.hints.SpillToWork {
		rule.ForcedByHint = true
	}

	hasMustPersist := false
	for _, a := range st.resp.Artifacts {
		if a.MustPersist {
			hasMustPersist = true
			break
		}
	}

	if !shouldInvokeSpill(st.resp, rule, hasMustPersist) {
		st.resp.Artifacts = nil
		return
	}

	spillReq := pkgmw.SpillRequest{
		CallID:    st.callID,
		SessionID: st.req.SessionID,
		ModuleID:  st.req.ModuleID,
		Tool:      st.req.Tool,
		RawTool:   st.req.RawTool,
		Meta:      st.req.Meta,
		Rule:      rule,
		Response:  st.resp,
	}

	if artStore, ok := e.spill.(pkgmw.ArtifactSpillStore); ok {
		res, err := artStore.SpillWithArtifacts(ctx, spillReq)
		if err != nil {
			st.resp.Artifacts = nil
			e.logger.WarnContext(ctx, "ArtifactSpillStore failed", "call_id", st.callID, "error", err.Error())
			return
		}
		res.Response.Artifacts = nil
		st.resp = res.Response
		st.spilledArtifacts = res.Artifacts
		st.spillWarning = res.Warning
		recordSpillAuditTags(st.auditTags, res)
		return
	}

	spilled, err := e.spill.Spill(ctx, spillReq)
	if err != nil {
		st.resp.Artifacts = nil
		e.logger.WarnContext(ctx, "WorkspaceSpillStore failed", "call_id", st.callID, "error", err.Error())
		return
	}
	spilled.Artifacts = nil
	st.resp = spilled
}

func shouldInvokeSpill(resp abi.CallToolResponse, rule pkgmw.SpillRule, hasMustPersist bool) bool {
	if rule.Mode == policy.SpillModeNever {
		return hasMustPersist
	}
	if len(resp.Artifacts) > 0 || rule.ForcedByHint || rule.Mode == policy.SpillModeAlways {
		return true
	}
	if rule.Mode == policy.SpillModeAuto || rule.Mode == "" {
		return rule.MaxInlineBytes > 0 && pkgmw.ResponseInlineBytes(resp) > rule.MaxInlineBytes
	}
	return false
}

func recordSpillAuditTags(tags map[string]string, res pkgmw.SpillResult) {
	if tags == nil {
		return
	}
	if len(res.Artifacts) > 0 {
		var totalBytes int64
		for _, a := range res.Artifacts {
			totalBytes += a.Bytes
		}
		tags["spill_count"] = strconv.Itoa(len(res.Artifacts))
		tags["spill_bytes"] = strconv.FormatInt(totalBytes, 10)
	}
	if res.Degraded {
		tags["spill_degraded"] = "true"
	}
}

func buildMWArtifactMeta(artifacts []abi.Artifact) []abi.MWArtifactMeta {
	if len(artifacts) == 0 {
		return nil
	}
	out := make([]abi.MWArtifactMeta, len(artifacts))
	for i, a := range artifacts {
		out[i] = abi.MWArtifactMeta{
			Name:        a.Name,
			MIMEType:    a.MIMEType,
			Kind:        a.Kind,
			SizeBytes:   estimateArtifactSizeBytes(a),
			MustPersist: a.MustPersist,
			Metadata:    maps.Clone(a.Metadata),
		}
	}
	return out
}

func estimateArtifactSizeBytes(a abi.Artifact) int64 {
	if a.DataBase64 == "" {
		return int64(len(a.Text))
	}
	n := base64.StdEncoding.DecodedLen(len(a.DataBase64))
	if len(a.DataBase64) >= 2 && a.DataBase64[len(a.DataBase64)-2] == '=' {
		n -= 2
	} else if len(a.DataBase64) >= 1 && a.DataBase64[len(a.DataBase64)-1] == '=' {
		n--
	}
	if n < 0 {
		return 0
	}
	return int64(n)
}

func cloneCallToolResponse(in abi.CallToolResponse) abi.CallToolResponse {
	out := in
	out.Content = slices.Clone(in.Content)
	if len(in.Artifacts) > 0 {
		out.Artifacts = make([]abi.Artifact, len(in.Artifacts))
		for i, a := range in.Artifacts {
			a.Metadata = maps.Clone(a.Metadata)
			out.Artifacts[i] = a
		}
	}
	return out
}
