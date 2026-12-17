package abi

import "encoding/json"

// MiddlewareABIVersion is the current Middleware Guest-Host ABI version.
const MiddlewareABIVersion uint32 = 1

// Middleware guest export function names required/supported by Middleware ABI v1.
const (
	ExportMWABIVersion  = "mw_abi_version"
	ExportMWDescribe    = "mw_describe"
	ExportMWInit        = "mw_init"
	ExportMWFilterTools = "mw_filter_tools"
	ExportMWPreCall     = "mw_pre_call"
	ExportMWPostCall    = "mw_post_call"
)

// Supported middleware hook names.
const (
	MWHookFilterTools = "filter_tools"
	MWHookPreCall     = "pre_call"
	MWHookPostCall    = "post_call"
)

// Verdict action constants returned by mw_pre_call and mw_post_call.
const (
	MWActionContinue        = "continue"
	MWActionDeny            = "deny"
	MWActionRequireApproval = "require_approval"
	MWActionRespond         = "respond"
)

// Call origin constants passed into mw_post_call.
const (
	MWOriginTool             = "tool"
	MWOriginRespond          = "respond"
	MWOriginDeny             = "deny"
	MWOriginApprovalRequired = "approval_required"
	MWOriginApprovalRejected = "approval_rejected"
	MWOriginApprovalPending  = "approval_pending"
	MWOriginMWError          = "mw_error"
)

// MWDescribeResponse is returned by mw_describe.
type MWDescribeResponse struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Description string   `json:"description,omitempty"`
	Hooks       []string `json:"hooks"`
}

// MWInitRequest is passed to mw_init once when warming up a pool instance.
type MWInitRequest struct {
	InstanceID string          `json:"instance_id"`
	Config     json.RawMessage `json:"config,omitempty"`
}

// MWInitResponse is returned by mw_init.
type MWInitResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// MWCallMeta carries read-only caller and session metadata.
type MWCallMeta struct {
	SessionID string   `json:"session_id,omitempty"`
	TenantID  string   `json:"tenant_id,omitempty"`
	Subject   string   `json:"subject,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	ModelTier string   `json:"model_tier,omitempty"`
	Taints    []string `json:"taints,omitempty"`
}

// MWExposedTool describes a catalog tool passed to mw_filter_tools.
type MWExposedTool struct {
	Name            string           `json:"name"`
	ModuleID        string           `json:"module_id"`
	RawName         string           `json:"raw_name"`
	Description     string           `json:"description,omitempty"`
	InputSchema     json.RawMessage  `json:"input_schema"`
	EffectiveScopes []string         `json:"effective_scopes"`
	Tags            []string         `json:"tags,omitempty"`
	Annotations     *ToolAnnotations `json:"annotations,omitempty"`
}

// MWFilterToolsRequest is passed to mw_filter_tools.
type MWFilterToolsRequest struct {
	Meta    MWCallMeta                 `json:"meta"`
	MWState map[string]json.RawMessage `json:"mw_state,omitempty"`
	Tools   []MWExposedTool            `json:"tools"`
}

// MWToolPatch hides or patches metadata/schema for an exposed tool.
type MWToolPatch struct {
	Name        string           `json:"name"`
	Hide        bool             `json:"hide,omitempty"`
	Description *string          `json:"description,omitempty"`
	InputSchema json.RawMessage  `json:"input_schema,omitempty"`
	Annotations *ToolAnnotations `json:"annotations,omitempty"`
}

// MWFilterToolsResponse is returned by mw_filter_tools.
type MWFilterToolsResponse struct {
	Patches []MWToolPatch `json:"patches,omitempty"`
	Effects *MWEffects    `json:"effects,omitempty"`
}

// MWArtifactMeta is a lightweight summary of an emitted artifact passed into mw_post_call.
type MWArtifactMeta struct {
	Name        string            `json:"name"`
	MIMEType    string            `json:"mime_type,omitempty"`
	Kind        string            `json:"kind,omitempty"`
	SizeBytes   int64             `json:"size_bytes"`
	MustPersist bool              `json:"must_persist,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// MWCallEnvelope is the input payload for mw_pre_call and mw_post_call.
type MWCallEnvelope struct {
	CallID          string                     `json:"call_id"`
	Tool            string                     `json:"tool"`
	ModuleID        string                     `json:"module_id"`
	RawTool         string                     `json:"raw_tool"`
	EffectiveScopes []string                   `json:"effective_scopes,omitempty"`
	Tags            []string                   `json:"tags,omitempty"`
	Args            json.RawMessage            `json:"args,omitempty"`
	Content         []ContentBlock             `json:"content,omitempty"`
	Artifacts       []MWArtifactMeta           `json:"artifacts,omitempty"`
	IsError         bool                       `json:"is_error,omitempty"`
	Error           string                     `json:"error,omitempty"`
	DurationMS      int64                      `json:"duration_ms,omitempty"`
	CallOrigin      string                     `json:"call_origin,omitempty"`
	Meta            MWCallMeta                 `json:"meta"`
	MWState         map[string]json.RawMessage `json:"mw_state,omitempty"`
}

// MWApprovalContext conveys structured risk details when action == "require_approval".
type MWApprovalContext struct {
	RiskLevel string            `json:"risk_level,omitempty"`
	Summary   string            `json:"summary"`
	Details   map[string]string `json:"details,omitempty"`
}

// MWVerdict is the control verdict returned by mw_pre_call and mw_post_call.
type MWVerdict struct {
	Action         string             `json:"action"`
	Reason         string             `json:"reason,omitempty"`
	Approval       *MWApprovalContext `json:"approval,omitempty"`
	MutatedArgs    json.RawMessage    `json:"mutated_args,omitempty"`
	MutatedContent []ContentBlock     `json:"mutated_content,omitempty"`
	MutatedIsError *bool              `json:"mutated_is_error,omitempty"`
	MutatedError   *string            `json:"mutated_error,omitempty"`
	Effects        *MWEffects         `json:"effects,omitempty"`
}

// MWEffects declares side effects applied by the host on behalf of a middleware step.
type MWEffects struct {
	StatePatch map[string]json.RawMessage `json:"state_patch,omitempty"`
	AddTaints  []string                   `json:"add_taints,omitempty"`
	Audit      map[string]string          `json:"audit,omitempty"`
	Hints      *MWHints                   `json:"hints,omitempty"`
}

// MWHints conveys advisory hints to host subsystems and external agent runners.
type MWHints struct {
	Cacheable     *bool  `json:"cacheable,omitempty"`
	TTLSeconds    int    `json:"ttl_seconds,omitempty"`
	SpillToWork   bool   `json:"spill_to_work,omitempty"`
	EscalateModel string `json:"escalate_model,omitempty"`
}
