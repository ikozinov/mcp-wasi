package middleware

import (
	"encoding/json"
	"errors"
	"sync"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

// Log levels for middleware.Log.
const (
	LogDebug = abi.LogDebug
	LogInfo  = abi.LogInfo
	LogWarn  = abi.LogWarn
	LogError = abi.LogError
)

// Verdict actions.
const (
	ActionContinue        = abi.MWActionContinue
	ActionDeny            = abi.MWActionDeny
	ActionRequireApproval = abi.MWActionRequireApproval
	ActionRespond         = abi.MWActionRespond
)

// Call origins passed in CallEnvelope.CallOrigin during post_call.
const (
	OriginTool             = abi.MWOriginTool
	OriginRespond          = abi.MWOriginRespond
	OriginDeny             = abi.MWOriginDeny
	OriginApprovalRequired = abi.MWOriginApprovalRequired
	OriginApprovalRejected = abi.MWOriginApprovalRejected
	OriginMWError          = abi.MWOriginMWError
)

// Re-exported ABI types so middleware authors do not import internal/abi directly.
type (
	DescribeResponse    = abi.MWDescribeResponse
	InitRequest         = abi.MWInitRequest
	InitResponse        = abi.MWInitResponse
	CallMeta            = abi.MWCallMeta
	ExposedTool         = abi.MWExposedTool
	FilterToolsRequest  = abi.MWFilterToolsRequest
	FilterToolsResponse = abi.MWFilterToolsResponse
	ToolPatch           = abi.MWToolPatch
	ToolAnnotations     = abi.ToolAnnotations
	CallEnvelope        = abi.MWCallEnvelope
	ArtifactMeta        = abi.MWArtifactMeta
	ApprovalContext     = abi.MWApprovalContext
	Verdict             = abi.MWVerdict
	Effects             = abi.MWEffects
	Hints               = abi.MWHints
	ContentBlock        = abi.ContentBlock
)

// InitHandler runs once when the host warms up a pool instance via mw_init.
type InitHandler func(instanceID string, config json.RawMessage) error

// FilterToolsHandler filters or patches exposed tools on tools/list.
type FilterToolsHandler func(req FilterToolsRequest) FilterToolsResponse

// PreCallHandler intercepts a tool call before execution.
type PreCallHandler func(env CallEnvelope) Verdict

// PostCallHandler intercepts a tool call outcome during onion unwind.
type PostCallHandler func(env CallEnvelope) Verdict

// Middleware holds hook handlers and metadata for a WASI Reactor middleware.
type Middleware struct {
	name        string
	version     string
	description string

	initHandler        InitHandler
	filterToolsHandler FilterToolsHandler
	preCallHandler     PreCallHandler
	postCallHandler    PostCallHandler
}

// New constructs a new Middleware instance.
func New(name, version string, description ...string) *Middleware {
	var desc string
	if len(description) > 0 {
		desc = description[0]
	}
	return &Middleware{
		name:        name,
		version:     version,
		description: desc,
	}
}

// OnInit registers a callback executed during mw_init.
func (m *Middleware) OnInit(fn InitHandler) {
	m.initHandler = fn
}

// OnFilterTools registers the mw_filter_tools hook handler.
func (m *Middleware) OnFilterTools(fn FilterToolsHandler) {
	m.filterToolsHandler = fn
}

// OnPreCall registers the mw_pre_call hook handler.
func (m *Middleware) OnPreCall(fn PreCallHandler) {
	m.preCallHandler = fn
}

// OnPostCall registers the mw_post_call hook handler.
func (m *Middleware) OnPostCall(fn PostCallHandler) {
	m.postCallHandler = fn
}

// Describe returns the Middleware ABI v1 DescribeResponse derived from registered hooks.
func (m *Middleware) Describe() DescribeResponse {
	hooks := make([]string, 0, 3)
	if m.filterToolsHandler != nil {
		hooks = append(hooks, abi.MWHookFilterTools)
	}
	if m.preCallHandler != nil {
		hooks = append(hooks, abi.MWHookPreCall)
	}
	if m.postCallHandler != nil {
		hooks = append(hooks, abi.MWHookPostCall)
	}
	return DescribeResponse{
		Name:        m.name,
		Version:     m.version,
		Description: m.description,
		Hooks:       hooks,
	}
}

// Init invokes the registered OnInit callback.
func (m *Middleware) Init(req InitRequest) InitResponse {
	if m.initHandler != nil {
		if err := m.initHandler(req.InstanceID, req.Config); err != nil {
			return InitResponse{OK: false, Error: err.Error()}
		}
	}
	return InitResponse{OK: true}
}

// FilterTools invokes the registered OnFilterTools callback.
func (m *Middleware) FilterTools(req FilterToolsRequest) FilterToolsResponse {
	if m.filterToolsHandler == nil {
		return FilterToolsResponse{}
	}
	return m.filterToolsHandler(req)
}

// PreCall invokes the registered OnPreCall callback.
func (m *Middleware) PreCall(env CallEnvelope) Verdict {
	if m.preCallHandler == nil {
		return Continue()
	}
	return m.preCallHandler(env)
}

// PostCall invokes the registered OnPostCall callback.
func (m *Middleware) PostCall(env CallEnvelope) Verdict {
	if m.postCallHandler == nil {
		return Continue()
	}
	return m.postCallHandler(env)
}

// Continue returns a pass-through Verdict.
func Continue() Verdict {
	return Verdict{Action: ActionContinue}
}

// Deny returns a hard-deny Verdict with reason.
func Deny(reason string) Verdict {
	return Verdict{
		Action: ActionDeny,
		Reason: reason,
	}
}

// RequireApproval returns a Verdict requesting HITL approval with structured risk context.
func RequireApproval(reason string, ctx ApprovalContext) Verdict {
	cp := ctx
	return Verdict{
		Action:   ActionRequireApproval,
		Reason:   reason,
		Approval: &cp,
	}
}

// RespondText short-circuits execution with a single text content block.
func RespondText(text string) Verdict {
	isErr := false
	return Verdict{
		Action:         ActionRespond,
		MutatedContent: []ContentBlock{{Type: "text", Text: text}},
		MutatedIsError: &isErr,
	}
}

// RespondBlocks short-circuits execution with custom content blocks and error flag.
func RespondBlocks(blocks []ContentBlock, isErr bool) Verdict {
	errFlag := isErr
	return Verdict{
		Action:         ActionRespond,
		MutatedContent: blocks,
		MutatedIsError: &errFlag,
	}
}

// MutateArgs returns a continue Verdict replacing tool arguments with args
// (which may be json.RawMessage or any JSON-serializable struct/map).
func MutateArgs(args any) (Verdict, error) {
	if raw, ok := args.(json.RawMessage); ok {
		return Verdict{
			Action:      ActionContinue,
			MutatedArgs: raw,
		}, nil
	}
	encoded, err := json.Marshal(args)
	if err != nil {
		return Verdict{}, err
	}
	return Verdict{
		Action:      ActionContinue,
		MutatedArgs: encoded,
	}, nil
}

// MutateText returns a continue Verdict replacing output content with a single text block.
func MutateText(text string) Verdict {
	return Verdict{
		Action:         ActionContinue,
		MutatedContent: []ContentBlock{{Type: "text", Text: text}},
	}
}

var (
	defaultMu sync.RWMutex
	defaultMW *Middleware
)

// SetDefault registers the global Middleware used by ABI wasmexport entrypoints.
func SetDefault(m *Middleware) {
	defaultMu.Lock()
	defaultMW = m
	defaultMu.Unlock()
}

// GetDefault returns the global Middleware registered via SetDefault.
func GetDefault() (*Middleware, error) {
	defaultMu.RLock()
	m := defaultMW
	defaultMu.RUnlock()
	if m == nil {
		return nil, errors.New("middleware is not initialized via middleware.SetDefault")
	}
	return m, nil
}
