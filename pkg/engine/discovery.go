package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

const (
	// MetaToolSearch is the reserved exposed name of the lexical discovery meta-tool.
	MetaToolSearch = "search_tools"
	// MetaToolCall is the reserved exposed name of the proxy invocation meta-tool.
	MetaToolCall = "call_tool"

	// MWOriginMeta identifies an internal meta-tool response (search_tools or validation rejection).
	mwOriginMeta = "meta"

	maxSummaryModules = 16
)

var (
	searchToolsSchema = json.RawMessage(`{
  "type": "object",
  "properties": {
    "query": {
      "type": "string",
      "description": "Tool name, glob pattern (e.g. 'gitlab_*'), or space-separated keywords."
    },
    "module": {
      "type": "string",
      "description": "Optional module ID filter (e.g. 'gitlab', 'jira')."
    },
    "tags": {
      "type": "array",
      "items": { "type": "string" },
      "description": "Optional tag filters (all specified tags must match)."
    },
    "limit": {
      "type": "integer",
      "minimum": 1,
      "description": "Maximum number of tool schemas to return (default 5, max 20)."
    }
  },
  "additionalProperties": false
}`)

	callToolSchema = json.RawMessage(`{
  "type": "object",
  "properties": {
    "name": {
      "type": "string",
      "description": "Exact exposed tool name returned by search_tools."
    },
    "arguments": {
      "type": "object",
      "description": "JSON object of arguments matching the tool's input_schema."
    }
  },
  "required": ["name"],
  "additionalProperties": false
}`)
)

// HasDiscovery reports whether Deferred Tool Discovery (proxy mode) is enabled.
func (e *Engine) HasDiscovery() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy.Discovery.Enabled
}

// MetaTools returns the static meta-tool descriptors (search_tools, call_tool) when
// discovery.enabled is true, or nil when discovery is disabled.
func (e *Engine) MetaTools() []ToolDescriptor {
	e.mu.RLock()
	disc := e.policy.Discovery
	e.mu.RUnlock()
	if !disc.Enabled {
		return nil
	}
	return []ToolDescriptor{
		buildSearchToolsDescriptor(disc, nil),
		buildCallToolDescriptor(false),
	}
}

// SearchTools runs lexical/BM25 search strictly over the authorized tool catalog
// for (sessionID, meta) after REQ-006 scopes and REQ-007 filter_tools middlewares.
// It works regardless of whether discovery.enabled is true or false.
func (e *Engine) SearchTools(ctx context.Context, sessionID string, meta abi.MWCallMeta, q SearchQuery) SearchResult {
	e.EnsureAllLatest(ctx)
	e.mu.RLock()
	disc := e.policy.Discovery
	e.mu.RUnlock()

	realTools := e.filterRealTools(ctx, sessionID, meta, e.BaseTools())
	return searchToolCatalog(realTools, q, disc)
}

func (e *Engine) projectDiscoveryCatalog(filteredReal []ToolDescriptor, disc policy.DiscoveryPolicy) []ToolDescriptor {
	var pinned []ToolDescriptor
	var deferred []ToolDescriptor

	for _, td := range filteredReal {
		if policy.MatchPinnedTool(disc.PinnedTools, td.Name) {
			pinned = append(pinned, td)
		} else {
			deferred = append(deferred, td)
		}
	}

	callReadOnly := areCatalogToolsReadOnly(deferred, filteredReal)
	out := make([]ToolDescriptor, 0, len(pinned)+2)
	out = append(out, pinned...)
	out = append(out,
		buildSearchToolsDescriptor(disc, deferred),
		buildCallToolDescriptor(callReadOnly),
	)
	return out
}

func areCatalogToolsReadOnly(deferred, allReal []ToolDescriptor) bool {
	target := deferred
	if len(target) == 0 {
		target = allReal
	}
	if len(target) == 0 {
		return false
	}
	for _, td := range target {
		if td.Annotations == nil || td.Annotations.ReadOnlyHint == nil || !*td.Annotations.ReadOnlyHint {
			return false
		}
	}
	return true
}

func buildSearchToolsDescriptor(disc policy.DiscoveryPolicy, deferred []ToolDescriptor) ToolDescriptor {
	defLim := disc.DefaultLimit
	if defLim <= 0 {
		defLim = 5
	}
	maxLim := disc.MaxLimit
	if maxLim <= 0 {
		maxLim = 20
	}

	baseDesc := "Search available tools by name, glob pattern, module, tags, or keywords and retrieve their full input schemas before invoking them via call_tool."
	if summary := formatDeferredSummary(deferred); summary != "" {
		baseDesc += summary
	}

	schema := searchToolsSchema
	if defLim != 5 || maxLim != 20 {
		schema = json.RawMessage(fmt.Sprintf(`{
  "type": "object",
  "properties": {
    "query": {
      "type": "string",
      "description": "Tool name, glob pattern (e.g. 'gitlab_*'), or space-separated keywords."
    },
    "module": {
      "type": "string",
      "description": "Optional module ID filter (e.g. 'gitlab', 'jira')."
    },
    "tags": {
      "type": "array",
      "items": { "type": "string" },
      "description": "Optional tag filters (all specified tags must match)."
    },
    "limit": {
      "type": "integer",
      "minimum": 1,
      "maximum": %d,
      "description": "Maximum number of tool schemas to return (default %d, max %d)."
    }
  },
  "additionalProperties": false
}`, maxLim, defLim, maxLim))
	}

	return ToolDescriptor{
		Name:        MetaToolSearch,
		Description: baseDesc,
		InputSchema: schema,
		Annotations: &abi.ToolAnnotations{
			Title:           "Search Available Tools",
			ReadOnlyHint:    new(true),
			DestructiveHint: new(false),
			IdempotentHint:  new(true),
			OpenWorldHint:   new(false),
		},
	}
}

func formatDeferredSummary(deferred []ToolDescriptor) string {
	if len(deferred) == 0 {
		return ""
	}
	counts := make(map[string]int)
	for _, td := range deferred {
		mod := td.ModuleID
		if mod == "" {
			mod = "default"
		}
		counts[mod]++
	}
	mods := make([]string, 0, len(counts))
	for m := range counts {
		mods = append(mods, m)
	}
	slices.Sort(mods)

	extra := 0
	if len(mods) > maxSummaryModules {
		extra = len(mods) - maxSummaryModules
		mods = mods[:maxSummaryModules]
	}

	parts := make([]string, 0, len(mods))
	for _, m := range mods {
		parts = append(parts, fmt.Sprintf("%s (%d)", m, counts[m]))
	}
	summary := strings.Join(parts, ", ")
	if extra > 0 {
		summary += fmt.Sprintf(", ... and %d more", extra)
	}
	return fmt.Sprintf(" Hidden catalog: %d deferred tools across modules: %s.", len(deferred), summary)
}

func buildCallToolDescriptor(readOnly bool) ToolDescriptor {
	return ToolDescriptor{
		Name:        MetaToolCall,
		Description: "Invoke any available tool discovered via search_tools using its exact exposed name and JSON arguments object. All security policies, scopes, and middlewares are enforced identically to direct calls.",
		InputSchema: slices.Clone(callToolSchema),
		Annotations: &abi.ToolAnnotations{
			Title:           "Call Tool by Name",
			ReadOnlyHint:    new(readOnly),
			DestructiveHint: new(false),
			OpenWorldHint:   new(true),
		},
	}
}

func (e *Engine) handleMetaSearchTools(ctx context.Context, req CallRequest) CallResult {
	var q SearchQuery
	if err := decodeStrictJSON(req.Arguments, &q); err != nil {
		return metaErrorResult(fmt.Sprintf("invalid search_tools arguments: %v", err))
	}
	if q.Limit < 0 {
		return metaErrorResult("invalid search_tools arguments: limit must be >= 1")
	}
	res := e.SearchTools(ctx, req.SessionID, req.Meta, q)
	raw, err := json.Marshal(res)
	if err != nil {
		return metaErrorResult(fmt.Sprintf("marshal search_tools result: %v", err))
	}
	return CallResult{
		Response: abi.CallToolResponse{
			Content: []abi.ContentBlock{{Type: "text", Text: string(raw)}},
			IsError: false,
		},
		CallOrigin: mwOriginMeta,
	}
}

type callToolMetaArgs struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func (e *Engine) handleMetaCallTool(ctx context.Context, req CallRequest) CallResult {
	var in callToolMetaArgs
	if err := decodeStrictJSON(req.Arguments, &in); err != nil {
		return metaErrorResult(fmt.Sprintf("invalid call_tool arguments: %v", err))
	}
	targetName := strings.TrimSpace(in.Name)
	if targetName == "" {
		return metaErrorResult("invalid call_tool arguments: name is required")
	}
	if targetName == MetaToolSearch || targetName == MetaToolCall {
		return metaErrorResult("meta-tools cannot be invoked via call_tool")
	}

	targetArgs, err := normalizeMetaTargetArgs(in.Arguments)
	if err != nil {
		return metaErrorResult(fmt.Sprintf("invalid call_tool arguments: %v", err))
	}

	if e.HasFilterTools() && !e.isToolVisibleInSession(ctx, req.SessionID, req.Meta, targetName) {
		msg := fmt.Sprintf("tool %q is not available in this session", targetName)
		return metaErrorResult(msg)
	}

	return e.callRealTool(ctx, CallRequest{
		CallID:        req.CallID,
		SessionID:     req.SessionID,
		Tool:          targetName,
		Arguments:     targetArgs,
		Meta:          req.Meta,
		ApprovalGrant: req.ApprovalGrant,
		DryRun:        req.DryRun,
	})
}

func (e *Engine) isToolVisibleInSession(ctx context.Context, sessionID string, meta abi.MWCallMeta, exposedName string) bool {
	filtered := e.filterRealTools(ctx, sessionID, meta, e.BaseTools())
	for _, td := range filtered {
		if td.Name == exposedName {
			return true
		}
	}
	return false
}

func normalizeMetaTargetArgs(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage(`{}`), nil
	}
	if trimmed[0] != '{' {
		return nil, errors.New("arguments must be a JSON object")
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, errors.New("arguments must be a valid JSON object")
	}
	return trimmed, nil
}

func decodeStrictJSON(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func metaErrorResult(msg string) CallResult {
	return CallResult{
		Response: abi.CallToolResponse{
			Content: []abi.ContentBlock{{Type: "text", Text: msg}},
			IsError: true,
			Error:   msg,
		},
		CallOrigin: mwOriginMeta,
	}
}
