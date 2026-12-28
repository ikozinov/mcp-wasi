package guest

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

// Log levels for guest.Log.
const (
	LogDebug = abi.LogDebug
	LogInfo  = abi.LogInfo
	LogWarn  = abi.LogWarn
	LogError = abi.LogError
)

// ArtifactKind constants re-exported from pkg/abi.
const (
	ArtifactKindData   = abi.ArtifactKindData
	ArtifactKindText   = abi.ArtifactKindText
	ArtifactKindBinary = abi.ArtifactKindBinary
)

// Re-exported ABI types so guest modules only need to import sdk/guest.
type (
	ToolSpec             = abi.ToolSpec
	ToolAnnotations      = abi.ToolAnnotations
	ResourceTemplateSpec = abi.ResourceTemplateSpec
	InitRequest          = abi.InitRequest
	CallToolRequest      = abi.CallToolRequest
	CallToolResponse     = abi.CallToolResponse
	ReadResourceRequest  = abi.ReadResourceRequest
	ResourceContent      = abi.ResourceContent
	HTTPRequest          = abi.HTTPRequest
	HTTPResponse         = abi.HTTPResponse
	HTTPOpenResponse     = abi.HTTPOpenResponse
	AppliedMiddleware    = abi.AppliedMiddleware
	HostCapabilities     = abi.HostCapabilities
	Artifact             = abi.Artifact
)

// ToolHandler handles a single tool invocation.
type ToolHandler func(req CallRequest) abi.CallToolResponse

// ResourceHandler handles a resource read matching a registered ResourceTemplate.
type ResourceHandler func(uri string) ([]abi.ResourceContent, error)

// InitHandler runs once when the host invokes mcp_init with resolved config.
type InitHandler func(config map[string]string) error

// CallRequest wraps a tool invocation's arguments with typed extraction helpers.
type CallRequest struct {
	Name               string
	Raw                json.RawMessage
	GrantedScopes      []string
	PreCallMiddlewares []AppliedMiddleware
	HostCapabilities   abi.HostCapabilities
	args               map[string]any
}

// SupportsArtifactSink reports whether the host accepts structured/binary Artifacts
// for spill offloading in this invocation.
func (r *CallRequest) SupportsArtifactSink() bool {
	return r.HostCapabilities.ArtifactSink
}

// MaxInlineBytes returns the host's configured inline byte threshold (0 if unspecified).
func (r *CallRequest) MaxInlineBytes() int {
	return r.HostCapabilities.MaxInlineBytes
}

// SupportsHTTPStreaming reports whether the host supports streaming HTTP responses via
// mcpwasi.http_open / http_read / http_close.
func (r *CallRequest) SupportsHTTPStreaming() bool {
	return r.HostCapabilities.HTTPStreaming
}

// HasScope reports whether scope was granted by the host for this tool call.
func (r *CallRequest) HasScope(scope string) bool {
	return slices.Contains(r.GrantedScopes, scope)
}

// HasFailClosedPreCallMiddleware reports whether a host-verified pre_call middleware
// with a non-fail_open policy ran without error before this tool call.
// If name is empty, any matching fail-closed pre_call middleware satisfies the check.
func (r *CallRequest) HasFailClosedPreCallMiddleware(name string) bool {
	for _, mw := range r.PreCallMiddlewares {
		if mw.FailurePolicy != "fail_closed" && mw.FailurePolicy != "require_approval" {
			continue
		}
		if name == "" || mw.Name == name {
			return true
		}
	}
	return false
}

// ParseArgs decodes the JSON object arguments into a map if not already parsed.
func (r *CallRequest) ParseArgs() (map[string]any, error) {
	if r.args != nil {
		return r.args, nil
	}
	if len(r.Raw) == 0 || string(r.Raw) == "null" {
		r.args = map[string]any{}
		return r.args, nil
	}
	var m map[string]any
	if err := json.Unmarshal(r.Raw, &m); err != nil {
		return nil, fmt.Errorf("invalid arguments JSON: %w", err)
	}
	if m == nil {
		m = map[string]any{}
	}
	r.args = m
	return r.args, nil
}

// String extracts an optional string argument (returns "", false if absent or empty).
func (r *CallRequest) String(key string) (string, bool) {
	m, err := r.ParseArgs()
	if err != nil {
		return "", false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return "", false
	}
	switch val := v.(type) {
	case string:
		return val, true
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(val), true
	default:
		return fmt.Sprint(val), true
	}
}

// RequireString extracts a non-empty required string argument.
func (r *CallRequest) RequireString(key string) (string, error) {
	v, ok := r.String(key)
	if !ok || strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	return v, nil
}

// Int extracts an integer argument (accepting JSON numbers or numeric strings).
func (r *CallRequest) Int(key string, defaultVal int) int {
	m, err := r.ParseArgs()
	if err != nil {
		return defaultVal
	}
	v, ok := m[key]
	if !ok || v == nil {
		return defaultVal
	}
	switch val := v.(type) {
	case float64:
		return int(val)
	case string:
		n, convErr := strconv.Atoi(strings.TrimSpace(val))
		if convErr != nil {
			return defaultVal
		}
		return n
	default:
		return defaultVal
	}
}

// Bool extracts a boolean argument (accepting JSON booleans or "true"/"false" strings).
func (r *CallRequest) Bool(key string, defaultVal bool) bool {
	m, err := r.ParseArgs()
	if err != nil {
		return defaultVal
	}
	v, ok := m[key]
	if !ok || v == nil {
		return defaultVal
	}
	switch val := v.(type) {
	case bool:
		return val
	case string:
		b, convErr := strconv.ParseBool(strings.TrimSpace(val))
		if convErr != nil {
			return defaultVal
		}
		return b
	default:
		return defaultVal
	}
}

// StringSlice extracts an array of strings (or comma-separated string).
func (r *CallRequest) StringSlice(key string) []string {
	m, err := r.ParseArgs()
	if err != nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch val := v.(type) {
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s, okStr := item.(string); okStr && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if strings.TrimSpace(val) == "" {
			return nil
		}
		parts := strings.Split(val, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out
	default:
		return nil
	}
}

// TextResult creates a successful text CallToolResponse.
func TextResult(text string) abi.CallToolResponse {
	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{Type: "text", Text: text}},
	}
}

// DataArtifact constructs a structured machine-readable Artifact (e.g., JSONL, JSON, CSV).
func DataArtifact(name, mimeType, text string, meta map[string]string) abi.Artifact {
	return abi.Artifact{
		Name:     name,
		MIMEType: mimeType,
		Kind:     ArtifactKindData,
		Text:     text,
		Metadata: cloneStringMap(meta),
	}
}

// TextArtifact constructs a UTF-8 text Artifact (e.g., Markdown, diff, source code).
func TextArtifact(name, mimeType, text string, meta map[string]string) abi.Artifact {
	return abi.Artifact{
		Name:     name,
		MIMEType: mimeType,
		Kind:     ArtifactKindText,
		Text:     text,
		Metadata: cloneStringMap(meta),
	}
}

// BinaryArtifact constructs a binary Artifact encoded as base64 with MustPersist=true.
func BinaryArtifact(name, mimeType string, data []byte, meta map[string]string) abi.Artifact {
	return abi.Artifact{
		Name:        name,
		MIMEType:    mimeType,
		Kind:        ArtifactKindBinary,
		DataBase64:  base64.StdEncoding.EncodeToString(data),
		MustPersist: true,
		Metadata:    cloneStringMap(meta),
	}
}

// TextResultWithArtifacts creates a CallToolResponse with compact preview text and artifacts.
func TextResultWithArtifacts(text string, artifacts ...abi.Artifact) abi.CallToolResponse {
	var content []abi.ContentBlock
	if text != "" {
		content = []abi.ContentBlock{{Type: "text", Text: text}}
	}
	return abi.CallToolResponse{
		Content:   content,
		Artifacts: slices.Clone(artifacts),
	}
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	return maps.Clone(in)
}

// ImageResult creates a successful base64 image CallToolResponse.
func ImageResult(data []byte, mimeType string) abi.CallToolResponse {
	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{
			Type:     "image",
			Data:     base64.StdEncoding.EncodeToString(data),
			MIMEType: mimeType,
		}},
	}
}

// ErrorResult creates a tool-level error CallToolResponse.
func ErrorResult(msg string) abi.CallToolResponse {
	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{Type: "text", Text: msg}},
		IsError: true,
		Error:   msg,
	}
}

// Errorf creates a formatted tool-level error CallToolResponse.
func Errorf(format string, args ...any) abi.CallToolResponse {
	return ErrorResult(fmt.Sprintf(format, args...))
}

// TextResource creates a text ResourceContent.
func TextResource(uri, mimeType, text string) abi.ResourceContent {
	return abi.ResourceContent{
		URI:      uri,
		MIMEType: mimeType,
		Text:     text,
	}
}

// BlobResource creates a binary ResourceContent encoded as base64.
func BlobResource(uri, mimeType string, data []byte) abi.ResourceContent {
	return abi.ResourceContent{
		URI:        uri,
		MIMEType:   mimeType,
		BlobBase64: base64.StdEncoding.EncodeToString(data),
	}
}

// PropertySchema defines a single property in a JSON object schema.
type PropertySchema struct {
	Type        string          `json:"type"`
	Description string          `json:"description,omitempty"`
	Items       *PropertySchema `json:"items,omitempty"`
	Enum        []string        `json:"enum,omitempty"`
	Required    bool            `json:"-"`
}

// StringProp builds a string property schema.
func StringProp(description string, required ...bool) PropertySchema {
	req := len(required) > 0 && required[0]
	return PropertySchema{Type: "string", Description: description, Required: req}
}

// IntProp builds an integer property schema.
func IntProp(description string, required ...bool) PropertySchema {
	req := len(required) > 0 && required[0]
	return PropertySchema{Type: "integer", Description: description, Required: req}
}

// BoolProp builds a boolean property schema.
func BoolProp(description string, required ...bool) PropertySchema {
	req := len(required) > 0 && required[0]
	return PropertySchema{Type: "boolean", Description: description, Required: req}
}

// StringArrayProp builds an array-of-string property schema.
func StringArrayProp(description string, required ...bool) PropertySchema {
	req := len(required) > 0 && required[0]
	return PropertySchema{
		Type:        "array",
		Description: description,
		Items:       &PropertySchema{Type: "string"},
		Required:    req,
	}
}

// ObjectSchema serializes a JSON Schema object for ToolSpec.InputSchema.
func ObjectSchema(props map[string]PropertySchema) json.RawMessage {
	if props == nil {
		props = map[string]PropertySchema{}
	}
	var required []string
	for name, p := range props {
		if p.Required {
			required = append(required, name)
		}
	}
	sortStrings(required)

	doc := struct {
		Type       string                    `json:"type"`
		Properties map[string]PropertySchema `json:"properties"`
		Required   []string                  `json:"required,omitempty"`
	}{
		Type:       "object",
		Properties: props,
		Required:   required,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return raw
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

type registeredTool struct {
	spec    abi.ToolSpec
	handler ToolHandler
}

type registeredResourceTemplate struct {
	spec    abi.ResourceTemplateSpec
	handler ResourceHandler
}

// Server holds tools, resource templates, and init hook for a WASI Reactor guest.
type Server struct {
	name              string
	version           string
	initHandler       InitHandler
	tools             []registeredTool
	toolIndex         map[string]int
	resourceTemplates []registeredResourceTemplate
	mu                sync.RWMutex
	grantedScopes     []string
	hostCaps          abi.HostCapabilities
	activeCaps        *abi.HostCapabilities
}

// NewServer creates a new guest Server instance.
func NewServer(name, version string) *Server {
	return &Server{
		name:      name,
		version:   version,
		toolIndex: make(map[string]int),
	}
}

// OnInit registers a callback executed during mcp_init.
func (s *Server) OnInit(fn InitHandler) {
	s.initHandler = fn
}

// AddTool registers a tool and its handler.
func (s *Server) AddTool(spec abi.ToolSpec, handler ToolHandler) {
	if len(spec.InputSchema) == 0 {
		spec.InputSchema = json.RawMessage(`{"type":"object","properties":{}}`)
	}
	if idx, exists := s.toolIndex[spec.Name]; exists {
		s.tools[idx] = registeredTool{spec: spec, handler: handler}
		return
	}
	s.toolIndex[spec.Name] = len(s.tools)
	s.tools = append(s.tools, registeredTool{spec: spec, handler: handler})
}

// AddResourceTemplate registers an MCP resource template and its handler.
func (s *Server) AddResourceTemplate(spec abi.ResourceTemplateSpec, handler ResourceHandler) {
	s.resourceTemplates = append(s.resourceTemplates, registeredResourceTemplate{
		spec:    spec,
		handler: handler,
	})
}

// Describe builds the DescribeResponse for this server.
func (s *Server) Describe() abi.DescribeResponse {
	tools := make([]abi.ToolSpec, 0, len(s.tools))
	for _, t := range s.tools {
		tools = append(tools, t.spec)
	}
	templates := make([]abi.ResourceTemplateSpec, 0, len(s.resourceTemplates))
	for _, rt := range s.resourceTemplates {
		templates = append(templates, rt.spec)
	}
	return abi.DescribeResponse{
		Name:              s.name,
		Version:           s.version,
		Tools:             tools,
		ResourceTemplates: templates,
	}
}

// GrantedScopes returns a copy of the tool scopes granted to the module at mcp_init.
func (s *Server) GrantedScopes() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.grantedScopes)
}

// HasScope reports whether scope was granted to the module at mcp_init.
func (s *Server) HasScope(scope string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Contains(s.grantedScopes, scope)
}

// HostCapabilities returns the host capabilities advertised during mcp_init.
func (s *Server) HostCapabilities() abi.HostCapabilities {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hostCaps
}

// ActiveHostCapabilities returns the host capabilities active for the current CallTool
// invocation, falling back to those advertised at mcp_init outside a call.
func (s *Server) ActiveHostCapabilities() abi.HostCapabilities {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.activeCaps != nil {
		return *s.activeCaps
	}
	return s.hostCaps
}

// SupportsHTTPStreaming reports whether the active host invocation advertises HTTP streaming.
func SupportsHTTPStreaming() bool {
	s, err := GetDefault()
	if err != nil {
		return false
	}
	return s.ActiveHostCapabilities().HTTPStreaming
}

// Init stores granted scopes, host capabilities, and executes the registered OnInit callback.
func (s *Server) Init(req abi.InitRequest) abi.InitResponse {
	s.mu.Lock()
	s.grantedScopes = slices.Clone(req.GrantedScopes)
	if req.HostCapabilities != nil {
		s.hostCaps = *req.HostCapabilities
	} else {
		s.hostCaps = abi.HostCapabilities{}
	}
	s.mu.Unlock()

	if s.initHandler != nil {
		if err := s.initHandler(req.Config); err != nil {
			return abi.InitResponse{OK: false, Error: err.Error()}
		}
	}
	return abi.InitResponse{OK: true}
}

// CallTool dispatches a tool call by name.
func (s *Server) CallTool(req abi.CallToolRequest) abi.CallToolResponse {
	idx, ok := s.toolIndex[req.Name]
	if !ok {
		return Errorf("unknown tool %q", req.Name)
	}
	granted := slices.Clone(req.GrantedScopes)
	if len(granted) == 0 {
		granted = s.GrantedScopes()
	}
	caps := s.HostCapabilities()
	if req.HostCapabilities != nil {
		caps = *req.HostCapabilities
	}
	s.mu.Lock()
	prevCaps := s.activeCaps
	capsCopy := caps
	s.activeCaps = &capsCopy
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.activeCaps = prevCaps
		s.mu.Unlock()
	}()
	return s.tools[idx].handler(CallRequest{
		Name:               req.Name,
		Raw:                req.Arguments,
		GrantedScopes:      granted,
		PreCallMiddlewares: slices.Clone(req.PreCallMiddlewares),
		HostCapabilities:   caps,
	})
}

// ReadResource dispatches a resource read to the matching template handler.
func (s *Server) ReadResource(req abi.ReadResourceRequest) abi.ReadResourceResponse {
	for _, rt := range s.resourceTemplates {
		if matchURITemplate(rt.spec.URITemplate, req.URI) {
			contents, err := rt.handler(req.URI)
			if err != nil {
				return abi.ReadResourceResponse{Error: err.Error()}
			}
			return abi.ReadResourceResponse{Contents: contents}
		}
	}
	return abi.ReadResourceResponse{Error: fmt.Sprintf("no handler for resource %q", req.URI)}
}

func matchURITemplate(tmpl, uri string) bool {
	prefix, _, hasVar := strings.Cut(tmpl, "{")
	if !hasVar {
		return tmpl == uri
	}
	return strings.HasPrefix(uri, prefix)
}

var (
	defaultMu     sync.RWMutex
	defaultServer *Server
)

// SetDefault registers the global Server used by ABI wasmexport entrypoints.
func SetDefault(s *Server) {
	defaultMu.Lock()
	defaultServer = s
	defaultMu.Unlock()
}

// GetDefault returns the global Server registered via SetDefault.
func GetDefault() (*Server, error) {
	defaultMu.RLock()
	s := defaultServer
	defaultMu.RUnlock()
	if s == nil {
		return nil, errors.New("guest server is not initialized via guest.SetDefault")
	}
	return s, nil
}
