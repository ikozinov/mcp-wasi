package abi

import "encoding/json"

// Version is the current Tool-level Guest-Host ABI version.
const Version uint32 = 1

// HostModuleName is the wazero host module name imported by WASI guests.
const HostModuleName = "mcpwasi"

// Guest export function names required/supported by ABI v1.
const (
	ExportInitialize   = "_initialize"
	ExportAlloc        = "mcp_alloc"
	ExportDealloc      = "mcp_dealloc"
	ExportABIVersion   = "mcp_abi_version"
	ExportDescribe     = "mcp_describe"
	ExportInit         = "mcp_init"
	ExportCallTool     = "mcp_call_tool"
	ExportReadResource = "mcp_read_resource"
)

// Host import function names exposed under HostModuleName.
const (
	ImportHTTPRequest = "http_request"
	ImportHTTPOpen    = "http_open"
	ImportHTTPRead    = "http_read"
	ImportHTTPClose   = "http_close"
	ImportConfigGet   = "config_get"
	ImportReadHostBuf = "read_host_buf"
	ImportLog         = "log"
)

// Status codes returned in the high 32 bits of mcpwasi.http_read.
const (
	HTTPReadOK            uint32 = 0
	HTTPReadEOF           uint32 = 1
	HTTPReadTimeout       uint32 = 2
	HTTPReadLimitExceeded uint32 = 3
	HTTPReadError         uint32 = 4
)

// Guest log levels passed to mcpwasi.log.
const (
	LogDebug uint32 = 0
	LogInfo  uint32 = 1
	LogWarn  uint32 = 2
	LogError uint32 = 3
)

// PackPtrLen packs a (ptr, size) pair into a single uint64 ABI return value.
func PackPtrLen(ptr, size uint32) uint64 {
	return (uint64(ptr) << 32) | uint64(size)
}

// UnpackPtrLen unpacks a uint64 ABI value into (ptr, size).
func UnpackPtrLen(packed uint64) (ptr, size uint32) {
	return uint32(packed >> 32), uint32(packed & 0xFFFFFFFF) //nolint:gosec // G115: intentional 32-bit bit-slice unpack
}

// DescribeResponse describes a guest module's identity, tools, and resource templates.
type DescribeResponse struct {
	Name              string                 `json:"name"`
	Version           string                 `json:"version"`
	Tools             []ToolSpec             `json:"tools,omitempty"`
	ResourceTemplates []ResourceTemplateSpec `json:"resource_templates,omitempty"`
}

// ToolAnnotations mirrors standard MCP ToolAnnotation metadata emitted by guests.
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"read_only_hint,omitempty"`
	DestructiveHint *bool  `json:"destructive_hint,omitempty"`
	IdempotentHint  *bool  `json:"idempotent_hint,omitempty"`
	OpenWorldHint   *bool  `json:"open_world_hint,omitempty"`
}

// ToolSpec defines a tool exposed by a guest module.
type ToolSpec struct {
	Name           string           `json:"name"`
	Description    string           `json:"description,omitempty"`
	InputSchema    json.RawMessage  `json:"input_schema"`
	Scopes         []string         `json:"scopes,omitempty"`
	OptionalScopes []string         `json:"optional_scopes,omitempty"`
	Tags           []string         `json:"tags,omitempty"`
	Keywords       []string         `json:"keywords,omitempty"`
	Annotations    *ToolAnnotations `json:"annotations,omitempty"`
}

// ResourceTemplateSpec defines an MCP resource template exposed by a guest module.
type ResourceTemplateSpec struct {
	URITemplate string `json:"uri_template"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MIMEType    string `json:"mime_type,omitempty"`
}

// ArtifactKind classifies a structured/file artifact emitted by a guest tool.
const (
	ArtifactKindData   = "data"   // structured machine-readable dataset (JSONL, JSON, CSV)
	ArtifactKindText   = "text"   // plain text, markdown, diff, source code
	ArtifactKindBinary = "binary" // arbitrary binary payload (PDF, PNG, XLSX, archives)
)

// HostCapabilities advertises optional host runtime features to guest modules.
type HostCapabilities struct {
	ArtifactSink   bool `json:"artifact_sink,omitempty"`
	MaxInlineBytes int  `json:"max_inline_bytes,omitempty"`
	HTTPStreaming  bool `json:"http_streaming,omitempty"`
}

// Artifact represents a file-ready payload emitted by a guest tool alongside (or instead of)
// inline Content blocks. Exactly one of Text or DataBase64 should be populated for non-empty payloads.
type Artifact struct {
	Name        string            `json:"name"`                   // suggested filename with extension (e.g. "execute_query.jsonl", "report.pdf")
	MIMEType    string            `json:"mime_type,omitempty"`    // e.g. "application/x-ndjson", "application/pdf", "text/x-diff"
	Kind        string            `json:"kind,omitempty"`         // "data" | "text" | "binary" (defaults to "text" or "binary" if DataBase64 != "")
	Text        string            `json:"text,omitempty"`         // UTF-8 payload for data/text artifacts
	DataBase64  string            `json:"data_base64,omitempty"`  // standard base64 payload for binary artifacts
	MustPersist bool              `json:"must_persist,omitempty"` // true for binary downloads where truncated text fallback is invalid
	Metadata    map[string]string `json:"metadata,omitempty"`     // structured scalar metadata (e.g. rows, total_rows, columns, statement_handle)
}

// InitRequest passes allowed non-secret config (and opt-in exposed secrets)
// alongside host-granted tool scopes to mcp_init.
type InitRequest struct {
	Config           map[string]string `json:"config,omitempty"`
	GrantedScopes    []string          `json:"granted_scopes,omitempty"`
	HostCapabilities *HostCapabilities `json:"host_capabilities,omitempty"`
}

// InitResponse is returned by mcp_init.
type InitResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// AppliedMiddleware describes a host-verified middleware step that executed pre_call
// without error and allowed the tool call to proceed.
type AppliedMiddleware struct {
	Name          string `json:"name"`
	InstanceID    string `json:"instance_id"`
	FailurePolicy string `json:"failure_policy,omitempty"`
}

// CallToolRequest is passed to mcp_call_tool.
type CallToolRequest struct {
	Name               string              `json:"name"`
	Arguments          json.RawMessage     `json:"arguments,omitempty"`
	GrantedScopes      []string            `json:"granted_scopes,omitempty"`
	PreCallMiddlewares []AppliedMiddleware `json:"pre_call_middlewares,omitempty"`
	HostCapabilities   *HostCapabilities   `json:"host_capabilities,omitempty"`
}

// ContentBlock represents an output item in CallToolResponse.
type ContentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MIMEType string `json:"mime_type,omitempty"`
}

// CallToolResponse is returned by mcp_call_tool.
type CallToolResponse struct {
	Content   []ContentBlock `json:"content,omitempty"`
	Artifacts []Artifact     `json:"artifacts,omitempty"`
	IsError   bool           `json:"is_error,omitempty"`
	Error     string         `json:"error,omitempty"`
}

// ReadResourceRequest is passed to mcp_read_resource.
type ReadResourceRequest struct {
	URI string `json:"uri"`
}

// ResourceContent represents a single resource payload returned by mcp_read_resource.
type ResourceContent struct {
	URI        string `json:"uri"`
	MIMEType   string `json:"mime_type,omitempty"`
	Text       string `json:"text,omitempty"`
	BlobBase64 string `json:"blob_base64,omitempty"`
}

// ReadResourceResponse is returned by mcp_read_resource.
type ReadResourceResponse struct {
	Contents []ResourceContent `json:"contents,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// HTTPRequest is sent from guest to host via mcpwasi.http_request or mcpwasi.http_open.
type HTTPRequest struct {
	Method           string              `json:"method"`
	URL              string              `json:"url"`
	Headers          map[string][]string `json:"headers,omitempty"`
	BodyBase64       string              `json:"body_base64,omitempty"`
	AuthProfile      string              `json:"auth_profile,omitempty"`
	TimeoutMS        int64               `json:"timeout_ms,omitempty"`
	HeadersTimeoutMS int64               `json:"headers_timeout_ms,omitempty"`
	TotalTimeoutMS   int64               `json:"total_timeout_ms,omitempty"`
}

// HTTPOpenResponse is returned from host to guest via Host Buffer Handle by mcpwasi.http_open.
type HTTPOpenResponse struct {
	StreamID      uint32              `json:"stream_id,omitempty"`
	StatusCode    int                 `json:"status_code,omitempty"`
	Headers       map[string][]string `json:"headers,omitempty"`
	ContentLength int64               `json:"content_length"`
	Error         string              `json:"error,omitempty"`
}

// HTTPResponse is returned from host to guest via Host Buffer Handle.
type HTTPResponse struct {
	StatusCode int                 `json:"status_code"`
	Headers    map[string][]string `json:"headers,omitempty"`
	BodyBase64 string              `json:"body_base64,omitempty"`
	Error      string              `json:"error,omitempty"`
}
