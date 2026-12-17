package middleware

import (
	"context"
	"encoding/base64"
	"log/slog"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

// SpillRule describes the effective spill parameters for a single tool invocation.
type SpillRule struct {
	Mode           string // "auto" | "always" | "never"
	MaxInlineBytes int
	PreviewBytes   int
	ForcedByHint   bool // true if a middleware returned hints.spill_to_work=true
}

// PersistedArtifact describes a single file or MCP resource materialized by a SpillStore.
type PersistedArtifact struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Kind      string            `json:"kind"`
	MIMEType  string            `json:"mime_type"`
	Bytes     int64             `json:"bytes"`
	SHA256    string            `json:"sha256"`
	GuestPath string            `json:"guest_path,omitempty"` // populated by FileSpillStore (never leaks host OS path)
	HostPath  string            `json:"host_path,omitempty"`  // populated for host Go code only; NEVER serialized into LLM text
	URI       string            `json:"uri,omitempty"`        // populated by MCPResourceSpillStore (mcpwasi://artifacts/<id>)
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// SpillResult is the structured outcome of an ArtifactSpillStore.SpillWithArtifacts call.
type SpillResult struct {
	Response  abi.CallToolResponse
	Artifacts []PersistedArtifact
	Degraded  bool   // true if quota/IO error triggered degrade-to-truncated fallback
	Warning   string // non-empty when Degraded == true
}

// SpillRequest describes a tool response eligible for spill offloading.
type SpillRequest struct {
	CallID    string
	SessionID string
	ModuleID  string
	Tool      string
	RawTool   string
	Meta      abi.MWCallMeta
	Rule      SpillRule
	Response  abi.CallToolResponse
}

// WorkspaceSpillStore offloads oversized tool responses to workspace/resource storage.
type WorkspaceSpillStore interface {
	Spill(ctx context.Context, req SpillRequest) (abi.CallToolResponse, error)
}

// ArtifactSpillStore extends WorkspaceSpillStore with structured persisted artifact metadata
// and degrade-to-truncated status reporting.
type ArtifactSpillStore interface {
	WorkspaceSpillStore
	SpillWithArtifacts(ctx context.Context, req SpillRequest) (SpillResult, error)
}

// SessionCleanupSpillStore is optionally implemented by stores holding per-session artifacts.
type SessionCleanupSpillStore interface {
	CleanupSession(sessionID string) error
}

// ResourceReadableSpillStore is optionally implemented by stores exposing spilled artifacts
// through standard MCP resources/read and resources/templates/list.
type ResourceReadableSpillStore interface {
	ReadResource(ctx context.Context, sessionID, uri string) (abi.ReadResourceResponse, bool, error)
	ResourceTemplate() *abi.ResourceTemplateSpec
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
	resp := req.Response
	resp.Artifacts = nil
	return resp, nil
}

// ResponseInlineBytes returns the approximate decoded payload size of resp's inline Content blocks.
func ResponseInlineBytes(resp abi.CallToolResponse) int {
	total := 0
	for _, block := range resp.Content {
		switch block.Type {
		case "image":
			total += base64.StdEncoding.DecodedLen(len(block.Data))
		default:
			total += len(block.Text)
		}
	}
	return total
}
