package middleware

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

const (
	artifactURIPrefix    = "mcpwasi://artifacts/"
	artifactURITemplate  = "mcpwasi://artifacts/{artifact_id}"
	defaultResourceTTL   = 15 * time.Minute
	errArtifactAccessMsg = "artifact not found or access denied"
)

// MCPResourceSpillConfig configures MCPResourceSpillStore.
type MCPResourceSpillConfig struct {
	MaxFileBytes    int64
	MaxSessionBytes int64
	PreviewBytes    int
	TTL             time.Duration
	Now             func() time.Time
	Logger          *slog.Logger
}

type resourceSpillEntry struct {
	id        string
	sessionID string
	kind      string
	mimeType  string
	data      []byte
	expiresAt time.Time
}

// MCPResourceSpillStore stores spilled artifacts in bounded session-scoped memory
// with TTL expiration and serves them over standard MCP resources/read.
type MCPResourceSpillStore struct {
	cfg    MCPResourceSpillConfig
	now    func() time.Time
	logger *slog.Logger

	mu      sync.RWMutex
	entries map[string]resourceSpillEntry
	used    map[string]int64
}

// NewMCPResourceSpillStore creates a new session-isolated MCPResourceSpillStore.
func NewMCPResourceSpillStore(cfg MCPResourceSpillConfig) *MCPResourceSpillStore {
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = defaultMaxFileBytes
	}
	if cfg.MaxSessionBytes <= 0 {
		cfg.MaxSessionBytes = defaultMaxSessionBytes
	}
	if cfg.PreviewBytes <= 0 {
		cfg.PreviewBytes = defaultPreviewBytes
	}
	if cfg.TTL <= 0 {
		cfg.TTL = defaultResourceTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &MCPResourceSpillStore{
		cfg:     cfg,
		now:     nowFn,
		logger:  logger,
		entries: make(map[string]resourceSpillEntry),
		used:    make(map[string]int64),
	}
}

// ResourceTemplate returns the MCP resource template spec for spilled artifacts.
func (s *MCPResourceSpillStore) ResourceTemplate() *abi.ResourceTemplateSpec {
	return &abi.ResourceTemplateSpec{
		URITemplate: artifactURITemplate,
		Name:        "mcp-wasi-artifacts",
		Description: "Session-scoped tool artifacts spilled by mcp-wasi",
		MIMEType:    "application/octet-stream",
	}
}

// Spill implements WorkspaceSpillStore by delegating to SpillWithArtifacts.
func (s *MCPResourceSpillStore) Spill(ctx context.Context, req SpillRequest) (abi.CallToolResponse, error) {
	res, err := s.SpillWithArtifacts(ctx, req)
	return res.Response, err
}

// SpillWithArtifacts stores eligible payloads in memory bound to req.SessionID
// and returns compact preview Content + mcpwasi://artifacts/<id> URIs.
func (s *MCPResourceSpillStore) SpillWithArtifacts(ctx context.Context, req SpillRequest) (SpillResult, error) {
	payloads, hasMustPersist, fromGuestArtifacts, err := collectSpillPayloads(req)
	previewBytes := effectivePreviewBytes(req.Rule.PreviewBytes, s.cfg.PreviewBytes)
	if err != nil {
		return formatDegradedSpillResult(req, nil, hasMustPersist, previewBytes, err.Error()), nil
	}
	if len(payloads) == 0 {
		resp := req.Response
		resp.Artifacts = nil
		return SpillResult{Response: resp}, nil
	}

	persisted, quotaReason := s.storePayloads(req.SessionID, payloads)
	if quotaReason != "" {
		s.logger.WarnContext(ctx, "mcp_resource spill quota exceeded",
			"session", req.SessionID,
			"module", req.ModuleID,
			"reason", quotaReason,
		)
		return formatDegradedSpillResult(req, payloads, hasMustPersist, previewBytes, quotaReason), nil
	}

	resp := formatSpilledResponse(req, persisted, fromGuestArtifacts, previewBytes)
	return SpillResult{
		Response:  resp,
		Artifacts: persisted,
	}, nil
}

func (s *MCPResourceSpillStore) storePayloads(sessionID string, payloads []spillPayload) ([]PersistedArtifact, string) {
	var batchBytes int64
	for _, p := range payloads {
		n := int64(len(p.data))
		if s.cfg.MaxFileBytes > 0 && n > s.cfg.MaxFileBytes {
			return nil, fmt.Sprintf("artifact %q (%d bytes) exceeds max_file_bytes (%d)", p.name, n, s.cfg.MaxFileBytes)
		}
		batchBytes += n
	}

	now := s.now()
	expiresAt := now.Add(s.cfg.TTL)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredLocked(now)

	cur := s.used[sessionID]
	if s.cfg.MaxSessionBytes > 0 && cur+batchBytes > s.cfg.MaxSessionBytes {
		return nil, fmt.Sprintf("session spill quota exceeded (%d + %d > %d max_session_bytes)", cur, batchBytes, s.cfg.MaxSessionBytes)
	}

	persisted := make([]PersistedArtifact, 0, len(payloads))
	for _, p := range payloads {
		id := randomHex(16)
		uri := artifactURIPrefix + id
		name := sanitizeFileName(p.name, p.kind, p.mimeType)
		dataCopy := make([]byte, len(p.data))
		copy(dataCopy, p.data)

		s.entries[id] = resourceSpillEntry{
			id:        id,
			sessionID: sessionID,
			kind:      p.kind,
			mimeType:  p.mimeType,
			data:      dataCopy,
			expiresAt: expiresAt,
		}
		persisted = append(persisted, PersistedArtifact{
			ID:       id,
			Name:     name,
			Kind:     p.kind,
			MIMEType: p.mimeType,
			Bytes:    int64(len(dataCopy)),
			SHA256:   sha256Hex(dataCopy),
			URI:      uri,
			Metadata: maps.Clone(p.metadata),
		})
	}
	s.used[sessionID] = cur + batchBytes
	return persisted, ""
}

// ReadResource reads uri if it belongs to callerSessionID (fail-closed cross-session isolation).
func (s *MCPResourceSpillStore) ReadResource(_ context.Context, callerSessionID, uri string) (abi.ReadResourceResponse, bool, error) {
	if !strings.HasPrefix(uri, artifactURIPrefix) {
		return abi.ReadResourceResponse{}, false, nil
	}
	id := strings.TrimPrefix(uri, artifactURIPrefix)
	if id == "" || strings.Contains(id, "/") {
		return abi.ReadResourceResponse{}, true, errors.New(errArtifactAccessMsg)
	}

	now := s.now()
	s.mu.Lock()
	s.evictExpiredLocked(now)
	entry, ok := s.entries[id]
	s.mu.Unlock()

	if !ok {
		return abi.ReadResourceResponse{}, true, errors.New(errArtifactAccessMsg)
	}
	if entry.sessionID != "" && callerSessionID != entry.sessionID {
		return abi.ReadResourceResponse{}, true, errors.New(errArtifactAccessMsg)
	}

	content := abi.ResourceContent{
		URI:      uri,
		MIMEType: entry.mimeType,
	}
	if entry.kind == abi.ArtifactKindBinary {
		content.BlobBase64 = base64.StdEncoding.EncodeToString(entry.data)
	} else {
		content.Text = string(entry.data)
	}
	return abi.ReadResourceResponse{
		Contents: []abi.ResourceContent{content},
	}, true, nil
}

// CleanupSession removes all spilled resource entries owned by sessionID.
func (s *MCPResourceSpillStore) CleanupSession(sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, entry := range s.entries {
		if entry.sessionID == sessionID {
			delete(s.entries, id)
		}
	}
	delete(s.used, sessionID)
	return nil
}

func (s *MCPResourceSpillStore) evictExpiredLocked(now time.Time) {
	for id, entry := range s.entries {
		if !now.Before(entry.expiresAt) {
			delete(s.entries, id)
			n := int64(len(entry.data))
			if cur := s.used[entry.sessionID]; cur > n {
				s.used[entry.sessionID] = cur - n
			} else {
				delete(s.used, entry.sessionID)
			}
		}
	}
}
