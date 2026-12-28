package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

const (
	defaultAttachmentMaxMB = 32
	attachmentTTL          = 15 * time.Minute
)

type cachedAttachment struct {
	data      []byte
	filename  string
	mimeType  string
	size      int
	expiresAt time.Time
}

type attachmentStore struct {
	mu    sync.Mutex
	items map[string]*cachedAttachment
}

func newAttachmentStore() *attachmentStore {
	return &attachmentStore{items: make(map[string]*cachedAttachment)}
}

func (s *attachmentStore) put(data []byte, filename, mimeType string) (token string, expiresAt time.Time) {
	token = uuid.New().String()
	expiresAt = time.Now().Add(attachmentTTL)
	s.mu.Lock()
	s.cleanupExpiredLocked()
	s.items[token] = &cachedAttachment{
		data:      data,
		filename:  filename,
		mimeType:  mimeType,
		size:      len(data),
		expiresAt: expiresAt,
	}
	s.mu.Unlock()
	return token, expiresAt
}

// take returns and deletes a non-expired attachment (one-time read).
func (s *attachmentStore) take(token string) (*cachedAttachment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupExpiredLocked()
	entry, ok := s.items[token]
	if !ok {
		return nil, errors.New("attachment token not found or already consumed")
	}
	delete(s.items, token)
	if time.Now().After(entry.expiresAt) {
		return nil, errors.New("attachment token expired")
	}
	return entry, nil
}

func (s *attachmentStore) cleanupExpiredLocked() {
	now := time.Now()
	for token, entry := range s.items {
		if now.After(entry.expiresAt) {
			delete(s.items, token)
		}
	}
}

// flexString unmarshals JSON string or number into a Go string.
type flexString string

func (s *flexString) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || string(data) == "null" {
		*s = ""
		return nil
	}
	if data[0] == '"' {
		var v string
		if err := json.Unmarshal(data, &v); err != nil {
			return err
		}
		*s = flexString(v)
		return nil
	}
	*s = flexString(data)
	return nil
}

func (s flexString) String() string { return string(s) }

type attachmentMeta struct {
	ID       flexString `json:"id"`
	Filename string     `json:"filename"`
	MimeType string     `json:"mimeType"`
	Size     int64      `json:"size"`
}

func attachmentURI(token string) string {
	return "attachment://" + token
}

func tokenFromAttachmentURI(uri string) (string, error) {
	const prefix = "attachment://"
	if !strings.HasPrefix(uri, prefix) {
		return "", fmt.Errorf("unsupported resource URI: %s", uri)
	}
	token := strings.TrimPrefix(uri, prefix)
	token = strings.Trim(token, "/")
	if token == "" || strings.Contains(token, "/") {
		return "", fmt.Errorf("invalid attachment token in URI: %s", uri)
	}
	return token, nil
}

func toJSONResult(payload any) (string, error) {
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func formatAttachmentsFromIssue(attachments any) string {
	lines := attachmentLines(attachments)
	if len(lines) == 0 {
		return ""
	}
	return "\nAttachments:\n" + strings.Join(lines, "\n")
}

func attachmentLines(attachments any) []string {
	if attachments == nil {
		return nil
	}
	var maps []map[string]any
	switch list := attachments.(type) {
	case []any:
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				maps = append(maps, m)
			}
		}
	default:
		raw, err := json.Marshal(attachments)
		if err != nil {
			return nil
		}
		if err := json.Unmarshal(raw, &maps); err != nil {
			return nil
		}
	}
	lines := make([]string, 0, len(maps))
	for _, m := range maps {
		if line := formatAttachmentMap(m); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func formatAttachmentMap(m map[string]any) string {
	id := mapString(m, "id")
	filename := mapString(m, "filename")
	if id == "" && filename == "" {
		return ""
	}
	mime := mapString(m, "mimeType")
	if mime == "" {
		mime = mapString(m, "mime_type")
	}
	size := mapString(m, "size")
	return fmt.Sprintf("- id=%s filename=%s mime=%s size=%s", id, filename, mime, size)
}

func (js *JiraServer) fetchAttachmentMeta(ctx context.Context, attachmentID string) (*attachmentMeta, error) {
	path := "rest/api/3/attachment/" + url.PathEscape(attachmentID)
	var meta attachmentMeta
	if _, err := js.doJSON(ctx, http.MethodGet, path, nil, &meta); err != nil {
		return nil, fmt.Errorf("failed to fetch attachment metadata: %w", err)
	}
	if meta.ID == "" {
		meta.ID = flexString(attachmentID)
	}
	return &meta, nil
}

func (js *JiraServer) downloadAttachmentBytes(ctx context.Context, attachmentID string) ([]byte, string, error) {
	path := "rest/api/3/attachment/content/" + url.PathEscape(attachmentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, js.endpointURL(path), nil)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create attachment content request: %w", err)
	}
	resp, err := js.httpClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("failed to download attachment: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, "", fmt.Errorf("failed to download attachment: HTTP %d", resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, js.attachmentMaxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read attachment body: %w", err)
	}
	if int64(len(data)) > js.attachmentMaxBytes {
		return nil, "", fmt.Errorf("downloaded attachment exceeds the %d byte limit", js.attachmentMaxBytes)
	}
	return data, resp.Header.Get("Content-Type"), nil
}

func (js *JiraServer) downloadAttachment(req guest.CallRequest) guest.CallToolResponse {
	attachmentID, ok := req.String("attachmentId")
	if !ok || strings.TrimSpace(attachmentID) == "" {
		return guest.ErrorResult("attachmentId is required")
	}
	attachmentID = strings.TrimSpace(attachmentID)
	ctx := context.Background()

	meta, err := js.fetchAttachmentMeta(ctx, attachmentID)
	if err != nil {
		text, _ := toJSONResult(map[string]any{"success": false, "error": err.Error()})
		return guest.TextResult(text)
	}
	if meta.Size > js.attachmentMaxBytes {
		text, _ := toJSONResult(map[string]any{
			"success":       false,
			"attachment_id": meta.ID.String(),
			"filename":      meta.Filename,
			"file_size":     meta.Size,
			"error": fmt.Sprintf(
				"Attachment '%s' is %d bytes which exceeds the %d byte limit.",
				meta.Filename, meta.Size, js.attachmentMaxBytes,
			),
		})
		return guest.TextResult(text)
	}

	data, contentType, err := js.downloadAttachmentBytes(ctx, attachmentID)
	if err != nil {
		text, _ := toJSONResult(map[string]any{"success": false, "error": err.Error()})
		return guest.TextResult(text)
	}

	mimeType := meta.MimeType
	if mimeType == "" {
		mimeType = contentType
	}
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	filename := meta.Filename
	if filename == "" {
		filename = attachmentID
	}

	if req.SupportsArtifactSink() {
		text, jErr := toJSONResult(map[string]any{
			"success":       true,
			"attachment_id": meta.ID.String(),
			"filename":      filename,
			"mime_type":     mimeType,
			"file_size":     len(data),
		})
		if jErr != nil {
			return guest.ErrorResult(jErr.Error())
		}
		art := guest.BinaryArtifact(filename, mimeType, data, map[string]string{
			"attachment_id": meta.ID.String(),
		})
		return guest.TextResultWithArtifacts(text, art)
	}

	token, expiresAt := js.attachments.put(data, filename, mimeType)
	text, err := toJSONResult(map[string]any{
		"success":       true,
		"attachment_id": meta.ID.String(),
		"filename":      filename,
		"mime_type":     mimeType,
		"file_size":     len(data),
		"uri":           attachmentURI(token),
		"expires_at":    expiresAt.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	return guest.TextResult(text)
}

func (js *JiraServer) readAttachmentResource(uri string) ([]guest.ResourceContent, error) {
	token, err := tokenFromAttachmentURI(uri)
	if err != nil {
		return nil, err
	}
	entry, err := js.attachments.take(token)
	if err != nil {
		return nil, err
	}
	return []guest.ResourceContent{
		guest.BlobResource(uri, entry.mimeType, entry.data),
	}, nil
}
