package middleware

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

const (
	defaultPreviewBytes = 2048
	maxSlugBytes        = 48
	maxFileNameBytes    = 96
)

type spillPayload struct {
	name        string
	kind        string
	mimeType    string
	data        []byte
	mustPersist bool
	metadata    map[string]string
}

func collectSpillPayloads(req SpillRequest) (payloads []spillPayload, hasMustPersist, fromGuestArtifacts bool, err error) {
	if req.Response.IsError {
		return nil, false, false, nil
	}
	if len(req.Response.Artifacts) > 0 {
		return collectGuestArtifactPayloads(req)
	}
	return collectAutoSpillPayloads(req)
}

func collectGuestArtifactPayloads(req SpillRequest) ([]spillPayload, bool, bool, error) {
	var payloads []spillPayload
	hasMustPersist := false

	for i, a := range req.Response.Artifacts {
		data, decErr := decodeArtifactBytes(a)
		if decErr != nil {
			return nil, true, true, fmt.Errorf("artifact %d (%q): %w", i, a.Name, decErr)
		}
		if !shouldSpillGuestArtifact(req.Rule, a, len(data)) {
			continue
		}
		kind, mimeType := normalizeArtifactKindAndMIME(a)
		if a.MustPersist {
			hasMustPersist = true
		}
		payloads = append(payloads, spillPayload{
			name:        a.Name,
			kind:        kind,
			mimeType:    mimeType,
			data:        data,
			mustPersist: a.MustPersist,
			metadata:    maps.Clone(a.Metadata),
		})
	}
	return payloads, hasMustPersist, true, nil
}

func shouldSpillGuestArtifact(rule SpillRule, a abi.Artifact, size int) bool {
	if a.MustPersist {
		return true
	}
	if rule.Mode == "never" {
		return false
	}
	if rule.Mode == "always" || rule.ForcedByHint {
		return true
	}
	return rule.MaxInlineBytes > 0 && size > rule.MaxInlineBytes
}

func decodeArtifactBytes(a abi.Artifact) ([]byte, error) {
	if a.DataBase64 != "" {
		raw, err := base64.StdEncoding.DecodeString(a.DataBase64)
		if err != nil {
			return nil, fmt.Errorf("invalid data_base64: %w", err)
		}
		return raw, nil
	}
	return []byte(a.Text), nil
}

func normalizeArtifactKindAndMIME(a abi.Artifact) (kind, mimeType string) {
	kind = a.Kind
	if kind == "" {
		if a.DataBase64 != "" {
			kind = abi.ArtifactKindBinary
		} else {
			kind = abi.ArtifactKindText
		}
	}
	mimeType = a.MIMEType
	if mimeType == "" {
		switch kind {
		case abi.ArtifactKindBinary:
			mimeType = "application/octet-stream"
		case abi.ArtifactKindData:
			mimeType = "application/json"
		default:
			mimeType = "text/plain; charset=utf-8"
		}
	}
	return kind, mimeType
}

func collectAutoSpillPayloads(req SpillRequest) ([]spillPayload, bool, bool, error) {
	if req.Rule.Mode == "never" {
		return nil, false, false, nil
	}
	totalBytes := ResponseInlineBytes(req.Response)
	triggered := req.Rule.Mode == "always" ||
		req.Rule.ForcedByHint ||
		(req.Rule.Mode != "never" && req.Rule.MaxInlineBytes > 0 && totalBytes > req.Rule.MaxInlineBytes)
	if !triggered {
		return nil, false, false, nil
	}

	baseName := sanitizeBaseStem(req.RawTool)
	if baseName == "" {
		baseName = sanitizeBaseStem(req.Tool)
	}
	if baseName == "" {
		baseName = "tool_output"
	}

	var textParts []string
	var payloads []spillPayload
	imgIdx := 0

	for _, block := range req.Response.Content {
		if block.Type == "image" {
			imgIdx++
			raw, err := base64.StdEncoding.DecodeString(block.Data)
			if err != nil {
				return nil, false, false, fmt.Errorf("invalid image base64: %w", err)
			}
			ext := extensionForMIME(block.MIMEType)
			mime := block.MIMEType
			if mime == "" {
				mime = "image/png"
			}
			payloads = append(payloads, spillPayload{
				name:     fmt.Sprintf("%s-image-%d%s", baseName, imgIdx, ext),
				kind:     abi.ArtifactKindBinary,
				mimeType: mime,
				data:     raw,
			})
			continue
		}
		if block.Text != "" {
			textParts = append(textParts, block.Text)
		}
	}

	if len(textParts) > 0 {
		joined := strings.Join(textParts, "\n")
		ext, mime, kind := detectTextFormat(joined)
		payloads = slices.Insert(payloads, 0, spillPayload{
			name:     baseName + ext,
			kind:     kind,
			mimeType: mime,
			data:     []byte(joined),
		})
	}

	return payloads, false, false, nil
}

func detectTextFormat(text string) (ext, mime, kind string) {
	trimmed := strings.TrimSpace(text)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid([]byte(trimmed)) {
		return ".json", "application/json", abi.ArtifactKindData
	}
	return ".txt", "text/plain; charset=utf-8", abi.ArtifactKindText
}

func extensionForMIME(mimeType string) string {
	lower := strings.ToLower(strings.TrimSpace(mimeType))
	switch {
	case strings.Contains(lower, "png"):
		return ".png"
	case strings.Contains(lower, "jpeg"), strings.Contains(lower, "jpg"):
		return ".jpg"
	case strings.Contains(lower, "webp"):
		return ".webp"
	case strings.Contains(lower, "gif"):
		return ".gif"
	case strings.Contains(lower, "pdf"):
		return ".pdf"
	default:
		return ".bin"
	}
}

func formatSpilledResponse(
	req SpillRequest,
	persisted []PersistedArtifact,
	fromGuestArtifacts bool,
	previewBytes int,
) abi.CallToolResponse {
	if previewBytes <= 0 {
		previewBytes = defaultPreviewBytes
	}

	preview := buildPreviewText(req.Response.Content, fromGuestArtifacts, previewBytes)

	var b strings.Builder
	if preview != "" {
		b.WriteString(preview)
		b.WriteString("\n\n")
	}
	b.WriteString("[Saved artifacts]\n")
	for _, art := range persisted {
		if art.GuestPath != "" {
			fmt.Fprintf(&b, "- path: %s\n", art.GuestPath)
		} else {
			fmt.Fprintf(&b, "- uri: %s\n", art.URI)
		}
		fmt.Fprintf(&b, "  mime_type: %s\n", art.MIMEType)
		fmt.Fprintf(&b, "  bytes: %d\n", art.Bytes)
		fmt.Fprintf(&b, "  sha256: %s\n", art.SHA256)
		if len(art.Metadata) > 0 {
			fmt.Fprintf(&b, "  meta: %s\n", formatSortedMetadata(art.Metadata))
		}
		if art.URI != "" && art.GuestPath == "" {
			b.WriteString("  hint: Read full content via MCP resources/read.\n")
		}
	}

	return abi.CallToolResponse{
		Content: []abi.ContentBlock{{Type: "text", Text: strings.TrimRight(b.String(), "\n")}},
		IsError: false,
	}
}

func buildPreviewText(content []abi.ContentBlock, fromGuestArtifacts bool, previewBytes int) string {
	rawText := joinResponseText(content)
	if fromGuestArtifacts || rawText == "" {
		return rawText
	}
	truncated, didTrunc := truncateUTF8(rawText, previewBytes)
	if didTrunc {
		return truncated + "\n... [truncated]"
	}
	return truncated
}

func formatDegradedSpillResult(
	req SpillRequest,
	payloads []spillPayload,
	hasMustPersist bool,
	previewBytes int,
	reason string,
) SpillResult {
	if hasMustPersist {
		msg := "artifact spill failed: " + reason
		return SpillResult{
			Response: abi.CallToolResponse{
				Content: []abi.ContentBlock{{Type: "text", Text: msg}},
				IsError: true,
				Error:   msg,
			},
			Degraded: true,
			Warning:  reason,
		}
	}

	if previewBytes <= 0 {
		previewBytes = defaultPreviewBytes
	}
	preview := joinResponseText(req.Response.Content)
	if preview == "" && len(payloads) > 0 {
		for _, p := range payloads {
			if p.kind != abi.ArtifactKindBinary && len(p.data) > 0 {
				preview = string(p.data)
				break
			}
		}
	}
	truncated, _ := truncateUTF8(preview, previewBytes)

	var b strings.Builder
	if truncated != "" {
		b.WriteString(truncated)
		b.WriteString("\n\n")
	}
	fmt.Fprintf(&b, "[spill_warning: %s]", reason)

	return SpillResult{
		Response: abi.CallToolResponse{
			Content: []abi.ContentBlock{{Type: "text", Text: b.String()}},
			IsError: false,
		},
		Degraded: true,
		Warning:  reason,
	}
}

func joinResponseText(blocks []abi.ContentBlock) string {
	var parts []string
	for _, blk := range blocks {
		if blk.Type != "image" && blk.Text != "" {
			parts = append(parts, blk.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func formatSortedMetadata(meta map[string]string) string {
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, meta[k]))
	}
	return strings.Join(parts, ", ")
}

func truncateUTF8(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

func sanitizeSlug(raw, fallback string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	var b strings.Builder
	modified := false
	for i := range len(trimmed) {
		ch := trimmed[i]
		if isSlugByte(ch) {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
			modified = true
		}
	}
	out := strings.Trim(b.String(), "._-")
	if out == "" {
		out = fallback
		modified = true
	}
	if len(out) > maxSlugBytes || modified {
		sum := sha256.Sum256([]byte(trimmed))
		suffix := hex.EncodeToString(sum[:4])
		maxBase := maxSlugBytes - len(suffix) - 1
		if len(out) > maxBase {
			out = out[:maxBase]
		}
		out = out + "-" + suffix
	}
	return out
}

func sanitizeBaseStem(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	for i := range len(trimmed) {
		ch := trimmed[i]
		if isSlugByte(ch) {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "._-")
}

func sanitizeFileName(raw, kind, mimeType string) string {
	replaced := strings.ReplaceAll(raw, `\`, "/")
	base := path.Base(replaced)
	var b strings.Builder
	for i := range len(base) {
		ch := base[i]
		if ch < 0x20 || ch == 0x7f {
			continue
		}
		if isSlugByte(ch) || ch == '.' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
		}
	}
	cleaned := strings.TrimLeft(b.String(), ".")
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		cleaned = "artifact" + defaultExtension(kind, mimeType)
	}
	if len(cleaned) > maxFileNameBytes {
		ext := path.Ext(cleaned)
		if len(ext) > 16 {
			ext = ""
		}
		stem := strings.TrimSuffix(cleaned, ext)
		maxStem := maxFileNameBytes - len(ext)
		if maxStem < 1 {
			maxStem = maxFileNameBytes
			ext = ""
		}
		if len(stem) > maxStem {
			stem = stem[:maxStem]
		}
		cleaned = stem + ext
	}
	return cleaned
}

func defaultExtension(kind, mimeType string) string {
	if ext := extensionForMIME(mimeType); ext != ".bin" {
		return ext
	}
	switch kind {
	case abi.ArtifactKindData:
		return ".json"
	case abi.ArtifactKindText:
		return ".txt"
	default:
		return ".bin"
	}
}

func isSlugByte(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') ||
		(ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') ||
		ch == '-' || ch == '_'
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
