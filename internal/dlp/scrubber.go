package dlp

import (
	"cmp"
	"encoding/base64"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

const (
	minSecretLen = 6
	redactedText = "[REDACTED]"
)

// Scrubber masks registered secret values (and their encoded forms) with [REDACTED].
type Scrubber struct {
	mu       sync.RWMutex
	seen     map[string]struct{}
	patterns []string
}

// NewScrubber creates an empty thread-safe DLP Scrubber.
func NewScrubber() *Scrubber {
	return &Scrubber{
		seen: make(map[string]struct{}),
	}
}

// RegisterSecret adds a secret and its common encodings (raw, base64, URL-encoded)
// when len(secret) >= 6 bytes.
func (s *Scrubber) RegisterSecret(secret string) {
	if len(secret) < minSecretLen {
		return
	}
	variants := []string{
		secret,
		base64.StdEncoding.EncodeToString([]byte(secret)),
		base64.RawStdEncoding.EncodeToString([]byte(secret)),
		base64.URLEncoding.EncodeToString([]byte(secret)),
		url.QueryEscape(secret),
		url.PathEscape(secret),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	added := false
	for _, v := range variants {
		if len(v) < minSecretLen {
			continue
		}
		if _, ok := s.seen[v]; !ok {
			s.seen[v] = struct{}{}
			s.patterns = append(s.patterns, v)
			added = true
		}
	}
	if added {
		// Sort longest-first so longer encoded forms match before shorter substrings.
		slices.SortFunc(s.patterns, func(a, b string) int {
			if c := cmp.Compare(len(b), len(a)); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
	}
}

// Scrub replaces all registered secret variants in text with [REDACTED].
func (s *Scrubber) Scrub(text string) string {
	if s == nil || text == "" {
		return text
	}
	s.mu.RLock()
	patterns := s.patterns
	s.mu.RUnlock()

	out := text
	for _, p := range patterns {
		if strings.Contains(out, p) {
			out = strings.ReplaceAll(out, p, redactedText)
		}
	}
	return out
}

// ScrubResponse masks secret occurrences in tool output text, error, and artifacts.
func (s *Scrubber) ScrubResponse(resp *abi.CallToolResponse) {
	if s == nil || resp == nil {
		return
	}
	ScrubCallToolResponse(resp, s.Scrub)
}

// ScrubCallToolResponse masks secret occurrences in resp's error, content blocks,
// and artifacts (Name, Text, Metadata values, and UTF-8 text-like DataBase64 payloads).
func ScrubCallToolResponse(resp *abi.CallToolResponse, scrub func(string) string) {
	if resp == nil || scrub == nil {
		return
	}
	if resp.Error != "" {
		resp.Error = scrub(resp.Error)
	}
	for i := range resp.Content {
		if resp.Content[i].Text != "" {
			resp.Content[i].Text = scrub(resp.Content[i].Text)
		}
	}
	for i := range resp.Artifacts {
		scrubArtifact(&resp.Artifacts[i], scrub)
	}
}

func scrubArtifact(a *abi.Artifact, scrub func(string) string) {
	if a.Name != "" {
		a.Name = scrub(a.Name)
	}
	if a.Text != "" {
		a.Text = scrub(a.Text)
	}
	for k, v := range a.Metadata {
		if v != "" {
			a.Metadata[k] = scrub(v)
		}
	}
	if a.DataBase64 != "" && isTextLikeArtifact(a) {
		decoded, err := base64.StdEncoding.DecodeString(a.DataBase64)
		if err == nil && utf8.Valid(decoded) {
			scrubbed := scrub(string(decoded))
			if scrubbed != string(decoded) {
				a.DataBase64 = base64.StdEncoding.EncodeToString([]byte(scrubbed))
			}
		}
	}
}

func isTextLikeArtifact(a *abi.Artifact) bool {
	if a.Kind == abi.ArtifactKindText || a.Kind == abi.ArtifactKindData {
		return true
	}
	mime := strings.ToLower(strings.TrimSpace(a.MIMEType))
	return strings.HasPrefix(mime, "text/") ||
		strings.Contains(mime, "json") ||
		strings.Contains(mime, "xml")
}
