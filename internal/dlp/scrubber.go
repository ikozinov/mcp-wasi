package dlp

import (
	"cmp"
	"encoding/base64"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/ikozinov/mcp-wasi/internal/abi"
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

// ScrubResponse masks secret occurrences in tool output text and error fields.
func (s *Scrubber) ScrubResponse(resp *abi.CallToolResponse) {
	if s == nil || resp == nil {
		return
	}
	if resp.Error != "" {
		resp.Error = s.Scrub(resp.Error)
	}
	for i := range resp.Content {
		if resp.Content[i].Text != "" {
			resp.Content[i].Text = s.Scrub(resp.Content[i].Text)
		}
	}
}
