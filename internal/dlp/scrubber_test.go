package dlp_test

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/abi"
	"github.com/ikozinov/mcp-wasi/internal/dlp"
)

func TestScrubberVariants(t *testing.T) {
	s := dlp.NewScrubber()
	secret := "super-secret-token+123"
	s.RegisterSecret(secret)
	s.RegisterSecret("abc") // < 6 bytes must be ignored

	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	urlEnc := url.QueryEscape(secret)

	input := "raw=" + secret + " b64=" + b64 + " url=" + urlEnc + " short=abc"
	got := s.Scrub(input)
	want := "raw=[REDACTED] b64=[REDACTED] url=[REDACTED] short=abc"
	if got != want {
		t.Fatalf("Scrub() = %q, want %q", got, want)
	}

	resp := &abi.CallToolResponse{
		Content: []abi.ContentBlock{{Type: "text", Text: "leaked " + b64}},
		Error:   "err " + secret,
	}
	s.ScrubResponse(resp)
	if resp.Content[0].Text != "leaked [REDACTED]" || resp.Error != "err [REDACTED]" {
		t.Fatalf("unexpected scrubbed response: %+v", resp)
	}
}
