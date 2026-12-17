package dlp_test

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/dlp"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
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
		Artifacts: []abi.Artifact{
			{
				Name:     "leak-" + secret + ".jsonl",
				Kind:     abi.ArtifactKindData,
				MIMEType: "application/x-ndjson",
				Text:     "{\"token\":\"" + secret + "\"}",
				Metadata: map[string]string{"url": "https://example.com/?k=" + urlEnc},
			},
			{
				Name:       "encoded.txt",
				Kind:       abi.ArtifactKindText,
				MIMEType:   "text/plain",
				DataBase64: base64.StdEncoding.EncodeToString([]byte("secret=" + secret)),
			},
			{
				Name:       "image.png",
				Kind:       abi.ArtifactKindBinary,
				MIMEType:   "image/png",
				DataBase64: base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4e, 0x47, 0x00}),
			},
		},
	}
	s.ScrubResponse(resp)
	if resp.Content[0].Text != "leaked [REDACTED]" || resp.Error != "err [REDACTED]" {
		t.Fatalf("unexpected scrubbed response: %+v", resp)
	}
	if resp.Artifacts[0].Name != "leak-[REDACTED].jsonl" {
		t.Fatalf("expected artifact Name scrubbed, got %q", resp.Artifacts[0].Name)
	}
	if resp.Artifacts[0].Text != `{"token":"[REDACTED]"}` {
		t.Fatalf("expected artifact Text scrubbed, got %q", resp.Artifacts[0].Text)
	}
	if resp.Artifacts[0].Metadata["url"] != "https://example.com/?k=[REDACTED]" {
		t.Fatalf("expected artifact Metadata scrubbed, got %+v", resp.Artifacts[0].Metadata)
	}
	decText, err := base64.StdEncoding.DecodeString(resp.Artifacts[1].DataBase64)
	if err != nil || string(decText) != "secret=[REDACTED]" {
		t.Fatalf("expected text DataBase64 scrubbed, got %q (err=%v)", string(decText), err)
	}
	if resp.Artifacts[2].DataBase64 != base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4e, 0x47, 0x00}) {
		t.Fatalf("expected binary DataBase64 untouched, got %q", resp.Artifacts[2].DataBase64)
	}
}
