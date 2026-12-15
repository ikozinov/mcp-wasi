package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAttachmentMetaIDStringOrNumber(t *testing.T) {
	var asString attachmentMeta
	if err := json.Unmarshal([]byte(`{"id":"10000","filename":"a.png","mimeType":"image/png","size":1}`), &asString); err != nil {
		t.Fatalf("string id: %v", err)
	}
	if asString.ID.String() != "10000" {
		t.Fatalf("got %q", asString.ID)
	}

	var asNumber attachmentMeta
	if err := json.Unmarshal([]byte(`{"id":1434436,"filename":"b.png","mimeType":"image/png","size":2}`), &asNumber); err != nil {
		t.Fatalf("number id: %v", err)
	}
	if asNumber.ID.String() != "1434436" {
		t.Fatalf("got %q", asNumber.ID)
	}
}

func TestTokenFromAttachmentURI(t *testing.T) {
	token, err := tokenFromAttachmentURI("attachment://abc-123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != "abc-123" {
		t.Fatalf("got %q", token)
	}

	if _, err := tokenFromAttachmentURI("http://example.com/x"); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
	if _, err := tokenFromAttachmentURI("attachment://"); err == nil {
		t.Fatal("expected error for empty token")
	}
}

func TestAttachmentStoreOneTimeAndExpiry(t *testing.T) {
	s := newAttachmentStore()
	token, _ := s.put([]byte("hello"), "a.txt", "text/plain")

	entry, err := s.take(token)
	if err != nil {
		t.Fatalf("take failed: %v", err)
	}
	if string(entry.data) != "hello" {
		t.Fatalf("unexpected data: %q", entry.data)
	}
	if _, err := s.take(token); err == nil {
		t.Fatal("expected second take to fail")
	}

	token2, _ := s.put([]byte("x"), "b.txt", "text/plain")
	s.mu.Lock()
	s.items[token2].expiresAt = time.Now().Add(-time.Second)
	s.mu.Unlock()
	if _, err := s.take(token2); err == nil {
		t.Fatal("expected expired take to fail")
	}
}

func TestFormatAttachmentsFromIssue(t *testing.T) {
	out := formatAttachmentsFromIssue([]any{
		map[string]any{
			"id":       "10000",
			"filename": "shot.png",
			"mimeType": "image/png",
			"size":     float64(12345),
		},
	})
	if !strings.Contains(out, "id=10000") || !strings.Contains(out, "filename=shot.png") {
		t.Fatalf("unexpected output: %q", out)
	}
	if formatAttachmentsFromIssue(nil) != "" {
		t.Fatal("expected empty for nil")
	}
}
