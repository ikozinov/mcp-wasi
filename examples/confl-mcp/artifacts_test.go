package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func TestConfluenceArtifactContract_TC_EX_04_05(t *testing.T) {
	pdfBytes := []byte("%PDF-1.7\n\x00\x01binary-pdf")
	pngBytes := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01}
	largeBodyHTML := "<p>" + strings.Repeat("Long confluence documentation paragraph. ", 900) + "</p>"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/api/content/att-pdf":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        "att-pdf",
				"title":     "spec.pdf",
				"container": map[string]any{"id": "100"},
				"extensions": map[string]any{
					"mediaType": "application/pdf",
					"fileSize":  len(pdfBytes),
				},
			})
		case "/rest/api/content/100/child/attachment/att-pdf/download":
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write(pdfBytes)
		case "/rest/api/content/100/child/attachment":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{
						"id":         "att-img",
						"title":      "diagram.png",
						"extensions": map[string]any{"mediaType": "image/png", "fileSize": len(pngBytes)},
					},
				},
			})
		case "/rest/api/content/100/child/attachment/att-img/download":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(pngBytes)
		case "/rest/api/content/100":
			body := largeBodyHTML
			switch r.URL.Query().Get("version") {
			case "1":
				body = "<p>Version 1</p>"
			case "2":
				body = "<p>Version 2 updated</p>"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "100",
				"title": "Architecture",
				"body":  map[string]any{"storage": map[string]any{"value": body}},
				"version": map[string]any{
					"number": 2,
				},
				"space": map[string]any{"key": "ENG"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cs := &ConflServer{
		httpClient: srv.Client(),
		baseURL:    srv.URL,
	}

	t.Run("TC-EX-04 binary attachments without content_base64 when ArtifactSink=true", func(t *testing.T) {
		std := cs.confluenceDownloadAttachment(guest.CallRequest{
			Raw:              json.RawMessage(`{"attachment_id":"att-pdf"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: false},
		})
		if std.IsError || len(std.Artifacts) != 0 || !strings.Contains(std.Content[0].Text, "content_base64") {
			t.Fatalf("TC-EX-04 standard mode failed: %+v", std)
		}

		artResp := cs.confluenceDownloadAttachment(guest.CallRequest{
			Raw:              json.RawMessage(`{"attachment_id":"att-pdf"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: true},
		})
		if artResp.IsError || len(artResp.Artifacts) != 1 {
			t.Fatalf("TC-EX-04 artifact mode failed: %+v", artResp)
		}
		if strings.Contains(artResp.Content[0].Text, "content_base64") {
			t.Fatalf("expected no content_base64 in Content, got: %s", artResp.Content[0].Text)
		}
		art := artResp.Artifacts[0]
		if art.Name != "spec.pdf" || art.MIMEType != "application/pdf" || !art.MustPersist {
			t.Fatalf("unexpected BinaryArtifact: %+v", art)
		}
		decoded, err := base64.StdEncoding.DecodeString(art.DataBase64)
		if err != nil || string(decoded) != string(pdfBytes) {
			t.Fatalf("PDF bytes mismatch: got %q err=%v", decoded, err)
		}

		imgResp := cs.confluenceGetPageImages(guest.CallRequest{
			Raw:              json.RawMessage(`{"content_id":"100"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: true},
		})
		if imgResp.IsError || len(imgResp.Artifacts) != 1 || strings.Contains(imgResp.Content[0].Text, "content_base64") {
			t.Fatalf("TC-EX-04 get_page_images failed: %+v", imgResp)
		}
		if imgResp.Artifacts[0].Name != "diagram.png" || imgResp.Artifacts[0].MIMEType != "image/png" {
			t.Fatalf("unexpected image artifact: %+v", imgResp.Artifacts[0])
		}
		imgDecoded, _ := base64.StdEncoding.DecodeString(imgResp.Artifacts[0].DataBase64)
		if string(imgDecoded) != string(pngBytes) {
			t.Fatalf("PNG bytes mismatch")
		}
	})

	t.Run("TC-EX-05 large markdown page and diff emit .md and .diff artifacts", func(t *testing.T) {
		stdPage := cs.confluenceGetPage(guest.CallRequest{
			Raw:              json.RawMessage(`{"page_id":"100"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: false},
		})
		if stdPage.IsError || len(stdPage.Artifacts) != 0 || len(stdPage.Content[0].Text) < 20000 {
			t.Fatalf("TC-EX-05 standard page unexpected: len=%d err=%v", len(stdPage.Content[0].Text), stdPage.IsError)
		}

		artPage := cs.confluenceGetPage(guest.CallRequest{
			Raw:              json.RawMessage(`{"page_id":"100"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: true, MaxInlineBytes: 4096},
		})
		if artPage.IsError || len(artPage.Artifacts) != 1 {
			t.Fatalf("TC-EX-05 artifact page failed: %+v", artPage)
		}
		if artPage.Artifacts[0].Name != "100.md" || artPage.Artifacts[0].MIMEType != "text/markdown" {
			t.Fatalf("unexpected page artifact: %+v", artPage.Artifacts[0])
		}
		if len(artPage.Artifacts[0].Text) < 20000 || len(artPage.Content[0].Text) > 5000 {
			t.Fatalf("expected full .md in artifact (%d) and compact preview in Content (%d)", len(artPage.Artifacts[0].Text), len(artPage.Content[0].Text))
		}

		diffResp := cs.confluenceGetPageDiff(guest.CallRequest{
			Raw:              json.RawMessage(`{"page_id":"100","from_version":1,"to_version":2}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: true},
		})
		if diffResp.IsError || len(diffResp.Artifacts) != 1 || diffResp.Artifacts[0].Name != "100-diff.diff" || diffResp.Artifacts[0].MIMEType != "text/x-diff" {
			t.Fatalf("TC-EX-05 page diff failed: %+v", diffResp)
		}
	})
}
