package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andygrunwald/go-jira"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func TestJiraArtifactContract_TC_EX_06_07(t *testing.T) {
	xlsxBytes := []byte("PK\x03\x04fake-xlsx-binary\x00\x02")
	issues := make([]map[string]any, 0, 25)
	for i := 1; i <= 25; i++ {
		issues = append(issues, map[string]any{
			"key": fmt.Sprintf("ENG-%d", i),
			"fields": map[string]any{
				"summary":   fmt.Sprintf("Issue number %d", i),
				"status":    map[string]any{"name": "In Progress"},
				"issuetype": map[string]any{"name": "Task"},
				"project":   map[string]any{"key": "ENG", "name": "Engineering"},
			},
		})
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/api/3/attachment/555":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "555",
				"filename": "budget.xlsx",
				"mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
				"size":     len(xlsxBytes),
			})
		case "/rest/api/3/attachment/content/555":
			w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
			_, _ = w.Write(xlsxBytes)
		case "/rest/api/3/search/jql":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issues": issues,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := jira.NewClient(srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("jira.NewClient: %v", err)
	}
	js := &JiraServer{
		client:             client,
		baseURL:            srv.URL,
		attachmentMaxBytes: 32 * 1024 * 1024,
		attachments:        newAttachmentStore(),
	}

	t.Run("TC-EX-06 download_attachment single-step BinaryArtifact vs attachment:// resource", func(t *testing.T) {
		// Standard mode: stores in attachmentStore and returns attachment:// URI.
		std := js.downloadAttachment(guest.CallRequest{
			Raw:              json.RawMessage(`{"attachmentId":"555"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: false},
		})
		if std.IsError || len(std.Artifacts) != 0 {
			t.Fatalf("TC-EX-06 standard mode failed: %+v", std)
		}
		var stdMeta map[string]any
		if uErr := json.Unmarshal([]byte(std.Content[0].Text), &stdMeta); uErr != nil {
			t.Fatal(uErr)
		}
		uri, _ := stdMeta["uri"].(string)
		if !strings.HasPrefix(uri, "attachment://") {
			t.Fatalf("expected attachment:// URI, got %+v", stdMeta)
		}
		contents, rErr := js.readAttachmentResource(uri)
		if rErr != nil || len(contents) != 1 {
			t.Fatalf("readAttachmentResource failed: %v", rErr)
		}
		decStd, _ := base64.StdEncoding.DecodeString(contents[0].BlobBase64)
		if string(decStd) != string(xlsxBytes) {
			t.Fatalf("resource bytes mismatch")
		}

		// ArtifactSink mode: returns BinaryArtifact directly, leaving attachmentStore empty.
		artResp := js.downloadAttachment(guest.CallRequest{
			Raw:              json.RawMessage(`{"attachmentId":"555"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: true},
		})
		if artResp.IsError || len(artResp.Artifacts) != 1 {
			t.Fatalf("TC-EX-06 artifact mode failed: %+v", artResp)
		}
		if len(js.attachments.items) != 0 {
			t.Fatalf("expected attachmentStore to remain empty, got %d items", len(js.attachments.items))
		}
		if strings.Contains(artResp.Content[0].Text, "attachment://") {
			t.Fatalf("unexpected attachment:// URI in artifact mode: %s", artResp.Content[0].Text)
		}
		art := artResp.Artifacts[0]
		if art.Name != "budget.xlsx" || !art.MustPersist {
			t.Fatalf("unexpected artifact: %+v", art)
		}
		decArt, _ := base64.StdEncoding.DecodeString(art.DataBase64)
		if string(decArt) != string(xlsxBytes) {
			t.Fatalf("artifact bytes mismatch")
		}
	})

	t.Run("TC-EX-07 search_issues 25 issues emits search_issues.json artifact", func(t *testing.T) {
		std := js.searchIssues(guest.CallRequest{
			Raw:              json.RawMessage(`{"jql":"project = ENG"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: false},
		})
		if std.IsError || len(std.Artifacts) != 0 || !strings.Contains(std.Content[0].Text, "Issue ENG-25:") {
			t.Fatalf("TC-EX-07 standard search failed: %+v", std)
		}

		artResp := js.searchIssues(guest.CallRequest{
			Raw:              json.RawMessage(`{"jql":"project = ENG"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: true},
		})
		if artResp.IsError || len(artResp.Artifacts) != 1 {
			t.Fatalf("TC-EX-07 artifact search failed: %+v", artResp)
		}
		art := artResp.Artifacts[0]
		if art.Name != "search_issues.json" || art.MIMEType != "application/json" || art.Kind != guest.ArtifactKindData {
			t.Fatalf("unexpected search artifact: %+v", art)
		}
		var parsed struct {
			Count  int              `json:"count"`
			Issues []map[string]any `json:"issues"`
		}
		if uErr := json.Unmarshal([]byte(art.Text), &parsed); uErr != nil {
			t.Fatal(uErr)
		}
		if parsed.Count != 25 || len(parsed.Issues) != 25 {
			t.Fatalf("expected 25 issues in artifact, got %+v", parsed)
		}
	})
}
