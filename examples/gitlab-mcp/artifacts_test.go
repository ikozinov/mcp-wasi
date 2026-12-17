package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func TestGitLabArtifactContract_TC_EX_08_09(t *testing.T) {
	goSrc := "package main\nfunc main() {}\n"
	pngBytes := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01, 0x02}

	gs, srv := newTestGitLabServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		escaped := strings.ReplaceAll(r.URL.EscapedPath(), "%2E", ".")
		switch escaped {
		case "/api/v4/projects/123/repository/files/cmd%2Fmain.go":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"file_name": "main.go",
				"file_path": "cmd/main.go",
				"size":      len(goSrc),
				"encoding":  "base64",
				"content":   base64.StdEncoding.EncodeToString([]byte(goSrc)),
				"ref":       "main",
				"blob_id":   "blob-go",
				"sha256":    "sha-go",
			})
		case "/api/v4/projects/123/repository/files/assets%2Flogo.png":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"file_name": "logo.png",
				"file_path": "assets/logo.png",
				"size":      len(pngBytes),
				"encoding":  "base64",
				"content":   base64.StdEncoding.EncodeToString(pngBytes),
				"ref":       "main",
				"blob_id":   "blob-png",
				"sha256":    "sha-png",
			})
		case "/api/v4/projects/123/merge_requests/9/diffs":
			w.Header().Set("X-Page", "1")
			w.Header().Set("X-Per-Page", "50")
			w.Header().Set("X-Total-Pages", "1")
			w.Header().Set("X-Total", "1")
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"old_path": "cmd/main.go",
					"new_path": "cmd/main.go",
					"diff":     "@@ -1 +1 @@\n-old\n+new\n",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}, 1024*1024)
	if srv == nil || srv.URL == "" {
		t.Fatal("expected test server URL")
	}

	t.Run("TC-EX-08 get_file_contents text vs binary in both modes", func(t *testing.T) {
		// ArtifactSink=false: text returns JSON with content, binary is rejected.
		stdText := gs.getFileContents(guest.CallRequest{
			Raw:              json.RawMessage(`{"project_id":"123","file_path":"cmd/main.go"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: false},
		})
		if stdText.IsError || len(stdText.Artifacts) != 0 || !strings.Contains(stdText.Content[0].Text, "package main") {
			t.Fatalf("TC-EX-08 standard text failed: %+v", stdText)
		}
		stdBin := gs.getFileContents(guest.CallRequest{
			Raw:              json.RawMessage(`{"project_id":"123","file_path":"assets/logo.png"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: false},
		})
		if !stdBin.IsError || !strings.Contains(stdBin.Error, "binary") {
			t.Fatalf("TC-EX-08 expected binary rejection in standard mode, got: %+v", stdBin)
		}

		// ArtifactSink=true: text emits TextArtifact without duplicating body in Content; binary succeeds as BinaryArtifact!
		artText := gs.getFileContents(guest.CallRequest{
			Raw:              json.RawMessage(`{"project_id":"123","file_path":"cmd/main.go"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: true},
		})
		if artText.IsError || len(artText.Artifacts) != 1 {
			t.Fatalf("TC-EX-08 artifact text failed: %+v", artText)
		}
		if strings.Contains(artText.Content[0].Text, "package main") {
			t.Fatalf("expected file body omitted from Content, got: %s", artText.Content[0].Text)
		}
		if artText.Artifacts[0].Name != "main.go" || artText.Artifacts[0].Text != goSrc || !artText.Artifacts[0].MustPersist {
			t.Fatalf("unexpected TextArtifact: %+v", artText.Artifacts[0])
		}

		artBin := gs.getFileContents(guest.CallRequest{
			Raw:              json.RawMessage(`{"project_id":"123","file_path":"assets/logo.png"}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: true},
		})
		if artBin.IsError || len(artBin.Artifacts) != 1 {
			t.Fatalf("TC-EX-08 artifact binary failed: %+v", artBin)
		}
		bArt := artBin.Artifacts[0]
		if bArt.Name != "logo.png" || bArt.MIMEType != "image/png" || !bArt.MustPersist {
			t.Fatalf("unexpected BinaryArtifact: %+v", bArt)
		}
		decoded, err := base64.StdEncoding.DecodeString(bArt.DataBase64)
		if err != nil || string(decoded) != string(pngBytes) {
			t.Fatalf("binary bytes mismatch: %q err=%v", decoded, err)
		}
	})

	t.Run("TC-EX-09 get_merge_request_diffs unidiff=true vs false", func(t *testing.T) {
		diffResp := gs.getMergeRequestDiffs(guest.CallRequest{
			Raw:              json.RawMessage(`{"project_id":"123","merge_request_iid":9,"unidiff":true}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: true},
		})
		if diffResp.IsError || len(diffResp.Artifacts) != 1 {
			t.Fatalf("TC-EX-09 unidiff=true failed: %+v", diffResp)
		}
		dArt := diffResp.Artifacts[0]
		if dArt.Name != "mr-9.diff" || dArt.MIMEType != "text/x-diff" || !dArt.MustPersist || dArt.Metadata["page"] != "1" || dArt.Metadata["total_items"] != "1" {
			t.Fatalf("unexpected .diff artifact: %+v", dArt)
		}
		if !strings.Contains(dArt.Text, "--- a/cmd/main.go") || !strings.Contains(dArt.Text, "+new") {
			t.Fatalf("unexpected diff text: %q", dArt.Text)
		}

		jsonResp := gs.getMergeRequestDiffs(guest.CallRequest{
			Raw:              json.RawMessage(`{"project_id":"123","merge_request_iid":9,"unidiff":false}`),
			HostCapabilities: guest.HostCapabilities{ArtifactSink: true},
		})
		if jsonResp.IsError || len(jsonResp.Artifacts) != 1 {
			t.Fatalf("TC-EX-09 unidiff=false failed: %+v", jsonResp)
		}
		jArt := jsonResp.Artifacts[0]
		if jArt.Name != "mr-9-diffs.json" || jArt.MIMEType != "application/json" || !jArt.MustPersist || jArt.Metadata["total_items"] != "1" {
			t.Fatalf("unexpected .json artifact: %+v", jArt)
		}
	})
}
