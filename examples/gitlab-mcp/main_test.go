package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func TestArgumentParsers(t *testing.T) {
	t.Run("merge_request_iid strict validation", func(t *testing.T) {
		valid := []string{`{"merge_request_iid": 42}`, `{"merge_request_iid": "42"}`}
		for _, raw := range valid {
			req := guest.CallRequest{Raw: json.RawMessage(raw)}
			got, err := requirePositiveInt(req, "merge_request_iid")
			if err != nil || got != 42 {
				t.Fatalf("requirePositiveInt(%s) = (%d, %v), want (42, nil)", raw, got, err)
			}
		}

		invalid := []string{
			`{}`,
			`{"merge_request_iid": null}`,
			`{"merge_request_iid": 0}`,
			`{"merge_request_iid": -1}`,
			`{"merge_request_iid": 42.5}`,
			`{"merge_request_iid": "abc"}`,
			`{"merge_request_iid": ""}`,
			`{"merge_request_iid": true}`,
		}
		for _, raw := range invalid {
			req := guest.CallRequest{Raw: json.RawMessage(raw)}
			if got, err := requirePositiveInt(req, "merge_request_iid"); err == nil {
				t.Fatalf("requirePositiveInt(%s) = %d, want error", raw, got)
			}
		}
	})

	t.Run("page and per_page validation and clamping", func(t *testing.T) {
		p, err := optionalPage(guest.CallRequest{Raw: json.RawMessage(`{}`)})
		if err != nil || p != 1 {
			t.Fatalf("default page = (%d, %v), want (1, nil)", p, err)
		}
		if _, errZero := optionalPage(guest.CallRequest{Raw: json.RawMessage(`{"page": 0}`)}); errZero == nil {
			t.Fatal("expected page=0 to fail")
		}
		if _, errNeg := optionalPage(guest.CallRequest{Raw: json.RawMessage(`{"page": -1}`)}); errNeg == nil {
			t.Fatal("expected page=-1 to fail")
		}

		pp, err := optionalPerPage(guest.CallRequest{Raw: json.RawMessage(`{"per_page": 150}`)}, 50)
		if err != nil || pp != 100 {
			t.Fatalf("per_page=150 -> (%d, %v), want (100, nil)", pp, err)
		}
		if _, err := optionalPerPage(guest.CallRequest{Raw: json.RawMessage(`{"per_page": 0}`)}, 50); err == nil {
			t.Fatal("expected per_page=0 to fail")
		}
	})

	t.Run("unidiff bool parsing", func(t *testing.T) {
		b, err := optionalBool(guest.CallRequest{Raw: json.RawMessage(`{"unidiff": true}`)}, "unidiff", false)
		if err != nil || !b {
			t.Fatalf("optionalBool(true) = (%v, %v)", b, err)
		}
		b, err = optionalBool(guest.CallRequest{Raw: json.RawMessage(`{"unidiff": "true"}`)}, "unidiff", false)
		if err != nil || !b {
			t.Fatalf("optionalBool(\"true\") = (%v, %v)", b, err)
		}
		if _, err := optionalBool(guest.CallRequest{Raw: json.RawMessage(`{"unidiff": "notabool"}`)}, "unidiff", false); err == nil {
			t.Fatal("expected invalid bool to fail")
		}
	})
}

func newTestGitLabServer(t *testing.T, handler http.HandlerFunc, maxFileBytes int) (*GitLabServer, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	gs, err := NewGitLabServer(Config{
		APIURL:         srv.URL,
		DefaultPerPage: 50,
		MaxFileBytes:   maxFileBytes,
	}, srv.Client().Transport, gitlab.WithoutRetries())
	if err != nil {
		t.Fatalf("NewGitLabServer: %v", err)
	}
	return gs, srv
}

func TestGitLabTools(t *testing.T) {
	var seenEscapedPaths []string
	var seenQueries []string
	var sawPrivateToken bool

	gs, _ := newTestGitLabServer(t, func(w http.ResponseWriter, r *http.Request) {
		if _, exists := r.Header["Private-Token"]; exists {
			sawPrivateToken = true
		}
		escaped := strings.ReplaceAll(r.URL.EscapedPath(), "%2E", ".")
		seenEscapedPaths = append(seenEscapedPaths, r.URL.EscapedPath())
		seenQueries = append(seenQueries, r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && (escaped == "/api/v4/projects/group%2Fsubgroup%2Fproject/merge_requests/7" || escaped == "/api/v4/projects/12345/merge_requests/7"):
			_, _ = w.Write([]byte(`{"id":100,"iid":7,"project_id":12345,"title":"Add gitlab-mcp","state":"opened"}`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/12345/merge_requests/7/diffs":
			w.Header().Set("X-Page", "1")
			w.Header().Set("X-Per-Page", "2")
			w.Header().Set("X-Next-Page", "2")
			w.Header().Set("X-Total-Pages", "3")
			w.Header().Set("X-Total", "5")
			_, _ = w.Write([]byte(`[{"old_path":"a.go","new_path":"a.go","diff":"@@ -1 +1 @@\n-old\n+new"}]`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/12345/merge_requests/7/discussions":
			w.Header().Set("X-Page", "1")
			w.Header().Set("X-Per-Page", "50")
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":"disc-1","individual_note":false,"notes":[{"id":1,"body":"LGTM"}]}]`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/12345/repository/files/cmd%2Fmain.go":
			encoded := base64.StdEncoding.EncodeToString([]byte("package main\n// Привет\n"))
			_, _ = w.Write([]byte(`{"file_name":"main.go","file_path":"cmd/main.go","size":28,"encoding":"base64","content":"` + encoded + `","ref":"main","blob_id":"blob-1","content_sha256":"abc"}`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/12345/repository/files/assets%2Flogo.bin":
			encoded := base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x0d, 0x0a})
			_, _ = w.Write([]byte(`{"file_name":"logo.bin","file_path":"assets/logo.bin","size":7,"encoding":"base64","content":"` + encoded + `","ref":"main","blob_id":"blob-bin","content_sha256":"deadbeef"}`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/12345/repository/files/invalid%2Futf8.txt":
			encoded := base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe, 0xfd})
			_, _ = w.Write([]byte(`{"file_name":"utf8.txt","file_path":"invalid/utf8.txt","size":3,"encoding":"base64","content":"` + encoded + `","ref":"main","blob_id":"blob-bad","content_sha256":"bad"}`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/12345/repository/files/big%2Ffile.txt":
			_, _ = w.Write([]byte(`{"file_name":"file.txt","file_path":"big/file.txt","size":50000,"encoding":"base64","content":"AAAA","ref":"main","blob_id":"blob-big","content_sha256":"big"}`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/12345/repository/files/big%2Fdecoded.txt":
			encoded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 3000)))
			_, _ = w.Write([]byte(`{"file_name":"decoded.txt","file_path":"big/decoded.txt","size":10,"encoding":"base64","content":"` + encoded + `","ref":"main","blob_id":"blob-dec","content_sha256":"dec"}`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/12345/repository/files/missing.go":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"404 File Not Found"}`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/401/merge_requests/1":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"401 Unauthorized"}`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/403/merge_requests/1":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"403 Forbidden"}`))

		case r.Method == http.MethodGet && escaped == "/api/v4/projects/500/merge_requests/1":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"boom"}`))

		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
		}
	}, 2048)

	t.Run("get_merge_request handles encoded project_id without double-encoding", func(t *testing.T) {
		res := gs.getMergeRequest(guest.CallRequest{
			Raw: json.RawMessage(`{"project_id":"group%2Fsubgroup%2Fproject","merge_request_iid":7}`),
		})
		if res.IsError {
			t.Fatalf("unexpected error: %s", res.Error)
		}
		if !strings.Contains(res.Content[0].Text, `"title": "Add gitlab-mcp"`) {
			t.Fatalf("unexpected MR body: %s", res.Content[0].Text)
		}
		if sawPrivateToken {
			t.Fatal("PRIVATE-TOKEN should have been stripped by stripAuthTransport")
		}
	})

	t.Run("get_merge_request_diffs pagination and unidiff", func(t *testing.T) {
		res := gs.getMergeRequestDiffs(guest.CallRequest{
			Raw: json.RawMessage(`{"project_id":12345,"merge_request_iid":"7","page":1,"per_page":2,"unidiff":true}`),
		})
		if res.IsError {
			t.Fatalf("unexpected error: %s", res.Error)
		}
		var out PaginatedResult[gitlab.MergeRequestDiff]
		if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
			t.Fatalf("unmarshal PaginatedResult: %v", err)
		}
		if len(out.Items) != 1 || out.Page != 1 || out.PerPage != 2 || out.NextPage != 2 || out.TotalPages != 3 || out.TotalItems != 5 {
			t.Fatalf("unexpected PaginatedResult: %+v", out)
		}
		lastQuery := seenQueries[len(seenQueries)-1]
		if !strings.Contains(lastQuery, "unidiff=true") || !strings.Contains(lastQuery, "per_page=2") {
			t.Fatalf("unexpected diffs query: %q", lastQuery)
		}
	})

	t.Run("get_file_contents decodes utf8 and enforces size/binary guards", func(t *testing.T) {
		okRes := gs.getFileContents(guest.CallRequest{
			Raw: json.RawMessage(`{"project_id":"12345","file_path":"/cmd/main.go","ref":"main"}`),
		})
		if okRes.IsError {
			t.Fatalf("get_file_contents failed: %s", okRes.Error)
		}
		var f gitlab.File
		if err := json.Unmarshal([]byte(okRes.Content[0].Text), &f); err != nil {
			t.Fatalf("unmarshal File: %v", err)
		}
		if f.Encoding != "text" || !strings.Contains(f.Content, "Привет") {
			t.Fatalf("unexpected decoded file: %+v", f)
		}

		binRes := gs.getFileContents(guest.CallRequest{
			Raw: json.RawMessage(`{"project_id":"12345","file_path":"assets/logo.bin"}`),
		})
		if !binRes.IsError || !strings.Contains(binRes.Error, "binary") {
			t.Fatalf("expected binary file error, got: %+v", binRes)
		}

		utf8Res := gs.getFileContents(guest.CallRequest{
			Raw: json.RawMessage(`{"project_id":"12345","file_path":"invalid/utf8.txt"}`),
		})
		if !utf8Res.IsError || !strings.Contains(utf8Res.Error, "binary") {
			t.Fatalf("expected invalid UTF-8 rejection, got: %+v", utf8Res)
		}

		bigMetaRes := gs.getFileContents(guest.CallRequest{
			Raw: json.RawMessage(`{"project_id":"12345","file_path":"big/file.txt"}`),
		})
		if !bigMetaRes.IsError || !strings.Contains(bigMetaRes.Error, "GITLAB_MAX_FILE_KB") {
			t.Fatalf("expected pre-decode size rejection, got: %+v", bigMetaRes)
		}

		bigDecRes := gs.getFileContents(guest.CallRequest{
			Raw: json.RawMessage(`{"project_id":"12345","file_path":"big/decoded.txt"}`),
		})
		if !bigDecRes.IsError || !strings.Contains(bigDecRes.Error, "GITLAB_MAX_FILE_KB") {
			t.Fatalf("expected post-decode size rejection, got: %+v", bigDecRes)
		}

		notFoundRes := gs.getFileContents(guest.CallRequest{
			Raw: json.RawMessage(`{"project_id":"12345","file_path":"missing.go","ref":"v1.0"}`),
		})
		if !notFoundRes.IsError || !strings.Contains(notFoundRes.Error, "404") || !strings.Contains(notFoundRes.Error, "missing.go") {
			t.Fatalf("expected 404 error with file path, got: %+v", notFoundRes)
		}
	})

	t.Run("list_merge_request_discussions pagination and empty slice", func(t *testing.T) {
		res := gs.listMergeRequestDiscussions(guest.CallRequest{
			Raw: json.RawMessage(`{"project_id":"12345","merge_request_iid":7}`),
		})
		if res.IsError {
			t.Fatalf("unexpected error: %s", res.Error)
		}
		if !strings.Contains(res.Content[0].Text, `"id": "disc-1"`) {
			t.Fatalf("unexpected discussions body: %s", res.Content[0].Text)
		}

		emptyRes := gs.listMergeRequestDiscussions(guest.CallRequest{
			Raw: json.RawMessage(`{"project_id":"12345","merge_request_iid":7,"page":2}`),
		})
		if emptyRes.IsError {
			t.Fatalf("unexpected error on empty page: %s", emptyRes.Error)
		}
		if !strings.Contains(emptyRes.Content[0].Text, `"items": []`) {
			t.Fatalf("expected empty JSON array items: [], got: %s", emptyRes.Content[0].Text)
		}
	})

	t.Run("API error formatting 401/403/500", func(t *testing.T) {
		r401 := gs.getMergeRequest(guest.CallRequest{Raw: json.RawMessage(`{"project_id":"401","merge_request_iid":1}`)})
		if !r401.IsError || !strings.Contains(r401.Error, "401") {
			t.Fatalf("expected 401 error, got: %+v", r401)
		}
		r403 := gs.getMergeRequest(guest.CallRequest{Raw: json.RawMessage(`{"project_id":"403","merge_request_iid":1}`)})
		if !r403.IsError || !strings.Contains(r403.Error, "403") {
			t.Fatalf("expected 403 error, got: %+v", r403)
		}
		r500 := gs.getMergeRequest(guest.CallRequest{Raw: json.RawMessage(`{"project_id":"500","merge_request_iid":1}`)})
		if !r500.IsError || !strings.Contains(r500.Error, "500") {
			t.Fatalf("expected 500 error, got: %+v", r500)
		}
	})

	_ = seenEscapedPaths
}
