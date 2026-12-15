package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
)

type recordedGitLabRequest struct {
	Method          string
	EscapedPath     string
	RawQuery        string
	HasPrivateToken bool
	PrivateToken    string
	Authorization   string
}

type fakeGitLabServer struct {
	srv      *httptest.Server
	mu       sync.Mutex
	authMode string // "header" or "bearer"
	requests []recordedGitLabRequest
}

func startFakeGitLab(t *testing.T, expectedPAT, initialAuthMode string) *fakeGitLabServer {
	t.Helper()
	f := &fakeGitLabServer{authMode: initialAuthMode}

	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hasPT := r.Header["Private-Token"]
		ptVal := r.Header.Get("Private-Token")
		authVal := r.Header.Get("Authorization")
		escapedPath := strings.ReplaceAll(r.URL.EscapedPath(), "%2E", ".")

		f.mu.Lock()
		mode := f.authMode
		f.requests = append(f.requests, recordedGitLabRequest{
			Method:          r.Method,
			EscapedPath:     escapedPath,
			RawQuery:        r.URL.RawQuery,
			HasPrivateToken: hasPT,
			PrivateToken:    ptVal,
			Authorization:   authVal,
		})
		f.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "header":
			if !hasPT || ptVal != expectedPAT || authVal != "" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"401 Unauthorized (expected PRIVATE-TOKEN)"}`))
				return
			}
		case "bearer":
			if hasPT || authVal != "Bearer "+expectedPAT {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"401 Unauthorized (expected Bearer without PRIVATE-TOKEN)"}`))
				return
			}
		}

		switch {
		case r.Method == http.MethodGet && (escapedPath == "/api/v4/projects/42/merge_requests/7" || escapedPath == "/api/v4/projects/group%2Fsubgroup%2Fproject/merge_requests/7"):
			_, _ = w.Write([]byte(`{"id":107,"iid":7,"project_id":42,"title":"Implement domain_from_config","state":"opened","web_url":"https://gitlab.example.com/group/subgroup/project/-/merge_requests/7"}`))

		case r.Method == http.MethodGet && escapedPath == "/api/v4/projects/42/merge_requests/7/diffs":
			w.Header().Set("X-Page", r.URL.Query().Get("page"))
			w.Header().Set("X-Per-Page", r.URL.Query().Get("per_page"))
			w.Header().Set("X-Next-Page", "2")
			w.Header().Set("X-Total-Pages", "3")
			w.Header().Set("X-Total", "5")
			_, _ = w.Write([]byte(`[
				{"old_path":"main.go","new_path":"main.go","diff":"@@ -1 +1 @@\n-old\n+new"},
				{"old_path":"README.md","new_path":"README.md","diff":"@@ -1 +1 @@\n-a\n+b"}
			]`))

		case r.Method == http.MethodGet && escapedPath == "/api/v4/projects/42/merge_requests/7/discussions":
			w.Header().Set("X-Page", "1")
			w.Header().Set("X-Per-Page", "50")
			w.Header().Set("X-Next-Page", "0")
			w.Header().Set("X-Total-Pages", "1")
			w.Header().Set("X-Total", "1")
			_, _ = w.Write([]byte(`[{"id":"disc-e2e-1","individual_note":false,"notes":[{"id":11,"body":"Ship it!"}]}]`))

		case r.Method == http.MethodGet && escapedPath == "/api/v4/projects/42/repository/files/cmd%2Fmain.go":
			ref := r.URL.Query().Get("ref")
			encoded := base64.StdEncoding.EncodeToString([]byte("package main\nfunc main() {}\n"))
			_, _ = fmt.Fprintf(w, `{"file_name":"main.go","file_path":"cmd/main.go","size":27,"encoding":"base64","content":%q,"ref":%q,"blob_id":"blob-text","content_sha256":"sha-text"}`, encoded, ref)

		case r.Method == http.MethodGet && escapedPath == "/api/v4/projects/42/repository/files/assets%2Flogo.bin":
			encoded := base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01})
			_, _ = fmt.Fprintf(w, `{"file_name":"logo.bin","file_path":"assets/logo.bin","size":6,"encoding":"base64","content":%q,"ref":"main","blob_id":"blob-bin","content_sha256":"sha-bin"}`, encoded)

		case r.Method == http.MethodGet && escapedPath == "/api/v4/projects/42/repository/files/big%2Fdump.txt":
			_, _ = w.Write([]byte(`{"file_name":"dump.txt","file_path":"big/dump.txt","size":102400,"encoding":"base64","content":"AAAA","ref":"main","blob_id":"blob-big","content_sha256":"sha-big"}`))

		case r.Method == http.MethodGet && escapedPath == "/api/v4/projects/42/repository/files/missing%2Ffile.go":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"404 File Not Found"}`))

		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
		}
	}))

	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGitLabServer) setAuthMode(mode string) {
	f.mu.Lock()
	f.authMode = mode
	f.mu.Unlock()
}

func (f *fakeGitLabServer) snapshotRequests() []recordedGitLabRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedGitLabRequest, len(f.requests))
	copy(out, f.requests)
	return out
}

func (f *fakeGitLabServer) resetRequests() {
	f.mu.Lock()
	f.requests = nil
	f.mu.Unlock()
}

func productionGitLabManifest(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "examples", "gitlab-mcp", "manifest.yaml")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read production manifest %s: %v", p, err)
	}
	return string(raw)
}

func writeGitLabPolicy(t *testing.T, dir, pubPem, bundlePath string) string {
	t.Helper()
	polPath := filepath.Join(dir, "policy.yaml")
	polYAML := fmt.Sprintf(`version: "1"
trusted_keys:
  dev:
    algorithm: ed25519
    public_key_file: %q
providers:
  - type: env
    name: host-env
defaults:
  max_memory_mb: 128
  call_timeout: "30s"
  drain_timeout: "5s"
  max_http_response_mb: 16
modules:
  gitlab:
    bundle: %q
    enabled: true
    tool_prefix: "gitlab_"
    config:
      GITLAB_API_URL:
        from_provider: "E2E_GITLAB_API_URL"
      GITLAB_DEFAULT_PER_PAGE:
        value: "50"
        optional: true
      GITLAB_MAX_FILE_KB:
        value: "16"
        optional: true
    secrets:
      gitlab_pat:
        from_provider: "E2E_GITLAB_PAT"
        expose_to_guest: false
    http:
      allow_insecure_http: true
      allowed_domains:
        - "127.0.0.1"
      auth_profiles:
        gitlab:
          type: "header"
          header_name: "PRIVATE-TOKEN"
          token_secret: "gitlab_pat"
          allowed_domains:
            - "127.0.0.1"
    limits:
      max_memory_mb: 128
      call_timeout: "30s"

  gitlab_bearer:
    bundle: %q
    enabled: false
    config:
      GITLAB_API_URL:
        from_provider: "E2E_GITLAB_API_URL"
    secrets:
      gitlab_pat:
        from_provider: "E2E_GITLAB_PAT"
        expose_to_guest: false
    http:
      allow_insecure_http: true
      allowed_domains:
        - "127.0.0.1"
      auth_profiles:
        gitlab:
          type: "bearer"
          token_secret: "gitlab_pat"
          allowed_domains:
            - "127.0.0.1"
    limits:
      max_memory_mb: 128
      call_timeout: "30s"
`, pubPem, bundlePath, bundlePath)
	if err := os.WriteFile(polPath, []byte(polYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return polPath
}

func TestE2EGitLabRunStdio(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	const testPAT = "glpat-e2e-zero-exposure-secret"
	fake := startFakeGitLab(t, testPAT, "header")
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	bundlePath := filepath.Join(dir, "gitlab-mcp.mcpw")
	testutil.PackBundleFile(t, distWasmPath(t, "gitlab-mcp.wasm"), productionGitLabManifest(t), keys, bundlePath)
	polPath := writeGitLabPolicy(t, dir, keys.PubPem, bundlePath)

	env := []string{
		"E2E_GITLAB_API_URL=" + fake.srv.URL,
		"E2E_GITLAB_PAT=" + testPAT,
	}

	t.Run("header auth PRIVATE-TOKEN and all 4 tools", func(t *testing.T) {
		fake.setAuthMode("header")
		fake.resetRequests()

		c, err := client.NewStdioMCPClient(binPath(t), env, "run", "--policy", polPath, "--module", "gitlab")
		if err != nil {
			t.Fatalf("NewStdioMCPClient: %v", err)
		}
		defer c.Close()
		if startErr := c.Start(ctx); startErr != nil {
			t.Fatal(startErr)
		}
		if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{
				ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
				ClientInfo:      mcp.Implementation{Name: "e2e-gitlab", Version: "1.0.0"},
			},
		}); initErr != nil {
			t.Fatal(initErr)
		}

		// 1. get_merge_request with numeric ID, slash path, and pre-encoded path.
		for _, pid := range []any{"42", "group/subgroup/project", "group%2Fsubgroup%2Fproject"} {
			res, callErr := c.CallTool(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{
					Name:      "gitlab_get_merge_request",
					Arguments: map[string]any{"project_id": pid, "merge_request_iid": 7},
				},
			})
			if callErr != nil || res.IsError {
				t.Fatalf("get_merge_request(%v) failed: res=%+v err=%v", pid, res, callErr)
			}
			txt := res.Content[0].(mcp.TextContent).Text
			if strings.Contains(txt, testPAT) {
				t.Fatalf("PAT leaked in get_merge_request output: %s", txt)
			}
			if !strings.Contains(txt, "Implement domain_from_config") {
				t.Fatalf("unexpected MR output: %s", txt)
			}
		}

		// 2. get_merge_request_diffs with pagination and unidiff.
		diffRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "gitlab_get_merge_request_diffs",
				Arguments: map[string]any{
					"project_id":        "42",
					"merge_request_iid": 7,
					"page":              1,
					"per_page":          2,
					"unidiff":           true,
				},
			},
		})
		if err != nil || diffRes.IsError {
			t.Fatalf("get_merge_request_diffs failed: res=%+v err=%v", diffRes, err)
		}
		var pageOut struct {
			Items      []json.RawMessage `json:"items"`
			Page       int               `json:"page"`
			PerPage    int               `json:"per_page"`
			NextPage   int               `json:"next_page"`
			TotalPages int               `json:"total_pages"`
			TotalItems int               `json:"total_items"`
		}
		if uErr := json.Unmarshal([]byte(diffRes.Content[0].(mcp.TextContent).Text), &pageOut); uErr != nil {
			t.Fatal(uErr)
		}
		if len(pageOut.Items) != 2 || pageOut.NextPage != 2 || pageOut.TotalPages != 3 || pageOut.TotalItems != 5 {
			t.Fatalf("unexpected diffs pagination result: %+v", pageOut)
		}

		// 3. get_file_contents (text + ref, 404, binary, oversized).
		fileRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "gitlab_get_file_contents",
				Arguments: map[string]any{"project_id": "42", "file_path": "cmd/main.go", "ref": "feature/x"},
			},
		})
		if err != nil || fileRes.IsError {
			t.Fatalf("get_file_contents(cmd/main.go) failed: res=%+v err=%v", fileRes, err)
		}
		fileTxt := fileRes.Content[0].(mcp.TextContent).Text
		if !strings.Contains(fileTxt, `"encoding": "text"`) || !strings.Contains(fileTxt, "func main() {}") {
			t.Fatalf("unexpected decoded file output: %s", fileTxt)
		}

		notFoundRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "gitlab_get_file_contents",
				Arguments: map[string]any{"project_id": "42", "file_path": "missing/file.go"},
			},
		})
		if err != nil || !notFoundRes.IsError || !strings.Contains(notFoundRes.Content[0].(mcp.TextContent).Text, "404") {
			t.Fatalf("expected 404 tool error, got res=%+v err=%v", notFoundRes, err)
		}

		binRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "gitlab_get_file_contents",
				Arguments: map[string]any{"project_id": "42", "file_path": "assets/logo.bin"},
			},
		})
		if err != nil || !binRes.IsError || !strings.Contains(binRes.Content[0].(mcp.TextContent).Text, "binary") {
			t.Fatalf("expected binary rejection, got res=%+v err=%v", binRes, err)
		}

		bigRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "gitlab_get_file_contents",
				Arguments: map[string]any{"project_id": "42", "file_path": "big/dump.txt"},
			},
		})
		if err != nil || !bigRes.IsError || !strings.Contains(bigRes.Content[0].(mcp.TextContent).Text, "GITLAB_MAX_FILE_KB") {
			t.Fatalf("expected oversized rejection, got res=%+v err=%v", bigRes, err)
		}

		// 4. list_merge_request_discussions.
		discRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "gitlab_list_merge_request_discussions",
				Arguments: map[string]any{"project_id": "42", "merge_request_iid": 7},
			},
		})
		if err != nil || discRes.IsError || !strings.Contains(discRes.Content[0].(mcp.TextContent).Text, "disc-e2e-1") {
			t.Fatalf("list_merge_request_discussions failed: res=%+v err=%v", discRes, err)
		}

		reqs := fake.snapshotRequests()
		if len(reqs) < 9 {
			t.Fatalf("expected >= 9 HTTP requests, got %d", len(reqs))
		}
		for i, rr := range reqs {
			if !rr.HasPrivateToken || rr.PrivateToken != testPAT || rr.Authorization != "" {
				t.Fatalf("request %d had invalid header auth: %+v", i, rr)
			}
		}

		if stderrR, ok := client.GetStderr(c); ok {
			buf := make([]byte, 8192)
			n, _ := stderrR.Read(buf)
			if strings.Contains(string(buf[:n]), testPAT) {
				t.Fatalf("PAT leaked into stderr: %s", string(buf[:n]))
			}
		}
	})

	t.Run("bearer auth on same signed bundle strips empty PRIVATE-TOKEN", func(t *testing.T) {
		fake.setAuthMode("bearer")
		fake.resetRequests()

		c, err := client.NewStdioMCPClient(binPath(t), env, "run", "--policy", polPath, "--module", "gitlab_bearer")
		if err != nil {
			t.Fatalf("NewStdioMCPClient(bearer): %v", err)
		}
		defer c.Close()
		if startErr := c.Start(ctx); startErr != nil {
			t.Fatal(startErr)
		}
		if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{
				ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
				ClientInfo:      mcp.Implementation{Name: "e2e-gitlab-bearer", Version: "1.0.0"},
			},
		}); initErr != nil {
			t.Fatal(initErr)
		}

		res, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "get_merge_request",
				Arguments: map[string]any{"project_id": "42", "merge_request_iid": 7},
			},
		})
		if err != nil || res.IsError || !strings.Contains(res.Content[0].(mcp.TextContent).Text, "Implement domain_from_config") {
			t.Fatalf("bearer get_merge_request failed: res=%+v err=%v", res, err)
		}

		reqs := fake.snapshotRequests()
		if len(reqs) != 1 {
			t.Fatalf("expected 1 HTTP request, got %d", len(reqs))
		}
		if reqs[0].HasPrivateToken || reqs[0].Authorization != "Bearer "+testPAT {
			t.Fatalf("expected Authorization Bearer without PRIVATE-TOKEN, got: %+v", reqs[0])
		}
	})

	t.Run("domain_from_config fails closed before running wasm", func(t *testing.T) {
		fake.resetRequests()
		cmd := exec.CommandContext(ctx, binPath(t), "run", "--policy", polPath, "--module", "gitlab")
		cmd.Env = append(os.Environ(),
			"E2E_GITLAB_API_URL=https://evil.example.com",
			"E2E_GITLAB_PAT="+testPAT,
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit when GITLAB_API_URL is outside allowed_domains, output=%s", string(out))
		}
		if !strings.Contains(string(out), "capability_diff") || !strings.Contains(string(out), "evil.example.com") {
			t.Fatalf("expected capability_diff rejection in output, got: %s", string(out))
		}
		if gotReqs := fake.snapshotRequests(); len(gotReqs) != 0 {
			t.Fatalf("expected zero HTTP requests before Wasm rejection, got %d", len(gotReqs))
		}
	})
}

func TestE2EGitLabServeGatewayHTTP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	const testPAT = "glpat-gateway-secret-777"
	fake := startFakeGitLab(t, testPAT, "header")
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	bundlePath := filepath.Join(dir, "gitlab-mcp.mcpw")
	testutil.PackBundleFile(t, distWasmPath(t, "gitlab-mcp.wasm"), productionGitLabManifest(t), keys, bundlePath)
	polPath := writeGitLabPolicy(t, dir, keys.PubPem, bundlePath)

	cmd := exec.CommandContext(ctx, binPath(t), "serve",
		"--policy", polPath,
		"--transport", "http",
		"--addr", "127.0.0.1:0",
		"--endpoint", "/mcp",
	)
	cmd.Env = append(os.Environ(),
		"E2E_GITLAB_API_URL="+fake.srv.URL,
		"E2E_GITLAB_PAT="+testPAT,
	)

	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if startErr := cmd.Start(); startErr != nil {
		t.Fatalf("start serve: %v", startErr)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	go func() { _, _ = io.Copy(io.Discard, stdoutPipe) }()

	var stderrMu sync.Mutex
	var stderrBuf bytes.Buffer
	addrCh := make(chan string, 1)
	addrRe := regexp.MustCompile(`addr=(127\.0\.0\.1:\d+)`)
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		for sc.Scan() {
			line := sc.Text()
			stderrMu.Lock()
			stderrBuf.WriteString(line)
			stderrBuf.WriteByte('\n')
			stderrMu.Unlock()
			if m := addrRe.FindStringSubmatch(line); len(m) == 2 {
				select {
				case addrCh <- m[1]:
				default:
				}
			}
		}
	}()

	var listenAddr string
	select {
	case listenAddr = <-addrCh:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for Gateway HTTP address")
	}

	c, err := client.NewStreamableHttpClient("http://" + listenAddr + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if startErr := c.Start(ctx); startErr != nil {
		t.Fatal(startErr)
	}
	if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
			ClientInfo:      mcp.Implementation{Name: "e2e-gw-gitlab", Version: "1.0.0"},
		},
	}); initErr != nil {
		t.Fatal(initErr)
	}

	listRes, err := c.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	toolNames := make(map[string]bool, len(listRes.Tools))
	for _, tl := range listRes.Tools {
		toolNames[tl.Name] = true
	}
	for _, want := range []string{
		"gitlab_get_merge_request",
		"gitlab_get_merge_request_diffs",
		"gitlab_get_file_contents",
		"gitlab_list_merge_request_discussions",
	} {
		if !toolNames[want] {
			t.Fatalf("expected prefixed tool %q in Gateway tools, got %+v", want, toolNames)
		}
	}

	mrRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "gitlab_get_merge_request",
			Arguments: map[string]any{"project_id": "group/subgroup/project", "merge_request_iid": 7},
		},
	})
	if err != nil || mrRes.IsError || !strings.Contains(mrRes.Content[0].(mcp.TextContent).Text, "Implement domain_from_config") {
		t.Fatalf("gitlab_get_merge_request failed: res=%+v err=%v", mrRes, err)
	}

	discRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "gitlab_list_merge_request_discussions",
			Arguments: map[string]any{"project_id": "42", "merge_request_iid": 7},
		},
	})
	if err != nil || discRes.IsError || !strings.Contains(discRes.Content[0].(mcp.TextContent).Text, "disc-e2e-1") {
		t.Fatalf("gitlab_list_merge_request_discussions failed: res=%+v err=%v", discRes, err)
	}

	stderrMu.Lock()
	stderrLogs := stderrBuf.String()
	stderrMu.Unlock()
	if strings.Contains(stderrLogs, testPAT) {
		t.Fatalf("PAT leaked into Gateway stderr logs: %s", stderrLogs)
	}
}
