package e2e_test

import (
	"bufio"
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

const conflTestManifestV1 = `schema_version: "1"
kind: "tool"
name: "confl-mcp"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    domains:
      - "127.0.0.1"
    auth_profiles:
      - "confluence"
  config:
    required:
      - "CONFLUENCE_URL"
    optional:
      - "CONFLUENCE_SPACES_FILTER"
  fs:
    mounts:
      - guest_path: "/uploads"
        mode: "ro"
        optional: true
  tools:
    scopes:
      - "attachments:delete"
      - "attachments:read"
      - "attachments:write"
      - "comments:read"
      - "comments:write"
      - "pages:read"
      - "users:read"
`

const conflTestManifestV2 = `schema_version: "1"
kind: "tool"
name: "confl-mcp"
version: "1.0.1"
abi_version: 1
capabilities:
  http:
    domains:
      - "127.0.0.1"
    auth_profiles:
      - "confluence"
  config:
    required:
      - "CONFLUENCE_URL"
    optional:
      - "CONFLUENCE_SPACES_FILTER"
  fs:
    mounts:
      - guest_path: "/uploads"
        mode: "ro"
        optional: true
  tools:
    scopes:
      - "attachments:delete"
      - "attachments:read"
      - "attachments:write"
      - "comments:read"
      - "comments:write"
      - "pages:read"
      - "users:read"
`

const jiraTestManifest = `schema_version: "1"
kind: "tool"
name: "jira-mcp"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    domains:
      - "127.0.0.1"
      - "localhost"
    auth_profiles:
      - "jira"
  config:
    required:
      - "JIRA_HOST"
    optional:
      - "JIRA_ATTACHMENT_MAX_MB"
  tools:
    scopes:
      - "attachments:read"
      - "fields:read"
      - "issues:read"
      - "issues:write"
      - "users:read"
`

func distWasmPath(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join("..", "..", "dist", name)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("missing compiled wasm %s (run `task build-confl build-jira`): %v", p, err)
	}
	return p
}

type fakeAtlassianServers struct {
	confl       *httptest.Server
	jira        *httptest.Server
	cdn         *httptest.Server
	mu          sync.Mutex
	conflAuths  []string
	jiraAuths   []string
	cdnAuths    []string
	uploadedRaw string
}

func startFakeAtlassian(t *testing.T) *fakeAtlassianServers {
	t.Helper()
	f := &fakeAtlassianServers{}

	f.cdn = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.cdnAuths = append(f.cdnAuths, r.Header.Get("Authorization"))
		f.mu.Unlock()
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("PNG-ATTACHMENT-BYTES"))
	}))

	// Ensure CDN URL uses localhost while Jira uses 127.0.0.1 so host changes on 303 redirect.
	cdnPort := strings.TrimPrefix(f.cdn.URL, "http://127.0.0.1:")
	cdnLocalhostURL := "http://localhost:" + cdnPort + "/media/blob-77"

	f.confl = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.conflAuths = append(f.conflAuths, r.Header.Get("Authorization"))
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/wiki/rest/api/search":
			_, _ = w.Write([]byte(`{"results":[{"content":{"id":"101","title":"Architecture Spec","type":"page","status":"current","space":{"key":"ENG"},"version":{"number":3},"_links":{"webui":"/spaces/ENG/pages/101"}},"excerpt":"<p>Found spec</p>"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/wiki/rest/api/content/101":
			_, _ = w.Write([]byte(`{"id":"101","title":"Architecture Spec","type":"page","status":"current","space":{"key":"ENG"},"version":{"number":3},"_links":{"webui":"/spaces/ENG/pages/101"},"body":{"storage":{"value":"<p>Intro</p><ac:structured-macro ac:name=\"code\"><ac:parameter ac:name=\"language\">go</ac:parameter><ac:plain-text-body><![CDATA[fmt.Println(\"ok\")]]></ac:plain-text-body></ac:structured-macro>"}}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/wiki/rest/api/content/101/child/attachment":
			raw, _ := io.ReadAll(r.Body)
			f.mu.Lock()
			f.uploadedRaw = string(raw)
			f.mu.Unlock()
			_, _ = w.Write([]byte(`{"results":[{"id":"att55","title":"spec.txt","status":"current","version":{"number":1},"extensions":{"mediaType":"text/plain","fileSize":19},"_links":{"download":"/download/att55"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))

	f.jira = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.jiraAuths = append(f.jiraAuths, r.Header.Get("Authorization"))
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/issue/PROJ-42":
			_, _ = w.Write([]byte(`{"id":"10042","key":"PROJ-42","fields":{"summary":"Fix WASI sandbox","description":"Check 303 redirect","issuetype":{"name":"Task"},"project":{"key":"PROJ","name":"Project"},"status":{"name":"In Progress"},"assignee":{"displayName":"Alice"},"reporter":{"displayName":"Bob"},"attachment":[{"id":"77","filename":"diagram.png","mimeType":"image/png","size":20}]}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/issue/PROJ-42/remotelink":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodGet && r.URL.Path == "/rest/dev-status/latest/issue/summary":
			_, _ = w.Write([]byte(`{"summary":{"pullrequest":{"overall":{"count":0}}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/search/jql":
			_, _ = w.Write([]byte(`{"issues":[{"key":"PROJ-42","fields":{"summary":"Fix WASI sandbox","status":{"name":"In Progress"},"issuetype":{"name":"Task"},"project":{"key":"PROJ","name":"Project"}}}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/attachment/77":
			_, _ = w.Write([]byte(`{"id":"77","filename":"diagram.png","mimeType":"image/png","size":20}`))
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/attachment/content/77":
			http.Redirect(w, r, cdnLocalhostURL, http.StatusSeeOther)
		default:
			http.NotFound(w, r)
		}
	}))

	t.Cleanup(func() {
		f.confl.Close()
		f.jira.Close()
		f.cdn.Close()
	})
	return f
}

func writePilotPolicy(t *testing.T, dir, pubPem, conflBundle, jiraBundle, uploadsDir string) string {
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
  confluence:
    bundle: %q
    enabled: true
    tool_prefix: ""
    tools:
      mode: "rw"
    config:
      CONFLUENCE_URL:
        from_provider: "E2E_CONFLUENCE_URL"
    secrets:
      confluence_user:
        from_provider: "E2E_CONFLUENCE_USER"
        expose_to_guest: false
      confluence_token:
        from_provider: "E2E_CONFLUENCE_TOKEN"
        expose_to_guest: false
    http:
      allow_insecure_http: true
      allowed_domains:
        - "127.0.0.1"
      auth_profiles:
        confluence:
          type: basic
          username_secret: confluence_user
          password_secret: confluence_token
          allowed_domains:
            - "127.0.0.1"
    fs:
      mounts:
        - host_path: %q
          guest_path: "/uploads"
          mode: "ro"
  jira:
    bundle: %q
    enabled: true
    config:
      JIRA_HOST:
        from_provider: "E2E_JIRA_HOST"
    secrets:
      jira_email:
        from_provider: "E2E_JIRA_EMAIL"
        expose_to_guest: false
      jira_token:
        from_provider: "E2E_JIRA_TOKEN"
        expose_to_guest: false
    http:
      allow_insecure_http: true
      allowed_domains:
        - "127.0.0.1"
        - "localhost"
      auth_profiles:
        jira:
          type: basic
          username_secret: jira_email
          password_secret: jira_token
          allowed_domains:
            - "127.0.0.1"
`, pubPem, conflBundle, uploadsDir, jiraBundle)
	if err := os.WriteFile(polPath, []byte(polYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return polPath
}

func TestE2EPilotsRunSingleStdio(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	fake := startFakeAtlassian(t)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	uploadsDir := filepath.Join(dir, "uploads")
	if err := os.MkdirAll(uploadsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uploadsDir, "spec.txt"), []byte("UPLOAD-SPEC-PAYLOAD"), 0o600); err != nil {
		t.Fatal(err)
	}

	conflBundle := filepath.Join(dir, "confl-mcp.mcpw")
	jiraBundle := filepath.Join(dir, "jira-mcp.mcpw")
	testutil.PackBundleFile(t, distWasmPath(t, "confl-mcp.wasm"), conflTestManifestV1, keys, conflBundle)
	testutil.PackBundleFile(t, distWasmPath(t, "jira-mcp.wasm"), jiraTestManifest, keys, jiraBundle)

	polPath := writePilotPolicy(t, dir, keys.PubPem, conflBundle, jiraBundle, uploadsDir)
	env := []string{
		"E2E_CONFLUENCE_URL=" + fake.confl.URL + "/wiki",
		"E2E_CONFLUENCE_USER=confl-bot@company.test",
		"E2E_CONFLUENCE_TOKEN=confl-secret-xyz",
		"E2E_JIRA_HOST=" + fake.jira.URL,
		"E2E_JIRA_EMAIL=jira-bot@company.test",
		"E2E_JIRA_TOKEN=jira-secret-abc",
	}

	t.Run("confl-mcp via mcp-wasi run", func(t *testing.T) {
		c, err := client.NewStdioMCPClient(binPath(t), env, "run", "--policy", polPath, "--module", "confluence")
		if err != nil {
			t.Fatalf("NewStdioMCPClient(confl): %v", err)
		}
		defer c.Close()
		if startErr := c.Start(ctx); startErr != nil {
			t.Fatal(startErr)
		}
		if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{
				ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
				ClientInfo:      mcp.Implementation{Name: "e2e-confl", Version: "1.0.0"},
			},
		}); initErr != nil {
			t.Fatal(initErr)
		}

		// Search + HTML->Markdown + RO FS upload.
		pageRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "confluence_get_page",
				Arguments: map[string]any{"page_id": "101"},
			},
		})
		if err != nil || pageRes.IsError {
			t.Fatalf("confluence_get_page failed: res=%+v err=%v", pageRes, err)
		}
		pageText := pageRes.Content[0].(mcp.TextContent).Text
		if !strings.Contains(pageText, "```go") || !strings.Contains(pageText, "Architecture Spec") {
			t.Fatalf("unexpected page markdown output: %s", pageText)
		}

		upRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "confluence_upload_attachment",
				Arguments: map[string]any{
					"content_id": "101",
					"file_path":  "/uploads/spec.txt",
				},
			},
		})
		if err != nil || upRes.IsError {
			t.Fatalf("confluence_upload_attachment failed: res=%+v err=%v", upRes, err)
		}

		fake.mu.Lock()
		uploaded := fake.uploadedRaw
		auths := append([]string(nil), fake.conflAuths...)
		fake.mu.Unlock()
		if !strings.Contains(uploaded, "UPLOAD-SPEC-PAYLOAD") {
			t.Fatalf("expected uploaded file payload at Fake Confluence, got: %q", uploaded)
		}
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("confl-bot@company.test:confl-secret-xyz"))
		if len(auths) == 0 || auths[0] != wantAuth {
			t.Fatalf("expected Zero-Exposure Basic Auth %q, got: %v", wantAuth, auths)
		}
	})

	t.Run("jira-mcp via mcp-wasi run with 303 CDN redirect and resource read", func(t *testing.T) {
		c, err := client.NewStdioMCPClient(binPath(t), env, "run", "--policy", polPath, "--module", "jira")
		if err != nil {
			t.Fatalf("NewStdioMCPClient(jira): %v", err)
		}
		defer c.Close()
		if startErr := c.Start(ctx); startErr != nil {
			t.Fatal(startErr)
		}
		if _, initErr := c.Initialize(ctx, mcp.InitializeRequest{
			Params: mcp.InitializeParams{
				ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
				ClientInfo:      mcp.Implementation{Name: "e2e-jira", Version: "1.0.0"},
			},
		}); initErr != nil {
			t.Fatal(initErr)
		}

		issueRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "get_issue",
				Arguments: map[string]any{"issueKey": "PROJ-42"},
			},
		})
		if err != nil || issueRes.IsError {
			t.Fatalf("get_issue failed: res=%+v err=%v", issueRes, err)
		}
		if txt := issueRes.Content[0].(mcp.TextContent).Text; !strings.Contains(txt, "Fix WASI sandbox") {
			t.Fatalf("unexpected get_issue text: %s", txt)
		}

		dlRes, err := c.CallTool(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name:      "download_attachment",
				Arguments: map[string]any{"attachmentId": "77"},
			},
		})
		if err != nil || dlRes.IsError {
			t.Fatalf("download_attachment failed: res=%+v err=%v", dlRes, err)
		}
		var dlPayload struct {
			Success bool   `json:"success"`
			URI     string `json:"uri"`
		}
		if uErr := json.Unmarshal([]byte(dlRes.Content[0].(mcp.TextContent).Text), &dlPayload); uErr != nil {
			t.Fatal(uErr)
		}
		if !dlPayload.Success || !strings.HasPrefix(dlPayload.URI, "attachment://") {
			t.Fatalf("unexpected download_attachment payload: %+v", dlPayload)
		}

		readRes, err := c.ReadResource(ctx, mcp.ReadResourceRequest{
			Params: mcp.ReadResourceParams{URI: dlPayload.URI},
		})
		if err != nil || len(readRes.Contents) != 1 {
			t.Fatalf("ReadResource(%s) failed: res=%+v err=%v", dlPayload.URI, readRes, err)
		}
		blob, ok := readRes.Contents[0].(mcp.BlobResourceContents)
		if !ok {
			t.Fatalf("expected BlobResourceContents, got %T", readRes.Contents[0])
		}
		decoded, err := base64.StdEncoding.DecodeString(blob.Blob)
		if err != nil || string(decoded) != "PNG-ATTACHMENT-BYTES" {
			t.Fatalf("unexpected resource blob %q (err=%v)", string(decoded), err)
		}

		// One-time token invalidated on second read.
		if _, err := c.ReadResource(ctx, mcp.ReadResourceRequest{
			Params: mcp.ReadResourceParams{URI: dlPayload.URI},
		}); err == nil {
			t.Fatal("expected second ReadResource on one-time token to fail")
		}

		fake.mu.Lock()
		jiraAuths := append([]string(nil), fake.jiraAuths...)
		cdnAuths := append([]string(nil), fake.cdnAuths...)
		fake.mu.Unlock()
		wantJiraAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("jira-bot@company.test:jira-secret-abc"))
		if len(jiraAuths) == 0 || jiraAuths[0] != wantJiraAuth {
			t.Fatalf("expected Jira Basic Auth %q, got %v", wantJiraAuth, jiraAuths)
		}
		if len(cdnAuths) != 1 || cdnAuths[0] != "" {
			t.Fatalf("expected Authorization stripped on 303 CDN redirect, got: %v", cdnAuths)
		}
	})
}

func TestE2EPilotsServeGatewayStreamableHTTP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	fake := startFakeAtlassian(t)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "dev")
	uploadsDir := filepath.Join(dir, "uploads")
	if err := os.MkdirAll(uploadsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uploadsDir, "gw.txt"), []byte("GW-UPLOAD"), 0o600); err != nil {
		t.Fatal(err)
	}

	conflBundle := filepath.Join(dir, "confl-mcp.mcpw")
	conflV2Stage := filepath.Join(dir, "confl-mcp-v2.mcpw")
	jiraBundle := filepath.Join(dir, "jira-mcp.mcpw")
	testutil.PackBundleFile(t, distWasmPath(t, "confl-mcp.wasm"), conflTestManifestV1, keys, conflBundle)
	testutil.PackBundleFile(t, distWasmPath(t, "confl-mcp.wasm"), conflTestManifestV2, keys, conflV2Stage)
	testutil.PackBundleFile(t, distWasmPath(t, "jira-mcp.wasm"), jiraTestManifest, keys, jiraBundle)

	polPath := writePilotPolicy(t, dir, keys.PubPem, conflBundle, jiraBundle, uploadsDir)

	cmd := exec.CommandContext(ctx, binPath(t), "serve",
		"--policy", polPath,
		"--transport", "http",
		"--addr", "127.0.0.1:0",
		"--endpoint", "/mcp",
	)
	cmd.Env = append(os.Environ(),
		"E2E_CONFLUENCE_URL="+fake.confl.URL+"/wiki",
		"E2E_CONFLUENCE_USER=confl-bot@company.test",
		"E2E_CONFLUENCE_TOKEN=confl-secret-xyz",
		"E2E_JIRA_HOST="+fake.jira.URL,
		"E2E_JIRA_EMAIL=jira-bot@company.test",
		"E2E_JIRA_TOKEN=jira-secret-abc",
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

	addrCh := make(chan string, 1)
	addrRe := regexp.MustCompile(`addr=(127\.0\.0\.1:\d+)`)
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		for sc.Scan() {
			if m := addrRe.FindStringSubmatch(sc.Text()); len(m) == 2 {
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
			ClientInfo:      mcp.Implementation{Name: "e2e-gw-pilots", Version: "1.0.0"},
		},
	}); initErr != nil {
		t.Fatal(initErr)
	}

	// Confluence tool (tool_prefix: "")
	searchRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "confluence_search",
			Arguments: map[string]any{"query": "Architecture"},
		},
	})
	if err != nil || searchRes.IsError || !strings.Contains(searchRes.Content[0].(mcp.TextContent).Text, "Architecture Spec") {
		t.Fatalf("confluence_search failed: res=%+v err=%v", searchRes, err)
	}

	// Jira prefixed tool (tool_prefix: "jira_") + resource template read
	jqlRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "jira_search_issues",
			Arguments: map[string]any{"jql": "project = PROJ"},
		},
	})
	if err != nil || jqlRes.IsError || !strings.Contains(jqlRes.Content[0].(mcp.TextContent).Text, "PROJ-42") {
		t.Fatalf("jira_search_issues failed: res=%+v err=%v", jqlRes, err)
	}

	dlRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "jira_download_attachment",
			Arguments: map[string]any{"attachmentId": "77"},
		},
	})
	if err != nil || dlRes.IsError {
		t.Fatalf("jira_download_attachment failed: res=%+v err=%v", dlRes, err)
	}
	var dlPayload struct {
		URI string `json:"uri"`
	}
	_ = json.Unmarshal([]byte(dlRes.Content[0].(mcp.TextContent).Text), &dlPayload)
	rr, err := c.ReadResource(ctx, mcp.ReadResourceRequest{Params: mcp.ReadResourceParams{URI: dlPayload.URI}})
	if err != nil || len(rr.Contents) != 1 {
		t.Fatalf("Gateway ReadResource failed: res=%+v err=%v", rr, err)
	}

	// Live in-place update of confl-mcp without breaking active session.
	atomicReplace(t, conflV2Stage, conflBundle)
	upRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "confluence_upload_attachment",
			Arguments: map[string]any{
				"content_id": "101",
				"file_path":  "/uploads/gw.txt",
			},
		},
	})
	if err != nil || upRes.IsError {
		t.Fatalf("confluence_upload_attachment after live update failed: res=%+v err=%v", upRes, err)
	}
}
