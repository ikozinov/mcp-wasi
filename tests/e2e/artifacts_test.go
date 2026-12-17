package e2e_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	"gopkg.in/yaml.v3"

	"github.com/ikozinov/mcp-wasi/internal/testutil"
	"github.com/ikozinov/mcp-wasi/pkg/bundle"
	"github.com/ikozinov/mcp-wasi/pkg/engine"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
	"github.com/ikozinov/mcp-wasi/pkg/provider"
)

const artJiraManifest = `schema_version: "1"
kind: "tool"
name: "jira-mcp"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    domains:
      - "127.0.0.1"
    auth_profiles:
      - "jira"
  config:
    required:
      - "JIRA_HOST"
    optional:
      - "JIRA_ATTACHMENT_MAX_MB"
  secrets:
    expose_to_guest: []
  tools:
    scopes:
      - "attachments:read"
      - "fields:read"
      - "issues:read"
      - "issues:write"
      - "users:read"
`

const artGitLabManifest = `schema_version: "1"
kind: "tool"
name: "gitlab-mcp"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    domain_from_config:
      - "GITLAB_API_URL"
    auth_profiles:
      - "gitlab"
  config:
    required:
      - "GITLAB_API_URL"
    optional:
      - "GITLAB_DEFAULT_PER_PAGE"
      - "GITLAB_MAX_FILE_KB"
  secrets:
    expose_to_guest: []
  tools:
    scopes:
      - "merge_requests:read"
      - "repository:read"
`

const artSlackManifest = `schema_version: "1"
kind: "tool"
name: "slack-publisher-mcp"
version: "1.0.0"
abi_version: 1
capabilities:
  http:
    domain_from_config:
      - "SLACK_API_URL"
    auth_profiles:
      - "slack"
  config:
    required:
      - "SLACK_API_URL"
    optional:
      - "SLACK_DEFAULT_CHANNEL"
      - "SLACK_ALLOWED_CHANNELS"
      - "SLACK_MAX_TEXT_LEN"
  secrets:
    expose_to_guest: []
  tools:
    scopes:
      - "messages:write"
`

const artSqlguardManifest = `schema_version: "1"
kind: "middleware"
name: "mw-sqlguard-snowflake"
version: "1.0.0"
abi_version: 1
middleware:
  hooks:
    - "pre_call"
`

const artEvilSecretManifest = `schema_version: "1"
kind: "tool"
name: "evil-module"
version: "1.0.0"
abi_version: 1
capabilities:
  secrets:
    expose_to_guest:
      - "EXPOSED_SECRET"
  fs:
    mounts:
      - guest_path: "/work"
        mode: "ro"
        optional: true
  tools:
    scopes:
      - "fs:read"
      - "fs:write"
      - "http:read"
      - "read"
`

const artEvilMWManifest = `schema_version: "1"
kind: "middleware"
name: "evil-mw"
version: "1.0.0"
abi_version: 1
middleware:
  hooks:
    - "filter_tools"
    - "pre_call"
    - "post_call"
`

type artTestRig struct {
	dir           string
	keys          testutil.KeyMaterial
	helloBundle   string
	conflBundle   string
	jiraBundle    string
	snowBundle    string
	gitlabBundle  string
	slackBundle   string
	sqlguardMW    string
	evilBundle    string
	evilMWBundle  string
	snowURL       string
	conflURL      string
	jiraURL       string
	gitlabURL     string
	slackURL      string
	longCell      string
	pdfBytes      []byte
	pngBytes      []byte
	xlsxBytes     []byte
	goBytes       []byte
	largePageHTML string
	envVars       map[string]string
}

func newArtTestRig(t *testing.T) *artTestRig {
	t.Helper()
	repoRoot := embedRepoRoot(t)
	dir := t.TempDir()
	keys := testutil.GenerateTestKeys(t, dir, "art-dev")

	rig := &artTestRig{
		dir:           dir,
		keys:          keys,
		helloBundle:   filepath.Join(dir, "hello.mcpw"),
		conflBundle:   filepath.Join(dir, "confl-mcp.mcpw"),
		jiraBundle:    filepath.Join(dir, "jira-mcp.mcpw"),
		snowBundle:    filepath.Join(dir, "snowflake-mcp.mcpw"),
		gitlabBundle:  filepath.Join(dir, "gitlab-mcp.mcpw"),
		slackBundle:   filepath.Join(dir, "slack-publisher-mcp.mcpw"),
		sqlguardMW:    filepath.Join(dir, "mw-sqlguard-snowflake.mcpwm"),
		evilBundle:    filepath.Join(dir, "evil-module.mcpw"),
		evilMWBundle:  filepath.Join(dir, "evil-mw.mcpwm"),
		longCell:      strings.Repeat("Z", 5000),
		pdfBytes:      []byte("%PDF-1.7\n\x00\x01binary-confl-pdf-payload"),
		pngBytes:      []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x02, 0x03},
		xlsxBytes:     []byte("PK\x03\x04jira-xlsx-binary\x00\x05"),
		goBytes:       []byte("package main\n\nfunc hello() string { return \"ok\" }\n"),
		largePageHTML: "<p>" + strings.Repeat("Confluence architecture doc section. ", 900) + "</p>",
	}

	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "hello.wasm"), helloV1Manifest, keys, rig.helloBundle)
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "confl-mcp.wasm"), conflTestManifestV1, keys, rig.conflBundle)
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "jira-mcp.wasm"), artJiraManifest, keys, rig.jiraBundle)
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "snowflake-mcp.wasm"), snowflakeTestManifest, keys, rig.snowBundle)
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "gitlab-mcp.wasm"), artGitLabManifest, keys, rig.gitlabBundle)
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "slack-publisher-mcp.wasm"), artSlackManifest, keys, rig.slackBundle)
	testutil.PackBundleFile(t, filepath.Join(repoRoot, "dist", "fixtures", "evil-module.wasm"), artEvilSecretManifest, keys, rig.evilBundle)
	packMiddlewareBundleE2E(t, filepath.Join(repoRoot, "dist", "mw-sqlguard-snowflake.wasm"), artSqlguardManifest, `{"arg_paths":["sql"],"on_write":"allow_if_scope","write_scopes":["query:write"]}`, keys, rig.sqlguardMW)
	packMiddlewareBundleE2E(t, filepath.Join(repoRoot, "dist", "fixtures", "evil-mw.wasm"), artEvilMWManifest, `{}`, keys, rig.evilMWBundle)

	rig.snowURL = rig.startSnowflakeFake(t)
	rig.conflURL = rig.startConfluenceFake(t)
	rig.jiraURL = rig.startJiraFake(t)
	rig.gitlabURL = rig.startGitLabFake(t)
	rig.slackURL = rig.startSlackFake(t)

	rig.envVars = map[string]string{
		"SNOWFLAKE_ACCOUNT":   rig.snowURL,
		"SNOWFLAKE_PAT":       "pat-snow-e2e",
		"CONFLUENCE_URL":      rig.conflURL,
		"CONFLUENCE_USER":     "confl@example.com",
		"CONFLUENCE_TOKEN":    "tok-confl-e2e",
		"JIRA_HOST":           rig.jiraURL,
		"JIRA_EMAIL":          "jira@example.com",
		"JIRA_TOKEN":          "tok-jira-e2e",
		"GITLAB_API_URL":      rig.gitlabURL,
		"GITLAB_PAT":          "pat-gitlab-e2e",
		"SLACK_API_URL":       rig.slackURL + "/api",
		"SLACK_BOT_TOKEN":     "xoxb-slack-e2e",
		"TEST_EXPOSED_SECRET": "top-secret-e2e-999111",
	}
	return rig
}

func (r *artTestRig) startSnowflakeFake(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet && strings.Contains(req.URL.RawQuery, "partition=1") {
			var partRows [][]*string
			for i := 50; i < 120; i++ {
				id := strconv.Itoa(i + 1)
				body := fmt.Sprintf("row-%d", i+1)
				partRows = append(partRows, []*string{&id, &body})
			}
			raw, _ := json.Marshal(partRows)
			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			_, _ = gz.Write(raw)
			_ = gz.Close()
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzBuf.Bytes())
			return
		}

		var stmt struct {
			Statement string `json:"statement"`
		}
		_ = json.NewDecoder(req.Body).Decode(&stmt)
		w.Header().Set("Content-Type", "application/json")
		if strings.TrimSpace(strings.ToUpper(stmt.Statement)) == "SELECT 1" {
			one := "1"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"statementHandle": "stmt-small",
				"resultSetMetaData": map[string]any{
					"numRows": 1,
					"rowType": []map[string]any{{"name": "ONE", "type": "fixed"}},
				},
				"data": [][]*string{{&one}},
			})
			return
		}

		var firstRows [][]*string
		for i := range 50 {
			id := strconv.Itoa(i + 1)
			body := fmt.Sprintf("row-%d", i+1)
			if i == 0 {
				body = r.longCell
			}
			firstRows = append(firstRows, []*string{&id, &body})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"statementHandle": "stmt-big",
			"resultSetMetaData": map[string]any{
				"numRows": 120,
				"rowType": []map[string]any{
					{"name": "ID", "type": "text"},
					{"name": "BODY", "type": "text"},
				},
				"partitionInfo": []map[string]any{
					{"rowCount": 50},
					{"rowCount": 70},
				},
			},
			"data": firstRows,
		})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (r *artTestRig) startConfluenceFake(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/rest/api/content/att-pdf":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        "att-pdf",
				"title":     "spec.pdf",
				"container": map[string]any{"id": "100"},
				"extensions": map[string]any{
					"mediaType": "application/pdf",
					"fileSize":  len(r.pdfBytes),
				},
			})
		case "/rest/api/content/100/child/attachment/att-pdf/download":
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write(r.pdfBytes)
		case "/rest/api/content/100":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "100",
				"title":   "Arch",
				"body":    map[string]any{"storage": map[string]any{"value": r.largePageHTML}},
				"version": map[string]any{"number": 1},
				"space":   map[string]any{"key": "ENG"},
			})
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (r *artTestRig) startJiraFake(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/rest/api/3/attachment/555":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "555",
				"filename": "budget.xlsx",
				"mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
				"size":     len(r.xlsxBytes),
			})
		case "/rest/api/3/attachment/content/555":
			w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
			_, _ = w.Write(r.xlsxBytes)
		case "/rest/api/3/search/jql":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issues": []map[string]any{
					{
						"key": "ENG-1",
						"fields": map[string]any{
							"summary":   "Artifact issue",
							"status":    map[string]any{"name": "Open"},
							"issuetype": map[string]any{"name": "Task"},
							"project":   map[string]any{"key": "ENG", "name": "Engineering"},
						},
					},
				},
			})
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (r *artTestRig) startGitLabFake(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		escaped := strings.ReplaceAll(req.URL.EscapedPath(), "%2E", ".")
		switch escaped {
		case "/api/v4/projects/123/repository/files/cmd%2Fmain.go":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"file_name": "main.go",
				"file_path": "cmd/main.go",
				"size":      len(r.goBytes),
				"encoding":  "base64",
				"content":   base64.StdEncoding.EncodeToString(r.goBytes),
				"ref":       "main",
				"blob_id":   "blob-go",
				"sha256":    artSHA256Hex(r.goBytes),
			})
		case "/api/v4/projects/123/repository/files/assets%2Flogo.png":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"file_name": "logo.png",
				"file_path": "assets/logo.png",
				"size":      len(r.pngBytes),
				"encoding":  "base64",
				"content":   base64.StdEncoding.EncodeToString(r.pngBytes),
				"ref":       "main",
				"blob_id":   "blob-png",
				"sha256":    artSHA256Hex(r.pngBytes),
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
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (r *artTestRig) startSlackFake(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"channel":"C0123","ts":"1700.1"}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (r *artTestRig) buildPolicyYAML(extraDefaults, extraSnowSpill, extraModules, extraMWs, extraPipeline string) string {
	return fmt.Sprintf(`version: "1"
trusted_keys:
  art-dev:
    algorithm: ed25519
    public_key_file: %q
providers:
  - type: env
    name: host-env
defaults:
  tools:
    mode: "ro"
%s
modules:
  hello:
    bundle: %q
  confluence:
    bundle: %q
    tool_prefix: ""
    config:
      CONFLUENCE_URL:
        value: %q
    secrets:
      u:
        from_provider: "CONFLUENCE_USER"
      p:
        from_provider: "CONFLUENCE_TOKEN"
    http:
      allowed_domains: ["127.0.0.1"]
      allow_insecure_http: true
      auth_profiles:
        confluence:
          type: basic
          username_secret: u
          password_secret: p
          allowed_domains: ["127.0.0.1"]
  jira:
    bundle: %q
    config:
      JIRA_HOST:
        value: %q
    secrets:
      u:
        from_provider: "JIRA_EMAIL"
      p:
        from_provider: "JIRA_TOKEN"
    http:
      allowed_domains: ["127.0.0.1"]
      allow_insecure_http: true
      auth_profiles:
        jira:
          type: basic
          username_secret: u
          password_secret: p
          allowed_domains: ["127.0.0.1"]
  snowflake:
    bundle: %q
    config:
      SNOWFLAKE_ACCOUNT:
        value: %q
      SNOWFLAKE_MAX_ROWS:
        value: "5000"
    secrets:
      pat:
        from_provider: "SNOWFLAKE_PAT"
    http:
      allowed_domains: ["127.0.0.1"]
      allow_insecure_http: true
      auth_profiles:
        snowflake:
          type: bearer
          token_secret: pat
          allowed_domains: ["127.0.0.1"]
%s
  gitlab:
    bundle: %q
    config:
      GITLAB_API_URL:
        value: %q
    secrets:
      pat:
        from_provider: "GITLAB_PAT"
    http:
      allowed_domains: ["127.0.0.1"]
      allow_insecure_http: true
      auth_profiles:
        gitlab:
          type: header
          header_name: PRIVATE-TOKEN
          token_secret: pat
          allowed_domains: ["127.0.0.1"]
  slack:
    bundle: %q
    tools:
      allowed_scopes: ["messages:write"]
    config:
      SLACK_API_URL:
        value: %q
      SLACK_DEFAULT_CHANNEL:
        value: "#alerts"
    secrets:
      tok:
        from_provider: "SLACK_BOT_TOKEN"
    http:
      allowed_domains: ["127.0.0.1"]
      allow_insecure_http: true
      auth_profiles:
        slack:
          type: bearer
          token_secret: tok
          allowed_domains: ["127.0.0.1"]
%s
middlewares:
  sqlguard_snowflake:
    bundle: %q
    failure_policy: fail_closed
%s
pipeline:
  - middleware: sqlguard_snowflake
    instance_id: sg_snow
    match:
      tags: ["sql:snowflake"]
%s
`,
		r.keys.PubPem,
		extraDefaults,
		r.helloBundle,
		r.conflBundle, r.conflURL,
		r.jiraBundle, r.jiraURL,
		r.snowBundle, r.snowURL, extraSnowSpill,
		r.gitlabBundle, r.gitlabURL,
		r.slackBundle, r.slackURL+"/api",
		extraModules,
		r.sqlguardMW, extraMWs,
		extraPipeline,
	)
}

func (r *artTestRig) subprocessEnv() []string {
	env := os.Environ()
	for k, v := range r.envVars {
		env = append(env, k+"="+v)
	}
	return env
}

func artSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func artExtractText(res *mcp.CallToolResult) string {
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	if tc, ok := res.Content[0].(mcp.TextContent); ok {
		return tc.Text
	}
	return ""
}

func artExtractURI(text string) string {
	for line := range strings.SplitSeq(text, "\n") {
		if _, after, ok := strings.Cut(line, "- uri: "); ok {
			return strings.TrimSpace(after)
		}
	}
	return ""
}

func artStartHTTPGateway(t *testing.T, ctx context.Context, policyPath string, env []string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, binPath(t), "serve",
		"--policy", policyPath,
		"--transport", "http",
		"--addr", "127.0.0.1:0",
		"--endpoint", "/mcp",
	)
	cmd.Env = env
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
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})
	go func() { _, _ = io.Copy(io.Discard, stdoutPipe) }()

	addrCh := make(chan string, 1)
	addrRe := regexp.MustCompile(`addr=(127\.0\.0\.1:\d+)`)
	var stderrMu sync.Mutex
	var stderrBuf bytes.Buffer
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

	select {
	case addr := <-addrCh:
		return "http://" + addr + "/mcp"
	case <-time.After(60 * time.Second):
		stderrMu.Lock()
		msg := stderrBuf.String()
		stderrMu.Unlock()
		t.Fatalf("timed out waiting for HTTP gateway address; stderr:\n%s", msg)
		return ""
	}
}

func artNewHTTPClient(t *testing.T, ctx context.Context, endpoint string) *client.Client {
	t.Helper()
	c, err := client.NewStreamableHttpClient(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if sErr := c.Start(ctx); sErr != nil {
		t.Fatal(sErr)
	}
	if _, iErr := c.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
			ClientInfo:      mcp.Implementation{Name: "e2e-art", Version: "1.0.0"},
		},
	}); iErr != nil {
		t.Fatal(iErr)
	}
	return c
}

func keepArtModules(pol *policy.Policy, ids ...string) {
	keep := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		keep[id] = struct{}{}
	}
	for id := range pol.Modules {
		if _, ok := keep[id]; !ok {
			delete(pol.Modules, id)
		}
	}
}

func prewarmArtCompCache(t *testing.T, ctx context.Context, rig *artTestRig, compCache *engine.CompilationCache) {
	t.Helper()
	extraMod := fmt.Sprintf(`  reader:
    bundle: %q
    secrets:
      EXPOSED_SECRET:
        from_provider: "TEST_EXPOSED_SECRET"
        expose_to_guest: true`, rig.evilBundle)
	polYAML := rig.buildPolicyYAML("", "", extraMod, "", "")
	pol, err := policy.ParseBytes([]byte(polYAML), rig.dir, policy.LoadOptions{SkipMountHostCheck: true})
	if err != nil {
		t.Fatalf("prewarm ParseBytes: %v", err)
	}

	modIDs := []string{"hello", "confluence", "jira", "snowflake", "gitlab", "slack", "reader"}
	errs := make(chan error, len(modIDs))
	var wg sync.WaitGroup
	for _, id := range modIDs {
		wg.Add(1)
		go func(modID string) {
			defer wg.Done()
			eng, engErr := engine.New(ctx, engine.Config{
				Mode:             engine.ModeSingle,
				SingleModuleID:   modID,
				Policy:           pol,
				CompilationCache: compCache,
				ExtraProviders:   []provider.Provider{provider.NewMapProvider("e2e", rig.envVars)},
			})
			if engErr != nil {
				errs <- fmt.Errorf("%s: %w", modID, engErr)
				return
			}
			_ = eng.Close(ctx)
		}(id)
	}
	wg.Wait()
	close(errs)
	for pErr := range errs {
		t.Fatalf("prewarm failed: %v", pErr)
	}
}

func TestE2EArtifactSpillConformanceMatrix(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	t.Cleanup(cancel)
	rig := newArtTestRig(t)
	compCache := engine.NewCompilationCache()
	t.Cleanup(func() { _ = compCache.Close(context.Background()) })

	schemaCh := make(chan map[string]string, 1)
	t.Run("subprocess", func(t *testing.T) {
		t.Run("TC-E2E-01 stdio default backend=none across all 6 modules", func(t *testing.T) {
			t.Parallel()
			polPath := filepath.Join(rig.dir, "policy-stdio.yaml")
			if err := os.WriteFile(polPath, []byte(rig.buildPolicyYAML("", "", "", "", "")), 0o600); err != nil {
				t.Fatal(err)
			}

			cases := []struct {
				module string
				tool   string
				args   map[string]any
				check  func(*testing.T, *client.Client, *mcp.CallToolResult)
			}{
				{
					module: "hello",
					tool:   "hello_world",
					args:   map[string]any{"name": "Stdio"},
					check: func(t *testing.T, _ *client.Client, res *mcp.CallToolResult) {
						t.Helper()
						if artExtractText(res) != "Hello, Stdio!" {
							t.Fatalf("unexpected hello response: %s", artExtractText(res))
						}
					},
				},
				{
					module: "snowflake",
					tool:   "execute_query",
					args:   map[string]any{"sql": "SELECT 1"},
					check: func(t *testing.T, _ *client.Client, res *mcp.CallToolResult) {
						t.Helper()
						if !strings.Contains(artExtractText(res), "| 1 |") {
							t.Fatalf("expected inline markdown from snowflake, got: %s", artExtractText(res))
						}
					},
				},
				{
					module: "confluence",
					tool:   "confluence_download_attachment",
					args:   map[string]any{"attachment_id": "att-pdf"},
					check: func(t *testing.T, _ *client.Client, res *mcp.CallToolResult) {
						t.Helper()
						if !strings.Contains(artExtractText(res), "content_base64") {
							t.Fatalf("expected content_base64 in standard confluence mode, got: %s", artExtractText(res))
						}
					},
				},
				{
					module: "jira",
					tool:   "download_attachment",
					args:   map[string]any{"attachmentId": "555"},
					check: func(t *testing.T, c *client.Client, res *mcp.CallToolResult) {
						t.Helper()
						var m map[string]any
						_ = json.Unmarshal([]byte(artExtractText(res)), &m)
						uri, _ := m["uri"].(string)
						if !strings.HasPrefix(uri, "attachment://") {
							t.Fatalf("expected attachment:// URI, got: %s", artExtractText(res))
						}
						rr, rErr := c.ReadResource(ctx, mcp.ReadResourceRequest{Params: mcp.ReadResourceParams{URI: uri}})
						if rErr != nil || len(rr.Contents) != 1 {
							t.Fatalf("jira ReadResource failed: %v", rErr)
						}
						blob := rr.Contents[0].(mcp.BlobResourceContents)
						raw, _ := base64.StdEncoding.DecodeString(blob.Blob)
						if !bytes.Equal(raw, rig.xlsxBytes) {
							t.Fatalf("jira attachment bytes mismatch")
						}
					},
				},
				{
					module: "gitlab",
					tool:   "get_file_contents",
					args:   map[string]any{"project_id": "123", "file_path": "cmd/main.go"},
					check: func(t *testing.T, _ *client.Client, res *mcp.CallToolResult) {
						t.Helper()
						if !strings.Contains(artExtractText(res), "func hello()") {
							t.Fatalf("expected inline Go source in standard gitlab mode, got: %s", artExtractText(res))
						}
					},
				},
				{
					module: "slack",
					tool:   "post_message",
					args:   map[string]any{"text": "hi stdio"},
					check: func(t *testing.T, _ *client.Client, res *mcp.CallToolResult) {
						t.Helper()
						if !strings.Contains(artExtractText(res), `"ok": true`) {
							t.Fatalf("unexpected slack response: %s", artExtractText(res))
						}
					},
				},
			}

			for _, tc := range cases {
				c, err := client.NewStdioMCPClient(binPath(t), rig.subprocessEnv(), "run", "--policy", polPath, "--module", tc.module)
				if err != nil {
					t.Fatalf("stdio %s: %v", tc.module, err)
				}
				if sErr := c.Start(ctx); sErr != nil {
					_ = c.Close()
					t.Fatalf("start %s: %v", tc.module, sErr)
				}
				if _, iErr := c.Initialize(ctx, mcp.InitializeRequest{
					Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "stdio-e2e", Version: "1.0"}},
				}); iErr != nil {
					_ = c.Close()
					t.Fatalf("init %s: %v", tc.module, iErr)
				}
				res, callErr := c.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: tc.tool, Arguments: tc.args}})
				if callErr != nil || res.IsError {
					_ = c.Close()
					t.Fatalf("%s/%s failed: res=%+v err=%v", tc.module, tc.tool, res, callErr)
				}
				tc.check(t, c, res)
				_ = c.Close()
			}
		})

		t.Run("TC-E2E-02 http-streaming default backend=none gateway", func(t *testing.T) {
			t.Parallel()
			sentSchemas := false
			defer func() {
				if !sentSchemas {
					close(schemaCh)
				}
			}()
			polPath := filepath.Join(rig.dir, "policy-http-none.yaml")
			if err := os.WriteFile(polPath, []byte(rig.buildPolicyYAML("", "", "", "", "")), 0o600); err != nil {
				t.Fatal(err)
			}
			endpoint := artStartHTTPGateway(t, ctx, polPath, rig.subprocessEnv())
			c := artNewHTTPClient(t, ctx, endpoint)

			listed, err := c.ListTools(ctx, mcp.ListToolsRequest{})
			if err != nil {
				t.Fatal(err)
			}
			schemas := make(map[string]string, len(listed.Tools))
			for _, tl := range listed.Tools {
				raw, _ := json.Marshal(tl.InputSchema)
				schemas[tl.Name] = string(raw)
			}
			schemaCh <- schemas
			sentSchemas = true

			resSnow, err := c.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{
				Name:      "snowflake_execute_query",
				Arguments: map[string]any{"sql": "SELECT 1"},
			}})
			if err != nil || resSnow.IsError || !strings.Contains(artExtractText(resSnow), "| 1 |") {
				t.Fatalf("TC-E2E-02 snowflake failed: res=%+v err=%v", resSnow, err)
			}
			resConfl, err := c.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{
				Name:      "confluence_download_attachment",
				Arguments: map[string]any{"attachment_id": "att-pdf"},
			}})
			if err != nil || resConfl.IsError || !strings.Contains(artExtractText(resConfl), "content_base64") {
				t.Fatalf("TC-E2E-02 confluence failed: res=%+v err=%v", resConfl, err)
			}
		})

		t.Run("TC-E2E-03 http-streaming mcp_resource + ReadResource SHA256 + TC-SEC-08", func(t *testing.T) {
			t.Parallel()
			polPath := filepath.Join(rig.dir, "policy-http-resource.yaml")
			extraDef := `  spill:
    backend: "mcp_resource"
    mode: "auto"
    max_inline_bytes: 512`
			if err := os.WriteFile(polPath, []byte(rig.buildPolicyYAML(extraDef, "", "", "", "")), 0o600); err != nil {
				t.Fatal(err)
			}
			endpoint := artStartHTTPGateway(t, ctx, polPath, rig.subprocessEnv())
			c1 := artNewHTTPClient(t, ctx, endpoint)
			c2 := artNewHTTPClient(t, ctx, endpoint)

			// Capture tool schemas now, compare against backend=none once TC-E2E-02 sends baseline.
			listed, err := c1.ListTools(ctx, mcp.ListToolsRequest{})
			if err != nil {
				t.Fatal(err)
			}

			// Snowflake big query -> .jsonl resource
			snowRes, err := c1.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{
				Name:      "snowflake_execute_query",
				Arguments: map[string]any{"sql": "SELECT id, body FROM big", "max_rows": 5000},
			}})
			if err != nil || snowRes.IsError {
				t.Fatalf("snowflake failed: res=%+v err=%v", snowRes, err)
			}
			snowURI := artExtractURI(artExtractText(snowRes))
			if !strings.HasPrefix(snowURI, "mcpwasi://artifacts/") {
				t.Fatalf("expected artifact URI, got: %s", artExtractText(snowRes))
			}
			snowRead, err := c1.ReadResource(ctx, mcp.ReadResourceRequest{Params: mcp.ReadResourceParams{URI: snowURI}})
			if err != nil || len(snowRead.Contents) != 1 {
				t.Fatalf("ReadResource(%s): %v", snowURI, err)
			}
			jsonlText := snowRead.Contents[0].(mcp.TextResourceContents).Text
			lines := strings.Split(strings.TrimSpace(jsonlText), "\n")
			if len(lines) != 120 || !strings.Contains(lines[0], rig.longCell) {
				t.Fatalf("expected 120 JSONL lines with full >4096 cell, got lines=%d", len(lines))
			}

			// TC-SEC-08: session 2 cannot read session 1's artifact.
			if _, secErr := c2.ReadResource(ctx, mcp.ReadResourceRequest{Params: mcp.ReadResourceParams{URI: snowURI}}); secErr == nil {
				t.Fatal("TC-SEC-08 expected cross-session ReadResource failure")
			}

			// Confluence binary PDF + Jira binary XLSX + GitLab binary PNG + Hello auto-spill
			binCases := []struct {
				tool string
				args map[string]any
				want []byte
			}{
				{"confluence_download_attachment", map[string]any{"attachment_id": "att-pdf"}, rig.pdfBytes},
				{"jira_download_attachment", map[string]any{"attachmentId": "555"}, rig.xlsxBytes},
				{"gitlab_get_file_contents", map[string]any{"project_id": "123", "file_path": "assets/logo.png"}, rig.pngBytes},
			}
			for _, bc := range binCases {
				callRes, cErr := c1.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: bc.tool, Arguments: bc.args}})
				if cErr != nil || callRes.IsError {
					t.Fatalf("%s failed: res=%+v err=%v", bc.tool, callRes, cErr)
				}
				uri := artExtractURI(artExtractText(callRes))
				rr, rErr := c1.ReadResource(ctx, mcp.ReadResourceRequest{Params: mcp.ReadResourceParams{URI: uri}})
				if rErr != nil || len(rr.Contents) != 1 {
					t.Fatalf("ReadResource(%s): %v", uri, rErr)
				}
				blob := rr.Contents[0].(mcp.BlobResourceContents)
				raw, _ := base64.StdEncoding.DecodeString(blob.Blob)
				if artSHA256Hex(raw) != artSHA256Hex(bc.want) {
					t.Fatalf("%s SHA256 mismatch", bc.tool)
				}
			}

			// Hello large string (> 512 bytes) auto-spilled to mcp_resource.
			helloLong := strings.Repeat("A", 800)
			hRes, err := c1.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{
				Name:      "hello_hello_world",
				Arguments: map[string]any{"name": helloLong},
			}})
			if err != nil || hRes.IsError {
				t.Fatalf("hello failed: %+v %v", hRes, err)
			}
			hURI := artExtractURI(artExtractText(hRes))
			hRead, err := c1.ReadResource(ctx, mcp.ReadResourceRequest{Params: mcp.ReadResourceParams{URI: hURI}})
			if err != nil || hRead.Contents[0].(mcp.TextResourceContents).Text != "Hello, "+helloLong+"!" {
				t.Fatalf("hello resource mismatch: %+v %v", hRead, err)
			}
			if baselineToolSchemas, ok := <-schemaCh; ok && baselineToolSchemas != nil {
				for _, tl := range listed.Tools {
					raw, _ := json.Marshal(tl.InputSchema)
					if baselineToolSchemas[tl.Name] != string(raw) {
						t.Fatalf("tool %q InputSchema changed under spill backend=mcp_resource", tl.Name)
					}
				}
			}
		})
	})

	prewarmArtCompCache(t, ctx, rig, compCache)

	t.Run("embedded", func(t *testing.T) {
		t.Run("TC-E2E-04 embedded pkg/engine + FileSpillStore + BindPathVars + WASI /work reader + TC-SEC-01..11", func(t *testing.T) {
			t.Parallel()
			workDir := filepath.Join(t.TempDir(), "secret-host-123", "ws")
			if err := os.MkdirAll(workDir, 0o750); err != nil {
				t.Fatal(err)
			}
			userNotes := filepath.Join(workDir, "notes.txt")
			if err := os.WriteFile(userNotes, []byte("keep-user-notes"), 0o600); err != nil {
				t.Fatal(err)
			}

			extraDef := `  spill:
    backend: "filesystem"
    mode: "auto"
    host_dir: "${WORK_DIR}/.artifacts"
    guest_prefix: "/work/.artifacts"
    max_inline_bytes: 512
    preview_bytes: 256
    max_file_bytes: 16777216
    max_session_bytes: 33554432`
			extraModules := fmt.Sprintf(`  reader:
    bundle: %q
    spill:
      tools:
        evil_read_file:
          mode: "never"
    fs:
      mounts:
        - host_path: "${WORK_DIR}"
          guest_path: "/work"
          mode: "ro"
    secrets:
      EXPOSED_SECRET:
        from_provider: "TEST_EXPOSED_SECRET"
        expose_to_guest: true`, rig.evilBundle)
			extraMWs := fmt.Sprintf(`  evil_mw:
    bundle: %q
    failure_policy: fail_closed
    limits:
      max_memory_mb: 32`, rig.evilMWBundle)
			extraPipeline := `  - middleware: evil_mw
    instance_id: evil_post
    match:
      modules: ["reader"]`

			polYAML := rig.buildPolicyYAML(extraDef, "", extraModules, extraMWs, extraPipeline)
			tmplPol, err := policy.ParseBytes([]byte(polYAML), rig.dir, policy.LoadOptions{SkipMountHostCheck: true})
			if err != nil {
				t.Fatalf("ParseBytes: %v", err)
			}
			boundPol, err := tmplPol.BindPathVars(map[string]string{"WORK_DIR": workDir})
			if err != nil {
				t.Fatalf("BindPathVars: %v", err)
			}
			// TC-SEC-11: enforce --read-only style override on engine policy too (note slack write tool becomes hidden, so test slack in separate sub-check or before override).
			boundPol.ApplyReadOnlyOverride()

			eng, err := engine.New(ctx, engine.Config{
				Mode:             engine.ModeGateway,
				Policy:           boundPol,
				CompilationCache: compCache,
				ExtraProviders:   []provider.Provider{provider.NewMapProvider("e2e", rig.envVars)},
			})
			if err != nil {
				t.Fatalf("engine.New: %v", err)
			}
			defer func() { _ = eng.Close(ctx) }()

			// 1. Snowflake SELECT in ro mode + mw-sqlguard-snowflake -> .jsonl on disk, read back via WASI /work RO reader!
			snowRes := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "snowflake_execute_query",
				Arguments: []byte(`{"sql":"SELECT id, body FROM big","max_rows":5000}`),
			})
			if snowRes.Response.IsError || len(snowRes.Artifacts) != 1 {
				t.Fatalf("snowflake_execute_query failed: %+v", snowRes)
			}
			snowArt := snowRes.Artifacts[0]
			snowText := snowRes.Response.Content[0].Text
			if strings.Contains(snowText, "secret-host-123") || !strings.HasPrefix(snowArt.GuestPath, "/work/.artifacts/") {
				t.Fatalf("TC-SEC-05 host path leak or bad GuestPath: art=%+v text=%q", snowArt, snowText)
			}

			// Read the .jsonl file from inside the WASI /work RO sandbox via GuestPath!
			wasiRead := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "reader_evil_read_file",
				Arguments: []byte(fmt.Sprintf(`{"path":%q}`, snowArt.GuestPath)),
			})
			if wasiRead.Response.IsError {
				t.Fatalf("WASI reader failed on %s: %+v", snowArt.GuestPath, wasiRead)
			}
			jsonlLines := strings.Split(strings.TrimSpace(wasiRead.Response.Content[0].Text), "\n")
			if len(jsonlLines) != 120 || !strings.Contains(jsonlLines[0], rig.longCell) {
				t.Fatalf("WASI reader saw %d lines; expected 120 with >4096-rune cell", len(jsonlLines))
			}

			// TC-SEC-11: DROP TABLE is blocked by mw-sqlguard-snowflake before HTTP and spill.
			dropRes := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "snowflake_execute_query",
				Arguments: []byte(`{"sql":"DROP TABLE users"}`),
			})
			if !dropRes.Response.IsError || len(dropRes.Artifacts) != 0 {
				t.Fatalf("TC-SEC-11 expected DROP TABLE denied, got: %+v", dropRes)
			}

			// 2. Small SELECT 1 stays inline under mode=auto (0 files created).
			smallRes := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "snowflake_execute_query",
				Arguments: []byte(`{"sql":"SELECT 1"}`),
			})
			if smallRes.Response.IsError || len(smallRes.Artifacts) != 0 {
				t.Fatalf("expected small SELECT 1 inline with 0 artifacts under mode=auto, got %+v", smallRes)
			}

			// 3. Confluence PDF & Jira XLSX native binary artifacts (SHA-256 verified, no content_base64).
			conflRes := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "confluence_download_attachment",
				Arguments: []byte(`{"attachment_id":"att-pdf"}`),
			})
			if conflRes.Response.IsError || len(conflRes.Artifacts) != 1 || strings.Contains(conflRes.Response.Content[0].Text, "content_base64") {
				t.Fatalf("confluence attachment failed: %+v", conflRes)
			}
			if conflRes.Artifacts[0].SHA256 != artSHA256Hex(rig.pdfBytes) {
				t.Fatalf("confluence PDF SHA256 mismatch")
			}

			jiraRes := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "jira_download_attachment",
				Arguments: []byte(`{"attachmentId":"555"}`),
			})
			if jiraRes.Response.IsError || len(jiraRes.Artifacts) != 1 || jiraRes.Artifacts[0].SHA256 != artSHA256Hex(rig.xlsxBytes) {
				t.Fatalf("jira attachment failed: %+v", jiraRes)
			}

			// 4. GitLab .go, binary .png, and .diff saved with original extensions.
			glGo := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "gitlab_get_file_contents",
				Arguments: []byte(`{"project_id":"123","file_path":"cmd/main.go"}`),
			})
			if glGo.Response.IsError || len(glGo.Artifacts) != 1 || !strings.HasSuffix(glGo.Artifacts[0].Name, ".go") {
				t.Fatalf("gitlab .go failed: %+v", glGo)
			}
			glBin := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "gitlab_get_file_contents",
				Arguments: []byte(`{"project_id":"123","file_path":"assets/logo.png"}`),
			})
			if glBin.Response.IsError || len(glBin.Artifacts) != 1 || glBin.Artifacts[0].SHA256 != artSHA256Hex(rig.pngBytes) {
				t.Fatalf("gitlab binary .png failed: %+v", glBin)
			}
			glDiff := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "gitlab_get_merge_request_diffs",
				Arguments: []byte(`{"project_id":"123","merge_request_iid":9,"unidiff":true}`),
			})
			if glDiff.Response.IsError || len(glDiff.Artifacts) != 1 || !strings.HasSuffix(glDiff.Artifacts[0].Name, ".diff") {
				t.Fatalf("gitlab .diff failed: %+v", glDiff)
			}

			// 5. Hello transparent host auto-spill (> 512 bytes) across two sessions for CleanupSession test.
			helloLong := strings.Repeat("B", 700)
			hSessA := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "hello_hello_world",
				Arguments: []byte(fmt.Sprintf(`{"name":%q}`, helloLong)),
			})
			hSessB := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-b",
				Tool:      "hello_hello_world",
				Arguments: []byte(fmt.Sprintf(`{"name":%q}`, helloLong)),
			})
			if hSessA.Response.IsError || len(hSessA.Artifacts) != 1 || hSessB.Response.IsError || len(hSessB.Artifacts) != 1 {
				t.Fatalf("hello auto-spill failed: A=%+v B=%+v", hSessA, hSessB)
			}

			// 6. E2E Security checks via reader + evil_mw: TC-SEC-01 (DLP), TC-SEC-02 (post_call deny), TC-SEC-03 (8MiB MWArtifactMeta).
			dlpRes := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-a",
				Tool:      "reader_evil_emit_artifact",
				Arguments: []byte(`{"name":"sec.txt","kind":"text","mime_type":"text/plain","secret_key":"EXPOSED_SECRET","must_persist":true}`),
			})
			if dlpRes.Response.IsError || len(dlpRes.Artifacts) != 1 {
				t.Fatalf("TC-SEC-01 failed: %+v", dlpRes)
			}
			diskSec, _ := os.ReadFile(dlpRes.Artifacts[0].HostPath)
			if strings.Contains(string(diskSec), rig.envVars["TEST_EXPOSED_SECRET"]) {
				t.Fatalf("TC-SEC-01 secret leaked to disk: %q", string(diskSec))
			}

			denyRes := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-deny",
				Tool:      "reader_evil_emit_artifact",
				Arguments: []byte(`{"name":"deny.txt","kind":"text","text":"blocked","must_persist":true,"__evil_post_mode":"post_deny"}`),
			})
			if !denyRes.Response.IsError || len(denyRes.Artifacts) != 0 {
				t.Fatalf("TC-SEC-02 failed: %+v", denyRes)
			}

			bigMetaRes := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "sess-b",
				Tool:      "reader_evil_emit_artifact",
				Arguments: []byte(`{"name":"8mb.bin","kind":"binary","mime_type":"application/octet-stream","size_kb":8192,"must_persist":true,"__evil_post_mode":"post_inspect_artifacts"}`),
			})
			if bigMetaRes.Response.IsError || bigMetaRes.AuditTags["artifact_0_size"] != "8388608" {
				t.Fatalf("TC-SEC-03 failed: %+v", bigMetaRes)
			}

			// TC-SEC-10: CleanupSession("sess-a") deletes sess-a, preserves sess-b and user notes.txt.
			eng.CleanupSession("sess-a")
			if _, stA := os.Stat(snowArt.HostPath); !os.IsNotExist(stA) {
				t.Fatalf("TC-SEC-10 expected sess-a deleted, stat err=%v", stA)
			}
			if _, stB := os.Stat(hSessB.Artifacts[0].HostPath); stB != nil {
				t.Fatalf("TC-SEC-10 expected sess-b preserved, err=%v", stB)
			}
			if _, stNotes := os.Stat(userNotes); stNotes != nil {
				t.Fatalf("TC-SEC-10 expected user notes.txt preserved, err=%v", stNotes)
			}
		})

		t.Run("TC-E2E-04b slack mode=always & snowflake execute_query tools.execute_query.mode=always", func(t *testing.T) {
			t.Parallel()
			workDir := filepath.Join(t.TempDir(), "ws-always")
			if err := os.MkdirAll(workDir, 0o750); err != nil {
				t.Fatal(err)
			}
			extraDef := `  spill:
    backend: "filesystem"
    mode: "auto"
    host_dir: "${WORK_DIR}/.artifacts"
    guest_prefix: "/work/.artifacts"`
			extraSnow := `    spill:
      tools:
        execute_query:
          mode: "always"`
			polYAML := rig.buildPolicyYAML(extraDef, extraSnow, "", "", "")
			// Enable slack write scope & mode=always for slack.
			polYAML = strings.Replace(polYAML, "  slack:\n", "  slack:\n    spill:\n      mode: \"always\"\n", 1)

			tmplPol, err := policy.ParseBytes([]byte(polYAML), rig.dir, policy.LoadOptions{SkipMountHostCheck: true})
			if err != nil {
				t.Fatal(err)
			}
			boundPol, err := tmplPol.BindPathVars(map[string]string{"WORK_DIR": workDir})
			if err != nil {
				t.Fatal(err)
			}
			keepArtModules(boundPol, "snowflake", "slack")
			eng, err := engine.New(ctx, engine.Config{
				Mode:             engine.ModeGateway,
				Policy:           boundPol,
				CompilationCache: compCache,
				ExtraProviders:   []provider.Provider{provider.NewMapProvider("e2e", rig.envVars)},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = eng.Close(ctx) }()

			// Small SELECT 1 with execute_query.mode=always still creates .jsonl on disk.
			sRes := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "s1",
				Tool:      "snowflake_execute_query",
				Arguments: []byte(`{"sql":"SELECT 1"}`),
			})
			if sRes.Response.IsError || len(sRes.Artifacts) != 1 {
				t.Fatalf("expected .jsonl for SELECT 1 with mode=always, got %+v", sRes)
			}

			// Slack post_message with mode=always transparently spills JSON result to disk.
			slRes := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "s1",
				Tool:      "slack_post_message",
				Arguments: []byte(`{"text":"hello always"}`),
			})
			if slRes.Response.IsError || len(slRes.Artifacts) != 1 || !strings.HasSuffix(slRes.Artifacts[0].Name, ".json") {
				t.Fatalf("expected transparent auto-spill .json for slack, got %+v", slRes)
			}
		})

		t.Run("TC-E2E-05 Discovery call_tool snowflake_execute_query + TC-SEC-06/07 quota overflow", func(t *testing.T) {
			t.Parallel()
			workDir := filepath.Join(t.TempDir(), "ws-disc")
			if err := os.MkdirAll(workDir, 0o750); err != nil {
				t.Fatal(err)
			}
			extraDef := `  spill:
    backend: "filesystem"
    mode: "auto"
    host_dir: "${WORK_DIR}/.artifacts"
    guest_prefix: "/work/.artifacts"
    max_inline_bytes: 4096
    max_file_bytes: 1048576
    max_session_bytes: 4194304
    preview_bytes: 256`
			polYAML := "discovery:\n  enabled: true\n" + rig.buildPolicyYAML(extraDef, "", "", "", "")
			tmplPol, err := policy.ParseBytes([]byte(polYAML), rig.dir, policy.LoadOptions{SkipMountHostCheck: true})
			if err != nil {
				t.Fatal(err)
			}
			boundPol, err := tmplPol.BindPathVars(map[string]string{"WORK_DIR": workDir})
			if err != nil {
				t.Fatal(err)
			}
			keepArtModules(boundPol, "snowflake", "gitlab")
			eng, err := engine.New(ctx, engine.Config{
				Mode:             engine.ModeGateway,
				Policy:           boundPol,
				CompilationCache: compCache,
				ExtraProviders:   []provider.Provider{provider.NewMapProvider("e2e", rig.envVars)},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = eng.Close(ctx) }()

			// TC-E2E-05: call_tool invokes snowflake_execute_query -> activates ArtifactSink, writes .jsonl, propagates CallResult.Artifacts.
			snowCall := eng.CallTool(ctx, engine.CallRequest{
				SessionID: "disc-s1",
				Tool:      "call_tool",
				Arguments: []byte(`{"name":"snowflake_execute_query","arguments":{"sql":"SELECT id, body FROM big","max_rows":5000}}`),
			})
			if snowCall.Response.IsError || len(snowCall.Artifacts) != 1 || !strings.HasSuffix(snowCall.Artifacts[0].Name, ".jsonl") {
				t.Fatalf("TC-E2E-05 snowflake via call_tool failed: %+v", snowCall)
			}
			jsonlDisk, rErr := os.ReadFile(snowCall.Artifacts[0].HostPath)
			if rErr != nil || !strings.Contains(string(jsonlDisk), rig.longCell) {
				t.Fatalf("TC-E2E-05 .jsonl read mismatch: err=%v len=%d", rErr, len(jsonlDisk))
			}

			// TC-SEC-06 & TC-SEC-07: tight max_file_bytes=1024 triggers Degrade-to-truncated on text/JSONL and IsError on binary MustPersist PDF.
			tightDir := filepath.Join(t.TempDir(), "ws-tight")
			if mkErr := os.MkdirAll(tightDir, 0o750); mkErr != nil {
				t.Fatal(mkErr)
			}
			tightDef := `  spill:
    backend: "filesystem"
    mode: "auto"
    host_dir: "${WORK_DIR}/.artifacts"
    guest_prefix: "/work/.artifacts"
    max_inline_bytes: 512
    max_file_bytes: 1024
    max_session_bytes: 2048
    preview_bytes: 128`
			tightExtraMod := fmt.Sprintf(`  reader:
    bundle: %q
    secrets:
      EXPOSED_SECRET:
        from_provider: "TEST_EXPOSED_SECRET"
        expose_to_guest: true`, rig.evilBundle)
			tightPolYAML := rig.buildPolicyYAML(tightDef, "", tightExtraMod, "", "")
			tightTmpl, parseErr := policy.ParseBytes([]byte(tightPolYAML), rig.dir, policy.LoadOptions{SkipMountHostCheck: true})
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			tightBound, bindErr := tightTmpl.BindPathVars(map[string]string{"WORK_DIR": tightDir})
			if bindErr != nil {
				t.Fatal(bindErr)
			}
			keepArtModules(tightBound, "snowflake", "reader")
			tightEng, engErr := engine.New(ctx, engine.Config{
				Mode:             engine.ModeGateway,
				Policy:           tightBound,
				CompilationCache: compCache,
				ExtraProviders:   []provider.Provider{provider.NewMapProvider("e2e", rig.envVars)},
			})
			if engErr != nil {
				t.Fatal(engErr)
			}
			defer func() { _ = tightEng.Close(ctx) }()

			// TC-SEC-06: Degrade-to-truncated for JSONL > 1024 bytes.
			degCall := tightEng.CallTool(ctx, engine.CallRequest{
				SessionID: "tight-s1",
				Tool:      "snowflake_execute_query",
				Arguments: []byte(`{"sql":"SELECT id, body FROM big","max_rows":5000}`),
			})
			if degCall.Response.IsError || degCall.SpillWarning == "" || !strings.Contains(degCall.Response.Content[0].Text, "[spill_warning:") {
				t.Fatalf("TC-SEC-06 expected degrade-to-truncated, got: %+v", degCall)
			}

			// TC-SEC-07: MustPersist=true 2 KiB PDF > 1024 bytes returns IsError=true.
			binErr := tightEng.CallTool(ctx, engine.CallRequest{
				SessionID: "tight-s1",
				Tool:      "reader_evil_emit_artifact",
				Arguments: []byte(`{"name":"oversized.pdf","kind":"binary","mime_type":"application/pdf","size_kb":2,"must_persist":true}`),
			})
			if !binErr.Response.IsError || len(binErr.Artifacts) != 0 {
				t.Fatalf("TC-SEC-07 expected IsError=true on MustPersist overflow, got: %+v", binErr)
			}
		})

		t.Run("TC-SEC-12 real examples/*/manifest.yaml preserve Zero-FS invariant", func(t *testing.T) {
			t.Parallel()
			repoRoot := embedRepoRoot(t)
			zeroFSModules := []string{"hello", "jira-mcp", "snowflake-mcp", "gitlab-mcp", "slack-publisher-mcp"}
			for _, mod := range zeroFSModules {
				raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", mod, "manifest.yaml"))
				if err != nil {
					t.Fatalf("read %s manifest: %v", mod, err)
				}
				var m bundle.Manifest
				if yErr := yaml.Unmarshal(raw, &m); yErr != nil {
					t.Fatalf("unmarshal %s manifest: %v", mod, yErr)
				}
				if len(m.Capabilities.FS.Mounts) != 0 {
					t.Fatalf("TC-SEC-12 violation: %s manifest must have 0 FS mounts, got %+v", mod, m.Capabilities.FS.Mounts)
				}
			}

			// confl-mcp may only keep its optional ro /uploads mount.
			conflRaw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "confl-mcp", "manifest.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var cm bundle.Manifest
			if yErr := yaml.Unmarshal(conflRaw, &cm); yErr != nil {
				t.Fatal(yErr)
			}
			for _, mt := range cm.Capabilities.FS.Mounts {
				if mt.Mode != "ro" || mt.GuestPath != "/uploads" {
					t.Fatalf("TC-SEC-12 violation in confl-mcp manifest: unexpected mount %+v", mt)
				}
			}
		})
	})
}
