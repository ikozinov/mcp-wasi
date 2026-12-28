package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
	"github.com/ikozinov/mcp-wasi/sdk/guest/wasmhttp"
)

const (
	defaultSearchMaxResults = 50
	maxSearchMaxResults     = 1000
	searchPageSize          = 100
	bulkFetchBatchSize      = 100
)

// Configuration holds non-secret Jira settings injected via mcp_init.
type Configuration struct {
	Host            string
	AttachmentMaxMB int
}

// JiraServer calls Jira REST API v3 backed by wasmhttp Zero-Exposure auth.
type JiraServer struct {
	httpClient         *http.Client
	baseURL            string
	attachmentMaxBytes int64
	attachments        *attachmentStore
}

type apiField struct {
	ID          string   `json:"id"`
	Key         string   `json:"key"`
	Name        string   `json:"name"`
	Custom      bool     `json:"custom"`
	ClauseNames []string `json:"clauseNames"`
	Schema      struct {
		Type string `json:"type"`
	} `json:"schema"`
}

type apiUserAccount struct {
	AccountID string `json:"accountId"`
}

type jqlSearchRequest struct {
	JQL           string   `json:"jql"`
	MaxResults    int      `json:"maxResults,omitempty"`
	Fields        []string `json:"fields,omitempty"`
	NextPageToken string   `json:"nextPageToken,omitempty"`
}

type jqlSearchResponse struct {
	Issues        []json.RawMessage `json:"issues"`
	NextPageToken string            `json:"nextPageToken,omitempty"`
}

type bulkFetchRequest struct {
	IssueIDsOrKeys []string `json:"issueIdsOrKeys"`
	Fields         []string `json:"fields,omitempty"`
}

type bulkFetchResponse struct {
	Issues []apiIssue `json:"issues"`
}

type apiIssue struct {
	ID     string         `json:"id"`
	Key    string         `json:"key"`
	Fields map[string]any `json:"fields"`
}

type bulkIssueResult struct {
	key   string
	issue *apiIssue
	err   error
}

// NewJiraServer creates a Jira MCP server backend.
func NewJiraServer(config *Configuration) (*JiraServer, error) {
	host := strings.TrimSpace(config.Host)
	if host == "" {
		return nil, errors.New("JIRA_HOST is empty")
	}
	baseURL := strings.TrimRight(host, "/")
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		baseURL = "https://" + baseURL
	}

	httpClient := wasmhttp.NewClient(wasmhttp.WithAuthProfile("jira"))

	maxMB := config.AttachmentMaxMB
	if maxMB <= 0 {
		maxMB = defaultAttachmentMaxMB
	}

	return &JiraServer{
		httpClient:         httpClient,
		baseURL:            baseURL,
		attachmentMaxBytes: int64(maxMB) * 1024 * 1024,
		attachments:        newAttachmentStore(),
	}, nil
}

func (js *JiraServer) endpointURL(path string) string {
	return js.baseURL + "/" + strings.TrimLeft(path, "/")
}

func (js *JiraServer) doJSON(ctx context.Context, method, path string, reqBody, out any) (int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, fmt.Errorf("failed to encode request JSON: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, js.endpointURL(path), bodyReader)
	if err != nil {
		return 0, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := js.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		errData, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		msg := strings.TrimSpace(string(errData))
		if msg != "" {
			return resp.StatusCode, fmt.Errorf("jira API returned HTTP %d: %s", resp.StatusCode, msg)
		}
		return resp.StatusCode, fmt.Errorf("jira API returned HTTP %d", resp.StatusCode)
	}

	if out == nil {
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return resp.StatusCode, fmt.Errorf("failed to decode JSON response: %w", err)
	}
	return resp.StatusCode, nil
}

func (js *JiraServer) getWebLink(issueKey string) string {
	return fmt.Sprintf("%s/browse/%s", js.baseURL, issueKey)
}

func splitCSV(value string) []string {
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (js *JiraServer) getIssueByKey(ctx context.Context, issueKey string, fields []string) (*apiIssue, error) {
	path := "rest/api/3/issue/" + url.PathEscape(issueKey)
	if len(fields) > 0 {
		q := url.Values{}
		q.Set("fields", strings.Join(fields, ","))
		path += "?" + q.Encode()
	}

	var issue apiIssue
	if _, err := js.doJSON(ctx, http.MethodGet, path, nil, &issue); err != nil {
		return nil, fmt.Errorf("failed to get issue: %w", err)
	}
	if issue.Key == "" {
		issue.Key = issueKey
	}
	return &issue, nil
}

func (js *JiraServer) getIssuesSequential(ctx context.Context, keys, fields []string) []bulkIssueResult {
	results := make([]bulkIssueResult, 0, len(keys))
	for _, key := range keys {
		issue, err := js.getIssueByKey(ctx, key, fields)
		results = append(results, bulkIssueResult{key: key, issue: issue, err: err})
	}
	return results
}

func (js *JiraServer) getIssuesBulk(ctx context.Context, keys, fields []string) []bulkIssueResult {
	results := make([]bulkIssueResult, 0, len(keys))
	for start := 0; start < len(keys); start += bulkFetchBatchSize {
		end := min(start+bulkFetchBatchSize, len(keys))
		batch := keys[start:end]

		fetched, fallback, err := js.fetchBulkBatch(ctx, batch, fields)
		if fallback {
			results = append(results, js.getIssuesSequential(ctx, keys[start:], fields)...)
			return results
		}
		if err != nil {
			for _, key := range batch {
				results = append(results, bulkIssueResult{key: key, err: err})
			}
			continue
		}
		results = append(results, orderBulkBatchResults(batch, fetched)...)
	}
	return results
}

func (js *JiraServer) fetchBulkBatch(ctx context.Context, batch, fields []string) ([]apiIssue, bool, error) {
	body := bulkFetchRequest{
		IssueIDsOrKeys: batch,
		Fields:         fields,
	}

	var bulkResp bulkFetchResponse
	status, err := js.doJSON(ctx, http.MethodPost, "rest/api/3/issue/bulkfetch", body, &bulkResp)
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		guest.Log(guest.LogWarn, fmt.Sprintf("bulkfetch returned HTTP %d; falling back to per-issue GET", status))
		return nil, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("failed to bulk fetch issues: %w", err)
	}
	return bulkResp.Issues, false, nil
}

func orderBulkBatchResults(batch []string, fetched []apiIssue) []bulkIssueResult {
	byKey := make(map[string]apiIssue, len(fetched)*2)
	for _, issue := range fetched {
		if issue.Key != "" {
			byKey[strings.ToUpper(issue.Key)] = issue
		}
		if issue.ID != "" {
			byKey[issue.ID] = issue
		}
	}
	out := make([]bulkIssueResult, 0, len(batch))
	for _, key := range batch {
		issue, ok := byKey[strings.ToUpper(key)]
		if !ok {
			issue, ok = byKey[key]
		}
		if !ok {
			out = append(out, bulkIssueResult{key: key, err: errors.New("not found or inaccessible")})
			continue
		}
		copied := issue
		out = append(out, bulkIssueResult{key: key, issue: &copied})
	}
	return out
}

func (js *JiraServer) searchJQL(ctx context.Context, jql string, limit int, fields []string) ([]apiIssue, bool, error) {
	var all []apiIssue
	var nextToken string

	for len(all) < limit {
		page, err := js.searchJQLPage(ctx, jql, min(limit-len(all), searchPageSize), fields, nextToken)
		if err != nil {
			return nil, false, err
		}
		if len(page.Issues) == 0 {
			return all, false, nil
		}

		for i, raw := range page.Issues {
			var issue apiIssue
			if err = json.Unmarshal(raw, &issue); err != nil {
				return nil, false, fmt.Errorf("failed to decode issue: %w", err)
			}
			all = append(all, issue)
			if len(all) >= limit {
				return all, i+1 < len(page.Issues) || page.NextPageToken != "", nil
			}
		}

		if page.NextPageToken == "" {
			return all, false, nil
		}
		nextToken = page.NextPageToken
	}

	return all, nextToken != "", nil
}

func (js *JiraServer) searchJQLPage(ctx context.Context, jql string, pageSize int, fields []string, nextToken string) (*jqlSearchResponse, error) {
	body := jqlSearchRequest{
		JQL:           jql,
		MaxResults:    pageSize,
		Fields:        fields,
		NextPageToken: nextToken,
	}

	var respBody jqlSearchResponse
	if _, err := js.doJSON(ctx, http.MethodPost, "rest/api/3/search/jql", body, &respBody); err != nil {
		return nil, fmt.Errorf("failed to search issues: %w", err)
	}
	return &respBody, nil
}

func (js *JiraServer) findUserAccountID(ctx context.Context, query string) (string, error) {
	path := "rest/api/3/user/search?query=" + url.QueryEscape(query)
	var users []apiUserAccount
	if _, err := js.doJSON(ctx, http.MethodGet, path, nil, &users); err != nil {
		return "", fmt.Errorf("failed to find user: %w", err)
	}
	if len(users) == 0 || users[0].AccountID == "" {
		return "", errors.New("user not found")
	}
	return users[0].AccountID, nil
}

func (js *JiraServer) createIssue(req guest.CallRequest) guest.CallToolResponse {
	projectKey, err := req.RequireString("projectKey")
	if err != nil {
		return guest.ErrorResult("projectKey must be a string")
	}
	summary, err := req.RequireString("summary")
	if err != nil {
		return guest.ErrorResult("summary must be a string")
	}
	issueType, err := req.RequireString("issueType")
	if err != nil {
		return guest.ErrorResult("issueType must be a string")
	}

	ctx := context.Background()
	fields := map[string]any{
		"project":   map[string]string{"key": projectKey},
		"summary":   summary,
		"issuetype": map[string]string{"name": issueType},
	}
	if description, ok := req.String("description"); ok && strings.TrimSpace(description) != "" {
		fields["description"] = textToADF(description)
	}
	if assignee, ok := req.String("assignee"); ok && strings.TrimSpace(assignee) != "" {
		assignee = strings.TrimSpace(assignee)
		accountID := assignee
		if strings.Contains(assignee, "@") {
			resolved, lookupErr := js.findUserAccountID(ctx, assignee)
			if lookupErr != nil {
				return guest.Errorf("failed to resolve assignee %s: %v", assignee, lookupErr)
			}
			accountID = resolved
		}
		fields["assignee"] = map[string]string{"accountId": accountID}
	}

	var created struct {
		Key string `json:"key"`
	}
	payload := map[string]any{"fields": fields}
	if _, err = js.doJSON(ctx, http.MethodPost, "rest/api/3/issue", payload, &created); err != nil {
		return guest.Errorf("failed to create issue: %v", err)
	}
	return guest.TextResult("Created issue: " + created.Key)
}

func (js *JiraServer) getUser(req guest.CallRequest) guest.CallToolResponse {
	email, err := req.RequireString("email")
	if err != nil {
		return guest.ErrorResult("email must be a string")
	}

	accountID, err := js.findUserAccountID(context.Background(), email)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	return guest.TextResult("User account ID: " + accountID)
}

func (js *JiraServer) getIssue(req guest.CallRequest) guest.CallToolResponse {
	issueKey, err := req.RequireString("issueKey")
	if err != nil {
		return guest.ErrorResult("issueKey must be a string")
	}
	issueKey = strings.TrimSpace(issueKey)
	fieldsArg, _ := req.String("fields")
	fields := resolveRequestedFields(fieldsArg, defaultGetIssueFields)
	includeDevInfo := req.Bool("includeDevInfo", true)
	ctx := context.Background()

	issue, err := js.getIssueByKey(ctx, issueKey, fields)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}

	var comments []apiComment
	var totalComments int
	if hasField(issue.Fields, "comment") {
		comments, totalComments = js.resolveCommentPreview(ctx, issue.Key, issue.Fields["comment"])
	}

	var linkedMRs []devPullRequest
	if includeDevInfo {
		linkedMRs = js.fetchIssueDevMRs(ctx, issue.ID, issue.Key)
	}

	return guest.TextResult(js.formatIssueView(issue.Key, issue.Fields, fields, comments, totalComments, linkedMRs))
}

func (js *JiraServer) getIssues(req guest.CallRequest) guest.CallToolResponse {
	issueKeys, err := req.RequireString("issueKeys")
	if err != nil {
		return guest.ErrorResult("issueKeys must be a string")
	}
	keys := splitCSV(issueKeys)
	if len(keys) == 0 {
		return guest.ErrorResult("no issue keys provided")
	}
	fieldsArg, _ := req.String("fields")
	fields := resolveRequestedFields(fieldsArg, defaultGetIssuesFields)
	includeDevInfo := req.Bool("includeDevInfo", false)
	ctx := context.Background()

	fetched := js.getIssuesBulk(ctx, keys, fields)
	results := make([]string, 0, len(fetched))
	for _, item := range fetched {
		if item.err != nil {
			results = append(results, fmt.Sprintf("Failed to get issue %s: %v", item.key, item.err))
			continue
		}
		var comments []apiComment
		var totalComments int
		if hasField(item.issue.Fields, "comment") {
			comments, totalComments = js.resolveCommentPreview(ctx, item.issue.Key, item.issue.Fields["comment"])
		}
		var linkedMRs []devPullRequest
		if includeDevInfo {
			linkedMRs = js.fetchIssueDevMRs(ctx, item.issue.ID, item.issue.Key)
		}
		results = append(results, js.formatIssueView(item.issue.Key, item.issue.Fields, fields, comments, totalComments, linkedMRs))
	}
	return guest.TextResult(strings.Join(results, "\n---\n"))
}

func (js *JiraServer) searchIssues(req guest.CallRequest) guest.CallToolResponse {
	jql, ok := req.String("jql")
	if !ok || strings.TrimSpace(jql) == "" {
		return guest.ErrorResult("jql must be a non-empty string")
	}

	limit := min(max(req.Int("maxResults", defaultSearchMaxResults), 1), maxSearchMaxResults)
	fieldsArg, _ := req.String("fields")
	fields := resolveRequestedFields(fieldsArg, defaultSearchFields)

	issues, hasMore, err := js.searchJQL(context.Background(), jql, limit, fields)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	if len(issues) == 0 {
		return guest.TextResult("No issues found")
	}

	if req.SupportsArtifactSink() {
		return formatSearchIssuesArtifact(jql, issues, hasMore)
	}

	parts := make([]string, 0, len(issues))
	for _, issue := range issues {
		var comments []apiComment
		var totalComments int
		if hasField(issue.Fields, "comment") {
			var embedded []apiComment
			embedded, totalComments = parseEmbeddedComments(issue.Fields["comment"])
			comments = latestCommentsDesc(embedded, issuePreviewCommentLimit)
		}
		parts = append(parts, js.formatIssueView(issue.Key, issue.Fields, fields, comments, totalComments, nil))
	}

	header := fmt.Sprintf("Found %d issue(s), hasMore=%t\n\n", len(issues), hasMore)
	return guest.TextResult(header + strings.Join(parts, "\n---\n"))
}

func formatSearchIssuesArtifact(jql string, issues []apiIssue, hasMore bool) guest.CallToolResponse {
	normalized := make([]apiIssue, len(issues))
	for i, issue := range issues {
		normalized[i] = normalizeIssueForArtifact(issue)
	}

	rawJSON, err := json.MarshalIndent(map[string]any{
		"jql":      jql,
		"count":    len(normalized),
		"has_more": hasMore,
		"issues":   normalized,
	}, "", "  ")
	if err != nil {
		return guest.ErrorResult(err.Error())
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Found %d issue(s), hasMore=%t\n", len(normalized), hasMore)
	shown := min(len(normalized), 10)
	for _, issue := range normalized[:shown] {
		summary := mapString(issue.Fields, "summary")
		status := nestedString(issue.Fields, "status", "name")
		fmt.Fprintf(&b, "- %s: [%s] %s\n", issue.Key, status, summary)
	}
	if shown < len(normalized) {
		fmt.Fprintf(&b, "... and %d more (full list in search_issues.json artifact)", len(normalized)-shown)
	}

	art := guest.DataArtifact("search_issues.json", "application/json", string(rawJSON), map[string]string{
		"count":    strconv.Itoa(len(normalized)),
		"has_more": strconv.FormatBool(hasMore),
	})
	return guest.TextResultWithArtifacts(strings.TrimRight(b.String(), "\n"), art)
}

func (js *JiraServer) listFields(req guest.CallRequest) guest.CallToolResponse {
	query, _ := req.String("query")
	query = strings.ToLower(strings.TrimSpace(query))
	customOnly := req.Bool("customOnly", false)

	var fields []apiField
	if _, err := js.doJSON(context.Background(), http.MethodGet, "rest/api/3/field", nil, &fields); err != nil {
		return guest.Errorf("failed to list fields: %v", err)
	}

	sort.Slice(fields, func(i, j int) bool {
		return strings.ToLower(fields[i].Name) < strings.ToLower(fields[j].Name)
	})

	var lines []string
	for _, f := range fields {
		if customOnly && !f.Custom {
			continue
		}
		if query != "" {
			haystack := strings.ToLower(strings.Join([]string{
				f.ID, f.Key, f.Name, strings.Join(f.ClauseNames, " "),
			}, " "))
			if !strings.Contains(haystack, query) {
				continue
			}
		}

		fieldType := f.Schema.Type
		if fieldType == "" {
			fieldType = "unknown"
		}
		jqlNames, _ := json.Marshal(f.ClauseNames)
		lines = append(lines, fmt.Sprintf(
			`id=%s  name=%q  custom=%t  type=%s  jql=%s`,
			f.ID, f.Name, f.Custom, fieldType, string(jqlNames),
		))
	}

	if len(lines) == 0 {
		return guest.TextResult("No fields matched")
	}

	header := fmt.Sprintf("Found %d field(s)\n\n", len(lines))
	return guest.TextResult(header + strings.Join(lines, "\n"))
}

type jiraHolder struct {
	mu     sync.RWMutex
	server *JiraServer
}

func (h *jiraHolder) get() (*JiraServer, error) {
	h.mu.RLock()
	s := h.server
	h.mu.RUnlock()
	if s == nil {
		return nil, errors.New("jira-mcp is not initialized")
	}
	return s, nil
}

func (h *jiraHolder) wrap(fn func(*JiraServer, guest.CallRequest) guest.CallToolResponse) guest.ToolHandler {
	return func(req guest.CallRequest) guest.CallToolResponse {
		js, err := h.get()
		if err != nil {
			return guest.ErrorResult(err.Error())
		}
		return fn(js, req)
	}
}

func init() {
	holder := &jiraHolder{}
	s := guest.NewServer("jira-mcp", "1.0.0")

	s.OnInit(func(cfg map[string]string) error {
		host := cfg["JIRA_HOST"]
		if host == "" {
			return errors.New("JIRA_HOST config is required")
		}
		maxMB := defaultAttachmentMaxMB
		if rawMax := strings.TrimSpace(cfg["JIRA_ATTACHMENT_MAX_MB"]); rawMax != "" {
			if parsed, convErr := strconv.Atoi(rawMax); convErr == nil && parsed > 0 {
				maxMB = parsed
			}
		}
		js, err := NewJiraServer(&Configuration{
			Host:            host,
			AttachmentMaxMB: maxMB,
		})
		if err != nil {
			return err
		}
		holder.mu.Lock()
		holder.server = js
		holder.mu.Unlock()
		guest.Log(guest.LogInfo, "jira-mcp initialized for "+js.baseURL)
		return nil
	})

	registerJiraTools(s, holder)
	guest.SetDefault(s)
}

func registerJiraTools(s *guest.Server, h *jiraHolder) {
	s.AddTool(guest.ToolSpec{
		Name:        "create_issue",
		Description: "Create a new Jira issue",
		Scopes:      []string{"issues:write"},
		Annotations: &guest.ToolAnnotations{
			IdempotentHint: new(false),
		},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"projectKey":  guest.StringProp("Key of the project to create the issue in", true),
			"summary":     guest.StringProp("Issue title/summary", true),
			"issueType":   guest.StringProp("Type of issue (e.g., 'Task', 'Story', 'Bug')", true),
			"description": guest.StringProp("Optional detailed description"),
			"assignee":    guest.StringProp("Optional email of user to assign"),
		}),
	}, h.wrap((*JiraServer).createIssue))

	s.AddTool(guest.ToolSpec{
		Name:        "get_user",
		Description: "Get a user's account ID by email address",
		Scopes:      []string{"users:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"email": guest.StringProp("Email address of the user to look up", true),
		}),
	}, h.wrap((*JiraServer).getUser))

	s.AddTool(guest.ToolSpec{
		Name:        "get_issue",
		Description: "Get issue details by issue key (REST API v3, Markdown description/comments, links, subtasks, optional MR/PR info)",
		Scopes:      []string{"issues:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"issueKey":       guest.StringProp("Issue key (e.g., 'ENG-123', 'PROJ-42')", true),
			"fields":         guest.StringProp("Optional comma/space-separated field IDs to return instead of defaults (supports *navigable, *all, -comment)"),
			"includeDevInfo": guest.BoolProp("Include linked MRs/PRs from Jira dev-status and remote links (default true)"),
		}),
	}, h.wrap((*JiraServer).getIssue))

	s.AddTool(guest.ToolSpec{
		Name:        "get_issues",
		Description: "Get details for multiple issues by their keys using REST API v3 bulkfetch with per-issue GET fallback",
		Scopes:      []string{"issues:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"issueKeys":      guest.StringProp("Issue keys separated by spaces or commas", true),
			"fields":         guest.StringProp("Optional comma/space-separated field IDs to return instead of defaults (supports *navigable, *all, comment)"),
			"includeDevInfo": guest.BoolProp("Include linked MRs/PRs for each issue (default false)"),
		}),
	}, h.wrap((*JiraServer).getIssues))

	s.AddTool(guest.ToolSpec{
		Name:        "get_comments",
		Description: "Get paginated comments for a Jira issue in Markdown format",
		Scopes:      []string{"issues:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"issueKey":   guest.StringProp("Issue key (e.g., 'ENG-123')", true),
			"startAt":    guest.IntProp("Pagination offset (default 0, min 0)"),
			"maxResults": guest.IntProp("Maximum comments per page (default 20, range 1..100)"),
			"orderBy":    guest.StringProp("Sort order: '-created' (newest first, default) or 'created' (oldest first)"),
		}),
	}, h.wrap((*JiraServer).getComments))

	s.AddTool(guest.ToolSpec{
		Name:        "search_issues",
		Description: "Search Jira issues using JQL via the enhanced Cloud search API v3 (Markdown ADF rendering)",
		Scopes:      []string{"issues:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"jql":        guest.StringProp("JQL query, e.g. project = ENG AND status = \"In Progress\"", true),
			"maxResults": guest.IntProp("Maximum issues to return (default 50, max 1000)"),
			"fields":     guest.StringProp("Optional comma/space-separated field IDs to return instead of defaults (supports *navigable, *all, issuelinks, subtasks, comment)"),
		}),
	}, h.wrap((*JiraServer).searchIssues))

	s.AddTool(guest.ToolSpec{
		Name:        "list_fields",
		Description: "List Jira system and global custom fields (id, name, type, JQL clause names)",
		Scopes:      []string{"fields:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"query":      guest.StringProp("Optional case-insensitive filter"),
			"customOnly": guest.StringProp("If true, return only custom fields"),
		}),
	}, h.wrap((*JiraServer).listFields))

	s.AddTool(guest.ToolSpec{
		Name:        "download_attachment",
		Description: "Download a Jira issue attachment and expose it as a one-time MCP resource (attachment://<token>)",
		Scopes:      []string{"attachments:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"attachmentId": guest.StringProp("Attachment ID from get_issue / get_issues Attachments list", true),
		}),
	}, h.wrap((*JiraServer).downloadAttachment))

	s.AddResourceTemplate(guest.ResourceTemplateSpec{
		URITemplate: "attachment://{token}",
		Name:        "Jira attachment download",
		Description: "One-time download of a Jira attachment prepared by download_attachment",
	}, func(uri string) ([]guest.ResourceContent, error) {
		js, err := h.get()
		if err != nil {
			return nil, err
		}
		return js.readAttachmentResource(uri)
	})
}

func main() {}
