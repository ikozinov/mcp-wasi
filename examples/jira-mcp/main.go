package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/andygrunwald/go-jira"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
	"github.com/ikozinov/mcp-wasi/sdk/guest/wasmhttp"
)

const (
	defaultSearchMaxResults = 50
	maxSearchMaxResults     = 1000
	searchPageSize          = 100
)

var defaultSearchFields = []string{
	"summary", "status", "issuetype", "project",
	"assignee", "reporter", "priority", "labels",
	"description", "created", "updated", "parent",
}

// Configuration holds non-secret Jira settings injected via mcp_init.
type Configuration struct {
	Host            string
	AttachmentMaxMB int
}

// JiraServer wraps go-jira backed by wasmhttp Zero-Exposure auth.
type JiraServer struct {
	client             *jira.Client
	baseURL            string
	attachmentMaxBytes int64
	attachments        *attachmentStore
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

type apiIssue struct {
	Key    string         `json:"key"`
	Fields map[string]any `json:"fields"`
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
	client, err := jira.NewClient(httpClient, baseURL)
	if err != nil {
		return nil, fmt.Errorf("failed to create JIRA client: %w", err)
	}

	maxMB := config.AttachmentMaxMB
	if maxMB <= 0 {
		maxMB = defaultAttachmentMaxMB
	}

	return &JiraServer{
		client:             client,
		baseURL:            baseURL,
		attachmentMaxBytes: int64(maxMB) * 1024 * 1024,
		attachments:        newAttachmentStore(),
	}, nil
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

func mergeFields(extra []string) []string {
	seen := make(map[string]struct{}, len(defaultSearchFields)+len(extra))
	out := make([]string, 0, len(defaultSearchFields)+len(extra))
	for _, list := range [][]string{defaultSearchFields, extra} {
		for _, raw := range list {
			f := strings.TrimSpace(raw)
			if f == "" {
				continue
			}
			if _, ok := seen[f]; ok {
				continue
			}
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	return out
}

func formatFieldValue(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case map[string]any:
		return formatFieldObject(t)
	case []any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			if s := formatFieldValue(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprint(t)
		}
		return string(b)
	}
}

func formatFieldObject(t map[string]any) string {
	if name, ok := t["displayName"].(string); ok && name != "" {
		return name
	}
	if name, ok := t["name"].(string); ok && name != "" {
		if key, okKey := t["key"].(string); okKey && key != "" {
			return fmt.Sprintf("%s (%s)", key, name)
		}
		return name
	}
	if key, ok := t["key"].(string); ok && key != "" {
		return key
	}
	if value, ok := t["value"].(string); ok && value != "" {
		return value
	}
	b, err := json.Marshal(t)
	if err != nil {
		return fmt.Sprint(t)
	}
	return string(b)
}

func mapString(fields map[string]any, key string) string {
	if fields == nil {
		return ""
	}
	return formatFieldValue(fields[key])
}

func nestedString(fields map[string]any, key, nested string) string {
	if fields == nil {
		return ""
	}
	raw, ok := fields[key]
	if !ok || raw == nil {
		return ""
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return formatFieldValue(raw)
	}
	if v, okStr := m[nested].(string); okStr {
		return v
	}
	return formatFieldValue(m[nested])
}

func (js *JiraServer) formatIssueMaps(key string, fields map[string]any, extraFieldIDs []string) string {
	assignee := nestedString(fields, "assignee", "displayName")
	if assignee == "" {
		assignee = "Unassigned"
	}
	reporter := nestedString(fields, "reporter", "displayName")
	if reporter == "" {
		reporter = "Unknown"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Issue %s:\n", key)
	fmt.Fprintf(&b, "Web Link: %s\n", js.getWebLink(key))
	fmt.Fprintf(&b, "Summary: %s\n", mapString(fields, "summary"))
	fmt.Fprintf(&b, "Status: %s\n", nestedString(fields, "status", "name"))
	fmt.Fprintf(&b, "Type: %s\n", nestedString(fields, "issuetype", "name"))
	writeProjectLine(&b, fields)
	fmt.Fprintf(&b, "Assignee: %s\n", assignee)
	fmt.Fprintf(&b, "Reporter: %s\n", reporter)
	writeOptionalIssueLines(&b, fields)
	fmt.Fprintf(&b, "Description: %s", mapString(fields, "description"))
	if fields != nil {
		b.WriteString(formatAttachmentsFromIssue(fields["attachment"]))
	}
	writeExtraFields(&b, fields, extraFieldIDs)
	return b.String()
}

func writeProjectLine(b *strings.Builder, fields map[string]any) {
	project := nestedString(fields, "project", "key")
	if project == "" {
		return
	}
	if name := nestedString(fields, "project", "name"); name != "" {
		fmt.Fprintf(b, "Project: %s (%s)\n", project, name)
		return
	}
	fmt.Fprintf(b, "Project: %s\n", project)
}

func writeOptionalIssueLines(b *strings.Builder, fields map[string]any) {
	if priority := nestedString(fields, "priority", "name"); priority != "" {
		fmt.Fprintf(b, "Priority: %s\n", priority)
	}
	if labels := mapString(fields, "labels"); labels != "" {
		fmt.Fprintf(b, "Labels: %s\n", labels)
	}
	if parent := nestedString(fields, "parent", "key"); parent != "" {
		fmt.Fprintf(b, "Parent: %s\n", parent)
	}
	if epicKey := nestedString(fields, "epic", "key"); epicKey != "" {
		label := nestedString(fields, "epic", "summary")
		if label == "" {
			label = nestedString(fields, "epic", "name")
		}
		if label != "" {
			fmt.Fprintf(b, "Epic: %s — %s\n", epicKey, label)
		} else {
			fmt.Fprintf(b, "Epic: %s\n", epicKey)
		}
	}
	if created := mapString(fields, "created"); created != "" {
		fmt.Fprintf(b, "Created: %s\n", created)
	}
	if updated := mapString(fields, "updated"); updated != "" {
		fmt.Fprintf(b, "Updated: %s\n", updated)
	}
}

func writeExtraFields(b *strings.Builder, fields map[string]any, extraFieldIDs []string) {
	if fields == nil {
		return
	}
	known := map[string]struct{}{
		"summary": {}, "status": {}, "issuetype": {}, "project": {},
		"assignee": {}, "reporter": {}, "priority": {}, "labels": {},
		"description": {}, "created": {}, "updated": {}, "parent": {}, "epic": {},
		"attachment": {},
	}
	for _, id := range extraFieldIDs {
		if _, skip := known[id]; skip {
			continue
		}
		val, ok := fields[id]
		if !ok || val == nil {
			continue
		}
		if formatted := formatFieldValue(val); formatted != "" {
			fmt.Fprintf(b, "\n%s: %s", id, formatted)
		}
	}
}

func (js *JiraServer) formatIssue(issue *jira.Issue, extraFieldIDs []string) string {
	if issue == nil {
		return "Issue: <nil>"
	}
	fields := map[string]any{}
	if issue.Fields != nil {
		fields["summary"] = issue.Fields.Summary
		fields["description"] = issue.Fields.Description
		fields["created"] = fmt.Sprintf("%v", issue.Fields.Created)
		fields["updated"] = fmt.Sprintf("%v", issue.Fields.Updated)
		fields["labels"] = issue.Fields.Labels
		fields["issuetype"] = map[string]any{"name": issue.Fields.Type.Name}
		fields["project"] = map[string]any{"key": issue.Fields.Project.Key, "name": issue.Fields.Project.Name}
		populateOptionalStructFields(fields, issue.Fields)
	}
	return js.formatIssueMaps(issue.Key, fields, extraFieldIDs)
}

func populateOptionalStructFields(fields map[string]any, f *jira.IssueFields) {
	if f.Status != nil {
		fields["status"] = map[string]any{"name": f.Status.Name}
	}
	if f.Assignee != nil {
		fields["assignee"] = map[string]any{"displayName": f.Assignee.DisplayName}
	}
	if f.Reporter != nil {
		fields["reporter"] = map[string]any{"displayName": f.Reporter.DisplayName}
	}
	if f.Priority != nil {
		fields["priority"] = map[string]any{"name": f.Priority.Name}
	}
	if f.Parent != nil {
		fields["parent"] = map[string]any{"key": f.Parent.Key}
	}
	if f.Epic != nil {
		fields["epic"] = map[string]any{
			"key":     f.Epic.Key,
			"name":    f.Epic.Name,
			"summary": f.Epic.Summary,
		}
	}
	if len(f.Attachments) > 0 {
		fields["attachment"] = f.Attachments
	}
	maps.Copy(fields, f.Unknowns)
}

func (js *JiraServer) searchJQL(ctx context.Context, jql string, limit int, fields []string) ([]apiIssue, bool, error) {
	var all []apiIssue
	var nextToken string

	for len(all) < limit {
		pageSize := min(limit-len(all), searchPageSize)
		body := jqlSearchRequest{
			JQL:           jql,
			MaxResults:    pageSize,
			Fields:        fields,
			NextPageToken: nextToken,
		}
		req, err := js.client.NewRequestWithContext(ctx, "POST", "rest/api/3/search/jql", body)
		if err != nil {
			return nil, false, fmt.Errorf("failed to create search request: %w", err)
		}

		var respBody jqlSearchResponse
		if _, err = js.client.Do(req, &respBody); err != nil {
			return nil, false, fmt.Errorf("failed to search issues: %w", err)
		}
		if len(respBody.Issues) == 0 {
			return all, false, nil
		}

		for i, raw := range respBody.Issues {
			var issue apiIssue
			if err = json.Unmarshal(raw, &issue); err != nil {
				return nil, false, fmt.Errorf("failed to decode issue: %w", err)
			}
			all = append(all, issue)
			if len(all) >= limit {
				hasMore := i+1 < len(respBody.Issues) || respBody.NextPageToken != ""
				return all, hasMore, nil
			}
		}

		if respBody.NextPageToken == "" {
			return all, false, nil
		}
		nextToken = respBody.NextPageToken
	}

	return all, nextToken != "", nil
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

	i := jira.Issue{
		Fields: &jira.IssueFields{
			Project: jira.Project{Key: projectKey},
			Summary: summary,
			Type:    jira.IssueType{Name: issueType},
		},
	}
	if description, ok := req.String("description"); ok {
		i.Fields.Description = description
	}
	if assignee, ok := req.String("assignee"); ok {
		i.Fields.Assignee = &jira.User{EmailAddress: assignee}
	}

	issue, resp, err := js.client.Issue.CreateWithContext(context.Background(), &i)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return guest.Errorf("failed to create issue: %v", err)
	}
	return guest.TextResult("Created issue: " + issue.Key)
}

func (js *JiraServer) getUser(req guest.CallRequest) guest.CallToolResponse {
	email, err := req.RequireString("email")
	if err != nil {
		return guest.ErrorResult("email must be a string")
	}

	users, resp, err := js.client.User.FindWithContext(context.Background(), email)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return guest.Errorf("failed to find user: %v", err)
	}
	if len(users) == 0 {
		return guest.ErrorResult("user not found")
	}
	return guest.TextResult("User account ID: " + users[0].AccountID)
}

func (js *JiraServer) getIssue(req guest.CallRequest) guest.CallToolResponse {
	issueKey, err := req.RequireString("issueKey")
	if err != nil {
		return guest.ErrorResult("issueKey must be a string")
	}
	ctx := context.Background()

	issue, resp, err := js.client.Issue.GetWithContext(ctx, issueKey, nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return guest.Errorf("failed to get issue: %v", err)
	}

	remoteLinks, rlResp, rlErr := js.client.Issue.GetRemoteLinksWithContext(ctx, issueKey)
	if rlResp != nil && rlResp.Body != nil {
		_ = rlResp.Body.Close()
	}
	if rlErr != nil {
		guest.Log(guest.LogWarn, fmt.Sprintf("failed to get remote links for issue %s: %v", issueKey, rlErr))
	}

	var gitlabMRs []string
	if remoteLinks != nil {
		for _, link := range *remoteLinks {
			if strings.Contains(link.Object.URL, "gitlab") && strings.Contains(strings.ToLower(link.Object.Title), "merge request") {
				gitlabMRs = append(gitlabMRs, fmt.Sprintf("%s (%s)", link.Object.Title, link.Object.URL))
			}
		}
	}

	result := js.formatIssue(issue, nil)
	if len(gitlabMRs) > 0 {
		result += "\nLinked GitLab MRs:\n" + strings.Join(gitlabMRs, "\n")
	}
	return guest.TextResult(result)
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
	ctx := context.Background()

	results := make([]string, 0, len(keys))
	for _, key := range keys {
		issue, resp, getErr := js.client.Issue.GetWithContext(ctx, key, nil)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if getErr != nil {
			results = append(results, fmt.Sprintf("Failed to get issue %s: %v", key, getErr))
			continue
		}
		results = append(results, js.formatIssue(issue, nil))
	}
	return guest.TextResult(strings.Join(results, "\n---\n"))
}

func (js *JiraServer) searchIssues(req guest.CallRequest) guest.CallToolResponse {
	jql, ok := req.String("jql")
	if !ok || strings.TrimSpace(jql) == "" {
		return guest.ErrorResult("jql must be a non-empty string")
	}

	limit := min(max(req.Int("maxResults", defaultSearchMaxResults), 1), maxSearchMaxResults)

	var extraFields []string
	if fieldsArg, okF := req.String("fields"); okF && strings.TrimSpace(fieldsArg) != "" {
		extraFields = splitCSV(fieldsArg)
	}
	fields := mergeFields(extraFields)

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
		parts = append(parts, js.formatIssueMaps(issue.Key, issue.Fields, extraFields))
	}

	header := fmt.Sprintf("Found %d issue(s), hasMore=%t\n\n", len(issues), hasMore)
	return guest.TextResult(header + strings.Join(parts, "\n---\n"))
}

func formatSearchIssuesArtifact(jql string, issues []apiIssue, hasMore bool) guest.CallToolResponse {
	rawJSON, err := json.MarshalIndent(map[string]any{
		"jql":      jql,
		"count":    len(issues),
		"has_more": hasMore,
		"issues":   issues,
	}, "", "  ")
	if err != nil {
		return guest.ErrorResult(err.Error())
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Found %d issue(s), hasMore=%t\n", len(issues), hasMore)
	shown := min(len(issues), 10)
	for _, issue := range issues[:shown] {
		summary := mapString(issue.Fields, "summary")
		status := nestedString(issue.Fields, "status", "name")
		fmt.Fprintf(&b, "- %s: [%s] %s\n", issue.Key, status, summary)
	}
	if shown < len(issues) {
		fmt.Fprintf(&b, "... and %d more (full list in search_issues.json artifact)", len(issues)-shown)
	}

	art := guest.DataArtifact("search_issues.json", "application/json", string(rawJSON), map[string]string{
		"count":    strconv.Itoa(len(issues)),
		"has_more": strconv.FormatBool(hasMore),
	})
	return guest.TextResultWithArtifacts(strings.TrimRight(b.String(), "\n"), art)
}

func (js *JiraServer) listFields(req guest.CallRequest) guest.CallToolResponse {
	query, _ := req.String("query")
	query = strings.ToLower(strings.TrimSpace(query))
	customOnly := req.Bool("customOnly", false)

	fields, resp, err := js.client.Field.GetListWithContext(context.Background())
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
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
		Description: "Get issue details by issue key",
		Scopes:      []string{"issues:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"issueKey": guest.StringProp("Issue key (e.g., 'FP-123', 'PROJECT-456')", true),
		}),
	}, h.wrap((*JiraServer).getIssue))

	s.AddTool(guest.ToolSpec{
		Name:        "get_issues",
		Description: "Get details for multiple issues by their keys",
		Scopes:      []string{"issues:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"issueKeys": guest.StringProp("Issue keys separated by spaces or commas", true),
		}),
	}, h.wrap((*JiraServer).getIssues))

	s.AddTool(guest.ToolSpec{
		Name:        "search_issues",
		Description: "Search Jira issues using JQL via the enhanced Cloud search API",
		Scopes:      []string{"issues:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"jql":        guest.StringProp("JQL query, e.g. project = FP AND status = \"In Progress\"", true),
			"maxResults": guest.StringProp("Maximum issues to return (default 50, max 1000)"),
			"fields":     guest.StringProp("Optional extra field ids to include (comma/space-separated)"),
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
