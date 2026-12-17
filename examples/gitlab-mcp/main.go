package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

type gitlabHolder struct {
	mu     sync.RWMutex
	server *GitLabServer
}

func (h *gitlabHolder) get() (*GitLabServer, error) {
	h.mu.RLock()
	s := h.server
	h.mu.RUnlock()
	if s == nil {
		return nil, errors.New("gitlab-mcp is not initialized")
	}
	return s, nil
}

func (h *gitlabHolder) wrap(fn func(*GitLabServer, guest.CallRequest) guest.CallToolResponse) guest.ToolHandler {
	return func(req guest.CallRequest) guest.CallToolResponse {
		gs, err := h.get()
		if err != nil {
			return guest.ErrorResult(err.Error())
		}
		return fn(gs, req)
	}
}

func init() {
	holder := &gitlabHolder{}
	s := guest.NewServer("gitlab-mcp", "1.0.0")

	s.OnInit(func(rawCfg map[string]string) error {
		cfg, err := parseConfig(rawCfg)
		if err != nil {
			return err
		}
		gs, err := NewGitLabServer(cfg, nil)
		if err != nil {
			return err
		}
		holder.mu.Lock()
		holder.server = gs
		holder.mu.Unlock()
		guest.Log(guest.LogInfo, "gitlab-mcp initialized for "+gs.baseURL)
		return nil
	})

	registerGitLabTools(s, holder)
	guest.SetDefault(s)
}

func registerGitLabTools(s *guest.Server, h *gitlabHolder) {
	s.AddTool(guest.ToolSpec{
		Name:        "get_merge_request",
		Description: "Get detailed information about a GitLab merge request.",
		Scopes:      []string{"merge_requests:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"project_id":        guest.StringProp("GitLab project ID (e.g. '12345') or path (e.g. 'group/subgroup/project')", true),
			"merge_request_iid": guest.IntProp("Internal IID of the merge request (> 0)", true),
		}),
	}, h.wrap((*GitLabServer).getMergeRequest))

	s.AddTool(guest.ToolSpec{
		Name:        "get_merge_request_diffs",
		Description: "Get paginated file diffs for a GitLab merge request.",
		Scopes:      []string{"merge_requests:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"project_id":        guest.StringProp("GitLab project ID (e.g. '12345') or path (e.g. 'group/project')", true),
			"merge_request_iid": guest.IntProp("Internal IID of the merge request (> 0)", true),
			"page":              guest.IntProp("Page number (default 1, >= 1)"),
			"per_page":          guest.IntProp("Items per page (default 50, max 100)"),
			"unidiff":           guest.BoolProp("Return diffs in unified diff format (default false)"),
		}),
	}, h.wrap((*GitLabServer).getMergeRequestDiffs))

	s.AddTool(guest.ToolSpec{
		Name:        "get_file_contents",
		Description: "Get metadata and decoded text contents of a file from a GitLab repository (rejects binary and oversized files).",
		Scopes:      []string{"repository:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"project_id": guest.StringProp("GitLab project ID (e.g. '12345') or path (e.g. 'group/project')", true),
			"file_path":  guest.StringProp("Path to the file inside the repository (e.g. 'cmd/main.go')", true),
			"ref":        guest.StringProp("Branch, tag, or commit SHA (defaults to repository HEAD / default branch)"),
		}),
	}, h.wrap((*GitLabServer).getFileContents))

	s.AddTool(guest.ToolSpec{
		Name:        "list_merge_request_discussions",
		Description: "List paginated discussion threads for a GitLab merge request.",
		Scopes:      []string{"merge_requests:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"project_id":        guest.StringProp("GitLab project ID (e.g. '12345') or path (e.g. 'group/project')", true),
			"merge_request_iid": guest.IntProp("Internal IID of the merge request (> 0)", true),
			"page":              guest.IntProp("Page number (default 1, >= 1)"),
			"per_page":          guest.IntProp("Items per page (default 50, max 100)"),
		}),
	}, h.wrap((*GitLabServer).listMergeRequestDiscussions))
}

func (gs *GitLabServer) getMergeRequest(req guest.CallRequest) guest.CallToolResponse {
	projectID, err := requireProjectID(req)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	mrIID, err := requirePositiveInt(req, "merge_request_iid")
	if err != nil {
		return guest.ErrorResult(err.Error())
	}

	mr, resp, err := gs.client.MergeRequests.GetMergeRequest(projectID, int64(mrIID), nil, gitlab.WithContext(context.Background()))
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return guest.ErrorResult(formatGitLabError(fmt.Sprintf("merge request !%d in project %q", mrIID, projectID), resp, err))
	}
	return jsonTextResult(mr)
}

func (gs *GitLabServer) getMergeRequestDiffs(req guest.CallRequest) guest.CallToolResponse {
	projectID, err := requireProjectID(req)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	mrIID, err := requirePositiveInt(req, "merge_request_iid")
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	page, err := optionalPage(req)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	perPage, err := optionalPerPage(req, gs.cfg.DefaultPerPage)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	unidiff, err := optionalBool(req, "unidiff", false)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}

	opts := &gitlab.ListMergeRequestDiffsOptions{}
	opts.Page = int64(page)
	opts.PerPage = int64(perPage)
	if unidiff {
		opts.Unidiff = new(true)
	}

	diffs, resp, err := gs.client.MergeRequests.ListMergeRequestDiffs(projectID, int64(mrIID), opts, gitlab.WithContext(context.Background()))
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return guest.ErrorResult(formatGitLabError(fmt.Sprintf("diffs for merge request !%d in project %q", mrIID, projectID), resp, err))
	}

	paginated := buildPaginatedResult(diffs, page, perPage, resp)
	if !req.SupportsArtifactSink() {
		return jsonTextResult(paginated)
	}
	return formatMergeRequestDiffsArtifact(mrIID, unidiff, paginated)
}

func (gs *GitLabServer) getFileContents(req guest.CallRequest) guest.CallToolResponse {
	projectID, err := requireProjectID(req)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	rawPath, err := req.RequireString("file_path")
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	filePath, err := normalizeFilePath(rawPath)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}

	ref := "HEAD"
	if rawRef, ok := req.String("ref"); ok && strings.TrimSpace(rawRef) != "" {
		trimmedRef := strings.TrimSpace(rawRef)
		if hasControlChar(trimmedRef) {
			return guest.ErrorResult("ref contains invalid control characters")
		}
		ref = trimmedRef
	}

	file, resp, err := gs.client.RepositoryFiles.GetFile(
		projectID,
		filePath,
		&gitlab.GetFileOptions{Ref: new(ref)},
		gitlab.WithContext(context.Background()),
	)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return guest.ErrorResult(formatGitLabError(fmt.Sprintf("file %q (ref=%s) in project %q", filePath, ref, projectID), resp, err))
	}
	decoded, isBinary, guardErr := decodeFileBytes(file, gs.cfg.MaxFileBytes)
	if guardErr != nil {
		return guest.ErrorResult(guardErr.Error())
	}
	if !req.SupportsArtifactSink() {
		if isBinary {
			return guest.ErrorResult(fmt.Sprintf(
				"file %q is binary or non-UTF-8 (ref=%s, size=%d, sha256=%s); binary files cannot be returned as text",
				file.FilePath, file.Ref, file.Size, file.SHA256,
			))
		}
		if strings.EqualFold(file.Encoding, "base64") {
			file.Content = string(decoded)
			file.Encoding = "text"
		}
		return jsonTextResult(file)
	}
	return formatFileArtifactResult(file, filePath, ref, decoded, isBinary)
}

func (gs *GitLabServer) listMergeRequestDiscussions(req guest.CallRequest) guest.CallToolResponse {
	projectID, err := requireProjectID(req)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	mrIID, err := requirePositiveInt(req, "merge_request_iid")
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	page, err := optionalPage(req)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	perPage, err := optionalPerPage(req, gs.cfg.DefaultPerPage)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}

	opts := &gitlab.ListMergeRequestDiscussionsOptions{}
	opts.Page = int64(page)
	opts.PerPage = int64(perPage)

	discussions, resp, err := gs.client.Discussions.ListMergeRequestDiscussions(projectID, int64(mrIID), opts, gitlab.WithContext(context.Background()))
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return guest.ErrorResult(formatGitLabError(fmt.Sprintf("discussions for merge request !%d in project %q", mrIID, projectID), resp, err))
	}

	return jsonTextResult(buildPaginatedResult(discussions, page, perPage, resp))
}

func requireProjectID(req guest.CallRequest) (string, error) {
	raw, err := req.RequireString("project_id")
	if err != nil {
		return "", err
	}
	return normalizeProjectID(raw)
}

//nolint:unparam // parameterized by key for consistent strict integer validation
func requirePositiveInt(req guest.CallRequest, key string) (int, error) {
	args, err := req.ParseArgs()
	if err != nil {
		return 0, err
	}
	v, ok := args[key]
	if !ok || v == nil {
		return 0, fmt.Errorf("%s is required", key)
	}
	return parseStrictPositiveInt(key, v)
}

func optionalPage(req guest.CallRequest) (int, error) {
	args, err := req.ParseArgs()
	if err != nil {
		return 0, err
	}
	v, ok := args["page"]
	if !ok || v == nil {
		return 1, nil
	}
	return parseStrictPositiveInt("page", v)
}

func optionalPerPage(req guest.CallRequest, defaultVal int) (int, error) {
	args, err := req.ParseArgs()
	if err != nil {
		return 0, err
	}
	v, ok := args["per_page"]
	if !ok || v == nil {
		return clampInt(defaultVal, minPerPage, maxPerPage), nil
	}
	n, err := parseStrictPositiveInt("per_page", v)
	if err != nil {
		return 0, err
	}
	return clampInt(n, minPerPage, maxPerPage), nil
}

func parseStrictPositiveInt(key string, v any) (int, error) {
	switch val := v.(type) {
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) || val != math.Trunc(val) || val <= 0 || val > float64(math.MaxInt) {
			return 0, fmt.Errorf("%s must be a positive integer", key)
		}
		return int(val), nil
	case int:
		if val <= 0 {
			return 0, fmt.Errorf("%s must be a positive integer", key)
		}
		return val, nil
	case int64:
		if val <= 0 {
			return 0, fmt.Errorf("%s must be a positive integer", key)
		}
		return safeInt(val), nil
	case string:
		trimmed := strings.TrimSpace(val)
		if trimmed == "" {
			return 0, fmt.Errorf("%s must be a positive integer", key)
		}
		n, err := strconv.Atoi(trimmed)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%s must be a positive integer", key)
		}
		return n, nil
	default:
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
}

//nolint:unparam // parameterized by key and defaultVal for reusable boolean parsing
func optionalBool(req guest.CallRequest, key string, defaultVal bool) (bool, error) {
	args, err := req.ParseArgs()
	if err != nil {
		return false, err
	}
	v, ok := args[key]
	if !ok || v == nil {
		return defaultVal, nil
	}
	switch val := v.(type) {
	case bool:
		return val, nil
	case string:
		trimmed := strings.TrimSpace(val)
		if trimmed == "" {
			return defaultVal, nil
		}
		b, parseErr := strconv.ParseBool(trimmed)
		if parseErr != nil {
			return false, fmt.Errorf("%s must be a boolean", key)
		}
		return b, nil
	default:
		return false, fmt.Errorf("%s must be a boolean", key)
	}
}

func decodeFileBytes(file *gitlab.File, maxBytes int) ([]byte, bool, error) {
	if file == nil {
		return nil, false, errors.New("gitlab returned empty file metadata")
	}
	maxKB := maxBytes / 1024
	if file.Size > int64(maxBytes) {
		return nil, false, fmt.Errorf(
			"file %q exceeds GITLAB_MAX_FILE_KB limit (%d bytes > %d KiB / %d bytes, blob_id=%s)",
			file.FilePath, file.Size, maxKB, maxBytes, file.BlobID,
		)
	}

	var decoded []byte
	if strings.EqualFold(file.Encoding, "base64") {
		raw, err := base64.StdEncoding.DecodeString(file.Content)
		if err != nil {
			return nil, false, fmt.Errorf("decode base64 content for %q: %w", file.FilePath, err)
		}
		decoded = raw
	} else {
		decoded = []byte(file.Content)
	}

	if len(decoded) > maxBytes {
		return nil, false, fmt.Errorf(
			"file %q decoded size exceeds GITLAB_MAX_FILE_KB limit (%d bytes > %d KiB / %d bytes, blob_id=%s)",
			file.FilePath, len(decoded), maxKB, maxBytes, file.BlobID,
		)
	}
	isBinary := bytes.IndexByte(decoded, 0) >= 0 || !utf8.Valid(decoded)
	return decoded, isBinary, nil
}

func formatFileArtifactResult(file *gitlab.File, filePath, ref string, decoded []byte, isBinary bool) guest.CallToolResponse {
	baseName := path.Base(filePath)
	if baseName == "." || baseName == "/" || baseName == "" {
		baseName = "file"
	}
	resolvedRef := file.Ref
	if resolvedRef == "" {
		resolvedRef = ref
	}
	summary := map[string]any{
		"file_name": file.FileName,
		"file_path": file.FilePath,
		"ref":       resolvedRef,
		"size":      len(decoded),
		"sha256":    file.SHA256,
		"blob_id":   file.BlobID,
		"is_binary": isBinary,
	}
	summaryJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return guest.Errorf("marshal response JSON: %v", err)
	}

	meta := map[string]string{
		"file_path": file.FilePath,
		"ref":       resolvedRef,
		"size":      strconv.Itoa(len(decoded)),
		"sha256":    file.SHA256,
		"is_binary": strconv.FormatBool(isBinary),
	}
	var art guest.Artifact
	if isBinary {
		art = guest.BinaryArtifact(baseName, mimeForFileName(baseName), decoded, meta)
	} else {
		art = guest.TextArtifact(baseName, "text/plain; charset=utf-8", string(decoded), meta)
		art.MustPersist = true
	}
	return guest.TextResultWithArtifacts(string(summaryJSON), art)
}

func mimeForFileName(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	case ".pdf":
		return "application/pdf"
	default:
		return "application/octet-stream"
	}
}

func formatMergeRequestDiffsArtifact(mrIID int, unidiff bool, paginated PaginatedResult[*gitlab.MergeRequestDiff]) guest.CallToolResponse {
	meta := map[string]string{
		"merge_request_iid": strconv.Itoa(mrIID),
		"page":              strconv.Itoa(paginated.Page),
		"per_page":          strconv.Itoa(paginated.PerPage),
		"item_count":        strconv.Itoa(len(paginated.Items)),
		"unidiff":           strconv.FormatBool(unidiff),
	}
	if paginated.TotalItems > 0 {
		meta["total_items"] = strconv.Itoa(paginated.TotalItems)
	}
	if paginated.TotalPages > 0 {
		meta["total_pages"] = strconv.Itoa(paginated.TotalPages)
	}

	art, err := buildDiffsArtifact(mrIID, unidiff, paginated, meta)
	if err != nil {
		return guest.Errorf("marshal diffs JSON: %v", err)
	}

	summary, err := json.MarshalIndent(map[string]any{
		"merge_request_iid": mrIID,
		"page":              paginated.Page,
		"per_page":          paginated.PerPage,
		"next_page":         paginated.NextPage,
		"total_pages":       paginated.TotalPages,
		"total_items":       paginated.TotalItems,
		"count":             len(paginated.Items),
		"unidiff":           unidiff,
	}, "", "  ")
	if err != nil {
		return guest.Errorf("marshal response JSON: %v", err)
	}
	return guest.TextResultWithArtifacts(string(summary), art)
}

func buildDiffsArtifact(
	mrIID int,
	unidiff bool,
	paginated PaginatedResult[*gitlab.MergeRequestDiff],
	meta map[string]string,
) (guest.Artifact, error) {
	if !unidiff {
		raw, err := json.MarshalIndent(paginated, "", "  ")
		if err != nil {
			return guest.Artifact{}, err
		}
		art := guest.DataArtifact(fmt.Sprintf("mr-%d-diffs.json", mrIID), "application/json", string(raw), meta)
		art.MustPersist = true
		return art, nil
	}
	var b strings.Builder
	for _, d := range paginated.Items {
		if d == nil {
			continue
		}
		fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n%s", d.OldPath, d.NewPath, d.Diff)
		if !strings.HasSuffix(d.Diff, "\n") {
			b.WriteByte('\n')
		}
	}
	art := guest.TextArtifact(fmt.Sprintf("mr-%d.diff", mrIID), "text/x-diff", b.String(), meta)
	art.MustPersist = true
	return art, nil
}

func formatGitLabError(action string, resp *gitlab.Response, err error) string {
	status := 0
	if resp != nil && resp.Response != nil {
		status = resp.StatusCode
	}
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Sprintf("gitlab API unauthorized (%d) while accessing %s: verify GitLab PAT and repository permissions (%v)", status, action, err)
	case http.StatusNotFound:
		return fmt.Sprintf("gitlab %s not found (404): %v", action, err)
	case 0:
		return fmt.Sprintf("gitlab API request failed for %s: %v", action, err)
	default:
		return fmt.Sprintf("gitlab API error (%d) for %s: %v", status, action, err)
	}
}

func jsonTextResult(v any) guest.CallToolResponse {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return guest.Errorf("marshal response JSON: %v", err)
	}
	return guest.TextResult(string(raw))
}

func main() {}
