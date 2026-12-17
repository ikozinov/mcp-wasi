package main

import (
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

var pageExpand = []string{"body.storage", "version", "space", "children.attachment", "history"}

func jsonToolResult(v any) guest.CallToolResponse {
	text, err := toJSONResult(v)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}
	return guest.TextResult(text)
}

func (cs *ConflServer) fetchPageHistorySimplified(pageID string, version int, convertToMarkdown bool) (map[string]any, error) {
	page, err := cs.getContent(pageID, pageExpand, version, true)
	if err != nil {
		return nil, err
	}
	return cs.pageToSimplified(page, convertToMarkdown), nil
}

func (cs *ConflServer) pageToSimplified(page map[string]any, convertToMarkdown bool) map[string]any {
	htmlBody := extractStorageBody(page)
	content := htmlBody
	format := "storage"
	if convertToMarkdown {
		content = htmlToMarkdown(htmlBody)
		format = "markdown"
	}
	return simplifyPage(page, content, format, cs.baseURL)
}

func (cs *ConflServer) confluenceGetPage(req guest.CallRequest) guest.CallToolResponse {
	pageID, _ := req.String("page_id")
	title, _ := req.String("title")
	spaceKey, _ := req.String("space_key")
	includeMetadata := req.Bool("include_metadata", true)
	convertToMarkdown := req.Bool("convert_to_markdown", true)

	page, errResp := cs.loadPageByIDOrTitle(pageID, title, spaceKey)
	if errResp != nil {
		return *errResp
	}

	simplified := cs.pageToSimplified(page, convertToMarkdown)
	if req.SupportsArtifactSink() && convertToMarkdown {
		return pageArtifactResponse(req, pageID, simplified, includeMetadata)
	}
	return jsonToolResult(buildPageResponseMap(simplified, includeMetadata))
}

func buildPageResponseMap(simplified map[string]any, includeMetadata bool) map[string]any {
	if includeMetadata {
		return map[string]any{"metadata": simplified}
	}
	return map[string]any{"content": map[string]any{"value": simplified["content"]}}
}

func pageArtifactResponse(req guest.CallRequest, pageID string, simplified map[string]any, includeMetadata bool) guest.CallToolResponse {
	body, _ := simplified["content"].(string)
	resolvedID := asString(simplified["id"])
	if resolvedID == "" {
		resolvedID = resolvePageID(pageID)
	}
	if resolvedID == "" {
		resolvedID = "page"
	}
	previewSimplified := maps.Clone(simplified)
	if len(body) > pagePreviewCap(req) {
		previewSimplified["content"] = truncateUTF8Safe(body, 2048) + "\n... [truncated; full page in artifact]"
	}
	previewJSON, jErr := toJSONResult(buildPageResponseMap(previewSimplified, includeMetadata))
	if jErr != nil {
		return guest.ErrorResult(jErr.Error())
	}
	art := guest.TextArtifact(resolvedID+".md", "text/markdown", body, map[string]string{
		"page_id": resolvedID,
		"title":   asString(simplified["title"]),
	})
	return guest.TextResultWithArtifacts(previewJSON, art)
}

func (cs *ConflServer) loadPageByIDOrTitle(pageID, title, spaceKey string) (map[string]any, *guest.CallToolResponse) {
	if pageID != "" {
		page, err := cs.getContent(resolvePageID(pageID), pageExpand, 0, false)
		if err != nil {
			r := guest.Errorf("Failed to retrieve page by ID '%s': %v", pageID, err)
			return nil, &r
		}
		return page, nil
	}
	if title != "" && spaceKey != "" {
		page, err := cs.getContentByTitle(spaceKey, title, pageExpand)
		if errors.Is(err, errContentNotFound) {
			r := guest.Errorf("Page with title '%s' not found in space '%s'.", title, spaceKey)
			return nil, &r
		}
		if err != nil {
			r := guest.Errorf("Failed to retrieve page by title: %v", err)
			return nil, &r
		}
		return page, nil
	}
	r := guest.ErrorResult("Either 'page_id' OR both 'title' and 'space_key' must be provided.")
	return nil, &r
}

func (cs *ConflServer) confluenceGetPageHistory(req guest.CallRequest) guest.CallToolResponse {
	pageID, ok := req.String("page_id")
	if !ok || pageID == "" {
		return guest.ErrorResult("page_id is required")
	}
	version := req.Int("version", 0)
	if version < 1 {
		return guest.ErrorResult("version must be >= 1")
	}
	convertToMarkdown := req.Bool("convert_to_markdown", true)

	simplified, err := cs.fetchPageHistorySimplified(resolvePageID(pageID), version, convertToMarkdown)
	if err != nil {
		return jsonToolResult(map[string]any{
			"error":   fmt.Sprintf("Failed to get page history: %v", err),
			"page_id": pageID,
			"version": version,
		})
	}
	if req.SupportsArtifactSink() && convertToMarkdown {
		body, _ := simplified["content"].(string)
		resolvedID := resolvePageID(pageID)
		preview := maps.Clone(simplified)
		if len(body) > pagePreviewCap(req) {
			preview["content"] = truncateUTF8Safe(body, 2048) + "\n... [truncated; full version in artifact]"
		}
		previewJSON, jErr := toJSONResult(preview)
		if jErr != nil {
			return guest.ErrorResult(jErr.Error())
		}
		art := guest.TextArtifact(fmt.Sprintf("%s-v%d.md", resolvedID, version), "text/markdown", body, map[string]string{
			"page_id": resolvedID,
			"version": strconv.Itoa(version),
		})
		return guest.TextResultWithArtifacts(previewJSON, art)
	}
	return jsonToolResult(simplified)
}

func (cs *ConflServer) confluenceGetPageDiff(req guest.CallRequest) guest.CallToolResponse {
	pageID, ok := req.String("page_id")
	if !ok || pageID == "" {
		return guest.ErrorResult("page_id is required")
	}
	fromVersion := req.Int("from_version", 0)
	toVersion := req.Int("to_version", 0)
	if fromVersion < 1 || toVersion < 1 {
		return guest.ErrorResult("from_version and to_version must be >= 1")
	}

	resolved := resolvePageID(pageID)
	fromPage, err := cs.fetchPageHistorySimplified(resolved, fromVersion, true)
	if err != nil {
		return jsonToolResult(map[string]any{
			"error":        fmt.Sprintf("Failed to get page diff: %v", err),
			"page_id":      pageID,
			"from_version": fromVersion,
			"to_version":   toVersion,
		})
	}
	toPage, err := cs.fetchPageHistorySimplified(resolved, toVersion, true)
	if err != nil {
		return jsonToolResult(map[string]any{
			"error":        fmt.Sprintf("Failed to get page diff: %v", err),
			"page_id":      pageID,
			"from_version": fromVersion,
			"to_version":   toVersion,
		})
	}

	fromContent, _ := fromPage["content"].(string)
	toContent, _ := toPage["content"].(string)
	diffText := unifiedDiff(fromVersion, toVersion, fromContent, toContent)
	if req.SupportsArtifactSink() {
		previewDiff := diffText
		if len(previewDiff) > pagePreviewCap(req) {
			previewDiff = truncateUTF8Safe(diffText, 2048) + "\n... [truncated; full diff in artifact]"
		}
		previewJSON, jErr := toJSONResult(map[string]any{
			"page_id":      resolved,
			"title":        toPage["title"],
			"from_version": fromVersion,
			"to_version":   toVersion,
			"diff":         previewDiff,
		})
		if jErr != nil {
			return guest.ErrorResult(jErr.Error())
		}
		art := guest.TextArtifact(resolved+"-diff.diff", "text/x-diff", diffText, map[string]string{
			"page_id":      resolved,
			"from_version": strconv.Itoa(fromVersion),
			"to_version":   strconv.Itoa(toVersion),
		})
		return guest.TextResultWithArtifacts(previewJSON, art)
	}
	return jsonToolResult(map[string]any{
		"page_id":      resolved,
		"title":        toPage["title"],
		"from_version": fromVersion,
		"to_version":   toVersion,
		"diff":         diffText,
	})
}

func (cs *ConflServer) applySearchFilters(cql, spacesFilterArg string) string {
	for _, filterStr := range []string{cs.spacesFilter, spacesFilterArg} {
		if strings.TrimSpace(filterStr) != "" {
			cql = andSpacesFilter(cql, filterStr)
		}
	}
	return cql
}

func (cs *ConflServer) confluenceSearch(req guest.CallRequest) guest.CallToolResponse {
	query, ok := req.String("query")
	if !ok || strings.TrimSpace(query) == "" {
		return guest.ErrorResult("query is required")
	}
	limit := clampLimit(req.Int("limit", 10), 10, 1, 50)
	spacesFilter, _ := req.String("spaces_filter")

	runSearch := func(cql string) (map[string]any, error) {
		cql = cs.applySearchFilters(cql, spacesFilter)
		return cs.searchCQL(cql, limit, "content.history,content.version")
	}

	var raw map[string]any
	var err error
	if !looksLikeCQL(query, cqlOpsCheck) {
		siteCQL := fmt.Sprintf(`siteSearch ~ "%s"`, escapeCQLString(query))
		raw, err = runSearch(siteCQL)
		if err != nil {
			textCQL := fmt.Sprintf(`text ~ "%s"`, escapeCQLString(query))
			raw, err = runSearch(textCQL)
		}
	} else {
		raw, err = runSearch(query)
	}
	if err != nil {
		return guest.Errorf("search failed: %v", err)
	}

	results, ok := raw["results"].([]any)
	if !ok {
		return guest.ErrorResult("Confluence search returned a malformed response missing the 'results' field")
	}

	out := make([]map[string]any, 0, len(results))
	for _, item := range results {
		itemMap, okItem := item.(map[string]any)
		if !okItem {
			continue
		}
		content := nestedMap(itemMap, "content")
		if content == nil {
			content = itemMap
		}
		excerpt := asString(itemMap["excerpt"])
		if excerpt != "" {
			excerpt = htmlToMarkdown(excerpt)
		}
		simplified := simplifyPage(content, excerpt, "markdown", cs.baseURL)
		if title := asString(itemMap["title"]); title != "" && asString(simplified["title"]) == "" {
			simplified["title"] = title
		}
		out = append(out, simplified)
	}
	return jsonToolResult(out)
}

func (cs *ConflServer) confluenceSearchUser(req guest.CallRequest) guest.CallToolResponse {
	query, ok := req.String("query")
	if !ok || strings.TrimSpace(query) == "" {
		return guest.ErrorResult("query is required")
	}
	limit := clampLimit(req.Int("limit", 10), 10, 1, 50)

	cql := query
	if !looksLikeCQL(query, userCQLOps) {
		cql = fmt.Sprintf(`user.fullname ~ "%s"`, escapeCQLString(query))
	}

	raw, err := cs.searchUsers(cql, limit)
	if err != nil {
		return jsonToolResult(map[string]any{
			"error": fmt.Sprintf("An unexpected error occurred while searching for users: %v", err),
		})
	}
	results, ok := raw["results"].([]any)
	if !ok {
		return guest.ErrorResult("Confluence user search returned a malformed response missing the 'results' field")
	}

	out := make([]map[string]any, 0, len(results))
	for _, item := range results {
		itemMap, okItem := item.(map[string]any)
		if !okItem {
			continue
		}
		user := nestedMap(itemMap, "user")
		if user == nil {
			user = itemMap
		}
		out = append(out, map[string]any{
			"account_id":   asString(user["accountId"]),
			"display_name": asString(user["displayName"]),
			"username":     asString(user["username"]),
			"email":        asString(user["email"]),
			"type":         asString(user["type"]),
		})
	}
	return jsonToolResult(out)
}

func escapeCQLString(s string) string {
	return strings.ReplaceAll(s, `"`, `\"`)
}

func pagePreviewCap(req guest.CallRequest) int {
	if capBytes := req.MaxInlineBytes(); capBytes > 0 {
		return capBytes
	}
	return 4096
}

func truncateUTF8Safe(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
