package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

const (
	defaultCommentsMaxResults = 20
	maxCommentsMaxResults     = 100
	issuePreviewCommentLimit  = 5
)

type apiUser struct {
	DisplayName string `json:"displayName"`
}

type apiComment struct {
	ID      string   `json:"id"`
	Author  *apiUser `json:"author"`
	Created string   `json:"created"`
	Updated string   `json:"updated"`
	Body    any      `json:"body"`
}

type apiCommentPage struct {
	StartAt    int          `json:"startAt"`
	MaxResults int          `json:"maxResults"`
	Total      int          `json:"total"`
	Comments   []apiComment `json:"comments"`
}

func (js *JiraServer) fetchIssueComments(ctx context.Context, issueKey string, startAt, maxResults int, orderBy string) (*apiCommentPage, error) {
	q := url.Values{}
	q.Set("startAt", strconv.Itoa(startAt))
	q.Set("maxResults", strconv.Itoa(maxResults))
	q.Set("orderBy", orderBy)

	endpoint := fmt.Sprintf("rest/api/3/issue/%s/comment?%s", url.PathEscape(issueKey), q.Encode())
	var page apiCommentPage
	if _, err := js.doJSON(ctx, http.MethodGet, endpoint, nil, &page); err != nil {
		return nil, fmt.Errorf("failed to fetch comments: %w", err)
	}
	return &page, nil
}

func (js *JiraServer) getComments(req guest.CallRequest) guest.CallToolResponse {
	issueKey, err := req.RequireString("issueKey")
	if err != nil {
		return guest.ErrorResult("issueKey must be a string")
	}
	issueKey = strings.TrimSpace(issueKey)

	startAt := max(req.Int("startAt", 0), 0)
	maxResults := min(max(req.Int("maxResults", defaultCommentsMaxResults), 1), maxCommentsMaxResults)

	orderBy := "-created"
	if rawOrder, ok := req.String("orderBy"); ok && strings.TrimSpace(rawOrder) != "" {
		orderBy = strings.TrimSpace(rawOrder)
	}
	if orderBy != "-created" && orderBy != "created" {
		return guest.ErrorResult("orderBy must be '-created' or 'created'")
	}

	page, err := js.fetchIssueComments(context.Background(), issueKey, startAt, maxResults, orderBy)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}

	if page.Total == 0 || len(page.Comments) == 0 {
		if startAt == 0 && page.Total == 0 {
			return guest.TextResult("No comments on " + issueKey)
		}
		return guest.TextResult(fmt.Sprintf(
			"Comments for %s (showing 0 of %d, orderBy=%s, hasMore=false)",
			issueKey, page.Total, orderBy,
		))
	}

	from := page.StartAt + 1
	to := page.StartAt + len(page.Comments)
	hasMore := to < page.Total

	var b strings.Builder
	if hasMore {
		fmt.Fprintf(&b, "Comments for %s (showing %d–%d of %d, orderBy=%s, hasMore=true, nextStartAt=%d):\n",
			issueKey, from, to, page.Total, orderBy, to)
	} else {
		fmt.Fprintf(&b, "Comments for %s (showing %d–%d of %d, orderBy=%s, hasMore=false):\n",
			issueKey, from, to, page.Total, orderBy)
	}

	for _, c := range page.Comments {
		b.WriteByte('\n')
		b.WriteString(formatSingleComment(c))
		b.WriteByte('\n')
	}
	return guest.TextResult(strings.TrimRight(b.String(), "\n"))
}

func formatSingleComment(c apiComment) string {
	author := "Unknown"
	if c.Author != nil && strings.TrimSpace(c.Author.DisplayName) != "" {
		author = c.Author.DisplayName
	}
	timestamp := c.Created
	if c.Updated != "" && c.Updated != c.Created {
		timestamp += " | updated " + c.Updated
	}
	body := adfToMarkdown(c.Body)
	if body == "" {
		return fmt.Sprintf("- [%s] %s:", timestamp, author)
	}
	return fmt.Sprintf("- [%s] %s:\n%s", timestamp, author, indentLines(body, "  "))
}

func indentLines(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if line == "" {
			continue
		}
		lines[i] = prefix + line
	}
	return strings.Join(lines, "\n")
}

func parseEmbeddedComments(raw any) ([]apiComment, int) {
	if raw == nil {
		return nil, 0
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, 0
	}
	var page apiCommentPage
	if err := json.Unmarshal(data, &page); err != nil {
		return nil, 0
	}
	if page.Total == 0 && len(page.Comments) > 0 {
		page.Total = len(page.Comments)
	}
	return page.Comments, page.Total
}

func latestCommentsDesc(comments []apiComment, limit int) []apiComment {
	if len(comments) == 0 || limit <= 0 {
		return nil
	}
	start := max(len(comments)-limit, 0)
	tail := slices.Clone(comments[start:])
	slices.Reverse(tail)
	return tail
}

func (js *JiraServer) resolveCommentPreview(ctx context.Context, issueKey string, raw any) ([]apiComment, int) {
	embedded, total := parseEmbeddedComments(raw)
	if total == 0 && len(embedded) == 0 {
		return nil, 0
	}
	if total > len(embedded) {
		page, err := js.fetchIssueComments(ctx, issueKey, 0, issuePreviewCommentLimit, "-created")
		if err != nil {
			guest.Log(guest.LogWarn, fmt.Sprintf("failed to fetch latest comments for %s: %v", issueKey, err))
			return latestCommentsDesc(embedded, issuePreviewCommentLimit), total
		}
		return page.Comments, page.Total
	}
	return latestCommentsDesc(embedded, issuePreviewCommentLimit), total
}

func formatCommentPreviewSection(comments []apiComment, total int) string {
	if len(comments) == 0 {
		return ""
	}
	var b strings.Builder
	if len(comments) < total {
		fmt.Fprintf(&b, "\nComments (showing %d of %d; use get_comments for full list):\n", len(comments), total)
	} else {
		fmt.Fprintf(&b, "\nComments (showing %d of %d):\n", len(comments), total)
	}
	for _, c := range comments {
		b.WriteString(formatSingleComment(c))
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}
