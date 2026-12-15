package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func (cs *ConflServer) simplifyComment(comment map[string]any, convertToMarkdown bool) map[string]any {
	body := extractViewBody(comment)
	if body == "" {
		body = extractStorageBody(comment)
	}
	if convertToMarkdown {
		body = htmlToMarkdown(body)
	}
	return map[string]any{
		"id":      asString(comment["id"]),
		"type":    asString(comment["type"]),
		"title":   asString(comment["title"]),
		"status":  asString(comment["status"]),
		"version": nestedString(comment, "version", "number"),
		"body":    body,
		"author":  nestedString(comment, "history", "createdBy", "displayName"),
		"created": nestedString(comment, "history", "createdDate"),
	}
}

func (cs *ConflServer) confluenceGetComments(req guest.CallRequest) guest.CallToolResponse {
	pageID, ok := req.String("page_id")
	if !ok || pageID == "" {
		return guest.ErrorResult("page_id is required")
	}
	pageID = resolvePageID(pageID)

	q := url.Values{}
	q.Set("expand", "body.view.value,version,history")
	q.Set("depth", "all")
	var out struct {
		Results []map[string]any `json:"results"`
	}
	path := fmt.Sprintf("/rest/api/content/%s/child/comment", url.PathEscape(pageID))
	if err := cs.doJSON(http.MethodGet, path, q, nil, &out); err != nil {
		return guest.Errorf("failed to get comments: %v", err)
	}

	comments := make([]map[string]any, 0, len(out.Results))
	for _, c := range out.Results {
		comments = append(comments, cs.simplifyComment(c, true))
	}
	return jsonToolResult(comments)
}

func (cs *ConflServer) createComment(pageID, parentCommentID, storageBody string) (map[string]any, error) {
	payload := map[string]any{
		"type": "comment",
		"container": map[string]any{
			"type": "page",
			"id":   pageID,
		},
		"body": map[string]any{
			"storage": map[string]any{
				"value":          storageBody,
				"representation": "storage",
			},
		},
	}
	if parentCommentID != "" {
		payload["ancestors"] = []map[string]any{
			{"id": parentCommentID},
		}
	}
	var created map[string]any
	if err := cs.doJSON(http.MethodPost, "/rest/api/content", nil, payload, &created); err != nil {
		return nil, err
	}
	return created, nil
}

func (cs *ConflServer) confluenceAddComment(req guest.CallRequest) guest.CallToolResponse {
	pageID, ok := req.String("page_id")
	if !ok || pageID == "" {
		return guest.ErrorResult("page_id is required")
	}
	body, ok := req.String("body")
	if !ok || strings.TrimSpace(body) == "" {
		return guest.ErrorResult("body is required")
	}
	pageID = resolvePageID(pageID)

	storage, err := markdownToStorageHTML(body)
	if err != nil {
		return guest.Errorf("failed to convert markdown: %v", err)
	}
	created, err := cs.createComment(pageID, "", storage)
	if err != nil {
		return jsonToolResult(map[string]any{
			"success": false,
			"message": "Error adding comment to page " + pageID,
			"error":   err.Error(),
		})
	}
	return jsonToolResult(map[string]any{
		"success": true,
		"message": "Comment added successfully",
		"comment": cs.simplifyComment(created, true),
	})
}

func (cs *ConflServer) confluenceReplyToComment(req guest.CallRequest) guest.CallToolResponse {
	commentID, ok := req.String("comment_id")
	if !ok || commentID == "" {
		return guest.ErrorResult("comment_id is required")
	}
	body, ok := req.String("body")
	if !ok || strings.TrimSpace(body) == "" {
		return guest.ErrorResult("body is required")
	}

	parent, err := cs.getContent(commentID, []string{"container"}, 0, false)
	if err != nil {
		return jsonToolResult(map[string]any{
			"success": false,
			"message": "Error replying to comment " + commentID,
			"error":   err.Error(),
		})
	}
	pageID := nestedString(parent, "container", "id")
	if pageID == "" {
		return guest.ErrorResult("unable to resolve parent page for comment")
	}

	storage, err := markdownToStorageHTML(body)
	if err != nil {
		return guest.Errorf("failed to convert markdown: %v", err)
	}
	created, err := cs.createComment(pageID, commentID, storage)
	if err != nil {
		return jsonToolResult(map[string]any{
			"success": false,
			"message": "Error replying to comment " + commentID,
			"error":   err.Error(),
		})
	}
	return jsonToolResult(map[string]any{
		"success": true,
		"message": "Reply added successfully",
		"comment": cs.simplifyComment(created, true),
	})
}

func (cs *ConflServer) confluenceGetInlineComments(req guest.CallRequest) guest.CallToolResponse {
	pageID, ok := req.String("page_id")
	if !ok || pageID == "" {
		return guest.ErrorResult("page_id is required")
	}
	pageID = resolvePageID(pageID)

	var out struct {
		Results []map[string]any `json:"results"`
	}
	path := fmt.Sprintf("/api/v2/pages/%s/inline-comments", url.PathEscape(pageID))
	if err := cs.doJSON(http.MethodGet, path, url.Values{}, nil, &out); err != nil {
		fallback, ferr := cs.listInlineCommentsV1(pageID)
		if ferr != nil {
			return jsonToolResult(map[string]any{
				"success": false,
				"message": "Error getting inline comments for page " + pageID,
				"error":   err.Error(),
			})
		}
		out.Results = fallback
	}

	comments := make([]map[string]any, 0, len(out.Results))
	for _, c := range out.Results {
		body := nestedString(c, "body", "storage", "value")
		if body == "" {
			body = nestedString(c, "body", "value")
		}
		comments = append(comments, map[string]any{
			"id":             asString(c["id"]),
			"status":         asString(c["status"]),
			"resolution":     asString(c["resolution"]),
			"body":           htmlToMarkdown(body),
			"text_selection": nestedString(c, "properties", "inlineMarkerRef"),
			"author":         nestedString(c, "version", "authorId"),
		})
	}
	return jsonToolResult(map[string]any{
		"success":  true,
		"page_id":  pageID,
		"count":    len(comments),
		"comments": comments,
	})
}

func (cs *ConflServer) listInlineCommentsV1(pageID string) ([]map[string]any, error) {
	q := url.Values{}
	q.Set("expand", "body.storage,version,extensions.inlineProperties")
	q.Set("depth", "all")
	var out struct {
		Results []map[string]any `json:"results"`
	}
	path := fmt.Sprintf("/rest/api/content/%s/child/comment", url.PathEscape(pageID))
	if err := cs.doJSON(http.MethodGet, path, q, nil, &out); err != nil {
		return nil, err
	}
	inline := make([]map[string]any, 0)
	for _, c := range out.Results {
		ext := nestedMap(c, "extensions")
		if ext == nil {
			continue
		}
		if _, ok := ext["inlineProperties"]; ok {
			inline = append(inline, c)
		}
	}
	return inline, nil
}

func (cs *ConflServer) confluenceAddInlineComment(req guest.CallRequest) guest.CallToolResponse {
	pageID, ok := req.String("page_id")
	if !ok || pageID == "" {
		return guest.ErrorResult("page_id is required")
	}
	body, ok := req.String("body")
	if !ok || strings.TrimSpace(body) == "" {
		return guest.ErrorResult("body is required")
	}
	textSelection, ok := req.String("text_selection")
	if !ok || strings.TrimSpace(textSelection) == "" {
		return guest.ErrorResult("text_selection is required")
	}
	matchCount := max(req.Int("text_selection_match_count", 1), 1)
	matchIndex := max(req.Int("text_selection_match_index", 0), 0)
	pageID = resolvePageID(pageID)

	storage, err := markdownToStorageHTML(body)
	if err != nil {
		return guest.Errorf("failed to convert markdown: %v", err)
	}

	created, err := cs.createInlineCommentWithFallback(pageID, storage, textSelection, matchCount, matchIndex)
	if err != nil {
		return jsonToolResult(map[string]any{
			"success": false,
			"message": "Error adding inline comment to page " + pageID,
			"error":   err.Error(),
		})
	}

	bodyText := nestedString(created, "body", "storage", "value")
	if bodyText == "" {
		bodyText = nestedString(created, "body", "value")
	}
	return jsonToolResult(map[string]any{
		"success": true,
		"message": "Inline comment added successfully",
		"comment": map[string]any{
			"id":     asString(created["id"]),
			"status": asString(created["status"]),
			"body":   htmlToMarkdown(bodyText),
		},
	})
}

func (cs *ConflServer) createInlineCommentWithFallback(
	pageID, storage, textSelection string,
	matchCount, matchIndex int,
) (map[string]any, error) {
	payload := map[string]any{
		"pageId": pageID,
		"body": map[string]any{
			"representation": "storage",
			"value":          storage,
		},
		"inlineCommentProperties": map[string]any{
			"textSelection":           textSelection,
			"textSelectionMatchCount": matchCount,
			"textSelectionMatchIndex": matchIndex,
		},
	}

	var created map[string]any
	if err := cs.doJSON(http.MethodPost, "/api/v2/inline-comments", nil, payload, &created); err == nil {
		return created, nil
	}

	v1Payload := map[string]any{
		"type": "comment",
		"container": map[string]any{
			"type": "page",
			"id":   pageID,
		},
		"body": map[string]any{
			"storage": map[string]any{
				"value":          storage,
				"representation": "storage",
			},
		},
		"extensions": map[string]any{
			"inlineProperties": map[string]any{
				"textSelection":           textSelection,
				"textSelectionMatchCount": matchCount,
				"textSelectionMatchIndex": matchIndex,
			},
		},
	}
	if err := cs.doJSON(http.MethodPost, "/rest/api/content", nil, v1Payload, &created); err != nil {
		return nil, err
	}
	return created, nil
}
