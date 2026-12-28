package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func newTestJiraServer(t *testing.T, handler http.HandlerFunc) *JiraServer {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &JiraServer{
		httpClient:         srv.Client(),
		baseURL:            srv.URL,
		attachmentMaxBytes: 32 * 1024 * 1024,
		attachments:        newAttachmentStore(),
	}
}

func makeADFText(text string) map[string]any {
	return map[string]any{
		"type":    "doc",
		"version": 1,
		"content": []any{
			map[string]any{
				"type":    "paragraph",
				"content": []any{map[string]any{"type": "text", "text": text}},
			},
		},
	}
}

func TestGetComments_PaginationValidationAndEmpty(t *testing.T) {
	var lastQuery string
	js := newTestJiraServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		lastQuery = r.URL.RawQuery
		switch r.URL.Path {
		case "/rest/api/3/issue/ENG-1/comment":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"startAt":    10,
				"maxResults": 100,
				"total":      120,
				"comments": []any{
					map[string]any{
						"id":      "1",
						"author":  map[string]any{"displayName": "Alex"},
						"created": "2026-12-28T10:00:00Z",
						"updated": "2026-12-28T10:00:00Z",
						"body":    makeADFText("Latest note"),
					},
					map[string]any{
						"id":      "2",
						"author":  map[string]any{"displayName": "Sam"},
						"created": "2026-12-27T10:00:00Z",
						"updated": "2026-12-27T12:00:00Z",
						"body":    makeADFText("Edited note"),
					},
				},
			})
		case "/rest/api/3/issue/ENG-EMPTY/comment":
			_ = json.NewEncoder(w).Encode(map[string]any{"startAt": 0, "maxResults": 20, "total": 0, "comments": []any{}})
		default:
			http.NotFound(w, r)
		}
	})

	resp := js.getComments(guest.CallRequest{Raw: json.RawMessage(`{"issueKey":"ENG-1","startAt":10,"maxResults":500}`)})
	if resp.IsError {
		t.Fatalf("unexpected error: %+v", resp)
	}
	if !strings.Contains(lastQuery, "maxResults=100") || !strings.Contains(lastQuery, "orderBy=-created") || !strings.Contains(lastQuery, "startAt=10") {
		t.Fatalf("unexpected query params: %s", lastQuery)
	}
	txt := resp.Content[0].Text
	if !strings.Contains(txt, "showing 11–12 of 120") || !strings.Contains(txt, "hasMore=true, nextStartAt=12") {
		t.Fatalf("missing pagination header: %s", txt)
	}
	if strings.Contains(txt, "updated 2026-12-28") {
		t.Fatalf("should not print updated when equal to created: %s", txt)
	}
	if !strings.Contains(txt, "updated 2026-12-27T12:00:00Z") {
		t.Fatalf("expected updated timestamp when changed: %s", txt)
	}

	emptyResp := js.getComments(guest.CallRequest{Raw: json.RawMessage(`{"issueKey":"ENG-EMPTY"}`)})
	if emptyResp.IsError || emptyResp.Content[0].Text != "No comments on ENG-EMPTY" {
		t.Fatalf("unexpected empty response: %+v", emptyResp)
	}

	badOrder := js.getComments(guest.CallRequest{Raw: json.RawMessage(`{"issueKey":"ENG-1","orderBy":"invalid"}`)})
	if !badOrder.IsError {
		t.Fatalf("expected error for invalid orderBy: %+v", badOrder)
	}
}

func TestGetIssue_CommentsPreviewFallbackAndLinks(t *testing.T) {
	var mu sync.Mutex
	var commentCalls int
	var lastIssueQuery string

	js := newTestJiraServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rest/api/3/issue/ENG-SMALL":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":  "101",
				"key": "ENG-SMALL",
				"fields": map[string]any{
					"summary":     "Small thread",
					"description": makeADFText("Desc in ADF"),
					"status":      map[string]any{"name": "In Progress"},
					"issuelinks": []any{
						map[string]any{
							"type":         map[string]any{"outward": "blocks", "inward": "is blocked by"},
							"outwardIssue": map[string]any{"key": "ENG-2", "fields": map[string]any{"summary": "Downstream", "status": map[string]any{"name": "To Do"}}},
						},
						map[string]any{
							"type":        map[string]any{"outward": "blocks", "inward": "is blocked by"},
							"inwardIssue": map[string]any{"key": "ENG-3", "fields": map[string]any{"summary": "Upstream", "status": map[string]any{"name": "Done"}}},
						},
					},
					"subtasks": []any{
						map[string]any{"key": "ENG-4", "fields": map[string]any{"summary": "Subtask A", "status": map[string]any{"name": "Open"}}},
					},
					"comment": map[string]any{
						"total": 2,
						"comments": []any{
							map[string]any{"id": "1", "author": map[string]any{"displayName": "A"}, "created": "2026-12-01T00:00:00Z", "body": makeADFText("Older")},
							map[string]any{"id": "2", "author": map[string]any{"displayName": "B"}, "created": "2026-12-02T00:00:00Z", "body": makeADFText("Newer")},
						},
					},
				},
			})
		case "/rest/api/3/issue/ENG-BIG":
			lastIssueQuery = r.URL.RawQuery
			embedded := make([]any, 0, 20)
			for i := 1; i <= 20; i++ {
				embedded = append(embedded, map[string]any{"id": strconv.Itoa(i), "created": "2026-12-01T00:00:00Z", "body": makeADFText("Old " + strconv.Itoa(i))})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":  "102",
				"key": "ENG-BIG",
				"fields": map[string]any{
					"summary": "Big thread",
					"comment": map[string]any{"total": 25, "comments": embedded},
				},
			})
		case "/rest/api/3/issue/ENG-BIG/comment":
			mu.Lock()
			commentCalls++
			mu.Unlock()
			if !strings.Contains(r.URL.RawQuery, "orderBy=-created") || !strings.Contains(r.URL.RawQuery, "maxResults=5") {
				t.Errorf("unexpected fallback comment query: %s", r.URL.RawQuery)
			}
			latest := make([]any, 0, 5)
			for i := 25; i >= 21; i-- {
				latest = append(latest, map[string]any{"id": strconv.Itoa(i), "author": map[string]any{"displayName": "U"}, "created": "2026-12-28T00:00:00Z", "body": makeADFText("Fresh " + strconv.Itoa(i))})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"startAt": 0, "maxResults": 5, "total": 25, "comments": latest})
		case "/rest/api/3/issue/ENG-CUSTOM":
			lastIssueQuery = r.URL.RawQuery
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":  "103",
				"key": "ENG-CUSTOM",
				"fields": map[string]any{
					"summary":           "Custom fields",
					"customfield_10020": map[string]any{"name": "Sprint 14", "state": "active"},
					"customfield_10021": []any{map[string]any{"displayName": "Alex"}, map[string]any{"displayName": "Sam"}},
					"customfield_10022": map[string]any{"value": "High Risk"},
					"customfield_10023": makeADFText("ADF custom"),
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	small := js.getIssue(guest.CallRequest{Raw: json.RawMessage(`{"issueKey":"ENG-SMALL","includeDevInfo":false}`)})
	if small.IsError {
		t.Fatalf("ENG-SMALL failed: %+v", small)
	}
	txt := small.Content[0].Text
	for _, want := range []string{
		"Description: Desc in ADF",
		"blocks ENG-2 [To Do] Downstream",
		"is blocked by ENG-3 [Done] Upstream",
		"Subtasks:\n- ENG-4 [Open] Subtask A",
		"Comments (showing 2 of 2):",
		"Newer",
		"Older",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("missing %q in:\n%s", want, txt)
		}
	}
	if strings.Index(txt, "Newer") > strings.Index(txt, "Older") {
		t.Fatalf("expected newest comment first in:\n%s", txt)
	}
	if commentCalls != 0 {
		t.Fatalf("expected 0 fallback comment calls for ENG-SMALL, got %d", commentCalls)
	}

	big := js.getIssue(guest.CallRequest{Raw: json.RawMessage(`{"issueKey":"ENG-BIG","includeDevInfo":false}`)})
	if big.IsError {
		t.Fatalf("ENG-BIG failed: %+v", big)
	}
	if commentCalls != 1 {
		t.Fatalf("expected 1 fallback comment call for ENG-BIG, got %d", commentCalls)
	}
	if !strings.Contains(big.Content[0].Text, "Comments (showing 5 of 25; use get_comments for full list):") ||
		!strings.Contains(big.Content[0].Text, "Fresh 25") {
		t.Fatalf("unexpected ENG-BIG output:\n%s", big.Content[0].Text)
	}

	custom := js.getIssue(guest.CallRequest{Raw: json.RawMessage(`{"issueKey":"ENG-CUSTOM","fields":"summary,customfield_10020,customfield_10021,customfield_10022,customfield_10023","includeDevInfo":false}`)})
	if custom.IsError {
		t.Fatalf("ENG-CUSTOM failed: %+v", custom)
	}
	if !strings.Contains(lastIssueQuery, "fields=summary%2Ccustomfield_10020") {
		t.Fatalf("expected replacing fields query, got: %s", lastIssueQuery)
	}
	ct := custom.Content[0].Text
	for _, forbidden := range []string{"Assignee: Unassigned", "Reporter: Unknown", "Description:"} {
		if strings.Contains(ct, forbidden) {
			t.Fatalf("unexpected phantom field %q in:\n%s", forbidden, ct)
		}
	}
	for _, want := range []string{
		"customfield_10020: Sprint 14 (active)",
		"customfield_10021: Alex, Sam",
		"customfield_10022: High Risk",
		"customfield_10023: ADF custom",
	} {
		if !strings.Contains(ct, want) {
			t.Errorf("missing %q in:\n%s", want, ct)
		}
	}
}

func TestGetIssues_BulkfetchOrderBatchingAndFallback(t *testing.T) {
	t.Run("bulkfetch single request preserves order and omits comments by default", func(t *testing.T) {
		var bulkCalls int
		var gotFields []string
		js := newTestJiraServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue/bulkfetch" {
				bulkCalls++
				var reqBody bulkFetchRequest
				_ = json.NewDecoder(r.Body).Decode(&reqBody)
				gotFields = reqBody.Fields
				_ = json.NewEncoder(w).Encode(map[string]any{
					"issues": []any{
						map[string]any{"id": "2", "key": "ENG-2", "fields": map[string]any{"summary": "Second"}},
						map[string]any{"id": "1", "key": "ENG-1", "fields": map[string]any{"summary": "First"}},
					},
				})
				return
			}
			http.NotFound(w, r)
		})

		resp := js.getIssues(guest.CallRequest{Raw: json.RawMessage(`{"issueKeys":"ENG-1, ENG-MISSING, ENG-2"}`)})
		if resp.IsError {
			t.Fatalf("unexpected error: %+v", resp)
		}
		if bulkCalls != 1 {
			t.Fatalf("expected 1 bulkfetch call, got %d", bulkCalls)
		}
		for _, f := range gotFields {
			if f == "comment" {
				t.Fatalf("comment must not be requested by default in get_issues: %v", gotFields)
			}
		}
		txt := resp.Content[0].Text
		i1 := strings.Index(txt, "Issue ENG-1:")
		iM := strings.Index(txt, "Failed to get issue ENG-MISSING:")
		i2 := strings.Index(txt, "Issue ENG-2:")
		if i1 < 0 || iM <= i1 || i2 <= iM {
			t.Fatalf("order mismatch in:\n%s", txt)
		}
	})

	t.Run("bulkfetch batches over 100 keys", func(t *testing.T) {
		var batchSizes []int
		js := newTestJiraServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/rest/api/3/issue/bulkfetch" {
				var reqBody bulkFetchRequest
				_ = json.NewDecoder(r.Body).Decode(&reqBody)
				batchSizes = append(batchSizes, len(reqBody.IssueIDsOrKeys))
				issues := make([]any, 0, len(reqBody.IssueIDsOrKeys))
				for _, k := range reqBody.IssueIDsOrKeys {
					issues = append(issues, map[string]any{"id": k, "key": k, "fields": map[string]any{"summary": k}})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"issues": issues})
				return
			}
			http.NotFound(w, r)
		})

		keys := make([]string, 0, 105)
		for i := 1; i <= 105; i++ {
			keys = append(keys, fmt.Sprintf("ENG-%d", i))
		}
		resp := js.getIssues(guest.CallRequest{Raw: json.RawMessage(`{"issueKeys":"` + strings.Join(keys, ",") + `","fields":"summary"}`)})
		if resp.IsError {
			t.Fatalf("unexpected error: %+v", resp)
		}
		if len(batchSizes) != 2 || batchSizes[0] != 100 || batchSizes[1] != 5 {
			t.Fatalf("unexpected batch sizes: %v", batchSizes)
		}
	})

	t.Run("bulkfetch 404 falls back to sequential GET and explicit comment field works", func(t *testing.T) {
		var getCalls int
		js := newTestJiraServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/rest/api/3/issue/bulkfetch":
				w.WriteHeader(http.StatusNotFound)
			case "/rest/api/3/issue/ENG-9":
				getCalls++
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":  "9",
					"key": "ENG-9",
					"fields": map[string]any{
						"summary": "Fallback ok",
						"comment": map[string]any{
							"total":    1,
							"comments": []any{map[string]any{"id": "1", "author": map[string]any{"displayName": "A"}, "created": "2026-12-28T00:00:00Z", "body": makeADFText("Explicit comment")}},
						},
					},
				})
			default:
				http.NotFound(w, r)
			}
		})

		resp := js.getIssues(guest.CallRequest{Raw: json.RawMessage(`{"issueKeys":"ENG-9","fields":"summary,comment"}`)})
		if resp.IsError {
			t.Fatalf("unexpected error: %+v", resp)
		}
		if getCalls != 1 {
			t.Fatalf("expected 1 fallback GET, got %d", getCalls)
		}
		if !strings.Contains(resp.Content[0].Text, "Fallback ok") || !strings.Contains(resp.Content[0].Text, "Explicit comment") {
			t.Fatalf("unexpected output:\n%s", resp.Content[0].Text)
		}
	})
}

func TestSearchIssues_ReplacingFieldsAndLinks(t *testing.T) {
	var capturedFields []string
	js := newTestJiraServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/rest/api/3/search/jql" {
			var body jqlSearchRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			capturedFields = body.Fields
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issues": []any{
					map[string]any{
						"id":  "50",
						"key": "ENG-50",
						"fields": map[string]any{
							"summary": "Search with links",
							"issuelinks": []any{
								map[string]any{
									"type":         map[string]any{"outward": "relates to"},
									"outwardIssue": map[string]any{"key": "ENG-51", "fields": map[string]any{"summary": "Peer"}},
								},
							},
						},
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	})

	resp := js.searchIssues(guest.CallRequest{Raw: json.RawMessage(`{"jql":"project = ENG","fields":"summary,issuelinks"}`)})
	if resp.IsError {
		t.Fatalf("unexpected error: %+v", resp)
	}
	if len(capturedFields) != 2 || capturedFields[0] != "summary" || capturedFields[1] != "issuelinks" {
		t.Fatalf("expected exact replacing fields, got: %v", capturedFields)
	}
	if !strings.Contains(resp.Content[0].Text, "relates to ENG-51 Peer") {
		t.Fatalf("expected formatted link in:\n%s", resp.Content[0].Text)
	}
}

func TestDevInfo_SummaryDetailDedupAndGracefulErrors(t *testing.T) {
	t.Run("multi-provider dedup with remotelink", func(t *testing.T) {
		js := newTestJiraServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/rest/api/3/issue/ENG-7":
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "777", "key": "ENG-7", "fields": map[string]any{"summary": "Dev links"}})
			case "/rest/dev-status/latest/issue/summary":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"summary": map[string]any{
						"pullrequest": map[string]any{
							"overall": map[string]any{"count": 2},
							"byInstanceType": map[string]any{
								"GitLab": map[string]any{"count": 1},
								"GitHub": map[string]any{"count": 1},
							},
						},
					},
				})
			case "/rest/dev-status/latest/issue/detail":
				app := r.URL.Query().Get("applicationType")
				if app == "GitLab" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"detail": []any{map[string]any{"pullRequests": []any{
							map[string]any{
								"name":        "feat: retry",
								"status":      "OPEN",
								"url":         "https://gitlab.example.com/org/repo/-/merge_requests/42",
								"source":      map[string]any{"branch": "feat/retry"},
								"destination": map[string]any{"branch": "main"},
							},
						}}},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"detail": []any{map[string]any{"pullRequests": []any{
						map[string]any{
							"name":   "docs: api",
							"status": "MERGED",
							"url":    "https://github.com/org/repo/pull/108",
						},
					}}},
				})
			case "/rest/api/3/issue/ENG-7/remotelink":
				_ = json.NewEncoder(w).Encode([]any{
					map[string]any{"object": map[string]any{"title": "Merge request !42", "url": "https://gitlab.example.com/org/repo/-/merge_requests/42/"}},
					map[string]any{"object": map[string]any{"title": "Extra MR !99", "url": "https://gitlab.example.com/org/repo/-/merge_requests/99"}},
				})
			default:
				http.NotFound(w, r)
			}
		})

		resp := js.getIssue(guest.CallRequest{Raw: json.RawMessage(`{"issueKey":"ENG-7"}`)})
		if resp.IsError {
			t.Fatalf("unexpected error: %+v", resp)
		}
		txt := resp.Content[0].Text
		if strings.Count(txt, "merge_requests/42") != 1 {
			t.Fatalf("expected deduplication of MR !42:\n%s", txt)
		}
		for _, want := range []string{
			"[OPEN] feat: retry (feat/retry -> main)",
			"[MERGED] docs: api",
			"Extra MR !99",
		} {
			if !strings.Contains(txt, want) {
				t.Errorf("missing %q in:\n%s", want, txt)
			}
		}
	})

	t.Run("skips detail when count=0 and degrades cleanly on 403", func(t *testing.T) {
		var detailCalls int
		js := newTestJiraServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/rest/api/3/issue/ENG-ZERO":
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "10", "key": "ENG-ZERO", "fields": map[string]any{"summary": "Zero"}})
			case "/rest/dev-status/latest/issue/summary":
				if r.URL.Query().Get("issueId") == "10" {
					_ = json.NewEncoder(w).Encode(map[string]any{"summary": map[string]any{"pullrequest": map[string]any{"overall": map[string]any{"count": 0}}}})
					return
				}
				w.WriteHeader(http.StatusForbidden)
			case "/rest/dev-status/latest/issue/detail":
				detailCalls++
			case "/rest/api/3/issue/ENG-403":
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "403", "key": "ENG-403", "fields": map[string]any{"summary": "Allowed"}})
			case "/rest/api/3/issue/ENG-ZERO/remotelink":
				_ = json.NewEncoder(w).Encode([]any{})
			case "/rest/api/3/issue/ENG-403/remotelink":
				w.WriteHeader(http.StatusForbidden)
			default:
				http.NotFound(w, r)
			}
		})

		zero := js.getIssue(guest.CallRequest{Raw: json.RawMessage(`{"issueKey":"ENG-ZERO"}`)})
		if zero.IsError || detailCalls != 0 {
			t.Fatalf("expected no detail calls and success, err=%v calls=%d", zero.IsError, detailCalls)
		}
		forbidden := js.getIssue(guest.CallRequest{Raw: json.RawMessage(`{"issueKey":"ENG-403"}`)})
		if forbidden.IsError || !strings.Contains(forbidden.Content[0].Text, "Summary: Allowed") {
			t.Fatalf("expected graceful degradation on 403, got: %+v", forbidden)
		}
	})

	t.Run("includeDevInfo default false in get_issues and opt-in true", func(t *testing.T) {
		var devCalls int
		js := newTestJiraServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/rest/api/3/issue/bulkfetch":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"issues": []any{map[string]any{"id": "55", "key": "ENG-55", "fields": map[string]any{"summary": "Bulk"}}},
				})
			case "/rest/dev-status/latest/issue/summary", "/rest/api/3/issue/ENG-55/remotelink":
				devCalls++
				_ = json.NewEncoder(w).Encode([]any{})
			default:
				http.NotFound(w, r)
			}
		})

		_ = js.getIssues(guest.CallRequest{Raw: json.RawMessage(`{"issueKeys":"ENG-55"}`)})
		if devCalls != 0 {
			t.Fatalf("expected 0 dev calls when includeDevInfo omitted in get_issues, got %d", devCalls)
		}
		_ = js.getIssues(guest.CallRequest{Raw: json.RawMessage(`{"issueKeys":"ENG-55","includeDevInfo":true}`)})
		if devCalls == 0 {
			t.Fatal("expected dev calls when includeDevInfo=true in get_issues")
		}
	})
}

func TestCreateIssueGetUserAndListFields_APIv3(t *testing.T) {
	var createdPayload map[string]any
	js := newTestJiraServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/user/search":
			if r.URL.Query().Get("query") == "alex@example.com" {
				_ = json.NewEncoder(w).Encode([]any{map[string]any{"accountId": "acc-42"}})
				return
			}
			_ = json.NewEncoder(w).Encode([]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue":
			_ = json.NewDecoder(r.Body).Decode(&createdPayload)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"key": "ENG-99"})
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/field":
			_ = json.NewEncoder(w).Encode([]any{
				map[string]any{"id": "summary", "key": "summary", "name": "Summary", "custom": false, "clauseNames": []string{"summary"}, "schema": map[string]any{"type": "string"}},
				map[string]any{"id": "customfield_10020", "key": "customfield_10020", "name": "Sprint", "custom": true, "clauseNames": []string{"Sprint"}, "schema": map[string]any{"type": "array"}},
			})
		default:
			http.NotFound(w, r)
		}
	})

	userResp := js.getUser(guest.CallRequest{Raw: json.RawMessage(`{"email":"alex@example.com"}`)})
	if userResp.IsError || !strings.Contains(userResp.Content[0].Text, "acc-42") {
		t.Fatalf("unexpected get_user result: %+v", userResp)
	}

	missingUser := js.getUser(guest.CallRequest{Raw: json.RawMessage(`{"email":"nobody@example.com"}`)})
	if !missingUser.IsError {
		t.Fatalf("expected error for missing user: %+v", missingUser)
	}

	createResp := js.createIssue(guest.CallRequest{Raw: json.RawMessage(`{"projectKey":"ENG","summary":"New task","issueType":"Task","description":"Line 1\nLine 2\n\nPara 2","assignee":"alex@example.com"}`)})
	if createResp.IsError || createResp.Content[0].Text != "Created issue: ENG-99" {
		t.Fatalf("unexpected create_issue result: %+v", createResp)
	}
	fields, _ := createdPayload["fields"].(map[string]any)
	assignee, _ := fields["assignee"].(map[string]any)
	if assignee["accountId"] != "acc-42" {
		t.Fatalf("expected resolved assignee accountId acc-42, got %+v", assignee)
	}
	if !isADFDocument(fields["description"]) {
		t.Fatalf("expected ADF description payload, got %+v", fields["description"])
	}
	if md := adfToMarkdown(fields["description"]); md != "Line 1\nLine 2\n\nPara 2" {
		t.Fatalf("unexpected ADF round-trip: %q", md)
	}

	fieldsResp := js.listFields(guest.CallRequest{Raw: json.RawMessage(`{"query":"sprint","customOnly":true}`)})
	if fieldsResp.IsError || !strings.Contains(fieldsResp.Content[0].Text, "customfield_10020") || strings.Contains(fieldsResp.Content[0].Text, "id=summary") {
		t.Fatalf("unexpected list_fields result: %+v", fieldsResp)
	}
}
