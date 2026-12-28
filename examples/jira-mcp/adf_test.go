package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestADFToMarkdown_BlocksAndLists(t *testing.T) {
	doc := map[string]any{
		"type":    "doc",
		"version": float64(1),
		"content": []any{
			map[string]any{
				"type":    "heading",
				"attrs":   map[string]any{"level": float64(2)},
				"content": []any{map[string]any{"type": "text", "text": "Overview"}},
			},
			map[string]any{
				"type":    "paragraph",
				"content": []any{map[string]any{"type": "text", "text": "Intro paragraph."}},
			},
			map[string]any{
				"type": "bulletList",
				"content": []any{
					map[string]any{
						"type": "listItem",
						"content": []any{
							map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "Item A"}}},
							map[string]any{
								"type": "orderedList",
								"content": []any{
									map[string]any{
										"type":    "listItem",
										"content": []any{map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "Sub 1"}}}},
									},
								},
							},
						},
					},
				},
			},
			map[string]any{
				"type":    "codeBlock",
				"attrs":   map[string]any{"language": "go"},
				"content": []any{map[string]any{"type": "text", "text": "fmt.Println(\"hi\")"}},
			},
			map[string]any{
				"type": "blockquote",
				"content": []any{
					map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "Quoted text"}}},
				},
			},
			map[string]any{"type": "rule"},
			map[string]any{
				"type":  "panel",
				"attrs": map[string]any{"panelType": "warning"},
				"content": []any{
					map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "Check limits"}}},
				},
			},
			map[string]any{
				"type":  "expand",
				"attrs": map[string]any{"title": "Details"},
				"content": []any{
					map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "Hidden body"}}},
				},
			},
			map[string]any{
				"type": "taskList",
				"content": []any{
					map[string]any{"type": "taskItem", "attrs": map[string]any{"state": "DONE"}, "content": []any{map[string]any{"type": "text", "text": "Ship it"}}},
					map[string]any{"type": "taskItem", "attrs": map[string]any{"state": "TODO"}, "content": []any{map[string]any{"type": "text", "text": "Write notes"}}},
				},
			},
		},
	}

	got := adfToMarkdown(doc)
	wantParts := []string{
		"## Overview",
		"Intro paragraph.",
		"- Item A\n  1. Sub 1",
		"```go\nfmt.Println(\"hi\")\n```",
		"> Quoted text",
		"---",
		"> **WARNING:**\n> Check limits",
		"**Details**\n\nHidden body",
		"- [x] Ship it\n- [ ] Write notes",
	}
	for _, want := range wantParts {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in output:\n%s", want, got)
		}
	}
}

func TestADFToMarkdown_Table(t *testing.T) {
	table := map[string]any{
		"type": "doc",
		"content": []any{
			map[string]any{
				"type": "table",
				"content": []any{
					map[string]any{
						"type": "tableRow",
						"content": []any{
							map[string]any{"type": "tableHeader", "content": []any{map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "Col A"}}}}},
							map[string]any{"type": "tableHeader", "content": []any{map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "Col B"}}}}},
						},
					},
					map[string]any{
						"type": "tableRow",
						"content": []any{
							map[string]any{"type": "tableCell", "content": []any{map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "x|y"}}}}},
							map[string]any{"type": "tableCell", "content": []any{map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "val"}}}}},
						},
					},
				},
			},
		},
	}

	got := adfToMarkdown(table)
	want := "| Col A | Col B |\n| --- | --- |\n| x\\|y | val |"
	if got != want {
		t.Fatalf("table mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestADFToMarkdown_MarksAndInlineNodes(t *testing.T) {
	doc := map[string]any{
		"type": "doc",
		"content": []any{
			map[string]any{
				"type": "paragraph",
				"content": []any{
					map[string]any{"type": "text", "text": "bold", "marks": []any{map[string]any{"type": "strong"}}},
					map[string]any{"type": "text", "text": " "},
					map[string]any{"type": "text", "text": "italic", "marks": []any{map[string]any{"type": "em"}}},
					map[string]any{"type": "text", "text": " "},
					map[string]any{"type": "text", "text": "code", "marks": []any{map[string]any{"type": "code"}}},
					map[string]any{"type": "text", "text": " "},
					map[string]any{"type": "text", "text": "old", "marks": []any{map[string]any{"type": "strike"}}},
					map[string]any{"type": "text", "text": " "},
					map[string]any{"type": "text", "text": "Docs", "marks": []any{map[string]any{"type": "link", "attrs": map[string]any{"href": "https://example.com"}}}},
					map[string]any{"type": "hardBreak"},
					map[string]any{"type": "mention", "attrs": map[string]any{"text": "@Alex"}},
					map[string]any{"type": "text", "text": " "},
					map[string]any{"type": "emoji", "attrs": map[string]any{"shortName": ":rocket:"}},
					map[string]any{"type": "text", "text": " "},
					map[string]any{"type": "inlineCard", "attrs": map[string]any{"url": "https://example.com/item/1"}},
					map[string]any{"type": "text", "text": " "},
					map[string]any{"type": "status", "attrs": map[string]any{"text": "READY"}},
					map[string]any{"type": "text", "text": " "},
					map[string]any{"type": "date", "attrs": map[string]any{"timestamp": "1735689600000"}},
				},
			},
			map[string]any{
				"type": "mediaSingle",
				"content": []any{
					map[string]any{"type": "media", "attrs": map[string]any{"id": "m-1", "alt": "arch.png", "localId": "loc-999"}},
				},
			},
		},
	}

	got := adfToMarkdown(doc)
	checks := []string{
		"**bold** *italic* `code` ~~old~~ [Docs](https://example.com)",
		"@Alex :rocket: https://example.com/item/1 [READY] 2025-01-01",
		"[media: arch.png]",
	}
	for _, c := range checks {
		if !strings.Contains(got, c) {
			t.Errorf("missing %q in:\n%s", c, got)
		}
	}
	if strings.Contains(got, "loc-999") || strings.Contains(got, "localId") {
		t.Fatalf("unexpected metadata leak in:\n%s", got)
	}
}

func TestADFToMarkdown_FallbackAndPassthrough(t *testing.T) {
	if adfToMarkdown(nil) != "" {
		t.Fatal("expected empty string for nil")
	}
	if got := adfToMarkdown("plain string"); got != "plain string" {
		t.Fatalf("unexpected passthrough: %q", got)
	}

	unknown := map[string]any{
		"type": "doc",
		"content": []any{
			map[string]any{
				"type": "futureWidget",
				"content": []any{
					map[string]any{"type": "text", "text": "preserved text"},
				},
			},
		},
	}
	if got := adfToMarkdown(unknown); got != "preserved text" {
		t.Fatalf("unexpected unknown node fallback: %q", got)
	}
}

func TestNormalizeIssueForArtifact(t *testing.T) {
	issue := apiIssue{
		ID:  "10001",
		Key: "ENG-10",
		Fields: map[string]any{
			"summary": "Compact artifact",
			"description": map[string]any{
				"type": "doc",
				"content": []any{
					map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "Hello", "marks": []any{map[string]any{"type": "strong"}}}}},
				},
			},
			"customfield_10050": map[string]any{
				"type": "doc",
				"content": []any{
					map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "Custom ADF"}}},
				},
			},
			"comment": map[string]any{
				"total": float64(1),
				"comments": []any{
					map[string]any{
						"id":      "c1",
						"self":    "https://jira.example.com/rest/api/3/comment/c1",
						"created": "2026-12-20T10:00:00Z",
						"updated": "2026-12-20T10:05:00Z",
						"author": map[string]any{
							"displayName": "Alex Rivera",
							"accountId":   "acc-1",
							"avatarUrls":  map[string]any{"48x48": "https://avatar.example.com/1"},
						},
						"body": map[string]any{
							"type": "doc",
							"content": []any{
								map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "Comment body", "localId": "lid-1"}}},
							},
						},
					},
				},
			},
		},
	}

	norm := normalizeIssueForArtifact(issue)
	raw, err := json.Marshal(norm)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, `"description":"**Hello**"`) {
		t.Fatalf("expected Markdown description in %s", s)
	}
	if !strings.Contains(s, `"customfield_10050":"Custom ADF"`) {
		t.Fatalf("expected Markdown custom ADF in %s", s)
	}
	if !strings.Contains(s, `"author":"Alex Rivera"`) || !strings.Contains(s, `"body":"Comment body"`) {
		t.Fatalf("expected compacted comment in %s", s)
	}
	for _, forbidden := range []string{"avatarUrls", "localId", "accountId", "/rest/api/3/comment/c1"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("forbidden field %q leaked into artifact: %s", forbidden, s)
		}
	}
}
