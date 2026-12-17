package engine

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

func TestLexicalSearchEngine(t *testing.T) {
	t.Parallel()

	catalog := []ToolDescriptor{
		{
			Name:        "gitlab_get_merge_request",
			ModuleID:    "gitlab",
			RawName:     "get_merge_request",
			Description: "Fetch merge request details by IID",
			Tags:        []string{"git", "code"},
			Keywords:    []string{"мердж", "pull request", "mr"},
			InputSchema: json.RawMessage(`{"type":"object","properties":{"project_id":{"type":"string"},"merge_request_iid":{"type":"integer"}}}`),
		},
		{
			Name:        "gitlab_get_merge_request_diffs",
			ModuleID:    "gitlab",
			RawName:     "get_merge_request_diffs",
			Description: "List code diff hunks in a merge request",
			Tags:        []string{"git", "code"},
			Keywords:    []string{"дифф", "diff", "изменения"},
			InputSchema: json.RawMessage(`{"type":"object","properties":{"project_id":{"type":"string"}}}`),
		},
		{
			Name:        "jira_search_issues",
			ModuleID:    "jira",
			RawName:     "search_issues",
			Description: "Search Jira tasks and bugs",
			Tags:        []string{"tracker"},
			Keywords:    []string{"задачи", "тикеты"},
			InputSchema: json.RawMessage(`{"type":"object","properties":{"jql":{"type":"string","description":"Jira Query Language expression"}}}`),
		},
		{
			Name:        "snowflake_execute_query",
			ModuleID:    "snowflake",
			RawName:     "execute_query",
			Description: "Execute SQL statement on Snowflake warehouse",
			Tags:        []string{"sql", "analytics"},
			InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"}}}`),
			Annotations: &abi.ToolAnnotations{Title: "ExecuteSnowflakeSQL"},
		},
		{
			Name:        "quickjs_eval",
			ModuleID:    "quickjs",
			RawName:     "eval",
			Description: "Run JavaScript snippet in sandbox",
			Tags:        []string{"js"},
			InputSchema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}}}`),
		},
	}

	disc := policy.DiscoveryPolicy{
		Enabled:      true,
		PinnedTools:  []string{"quickjs_*"},
		DefaultLimit: 5,
		MaxLimit:     20,
	}

	t.Run("tokenizer handles camelCase, snake_case, kebab-case, and Cyrillic", func(t *testing.T) {
		got := tokenize("getMergeRequest_HTTPClient-v2:Задачи")
		want := []string{"get", "merge", "request", "http", "client", "v2", "задачи"}
		if !slices.Equal(got, want) {
			t.Fatalf("tokenize mismatch: got %v, want %v", got, want)
		}
	})

	t.Run("exact name ranks first and marks pinned", func(t *testing.T) {
		res := searchToolCatalog(catalog, SearchQuery{Query: "quickjs_eval"}, disc)
		if res.TotalCatalog != 5 || len(res.Matches) == 0 {
			t.Fatalf("unexpected search result: %+v", res)
		}
		if res.Matches[0].Name != "quickjs_eval" || !res.Matches[0].Pinned {
			t.Fatalf("expected pinned quickjs_eval first, got: %+v", res.Matches[0])
		}
	})

	t.Run("glob patterns match exposed and raw names", func(t *testing.T) {
		res := searchToolCatalog(catalog, SearchQuery{Query: "gitlab_*"}, disc)
		if len(res.Matches) != 2 {
			t.Fatalf("expected 2 gitlab matches, got %d: %+v", len(res.Matches), res.Matches)
		}
		resRaw := searchToolCatalog(catalog, SearchQuery{Query: "*_query"}, disc)
		if len(resRaw.Matches) != 1 || resRaw.Matches[0].Name != "snowflake_execute_query" {
			t.Fatalf("expected snowflake_execute_query via *_query, got: %+v", resRaw.Matches)
		}
	})

	t.Run("Cyrillic keywords and morphological prefix matching", func(t *testing.T) {
		res := searchToolCatalog(catalog, SearchQuery{Query: "задач"}, disc)
		if len(res.Matches) == 0 || res.Matches[0].Name != "jira_search_issues" {
			t.Fatalf("expected jira_search_issues for Cyrillic prefix 'задач', got: %+v", res.Matches)
		}
		resMR := searchToolCatalog(catalog, SearchQuery{Query: "мердж"}, disc)
		if len(resMR.Matches) == 0 || resMR.Matches[0].ModuleID != "gitlab" {
			t.Fatalf("expected gitlab tool for 'мердж', got: %+v", resMR.Matches)
		}
	})

	t.Run("InputSchema property search finds jql", func(t *testing.T) {
		res := searchToolCatalog(catalog, SearchQuery{Query: "jql"}, disc)
		if len(res.Matches) != 1 || res.Matches[0].Name != "jira_search_issues" {
			t.Fatalf("expected jira_search_issues for schema property jql, got: %+v", res.Matches)
		}
	})

	t.Run("module and tags filters and browse mode", func(t *testing.T) {
		resMod := searchToolCatalog(catalog, SearchQuery{Module: "gitlab"}, disc)
		if len(resMod.Matches) != 2 || resMod.Matches[0].Name != "gitlab_get_merge_request" {
			t.Fatalf("unexpected module browse result: %+v", resMod.Matches)
		}
		resTag := searchToolCatalog(catalog, SearchQuery{Tags: []string{"GIT", "code"}}, disc)
		if len(resTag.Matches) != 2 {
			t.Fatalf("expected 2 matches for tags [GIT, code], got %+v", resTag.Matches)
		}
	})

	t.Run("limit clamping and deterministic tie breaking", func(t *testing.T) {
		res := searchToolCatalog(catalog, SearchQuery{Query: "*", Limit: 2}, disc)
		if res.TotalMatched != 5 || len(res.Matches) != 2 {
			t.Fatalf("expected TotalMatched=5 and 2 returned matches, got %+v", res)
		}
		if res.Matches[0].Name != "gitlab_get_merge_request" || res.Matches[1].Name != "gitlab_get_merge_request_diffs" {
			t.Fatalf("unexpected alphabetical tie-break order: %+v", res.Matches)
		}
		// Exceeding MaxLimit clamps to 20; malformed JSON schema does not panic.
		badSchemaCatalog := []ToolDescriptor{
			{Name: "a", ModuleID: "m", InputSchema: json.RawMessage(`{invalid`)},
		}
		resBad := searchToolCatalog(badSchemaCatalog, SearchQuery{Query: "a", Limit: 999}, disc)
		if len(resBad.Matches) != 1 {
			t.Fatalf("expected safe handling of malformed schema, got: %+v", resBad)
		}
	})
}
