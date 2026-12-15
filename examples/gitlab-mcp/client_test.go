package main

import (
	"io"
	"net/http"
	"strings"
	"testing"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestNormalizeAPIURL(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"gitlab.com", "https://gitlab.com", "https://gitlab.com", false},
		{"with api v4 and trailing slash", "https://gitlab.com/api/v4/", "https://gitlab.com/api/v4", false},
		{"self-hosted subpath", "https://gitlab.company.com/gitlab/", "https://gitlab.company.com/gitlab", false},
		{"bare host", "gitlab.company.com", "https://gitlab.company.com", false},
		{"http loopback", "http://127.0.0.1:8080/", "http://127.0.0.1:8080", false},
		{"empty", "   ", "", true},
		{"userinfo", "https://user:pass@gitlab.com", "", true},
		{"query", "https://gitlab.com?x=1", "", true},
		{"fragment", "https://gitlab.com#frag", "", true},
		{"unsupported scheme", "ftp://gitlab.com", "", true},
		{"missing host", "https:///api/v4", "", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeAPIURL(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("normalizeAPIURL(%q) = %q, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeAPIURL(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("normalizeAPIURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestNormalizeProjectID(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"numeric", " 12345 ", "12345", false},
		{"group path", "group/subgroup/project", "group/subgroup/project", false},
		{"url encoded path", "group%2Fsubgroup%2Fproject", "group/subgroup/project", false},
		{"lowercase encoded path", "group%2fproject", "group/project", false},
		{"empty", "  ", "", true},
		{"control char", "group\nproject", "", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeProjectID(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("normalizeProjectID(%q) = %q, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeProjectID(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("normalizeProjectID(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestNormalizeFilePath(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"regular", "cmd/main.go", "cmd/main.go", false},
		{"leading slash", "/cmd/main.go", "cmd/main.go", false},
		{"multiple leading slashes", "///README.md", "README.md", false},
		{"empty", " / ", "", true},
		{"traversal", "../secret", "", true},
		{"nested traversal", "a/b/../c", "", true},
		{"backslash traversal", `a\..\b`, "", true},
		{"control char", "a\x00b", "", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeFilePath(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("normalizeFilePath(%q) = %q, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeFilePath(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("normalizeFilePath(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestParseConfig(t *testing.T) {
	cfg, err := parseConfig(map[string]string{
		"GITLAB_API_URL":          "gitlab.company.com/gitlab/",
		"GITLAB_DEFAULT_PER_PAGE": "200",
		"GITLAB_MAX_FILE_KB":      "0",
	})
	if err != nil {
		t.Fatalf("parseConfig unexpected error: %v", err)
	}
	if cfg.APIURL != "https://gitlab.company.com/gitlab" {
		t.Fatalf("APIURL = %q", cfg.APIURL)
	}
	if cfg.DefaultPerPage != 100 {
		t.Fatalf("DefaultPerPage = %d, want clamped 100", cfg.DefaultPerPage)
	}
	if cfg.MaxFileBytes != 1024 {
		t.Fatalf("MaxFileBytes = %d, want clamped 1024", cfg.MaxFileBytes)
	}

	defCfg, err := parseConfig(map[string]string{
		"GITLAB_API_URL": "https://gitlab.com",
	})
	if err != nil {
		t.Fatalf("parseConfig defaults unexpected error: %v", err)
	}
	if defCfg.DefaultPerPage != 50 || defCfg.MaxFileBytes != 1024*1024 {
		t.Fatalf("unexpected defaults: %+v", defCfg)
	}
}

func TestStripAuthTransportWithClientGo(t *testing.T) {
	var seenHeaders http.Header
	var seenPath string

	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenHeaders = r.Header.Clone()
		seenPath = r.URL.EscapedPath()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"id":1,"iid":42,"title":"Test MR"}`)),
			Request:    r,
		}, nil
	})

	gs, err := NewGitLabServer(Config{APIURL: "https://gitlab.company.com"}, base, gitlab.WithoutRetries())
	if err != nil {
		t.Fatalf("NewGitLabServer: %v", err)
	}

	mr, resp, err := gs.client.MergeRequests.GetMergeRequest("group/subgroup/project", 42, nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatalf("GetMergeRequest: %v", err)
	}
	if mr.IID != 42 {
		t.Fatalf("mr.IID = %d, want 42", mr.IID)
	}

	if _, exists := seenHeaders["Private-Token"]; exists {
		t.Fatalf("expected PRIVATE-TOKEN header to be stripped before reaching base transport, got %v", seenHeaders.Values("Private-Token"))
	}
	if _, exists := seenHeaders["Authorization"]; exists {
		t.Fatalf("expected Authorization header to be stripped, got %v", seenHeaders.Values("Authorization"))
	}
	if _, exists := seenHeaders["Job-Token"]; exists {
		t.Fatalf("expected JOB-TOKEN header to be stripped, got %v", seenHeaders.Values("Job-Token"))
	}
	if gotUA := seenHeaders.Get("User-Agent"); gotUA != userAgent {
		t.Fatalf("User-Agent = %q, want %q", gotUA, userAgent)
	}
	if seenPath != "/api/v4/projects/group%2Fsubgroup%2Fproject/merge_requests/42" {
		t.Fatalf("EscapedPath = %q", seenPath)
	}
}
