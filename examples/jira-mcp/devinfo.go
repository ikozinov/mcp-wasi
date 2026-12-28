package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

type devPullRequest struct {
	Title        string
	Status       string
	URL          string
	SourceBranch string
	DestBranch   string
}

type devStatusSummaryResponse struct {
	Summary struct {
		PullRequest struct {
			Overall struct {
				Count int `json:"count"`
			} `json:"overall"`
			ByInstanceType map[string]struct {
				Count int `json:"count"`
			} `json:"byInstanceType"`
		} `json:"pullrequest"`
	} `json:"summary"`
}

type devStatusDetailResponse struct {
	Detail []struct {
		PullRequests []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			URL    string `json:"url"`
			Source struct {
				Branch string `json:"branch"`
			} `json:"source"`
			Destination struct {
				Branch string `json:"branch"`
			} `json:"destination"`
		} `json:"pullRequests"`
	} `json:"detail"`
}

type apiRemoteLink struct {
	Object struct {
		URL   string `json:"url"`
		Title string `json:"title"`
	} `json:"object"`
}

func (js *JiraServer) fetchIssueDevMRs(ctx context.Context, issueID, issueKey string) []devPullRequest {
	seen := make(map[string]struct{})
	var out []devPullRequest

	appendUnique := func(pr devPullRequest) {
		norm := normalizeMRURL(pr.URL)
		if norm == "" {
			return
		}
		if _, exists := seen[norm]; exists {
			return
		}
		seen[norm] = struct{}{}
		out = append(out, pr)
	}

	if issueID != "" {
		for _, pr := range js.fetchDevStatusPRs(ctx, issueID, issueKey) {
			appendUnique(pr)
		}
	}
	for _, pr := range js.fetchRemoteLinkMRs(ctx, issueKey) {
		appendUnique(pr)
	}
	return out
}

func (js *JiraServer) fetchDevStatusPRs(ctx context.Context, issueID, issueKey string) []devPullRequest {
	summaryPath := "rest/dev-status/latest/issue/summary?issueId=" + url.QueryEscape(issueID)
	var summary devStatusSummaryResponse
	if _, err := js.doJSON(ctx, http.MethodGet, summaryPath, nil, &summary); err != nil {
		guest.Log(guest.LogWarn, fmt.Sprintf("failed to fetch dev-status summary for %s: %v", issueKey, err))
		return nil
	}
	if summary.Summary.PullRequest.Overall.Count == 0 {
		return nil
	}

	appTypes := make([]string, 0, len(summary.Summary.PullRequest.ByInstanceType))
	for appType, info := range summary.Summary.PullRequest.ByInstanceType {
		if info.Count > 0 {
			appTypes = append(appTypes, appType)
		}
	}
	sort.Strings(appTypes)

	var prs []devPullRequest
	for _, appType := range appTypes {
		prs = append(prs, js.fetchDevStatusDetail(ctx, issueID, issueKey, appType)...)
	}
	return prs
}

func (js *JiraServer) fetchDevStatusDetail(ctx context.Context, issueID, issueKey, appType string) []devPullRequest {
	q := url.Values{}
	q.Set("issueId", issueID)
	q.Set("applicationType", appType)
	q.Set("dataType", "pullrequest")

	var detail devStatusDetailResponse
	if _, err := js.doJSON(ctx, http.MethodGet, "rest/dev-status/latest/issue/detail?"+q.Encode(), nil, &detail); err != nil {
		guest.Log(guest.LogWarn, fmt.Sprintf("failed to fetch dev-status detail for %s (%s): %v", issueKey, appType, err))
		return nil
	}

	var prs []devPullRequest
	for _, block := range detail.Detail {
		for _, pr := range block.PullRequests {
			prs = append(prs, devPullRequest{
				Title:        pr.Name,
				Status:       pr.Status,
				URL:          pr.URL,
				SourceBranch: pr.Source.Branch,
				DestBranch:   pr.Destination.Branch,
			})
		}
	}
	return prs
}

func (js *JiraServer) fetchRemoteLinkMRs(ctx context.Context, issueKey string) []devPullRequest {
	path := fmt.Sprintf("rest/api/3/issue/%s/remotelink", url.PathEscape(issueKey))
	var links []apiRemoteLink
	if _, err := js.doJSON(ctx, http.MethodGet, path, nil, &links); err != nil {
		guest.Log(guest.LogWarn, fmt.Sprintf("failed to fetch remote links for %s: %v", issueKey, err))
		return nil
	}

	var prs []devPullRequest
	for _, link := range links {
		if isMRRemoteLink(link.Object.URL, link.Object.Title) {
			prs = append(prs, devPullRequest{
				Title: link.Object.Title,
				URL:   link.Object.URL,
			})
		}
	}
	return prs
}

func isMRRemoteLink(linkURL, title string) bool {
	u := strings.ToLower(linkURL)
	t := strings.ToLower(title)
	if strings.Contains(u, "/merge_requests/") || strings.Contains(u, "/pull/") || strings.Contains(u, "/pull-requests/") {
		return true
	}
	return strings.Contains(t, "merge request") || strings.Contains(t, "pull request")
}

func normalizeMRURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func formatLinkedMRs(prs []devPullRequest) string {
	if len(prs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\nLinked MRs / PRs:")
	for _, pr := range prs {
		b.WriteString("\n- ")
		if pr.Status != "" {
			fmt.Fprintf(&b, "[%s] ", pr.Status)
		}
		title := pr.Title
		if title == "" {
			title = pr.URL
		}
		b.WriteString(title)
		if pr.SourceBranch != "" && pr.DestBranch != "" {
			fmt.Fprintf(&b, " (%s -> %s)", pr.SourceBranch, pr.DestBranch)
		} else if pr.SourceBranch != "" {
			fmt.Fprintf(&b, " (%s)", pr.SourceBranch)
		}
		if pr.URL != "" && pr.URL != title {
			b.WriteString(" — ")
			b.WriteString(pr.URL)
		}
	}
	return b.String()
}
