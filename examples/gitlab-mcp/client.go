package main

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/ikozinov/mcp-wasi/sdk/guest/wasmhttp"
)

const (
	defaultPerPage = 50
	minPerPage     = 1
	maxPerPage     = 100

	defaultMaxFileKB = 1024
	minMaxFileKB     = 1
	maxMaxFileKB     = 16384

	defaultHTTPTimeout  = 45 * time.Second
	defaultRetryMax     = 2
	defaultRetryWaitMin = 200 * time.Millisecond
	defaultRetryWaitMax = 1 * time.Second

	userAgent = "mcp-wasi-gitlab/1.0.0"

	//nolint:gosec // G101: HTTP header name constant, not a credential
	headerPrivateToken = "PRIVATE-TOKEN"
	//nolint:gosec // G101: HTTP header name constant, not a credential
	headerAuthorization = "Authorization"
	//nolint:gosec // G101: HTTP header name constant, not a credential
	headerJobToken = "JOB-TOKEN"
)

// Config holds non-secret GitLab settings injected via mcp_init.
type Config struct {
	APIURL         string
	DefaultPerPage int
	MaxFileBytes   int
}

// PaginatedResult wraps list responses from GitLab REST API v4 with offset pagination metadata.
type PaginatedResult[T any] struct {
	Items      []T `json:"items"`
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	NextPage   int `json:"next_page"`
	TotalPages int `json:"total_pages,omitempty"`
	TotalItems int `json:"total_items,omitempty"`
}

// GitLabServer wraps gitlab.com/gitlab-org/api/client-go backed by wasmhttp Zero-Exposure auth.
type GitLabServer struct {
	client  *gitlab.Client
	baseURL string
	cfg     Config
}

type stripAuthTransport struct {
	base      http.RoundTripper
	userAgent string
}

func (t *stripAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	cloned.Header.Del(headerPrivateToken)
	cloned.Header.Del(headerAuthorization)
	cloned.Header.Del(headerJobToken)
	if t.userAgent != "" {
		cloned.Header.Set("User-Agent", t.userAgent)
	}
	return t.base.RoundTrip(cloned)
}

func parseConfig(raw map[string]string) (Config, error) {
	apiURL, err := normalizeAPIURL(raw["GITLAB_API_URL"])
	if err != nil {
		return Config{}, err
	}
	perPage := parseClampedInt(raw["GITLAB_DEFAULT_PER_PAGE"], defaultPerPage, minPerPage, maxPerPage)
	maxFileKB := parseClampedInt(raw["GITLAB_MAX_FILE_KB"], defaultMaxFileKB, minMaxFileKB, maxMaxFileKB)
	return Config{
		APIURL:         apiURL,
		DefaultPerPage: perPage,
		MaxFileBytes:   maxFileKB * 1024,
	}, nil
}

func parseClampedInt(raw string, def, minVal, maxVal int) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil {
		return def
	}
	return clampInt(n, minVal, maxVal)
}

func clampInt(val, minVal, maxVal int) int {
	if val < minVal {
		return minVal
	}
	if val > maxVal {
		return maxVal
	}
	return val
}

func normalizeAPIURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("GITLAB_API_URL is required")
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid GITLAB_API_URL %q: %w", raw, err)
	}
	if u.User != nil {
		return "", errors.New("GITLAB_API_URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("GITLAB_API_URL must not contain query or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported GITLAB_API_URL scheme %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("invalid GITLAB_API_URL %q: host is required", raw)
	}
	cleanPath := strings.TrimRight(u.Path, "/")
	return scheme + "://" + u.Host + cleanPath, nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func normalizeProjectID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("project_id is required")
	}
	if hasControlChar(trimmed) {
		return "", errors.New("project_id contains invalid control characters")
	}
	if strings.Contains(trimmed, "%") {
		if unescaped, err := url.PathUnescape(trimmed); err == nil {
			unescaped = strings.TrimSpace(unescaped)
			if unescaped != "" && !hasControlChar(unescaped) {
				trimmed = unescaped
			}
		}
	}
	return trimmed, nil
}

func normalizeFilePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimLeft(trimmed, "/")
	if trimmed == "" {
		return "", errors.New("file_path is required")
	}
	if hasControlChar(trimmed) {
		return "", errors.New("file_path contains invalid control characters")
	}
	if slices.Contains(strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' }), "..") {
		return "", errors.New("file_path must not contain '..'")
	}
	return trimmed, nil
}

// NewGitLabServer initializes a GitLab API v4 client over wasmhttp (or a custom RoundTripper in tests).
func NewGitLabServer(cfg Config, transport http.RoundTripper, extraOpts ...gitlab.ClientOptionFunc) (*GitLabServer, error) {
	baseURL, err := normalizeAPIURL(cfg.APIURL)
	if err != nil {
		return nil, err
	}
	cfg.APIURL = baseURL
	if cfg.DefaultPerPage == 0 {
		cfg.DefaultPerPage = defaultPerPage
	} else {
		cfg.DefaultPerPage = clampInt(cfg.DefaultPerPage, minPerPage, maxPerPage)
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = defaultMaxFileKB * 1024
	} else {
		cfg.MaxFileBytes = clampInt(cfg.MaxFileBytes, minMaxFileKB*1024, maxMaxFileKB*1024)
	}

	if transport == nil {
		transport = wasmhttp.NewTransport(
			wasmhttp.WithAuthProfile("gitlab"),
			wasmhttp.WithTimeout(defaultHTTPTimeout),
		)
	}

	httpClient := &http.Client{
		Transport: &stripAuthTransport{
			base:      transport,
			userAgent: userAgent,
		},
		Timeout: defaultHTTPTimeout,
	}

	opts := make([]gitlab.ClientOptionFunc, 0, 5+len(extraOpts))
	opts = append(opts,
		gitlab.WithHTTPClient(httpClient),
		gitlab.WithBaseURL(baseURL),
		gitlab.WithCustomRetryMax(defaultRetryMax),
		gitlab.WithCustomRetryWaitMinMax(defaultRetryWaitMin, defaultRetryWaitMax),
		gitlab.WithCustomLogger(nil),
	)
	opts = append(opts, extraOpts...)

	client, err := gitlab.NewClient("", opts...)
	if err != nil {
		return nil, fmt.Errorf("create gitlab client: %w", err)
	}

	return &GitLabServer{
		client:  client,
		baseURL: baseURL,
		cfg:     cfg,
	}, nil
}

func buildPaginatedResult[T any](items []T, reqPage, reqPerPage int, resp *gitlab.Response) PaginatedResult[T] {
	if items == nil {
		items = []T{}
	}
	res := PaginatedResult[T]{
		Items:   items,
		Page:    reqPage,
		PerPage: reqPerPage,
	}
	if resp == nil {
		return res
	}
	if resp.CurrentPage > 0 {
		res.Page = safeInt(resp.CurrentPage)
	}
	if resp.ItemsPerPage > 0 {
		res.PerPage = safeInt(resp.ItemsPerPage)
	}
	if resp.NextPage > 0 {
		res.NextPage = safeInt(resp.NextPage)
	}
	if resp.TotalPages > 0 {
		res.TotalPages = safeInt(resp.TotalPages)
	}
	if resp.TotalItems > 0 {
		res.TotalItems = safeInt(resp.TotalItems)
	}
	return res
}

func safeInt(v int64) int {
	if v > math.MaxInt {
		return math.MaxInt
	}
	if v < math.MinInt {
		return math.MinInt
	}
	return int(v)
}
