package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ikozinov/mcp-wasi/sdk/guest/wasmhttp"
)

// Configuration holds non-secret Confluence Cloud settings injected via mcp_init.
type Configuration struct {
	URL          string
	SpacesFilter string
}

// ConflServer wraps a Confluence REST v1 client backed by wasmhttp Zero-Exposure auth.
type ConflServer struct {
	httpClient   *http.Client
	baseURL      string
	spacesFilter string
}

// NewConflServer creates a Confluence MCP server backend.
func NewConflServer(config *Configuration) (*ConflServer, error) {
	base := strings.TrimRight(config.URL, "/")
	if base == "" {
		return nil, errors.New("CONFLUENCE_URL is empty")
	}
	return &ConflServer{
		httpClient: wasmhttp.NewClient(
			wasmhttp.WithAuthProfile("confluence"),
			wasmhttp.WithTimeout(75*time.Second),
		),
		baseURL:      base,
		spacesFilter: config.SpacesFilter,
	}, nil
}

func (cs *ConflServer) apiURL(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return cs.baseURL + path
}

func (cs *ConflServer) doJSON(method, path string, query url.Values, body, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}

	u := cs.apiURL(path)
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	req, err := http.NewRequestWithContext(context.Background(), method, u, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := cs.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("confluence API %s %s: %s: %s", method, path, resp.Status, truncate(string(respBody), 500))
	}
	if out == nil || len(respBody) == 0 {
		return nil
	}
	if err := json.Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

func (cs *ConflServer) doRaw(method, path string, query url.Values) ([]byte, string, error) {
	u := cs.apiURL(path)
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(context.Background(), method, u, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "*/*")

	resp, err := cs.httpClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("confluence API %s %s: %s: %s", method, path, resp.Status, truncate(string(respBody), 500))
	}
	return respBody, resp.Header.Get("Content-Type"), nil
}

func (cs *ConflServer) getContent(contentID string, expand []string, version int, historical bool) (map[string]any, error) {
	q := url.Values{}
	if len(expand) > 0 {
		q.Set("expand", strings.Join(expand, ","))
	}
	if historical && version > 0 {
		q.Set("status", "historical")
		q.Set("version", strconv.Itoa(version))
	}
	var out map[string]any
	if err := cs.doJSON(http.MethodGet, "/rest/api/content/"+url.PathEscape(contentID), q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

var errContentNotFound = errors.New("content not found")

func (cs *ConflServer) getContentByTitle(spaceKey, title string, expand []string) (map[string]any, error) {
	q := url.Values{}
	q.Set("spaceKey", spaceKey)
	q.Set("title", title)
	if len(expand) > 0 {
		q.Set("expand", strings.Join(expand, ","))
	}
	var out struct {
		Results []map[string]any `json:"results"`
	}
	if err := cs.doJSON(http.MethodGet, "/rest/api/content", q, nil, &out); err != nil {
		return nil, err
	}
	if len(out.Results) == 0 {
		return nil, errContentNotFound
	}
	return out.Results[0], nil
}

func (cs *ConflServer) searchCQL(cql string, limit int, expand string) (map[string]any, error) {
	q := url.Values{}
	q.Set("cql", cql)
	q.Set("limit", strconv.Itoa(limit))
	if expand != "" {
		q.Set("expand", expand)
	}
	var out map[string]any
	if err := cs.doJSON(http.MethodGet, "/rest/api/search", q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (cs *ConflServer) searchUsers(cql string, limit int) (map[string]any, error) {
	q := url.Values{}
	q.Set("cql", cql)
	q.Set("limit", strconv.Itoa(limit))
	var out map[string]any
	if err := cs.doJSON(http.MethodGet, "/rest/api/search/user", q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return fmt.Sprintf("%.0f", t)
	case json.Number:
		return t.String()
	default:
		return fmt.Sprint(t)
	}
}

func nestedString(m map[string]any, keys ...string) string {
	cur := any(m)
	for _, k := range keys {
		obj, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = obj[k]
	}
	return asString(cur)
}

func nestedMap(m map[string]any, keys ...string) map[string]any {
	cur := any(m)
	for _, k := range keys {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[k]
	}
	obj, _ := cur.(map[string]any)
	return obj
}

func nestedSlice(m map[string]any, keys ...string) []any {
	cur := any(m)
	for _, k := range keys {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[k]
	}
	arr, _ := cur.([]any)
	return arr
}
