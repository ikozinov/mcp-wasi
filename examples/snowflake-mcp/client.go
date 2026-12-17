package main

import (
	"bytes"
	"compress/gzip"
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
)

const (
	defaultTimeoutSec = 60
	minTimeoutSec     = 1
	maxTimeoutSec     = 600

	defaultMaxRows     = 100
	minMaxRows         = 1
	standardMaxMaxRows = 1000
	maxMaxRows         = 50000

	maxSingleHTTPTimeout = 55 * time.Second
	cancelHTTPTimeout    = 5 * time.Second
	maxBodyBytes         = 32 * 1024 * 1024
	maxErrorBodySnippet  = 512

	userAgent = "mcp-wasi-snowflake/1.0.0"
	//nolint:gosec // G101: HTTP header name and token type constant, not a credential
	tokenTypeHeader = "X-Snowflake-Authorization-Token-Type"
	//nolint:gosec // G101: HTTP header value indicating PAT auth mode, not a credential
	tokenTypePAT = "PROGRAMMATIC_ACCESS_TOKEN"
)

var defaultPollIntervals = []time.Duration{
	250 * time.Millisecond,
	500 * time.Millisecond,
	1 * time.Second,
	2 * time.Second,
}

var errQueryTimeout = errors.New("snowflake query timed out")

// Config holds non-secret configuration for the Snowflake SQL REST API v2 client.
type Config struct {
	Account    string
	Warehouse  string
	Database   string
	Schema     string
	Role       string
	TimeoutSec int
	MaxRows    int
}

// ExecuteRequest describes a single SQL statement execution request.
type ExecuteRequest struct {
	SQL      string
	Database string
	Schema   string
	MaxRows  int
}

// Client executes SQL statements against Snowflake SQL REST API v2.
type Client struct {
	baseURL       string
	cfg           Config
	httpClient    *http.Client
	sleep         func(time.Duration)
	now           func() time.Time
	pollIntervals []time.Duration
}

// NewClient validates cfg and builds a Snowflake SQL REST API v2 Client.
func NewClient(cfg Config, httpClient *http.Client) (*Client, error) {
	baseURL, err := normalizeAccountURL(cfg.Account)
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		return nil, errors.New("httpClient is required")
	}
	cfg.TimeoutSec = clampPositiveInt(cfg.TimeoutSec, defaultTimeoutSec, maxTimeoutSec)
	cfg.MaxRows = clampPositiveInt(cfg.MaxRows, defaultMaxRows, maxMaxRows)

	return &Client{
		baseURL:       baseURL,
		cfg:           cfg,
		httpClient:    httpClient,
		sleep:         time.Sleep,
		now:           time.Now,
		pollIntervals: defaultPollIntervals,
	}, nil
}

func clampPositiveInt(val, def, maxVal int) int {
	if val == 0 {
		return def
	}
	if val < 1 {
		return 1
	}
	if val > maxVal {
		return maxVal
	}
	return val
}

func normalizeAccountURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("SNOWFLAKE_ACCOUNT is required")
	}
	lower := strings.ToLower(trimmed)

	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return validateBaseURL(trimmed)
	}
	if strings.Contains(lower, ".snowflakecomputing.") {
		hostOnly := strings.TrimRight(trimmed, "/")
		return validateBaseURL("https://" + hostOnly)
	}
	if strings.ContainsAny(trimmed, " \t\n\r/?#@:") {
		return "", fmt.Errorf("invalid SNOWFLAKE_ACCOUNT %q", raw)
	}
	normalized := strings.ReplaceAll(trimmed, "_", "-")
	return validateBaseURL("https://" + normalized + ".snowflakecomputing.com")
}

func validateBaseURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid SNOWFLAKE_ACCOUNT URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported SNOWFLAKE_ACCOUNT scheme %q", u.Scheme)
	}
	if u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid SNOWFLAKE_ACCOUNT URL %q", rawURL)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("SNOWFLAKE_ACCOUNT URL %q must not contain a path", rawURL)
	}
	return scheme + "://" + u.Host, nil
}

type statementRequest struct {
	Statement  string            `json:"statement"`
	Timeout    int               `json:"timeout"`
	Database   string            `json:"database,omitempty"`
	Schema     string            `json:"schema,omitempty"`
	Warehouse  string            `json:"warehouse,omitempty"`
	Role       string            `json:"role,omitempty"`
	Parameters map[string]string `json:"parameters"`
}

type statementResponse struct {
	Code              string            `json:"code"`
	SQLState          string            `json:"sqlState"`
	Message           string            `json:"message"`
	StatementHandle   string            `json:"statementHandle"`
	ResultSetMetaData resultSetMetaData `json:"resultSetMetaData"`
	Data              [][]jsonCell      `json:"data"`
}

type resultSetMetaData struct {
	NumRows       int64           `json:"numRows"`
	Format        string          `json:"format"`
	RowType       []rowTypeField  `json:"rowType"`
	PartitionInfo []partitionInfo `json:"partitionInfo"`
}

type rowTypeField struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	LogicalType string `json:"logicalType"`
	Scale       int    `json:"scale"`
	Precision   int    `json:"precision"`
	Nullable    bool   `json:"nullable"`
}

type partitionInfo struct {
	RowCount         int64 `json:"rowCount"`
	UncompressedSize int64 `json:"uncompressedSize"`
	CompressedSize   int64 `json:"compressedSize"`
}

type jsonCell struct {
	ptr *string
}

func (c *jsonCell) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		c.ptr = nil
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		c.ptr = &s
		return nil
	}
	s := string(trimmed)
	c.ptr = &s
	return nil
}

// Execute runs a SQL statement against Snowflake, handling 202 polling, timeout cancel,
// and multi-partition gzipped fetching up to MaxRows.
func (c *Client) Execute(ctx context.Context, req ExecuteRequest) (*QueryResult, error) {
	maxRows := clampPositiveInt(req.MaxRows, c.cfg.MaxRows, maxMaxRows)
	db := firstNonEmpty(req.Database, c.cfg.Database)
	schema := firstNonEmpty(req.Schema, c.cfg.Schema)

	deadline := c.now().Add(time.Duration(c.cfg.TimeoutSec) * time.Second)

	payload := statementRequest{
		Statement:  req.SQL,
		Timeout:    c.cfg.TimeoutSec,
		Database:   db,
		Schema:     schema,
		Warehouse:  c.cfg.Warehouse,
		Role:       c.cfg.Role,
		Parameters: map[string]string{"MULTI_STATEMENT_COUNT": "1"},
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal statement request: %w", err)
	}

	status, respBody, err := c.doRequest(ctx, http.MethodPost, c.baseURL+"/api/v2/statements", bodyBytes, c.boundedTimeout(deadline))
	if err != nil {
		return nil, err
	}

	sr, err := c.resolveStatement(ctx, status, respBody, deadline)
	if err != nil {
		return nil, err
	}

	return c.assembleResult(ctx, sr, maxRows, deadline)
}

func (c *Client) resolveStatement(
	ctx context.Context,
	status int,
	respBody []byte,
	deadline time.Time,
) (*statementResponse, error) {
	switch status {
	case http.StatusOK:
		var sr statementResponse
		if err := json.Unmarshal(respBody, &sr); err != nil {
			return nil, fmt.Errorf("decode Snowflake response: %w", err)
		}
		return &sr, nil
	case http.StatusAccepted:
		var accepted statementResponse
		if err := json.Unmarshal(respBody, &accepted); err != nil {
			return nil, fmt.Errorf("decode Snowflake 202 response: %w", err)
		}
		if err := validateStatementHandle(accepted.StatementHandle); err != nil {
			return nil, err
		}
		sr, err := c.pollUntilDone(ctx, accepted.StatementHandle, deadline)
		if errors.Is(err, errQueryTimeout) {
			cancelStatus := c.cancelStatement(ctx, accepted.StatementHandle)
			return nil, fmt.Errorf("snowflake query timed out after %ds (statementHandle=%s, %s)",
				c.cfg.TimeoutSec, accepted.StatementHandle, cancelStatus)
		}
		return sr, err
	default:
		return nil, formatSnowflakeHTTPError(status, respBody)
	}
}

func (c *Client) pollUntilDone(ctx context.Context, handle string, deadline time.Time) (*statementResponse, error) {
	pollURL := c.baseURL + "/api/v2/statements/" + url.PathEscape(handle)
	attempt := 0
	for {
		rem := deadline.Sub(c.now())
		if rem <= 0 {
			return nil, errQueryTimeout
		}
		wait := min(c.pollInterval(attempt), rem)
		c.sleep(wait)
		attempt++

		remAfterSleep := deadline.Sub(c.now())
		if remAfterSleep <= 0 {
			return nil, errQueryTimeout
		}

		status, respBody, err := c.doRequest(ctx, http.MethodGet, pollURL, nil, c.boundedTimeout(deadline))
		if err != nil {
			return nil, err
		}
		if status == http.StatusOK {
			var sr statementResponse
			if uErr := json.Unmarshal(respBody, &sr); uErr != nil {
				return nil, fmt.Errorf("decode Snowflake poll response: %w", uErr)
			}
			if sr.StatementHandle == "" {
				sr.StatementHandle = handle
			}
			return &sr, nil
		}
		if status == http.StatusAccepted {
			continue
		}
		return nil, formatSnowflakeHTTPError(status, respBody)
	}
}

func (c *Client) pollInterval(attempt int) time.Duration {
	if len(c.pollIntervals) == 0 {
		return 2 * time.Second
	}
	if attempt >= len(c.pollIntervals) {
		return c.pollIntervals[len(c.pollIntervals)-1]
	}
	return c.pollIntervals[attempt]
}

func (c *Client) cancelStatement(ctx context.Context, handle string) string {
	cancelURL := c.baseURL + "/api/v2/statements/" + url.PathEscape(handle) + "/cancel"
	cancelCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cancelHTTPTimeout)
	defer cancel()

	status, _, err := c.doRequest(cancelCtx, http.MethodPost, cancelURL, nil, cancelHTTPTimeout)
	if err != nil {
		return "cancel failed: " + err.Error()
	}
	if status < 200 || status >= 300 {
		return fmt.Sprintf("cancel failed: HTTP %d", status)
	}
	return "cancelled"
}

func (c *Client) assembleResult(
	ctx context.Context,
	sr *statementResponse,
	maxRows int,
	deadline time.Time,
) (*QueryResult, error) {
	cols := make([]ColumnMeta, len(sr.ResultSetMetaData.RowType))
	for i, rt := range sr.ResultSetMetaData.RowType {
		cols[i] = ColumnMeta(rt)
	}

	rows := appendConvertedRows(nil, sr.Data, maxRows)
	partCount := len(sr.ResultSetMetaData.PartitionInfo)
	for partIdx := 1; partIdx < partCount && len(rows) < maxRows; partIdx++ {
		if deadline.Sub(c.now()) <= 0 {
			cancelStatus := c.cancelStatement(ctx, sr.StatementHandle)
			return nil, fmt.Errorf("snowflake query timed out fetching partition %d (statementHandle=%s, %s)",
				partIdx, sr.StatementHandle, cancelStatus)
		}
		partRows, err := c.fetchPartition(ctx, sr.StatementHandle, partIdx, deadline)
		if err != nil {
			return nil, err
		}
		rows = appendConvertedRows(rows, partRows, maxRows)
	}

	totalRows := computeTotalRows(sr, len(rows))
	return &QueryResult{
		StatementHandle: sr.StatementHandle,
		Message:         sr.Message,
		Columns:         cols,
		Rows:            rows,
		TotalRows:       totalRows,
		Truncated:       totalRows > int64(len(rows)),
	}, nil
}

func (c *Client) fetchPartition(
	ctx context.Context,
	handle string,
	partIdx int,
	deadline time.Time,
) ([][]jsonCell, error) {
	if err := validateStatementHandle(handle); err != nil {
		return nil, err
	}
	partURL := c.baseURL + "/api/v2/statements/" + url.PathEscape(handle) + "?partition=" + strconv.Itoa(partIdx)
	status, body, err := c.doRequest(ctx, http.MethodGet, partURL, nil, c.boundedTimeout(deadline))
	if err != nil {
		return nil, fmt.Errorf("fetch partition %d: %w", partIdx, err)
	}
	if status < 200 || status >= 300 {
		return nil, formatSnowflakeHTTPError(status, body)
	}
	rows, err := parsePartitionRows(body)
	if err != nil {
		return nil, fmt.Errorf("decode partition %d: %w", partIdx, err)
	}
	return rows, nil
}

func parsePartitionRows(body []byte) ([][]jsonCell, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var rows [][]jsonCell
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return nil, err
		}
		return rows, nil
	}
	var obj struct {
		Data [][]jsonCell `json:"data"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, err
	}
	return obj.Data, nil
}

func appendConvertedRows(dst [][]*string, src [][]jsonCell, maxRows int) [][]*string {
	for _, rawRow := range src {
		if len(dst) >= maxRows {
			break
		}
		row := make([]*string, len(rawRow))
		for i, cell := range rawRow {
			row[i] = cell.ptr
		}
		dst = append(dst, row)
	}
	return dst
}

func computeTotalRows(sr *statementResponse, returned int) int64 {
	total := sr.ResultSetMetaData.NumRows
	if total <= 0 {
		var sum int64
		for _, p := range sr.ResultSetMetaData.PartitionInfo {
			sum += p.RowCount
		}
		total = sum
	}
	if total < int64(returned) {
		total = int64(returned)
	}
	return total
}

func (c *Client) boundedTimeout(deadline time.Time) time.Duration {
	rem := deadline.Sub(c.now())
	if rem <= 0 {
		return time.Second
	}
	if rem > maxSingleHTTPTimeout {
		return maxSingleHTTPTimeout
	}
	return rem
}

func (c *Client) doRequest(
	ctx context.Context,
	method, targetURL string,
	body []byte,
	timeout time.Duration,
) (int, []byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}

	httpReq, err := http.NewRequestWithContext(reqCtx, method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("build http request: %w", err)
	}
	httpReq.Header.Set(tokenTypeHeader, tokenTypePAT)
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", userAgent)
	if len(body) > 0 {
		httpReq.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(httpReq) //nolint:gosec // G704: baseURL is validated in NewClient and enforced by host httpbridge
	if err != nil {
		return 0, nil, fmt.Errorf("snowflake HTTP request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := readMaybeGzip(resp)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, raw, nil
}

func readMaybeGzip(resp *http.Response) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read Snowflake response: %w", err)
	}
	if len(raw) > maxBodyBytes {
		return nil, fmt.Errorf("snowflake response exceeds %d bytes limit", maxBodyBytes)
	}

	isGzipHeader := strings.Contains(strings.ToLower(resp.Header.Get("Content-Encoding")), "gzip")
	hasGzipMagic := len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b
	if !isGzipHeader && !hasGzipMagic {
		return raw, nil
	}

	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("open gzip response: %w", err)
	}
	defer func() { _ = gz.Close() }()

	decoded, err := io.ReadAll(io.LimitReader(gz, maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("decompress gzip response: %w", err)
	}
	if len(decoded) > maxBodyBytes {
		return nil, fmt.Errorf("decompressed Snowflake response exceeds %d bytes limit", maxBodyBytes)
	}
	return decoded, nil
}

func validateStatementHandle(handle string) error {
	if handle == "" || strings.ContainsAny(handle, "/\\?# \t\n\r") || strings.Contains(handle, "..") {
		return fmt.Errorf("invalid Snowflake statementHandle %q", handle)
	}
	return nil
}

func formatSnowflakeHTTPError(status int, body []byte) error {
	var errResp struct {
		Code            string `json:"code"`
		SQLState        string `json:"sqlState"`
		Message         string `json:"message"`
		StatementHandle string `json:"statementHandle"`
	}
	if len(body) > 0 && json.Unmarshal(body, &errResp) == nil && (errResp.Message != "" || errResp.Code != "" || errResp.SQLState != "") {
		return fmt.Errorf("snowflake SQL error (http=%d, code=%s, sqlState=%s, handle=%s): %s",
			status, errResp.Code, errResp.SQLState, errResp.StatementHandle, errResp.Message)
	}
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > maxErrorBodySnippet {
		snippet = snippet[:maxErrorBodySnippet] + "..."
	}
	if snippet == "" {
		snippet = http.StatusText(status)
	}
	return fmt.Errorf("snowflake HTTP %d: %s", status, snippet)
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}
