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
	"unicode"
	"unicode/utf8"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
	"github.com/ikozinov/mcp-wasi/sdk/guest/wasmhttp"
)

const (
	defaultMaxTextLen = 4000
	minMaxTextLen     = 100
	maxMaxTextLen     = 40000
	maxChunksPerCall  = 10
	maxChannelRunes   = 128

	defaultHTTPTimeout  = 30 * time.Second
	maxRateLimitRetries = 2
	defaultRetryAfter   = 1 * time.Second
	maxRetryAfter       = 15 * time.Second

	maxResponseBodyBytes = 4 * 1024 * 1024
	maxErrorSnippetBytes = 512

	userAgent = "mcp-wasi-slack-publisher/1.0.0"
)

// Config holds non-secret Slack settings injected via mcp_init.
type Config struct {
	APIURL          string
	DefaultChannel  string
	AllowedChannels map[string]struct{}
	MaxTextLen      int
}

// PostedMessage describes a single Slack message created by chat.postMessage.
type PostedMessage struct {
	TS string `json:"ts"`
}

// PostMessageResult is the structured JSON output returned by post_message.
type PostMessageResult struct {
	OK         bool            `json:"ok"`
	Channel    string          `json:"channel"`
	ChunksSent int             `json:"chunks_sent"`
	ThreadTS   string          `json:"thread_ts,omitempty"`
	Messages   []PostedMessage `json:"messages"`
}

type postMessagePayload struct {
	Channel  string `json:"channel"`
	Text     string `json:"text"`
	ThreadTS string `json:"thread_ts,omitempty"`
}

type slackAPIResponse struct {
	OK      bool   `json:"ok"`
	Channel string `json:"channel"`
	TS      string `json:"ts"`
	Error   string `json:"error"`
}

// SlackServer posts messages to Slack Web API over wasmhttp with Zero-Exposure auth.
type SlackServer struct {
	cfg        Config
	baseURL    string
	httpClient *http.Client
	sleepFn    func(time.Duration)
}

func parseConfig(raw map[string]string) (Config, error) {
	apiURL, err := normalizeAPIURL(raw["SLACK_API_URL"])
	if err != nil {
		return Config{}, err
	}

	allowed, err := parseAllowedChannels(raw["SLACK_ALLOWED_CHANNELS"])
	if err != nil {
		return Config{}, err
	}

	defaultCh, err := parseDefaultChannel(raw["SLACK_DEFAULT_CHANNEL"], allowed)
	if err != nil {
		return Config{}, err
	}

	maxTextLen, err := parseMaxTextLen(raw["SLACK_MAX_TEXT_LEN"])
	if err != nil {
		return Config{}, err
	}

	return Config{
		APIURL:          apiURL,
		DefaultChannel:  defaultCh,
		AllowedChannels: allowed,
		MaxTextLen:      maxTextLen,
	}, nil
}

func parseDefaultChannel(raw string, allowed map[string]struct{}) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	display, canonical, err := normalizeChannel(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid SLACK_DEFAULT_CHANNEL: %w", err)
	}
	if len(allowed) > 0 {
		if _, ok := allowed[canonical]; !ok {
			return "", fmt.Errorf("SLACK_DEFAULT_CHANNEL %q is not in SLACK_ALLOWED_CHANNELS", display)
		}
	}
	return display, nil
}

func parseMaxTextLen(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultMaxTextLen, nil
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid SLACK_MAX_TEXT_LEN %q: %w", raw, err)
	}
	if n < minMaxTextLen || n > maxMaxTextLen {
		return 0, fmt.Errorf("SLACK_MAX_TEXT_LEN %d out of range [%d, %d]", n, minMaxTextLen, maxMaxTextLen)
	}
	return n, nil
}

func normalizeAPIURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("SLACK_API_URL is required")
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid SLACK_API_URL %q: %w", raw, err)
	}
	if u.User != nil {
		return "", errors.New("SLACK_API_URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("SLACK_API_URL must not contain query or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported SLACK_API_URL scheme %q", u.Scheme)
	}
	if u.Hostname() == "" || u.Host == "" {
		return "", fmt.Errorf("invalid SLACK_API_URL %q: host is required", raw)
	}
	cleanPath := strings.TrimRight(u.Path, "/")
	if cleanPath == "" {
		cleanPath = "/api"
	}
	return scheme + "://" + u.Host + cleanPath, nil
}

func normalizeChannel(raw string) (display, canonical string, err error) {
	display = strings.TrimSpace(raw)
	if display == "" {
		return "", "", errors.New("channel must not be empty")
	}
	if utf8.RuneCountInString(display) > maxChannelRunes {
		return "", "", fmt.Errorf("channel exceeds maximum length of %d characters", maxChannelRunes)
	}
	for _, r := range display {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == ',' {
			return "", "", fmt.Errorf("channel %q contains invalid characters", display)
		}
	}
	canonical = strings.TrimPrefix(display, "#")
	if canonical == "" {
		return "", "", errors.New("invalid channel")
	}
	return display, canonical, nil
}

//nolint:nilnil // nil map indicates unrestricted channel access
func parseAllowedChannels(raw string) (map[string]struct{}, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	set := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		_, canonical, err := normalizeChannel(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid SLACK_ALLOWED_CHANNELS entry %q: %w", trimmed, err)
		}
		set[canonical] = struct{}{}
	}
	if len(set) == 0 {
		return nil, errors.New("SLACK_ALLOWED_CHANNELS must contain at least one valid channel when set")
	}
	return set, nil
}

func splitMessage(text string, maxRunes int) []string {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	if maxRunes <= 0 {
		maxRunes = defaultMaxTextLen
	}
	runes := []rune(normalized)
	if len(runes) <= maxRunes {
		return []string{normalized}
	}

	var chunks []string
	for len(runes) > 0 {
		if len(runes) <= maxRunes {
			if tail := strings.TrimRightFunc(string(runes), unicode.IsSpace); tail != "" {
				chunks = append(chunks, tail)
			}
			break
		}
		splitAt, onWhitespace := findSplitPoint(runes, maxRunes)
		chunk := strings.TrimRightFunc(string(runes[:splitAt]), unicode.IsSpace)
		if chunk != "" {
			chunks = append(chunks, chunk)
		}
		runes = runes[splitAt:]
		if onWhitespace {
			for len(runes) > 0 && unicode.IsSpace(runes[0]) {
				runes = runes[1:]
			}
		}
	}
	return chunks
}

func findSplitPoint(runes []rune, maxRunes int) (splitAt int, onWhitespace bool) {
	minNewlineIdx := max(1, maxRunes/2)
	for i := maxRunes; i >= minNewlineIdx; i-- {
		if runes[i] == '\n' {
			return i, true
		}
	}
	for i := maxRunes; i >= 1; i-- {
		if unicode.IsSpace(runes[i]) {
			return i, true
		}
	}
	return maxRunes, false
}

// NewSlackServer initializes a SlackServer backed by wasmhttp (or custom httpClient/sleepFn in tests).
func NewSlackServer(cfg Config, httpClient *http.Client, sleepFn func(time.Duration)) (*SlackServer, error) {
	baseURL, err := normalizeAPIURL(cfg.APIURL)
	if err != nil {
		return nil, err
	}
	cfg.APIURL = baseURL

	if cfg.MaxTextLen == 0 {
		cfg.MaxTextLen = defaultMaxTextLen
	} else if cfg.MaxTextLen < minMaxTextLen || cfg.MaxTextLen > maxMaxTextLen {
		return nil, fmt.Errorf("SLACK_MAX_TEXT_LEN %d out of range [%d, %d]", cfg.MaxTextLen, minMaxTextLen, maxMaxTextLen)
	}

	if httpClient == nil {
		httpClient = wasmhttp.NewClient(
			wasmhttp.WithAuthProfile("slack"),
			wasmhttp.WithTimeout(defaultHTTPTimeout),
		)
	}
	if sleepFn == nil {
		sleepFn = time.Sleep
	}

	return &SlackServer{
		cfg:        cfg,
		baseURL:    baseURL,
		httpClient: httpClient,
		sleepFn:    sleepFn,
	}, nil
}

func (s *SlackServer) postSingleChunk(ctx context.Context, channel, text, threadTS string) (slackAPIResponse, error) {
	payload := postMessagePayload{
		Channel:  channel,
		Text:     text,
		ThreadTS: threadTS,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return slackAPIResponse{}, fmt.Errorf("marshal slack payload: %w", err)
	}

	endpoint := s.baseURL + "/chat.postMessage"
	for attempt := range maxRateLimitRetries + 1 {
		statusCode, retryAfterHdr, respBody, reqErr := s.doPostRequest(ctx, endpoint, bodyBytes)
		if reqErr != nil {
			return slackAPIResponse{}, reqErr
		}
		if statusCode == http.StatusTooManyRequests {
			wait := parseRetryAfter(retryAfterHdr)
			if wait > maxRetryAfter {
				return slackAPIResponse{}, fmt.Errorf("slack rate limited: Retry-After %s exceeds max wait %s", wait, maxRetryAfter)
			}
			if attempt == maxRateLimitRetries {
				return slackAPIResponse{}, fmt.Errorf("slack rate limited after retries (Retry-After %s)", wait)
			}
			guest.Log(guest.LogWarn, fmt.Sprintf("slack rate limited (429), retrying in %s (attempt %d/%d)", wait, attempt+1, maxRateLimitRetries))
			s.sleepFn(wait)
			continue
		}
		return parseSlackPostResponse(statusCode, respBody)
	}
	return slackAPIResponse{}, errors.New("slack request failed unexpectedly")
}

func (s *SlackServer) doPostRequest(ctx context.Context, endpoint string, bodyBytes []byte) (int, string, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, "", nil, fmt.Errorf("build slack HTTP request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := s.httpClient.Do(req) //nolint:gosec // G704: baseURL is validated in NewSlackServer and enforced by host httpbridge
	if err != nil {
		return 0, "", nil, fmt.Errorf("slack HTTP request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		return resp.StatusCode, "", nil, fmt.Errorf("read slack response: %w", err)
	}
	if len(respBody) > maxResponseBodyBytes {
		return resp.StatusCode, "", nil, fmt.Errorf("slack response exceeds %d bytes limit", maxResponseBodyBytes)
	}
	return resp.StatusCode, resp.Header.Get("Retry-After"), respBody, nil
}

func parseSlackPostResponse(statusCode int, respBody []byte) (slackAPIResponse, error) {
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return slackAPIResponse{}, fmt.Errorf("slack HTTP %d: check SLACK_BOT_TOKEN and auth_profile", statusCode)
	}
	if statusCode < 200 || statusCode >= 300 {
		return slackAPIResponse{}, formatSlackHTTPError(statusCode, respBody)
	}

	var apiResp slackAPIResponse
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return slackAPIResponse{}, fmt.Errorf("decode slack response JSON: %w", err)
	}
	if !apiResp.OK {
		return slackAPIResponse{}, formatSlackAPIError(apiResp.Error)
	}
	return apiResp, nil
}

func parseRetryAfter(raw string) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultRetryAfter
	}
	secs, err := strconv.Atoi(trimmed)
	if err != nil || secs < 1 {
		return defaultRetryAfter
	}
	return time.Duration(secs) * time.Second
}

func formatSlackHTTPError(statusCode int, respBody []byte) error {
	var errPayload struct {
		Error string `json:"error"`
	}
	if len(respBody) > 0 && json.Unmarshal(respBody, &errPayload) == nil && errPayload.Error != "" {
		return fmt.Errorf("slack HTTP %d: %s", statusCode, errPayload.Error)
	}
	snippet := strings.TrimSpace(string(respBody))
	if len(snippet) > maxErrorSnippetBytes {
		snippet = snippet[:maxErrorSnippetBytes] + "..."
	}
	if snippet == "" {
		snippet = http.StatusText(statusCode)
	}
	return fmt.Errorf("slack HTTP %d: %s", statusCode, snippet)
}

func formatSlackAPIError(code string) error {
	if code == "" {
		code = "unknown_error"
	}
	switch code {
	case "not_in_channel":
		return errors.New("slack API error: not_in_channel (invite the bot to the channel)")
	case "channel_not_found":
		return errors.New("slack API error: channel_not_found (verify channel ID or name)")
	case "is_archived":
		return errors.New("slack API error: is_archived (cannot post to an archived channel)")
	case "invalid_auth", "account_inactive", "token_revoked":
		return fmt.Errorf("slack API error: %s (check SLACK_BOT_TOKEN)", code)
	case "missing_scope":
		return errors.New("slack API error: missing_scope (bot token requires chat:write scope)")
	case "msg_too_long":
		return errors.New("slack API error: msg_too_long (lower SLACK_MAX_TEXT_LEN)")
	default:
		return fmt.Errorf("slack API error: %s", code)
	}
}
