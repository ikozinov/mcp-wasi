package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

type slackHolder struct {
	mu     sync.RWMutex
	server *SlackServer
}

func (h *slackHolder) get() (*SlackServer, error) {
	h.mu.RLock()
	s := h.server
	h.mu.RUnlock()
	if s == nil {
		return nil, errors.New("slack-publisher-mcp is not initialized")
	}
	return s, nil
}

func (h *slackHolder) wrap(fn func(*SlackServer, guest.CallRequest) guest.CallToolResponse) guest.ToolHandler {
	return func(req guest.CallRequest) guest.CallToolResponse {
		ss, err := h.get()
		if err != nil {
			return guest.ErrorResult(err.Error())
		}
		return fn(ss, req)
	}
}

func init() {
	holder := &slackHolder{}
	s := guest.NewServer("slack-publisher-mcp", "1.0.0")

	s.OnInit(func(rawCfg map[string]string) error {
		cfg, err := parseConfig(rawCfg)
		if err != nil {
			return err
		}
		ss, err := NewSlackServer(cfg, nil, nil)
		if err != nil {
			return err
		}
		holder.mu.Lock()
		holder.server = ss
		holder.mu.Unlock()
		guest.Log(guest.LogInfo, "slack-publisher-mcp initialized for "+ss.baseURL)
		return nil
	})

	registerSlackTools(s, holder)
	guest.SetDefault(s)
}

func registerSlackTools(s *guest.Server, h *slackHolder) {
	s.AddTool(guest.ToolSpec{
		Name:        "post_message",
		Description: "Post a text message to a Slack channel. Long messages exceeding SLACK_MAX_TEXT_LEN are automatically split on word boundaries, with continuation chunks posted as thread replies to the first message.",
		Scopes:      []string{"messages:write"},
		Tags:        []string{"messaging", "messaging:slack"},
		Annotations: &guest.ToolAnnotations{
			Title:           "Post Slack Message",
			ReadOnlyHint:    new(false),
			DestructiveHint: new(false),
			IdempotentHint:  new(false),
			OpenWorldHint:   new(true),
		},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"text":    guest.StringProp("Message text to post (Slack mrkdwn supported; must be non-empty)", true),
			"channel": guest.StringProp("Target Slack channel ID (e.g. 'C01234567') or name (e.g. '#alerts'). Optional if SLACK_DEFAULT_CHANNEL is configured"),
		}),
	}, h.wrap((*SlackServer).postMessage))
}

func (s *SlackServer) postMessage(req guest.CallRequest) guest.CallToolResponse {
	text, err := req.RequireString("text")
	if err != nil {
		return guest.ErrorResult(err.Error())
	}

	display, err := s.resolveAndAuthorizeChannel(req)
	if err != nil {
		return guest.ErrorResult(err.Error())
	}

	chunks := splitMessage(text, s.cfg.MaxTextLen)
	if len(chunks) > maxChunksPerCall {
		return guest.ErrorResult(fmt.Sprintf(
			"message requires %d chunks (limit %d with SLACK_MAX_TEXT_LEN=%d); shorten the message",
			len(chunks), maxChunksPerCall, s.cfg.MaxTextLen,
		))
	}

	return s.sendChunks(context.Background(), display, chunks)
}

func (s *SlackServer) resolveAndAuthorizeChannel(req guest.CallRequest) (string, error) {
	rawChannel, ok := req.String("channel")
	if !ok || strings.TrimSpace(rawChannel) == "" {
		rawChannel = s.cfg.DefaultChannel
	}
	if strings.TrimSpace(rawChannel) == "" {
		return "", errors.New("channel is required (neither tool argument nor SLACK_DEFAULT_CHANNEL is set)")
	}
	display, canonical, err := normalizeChannel(rawChannel)
	if err != nil {
		return "", err
	}
	if len(s.cfg.AllowedChannels) > 0 {
		if _, allowed := s.cfg.AllowedChannels[canonical]; !allowed {
			return "", fmt.Errorf("channel %q is not allowed by SLACK_ALLOWED_CHANNELS policy", display)
		}
	}
	return display, nil
}

func (s *SlackServer) sendChunks(ctx context.Context, display string, chunks []string) guest.CallToolResponse {
	posted := make([]PostedMessage, 0, len(chunks))
	targetChannel := display
	var rootTS string

	for i, chunk := range chunks {
		threadTS := ""
		if i > 0 {
			threadTS = rootTS
		}
		apiResp, err := s.postSingleChunk(ctx, targetChannel, chunk, threadTS)
		if err != nil {
			if i == 0 {
				return guest.ErrorResult(err.Error())
			}
			return guest.ErrorResult(formatPartialDeliveryError(len(chunks), rootTS, posted, i+1, err))
		}
		if i == 0 {
			rootTS = apiResp.TS
			if apiResp.Channel != "" {
				targetChannel = apiResp.Channel
			}
		}
		posted = append(posted, PostedMessage{TS: apiResp.TS})
	}

	result := PostMessageResult{
		OK:         true,
		Channel:    targetChannel,
		ChunksSent: len(posted),
		Messages:   posted,
	}
	if len(posted) > 1 {
		result.ThreadTS = rootTS
	}
	return jsonTextResult(result)
}

func formatPartialDeliveryError(total int, rootTS string, posted []PostedMessage, failedChunk int, err error) string {
	tsList := make([]string, len(posted))
	for i, m := range posted {
		tsList[i] = m.TS
	}
	return fmt.Sprintf(
		"partial delivery: sent %d of %d chunks (thread_ts=%s, posted_ts=[%s]); chunk %d failed: %v",
		len(posted), total, rootTS, strings.Join(tsList, ","), failedChunk, err,
	)
}

func jsonTextResult(v any) guest.CallToolResponse {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return guest.Errorf("marshal response JSON: %v", err)
	}
	return guest.TextResult(string(raw))
}

func main() {}
