package mcphost

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/mark3labs/mcp-go/server"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

type ctxKeyType int

const (
	ctxKeyHTTPMeta ctxKeyType = iota
	ctxKeyStdio
)

type httpMetaOverrides struct {
	TenantID  string
	Subject   string
	Roles     []string
	ModelTier string
}

func withStdioTransport(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyStdio, true)
}

func isStdioTransport(ctx context.Context) bool {
	v, _ := ctx.Value(ctxKeyStdio).(bool)
	return v
}

func (h *Host) httpContextFunc(ctx context.Context, r *http.Request) context.Context {
	th := h.eng.ContextPolicy().TrustedHeaders
	if !th.Enabled || r == nil {
		return ctx
	}
	var ov httpMetaOverrides
	if th.TenantID != "" {
		ov.TenantID = strings.TrimSpace(r.Header.Get(th.TenantID))
	}
	if th.Subject != "" {
		ov.Subject = strings.TrimSpace(r.Header.Get(th.Subject))
	}
	if th.Roles != "" {
		ov.Roles = parseCommaList(r.Header.Get(th.Roles))
	}
	if th.ModelTier != "" {
		ov.ModelTier = strings.TrimSpace(r.Header.Get(th.ModelTier))
	}
	return context.WithValue(ctx, ctxKeyHTTPMeta, ov)
}

func parseCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (h *Host) buildCallMeta(ctx context.Context, sessionID string) abi.MWCallMeta {
	ctxPol := h.eng.ContextPolicy()
	defs := ctxPol.Defaults
	meta := abi.MWCallMeta{
		SessionID: sessionID,
		TenantID:  defs.TenantID,
		Subject:   defs.Subject,
		Roles:     slices.Clone(defs.Roles),
		ModelTier: defs.ModelTier,
	}
	if ctxPol.TrustedHeaders.Enabled {
		if ov, ok := ctx.Value(ctxKeyHTTPMeta).(httpMetaOverrides); ok {
			applyHTTPOverrides(&meta, ov)
		}
	}
	return meta
}

func applyHTTPOverrides(meta *abi.MWCallMeta, ov httpMetaOverrides) {
	if ov.TenantID != "" {
		meta.TenantID = ov.TenantID
	}
	if ov.Subject != "" {
		meta.Subject = ov.Subject
	}
	if len(ov.Roles) > 0 {
		meta.Roles = ov.Roles
	}
	if ov.ModelTier != "" {
		meta.ModelTier = ov.ModelTier
	}
}

func resolveSessionID(ctx context.Context) string {
	if cs := server.ClientSessionFromContext(ctx); cs != nil {
		if sid := cs.SessionID(); sid != "" {
			return sid
		}
	}
	if isStdioTransport(ctx) {
		return "stdio"
	}
	// Stateless HTTP without Mcp-Session-Id uses ephemeral per-call state.
	return ""
}
