package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"

	htmltomarkdown "github.com/JohannesKaufmann/html-to-markdown/v2"
	"github.com/pmezard/go-difflib/difflib"
	"github.com/yuin/goldmark"
)

var (
	pageURLRe   = regexp.MustCompile(`(?i)/pages/(\d+)(?:/|$)`)
	cqlOpsCheck = []string{"=", "~", ">", "<", " AND ", " OR ", "currentUser()"}
	userCQLOps  = []string{"=", "~", ">", "<", " AND ", " OR ", "user."}
	orderByRe   = regexp.MustCompile(`(?i)\s+(ORDER\s+BY\s+.*)$`)

	breakoutParamRe = regexp.MustCompile(
		`(?is)<ac:parameter\s+[^>]*ac:name\s*=\s*["']breakout(?:Mode|Width)["'][^>]*(?:/>|>.*?</ac:parameter\s*>)`,
	)

	codeMacroRe = regexp.MustCompile(
		`(?is)<ac:structured-macro\b[^>]*\bac:name\s*=\s*["'](code|noformat)["'][^>]*>.*?</ac:structured-macro\s*>`,
	)
	codeLangParamRe = regexp.MustCompile(
		`(?is)<ac:parameter\s+[^>]*ac:name\s*=\s*["']language["'][^>]*>(.*?)</ac:parameter\s*>`,
	)
	plainTextBodyRe = regexp.MustCompile(
		`(?is)<ac:plain-text-body\b[^>]*>(.*?)</ac:plain-text-body\s*>`,
	)
	cdataRe = regexp.MustCompile(`(?is)<!\[CDATA\[(.*?)\]\]>`)
)

func htmlToMarkdown(htmlContent string) string {
	if strings.TrimSpace(htmlContent) == "" {
		return ""
	}
	htmlContent = preprocessStorageForMarkdown(htmlContent)
	md, err := htmltomarkdown.ConvertString(htmlContent)
	if err != nil {
		return htmlContent
	}
	return md
}

func preprocessStorageForMarkdown(storage string) string {
	if strings.TrimSpace(storage) == "" {
		return storage
	}
	storage = breakoutParamRe.ReplaceAllString(storage, "")
	storage = codeMacroRe.ReplaceAllStringFunc(storage, convertCodeMacroToPre)
	storage = plainTextBodyRe.ReplaceAllStringFunc(storage, func(match string) string {
		sub := plainTextBodyRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		return wrapCodePre("", extractPlainTextBody(sub[1]))
	})
	return storage
}

func convertCodeMacroToPre(macro string) string {
	lang := ""
	if m := codeLangParamRe.FindStringSubmatch(macro); len(m) >= 2 {
		lang = strings.TrimSpace(m[1])
	}
	body := ""
	if m := plainTextBodyRe.FindStringSubmatch(macro); len(m) >= 2 {
		body = extractPlainTextBody(m[1])
	}
	return wrapCodePre(lang, body)
}

func extractPlainTextBody(inner string) string {
	inner = strings.TrimSpace(inner)
	if m := cdataRe.FindStringSubmatch(inner); len(m) >= 2 {
		return m[1]
	}
	return html.UnescapeString(inner)
}

func wrapCodePre(lang, body string) string {
	escaped := html.EscapeString(body)
	if lang != "" {
		return fmt.Sprintf(`<pre><code class="language-%s">%s</code></pre>`, html.EscapeString(lang), escaped)
	}
	return fmt.Sprintf(`<pre><code>%s</code></pre>`, escaped)
}

func markdownToStorageHTML(md string) (string, error) {
	trimmed := strings.TrimSpace(md)
	if trimmed == "" {
		return "", nil
	}
	if strings.HasPrefix(trimmed, "<") {
		return md, nil
	}
	var buf bytes.Buffer
	if err := goldmark.Convert([]byte(md), &buf); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func resolvePageID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return raw
	}
	if m := pageURLRe.FindStringSubmatch(raw); len(m) == 2 {
		return m[1]
	}
	return raw
}

func looksLikeCQL(query string, markers []string) bool {
	return slices.ContainsFunc(markers, func(m string) bool {
		return strings.Contains(query, m)
	})
}

func andSpacesFilter(cql, filterToUse string) string {
	spaces := strings.Split(filterToUse, ",")
	parts := make([]string, 0, len(spaces))
	for _, s := range spaces {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		parts = append(parts, "space = "+quoteCQLIdentifier(s))
	}
	if len(parts) == 0 {
		return cql
	}
	spaceQuery := strings.Join(parts, " OR ")
	if strings.TrimSpace(cql) == "" {
		return spaceQuery
	}
	if m := orderByRe.FindStringSubmatchIndex(cql); m != nil {
		orderClause := cql[m[2]:m[3]]
		withoutOrder := cql[:m[0]]
		return fmt.Sprintf("(%s) AND (%s) %s", withoutOrder, spaceQuery, orderClause)
	}
	return fmt.Sprintf("(%s) AND (%s)", cql, spaceQuery)
}

func quoteCQLIdentifier(id string) string {
	if strings.HasPrefix(id, "~") || strings.ContainsAny(id, ` "-`) {
		escaped := strings.ReplaceAll(id, `"`, `\"`)
		return `"` + escaped + `"`
	}
	return id
}

func clampLimit(limit, def, minVal, maxVal int) int {
	if limit == 0 {
		limit = def
	}
	if limit < minVal {
		return minVal
	}
	if limit > maxVal {
		return maxVal
	}
	return limit
}

func unifiedDiff(fromVersion, toVersion int, fromContent, toContent string) string {
	diff := difflib.UnifiedDiff{
		A:        difflib.SplitLines(fromContent),
		B:        difflib.SplitLines(toContent),
		FromFile: fmt.Sprintf("v%d", fromVersion),
		ToFile:   fmt.Sprintf("v%d", toVersion),
		Context:  3,
	}
	text, err := difflib.GetUnifiedDiffString(diff)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(text, "\n")
}

func toJSONResult(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func argIntFromMap(m map[string]any, key string, def int) int {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case json.Number:
		i, err := t.Int64()
		if err != nil {
			return def
		}
		return int(i)
	case string:
		i, err := strconv.Atoi(t)
		if err != nil {
			return def
		}
		return i
	default:
		return def
	}
}

func extractPageURL(page map[string]any, baseURL string) string {
	links := nestedMap(page, "_links")
	if links == nil {
		return ""
	}
	webui := asString(links["webui"])
	if webui == "" {
		return ""
	}
	if strings.HasPrefix(webui, "http") {
		return webui
	}
	return strings.TrimRight(baseURL, "/") + webui
}

func simplifyPage(page map[string]any, content, contentFormat, baseURL string) map[string]any {
	id := asString(page["id"])
	title := asString(page["title"])
	spaceKey := nestedString(page, "space", "key")
	version := 0
	if v := nestedMap(page, "version"); v != nil {
		version = argIntFromMap(v, "number", 0)
	}
	return map[string]any{
		"id":             id,
		"title":          title,
		"type":           asString(page["type"]),
		"status":         asString(page["status"]),
		"space":          map[string]any{"key": spaceKey},
		"version":        version,
		"url":            extractPageURL(page, baseURL),
		"content":        content,
		"content_format": contentFormat,
	}
}

func extractStorageBody(page map[string]any) string {
	return nestedString(page, "body", "storage", "value")
}

func extractViewBody(page map[string]any) string {
	return nestedString(page, "body", "view", "value")
}
