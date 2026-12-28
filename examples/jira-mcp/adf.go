package main

import (
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"
)

func isADFDocument(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	t, okType := m["type"].(string)
	return okType && t == "doc"
}

func adfToMarkdown(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	rendered := renderADFBlock(m, 0)
	return collapseBlankLines(rendered)
}

func collapseBlankLines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	blanks := 0
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			blanks++
			if blanks <= 1 {
				out = append(out, "")
			}
			continue
		}
		blanks = 0
		out = append(out, line)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

func nodeContent(node map[string]any) []map[string]any {
	raw, ok := node["content"].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if m, okMap := item.(map[string]any); okMap {
			out = append(out, m)
		}
	}
	return out
}

func nodeAttrs(node map[string]any) map[string]any {
	m, _ := node["attrs"].(map[string]any)
	return m
}

func attrString(attrs map[string]any, key string) string {
	if attrs == nil {
		return ""
	}
	s, _ := attrs[key].(string)
	return s
}

func attrInt(attrs map[string]any, key string, fallback int) int {
	if attrs == nil {
		return fallback
	}
	if f, ok := attrs[key].(float64); ok {
		return int(f)
	}
	return fallback
}

func renderADFBlock(node map[string]any, depth int) string {
	nodeType, _ := node["type"].(string)
	switch nodeType {
	case "doc":
		return renderADFBlocks(nodeContent(node), depth, "\n\n")
	case "paragraph":
		return renderADFInlines(nodeContent(node))
	case "heading":
		return renderADFHeading(node)
	case "bulletList":
		return renderADFList(nodeContent(node), depth, false, 1)
	case "orderedList":
		start := attrInt(nodeAttrs(node), "order", 1)
		return renderADFList(nodeContent(node), depth, true, start)
	case "listItem":
		return renderADFListItemContent(nodeContent(node))
	case "codeBlock":
		return renderADFCodeBlock(node)
	case "blockquote":
		return prefixLines(renderADFBlocks(nodeContent(node), depth, "\n\n"), "> ")
	case "rule":
		return "---"
	case "table":
		return renderADFTable(nodeContent(node))
	case "panel":
		return renderADFPanel(node, depth)
	case "expand", "nestedExpand":
		return renderADFExpand(node, depth)
	case "taskList":
		return renderADFTaskList(nodeContent(node), depth)
	case "taskItem":
		return renderADFTaskItem(node)
	case "decisionList":
		return renderADFDecisionList(nodeContent(node))
	case "decisionItem":
		return "- " + renderADFInlines(nodeContent(node))
	case "mediaSingle", "mediaGroup":
		return renderADFBlocks(nodeContent(node), depth, "\n")
	case "media":
		return renderADFMedia(node)
	case "blockCard", "embedCard":
		return renderADFCard(node)
	default:
		return renderADFUnknown(node, depth)
	}
}

func renderADFBlocks(nodes []map[string]any, depth int, sep string) string {
	parts := make([]string, 0, len(nodes))
	for _, child := range nodes {
		if rendered := renderADFBlock(child, depth); rendered != "" {
			parts = append(parts, rendered)
		}
	}
	return strings.Join(parts, sep)
}

func renderADFHeading(node map[string]any) string {
	level := min(max(attrInt(nodeAttrs(node), "level", 1), 1), 6)
	text := renderADFInlines(nodeContent(node))
	return strings.Repeat("#", level) + " " + text
}

func renderADFList(items []map[string]any, depth int, ordered bool, start int) string {
	indent := strings.Repeat("  ", depth)
	lines := make([]string, 0, len(items))
	for i, item := range items {
		marker := "- "
		if ordered {
			marker = strconv.Itoa(start+i) + ". "
		}
		body := renderADFListItemContent(nodeContent(item))
		if body == "" {
			lines = append(lines, indent+strings.TrimRight(marker, " "))
			continue
		}
		bodyLines := strings.Split(body, "\n")
		lines = append(lines, indent+marker+bodyLines[0])
		contIndent := indent + strings.Repeat(" ", len(marker))
		for _, extra := range bodyLines[1:] {
			lines = append(lines, contIndent+extra)
		}
	}
	return strings.Join(lines, "\n")
}

func renderADFListItemContent(children []map[string]any) string {
	parts := make([]string, 0, len(children))
	for _, child := range children {
		if rendered := renderADFBlock(child, 0); rendered != "" {
			parts = append(parts, rendered)
		}
	}
	return strings.Join(parts, "\n")
}

func renderADFCodeBlock(node map[string]any) string {
	lang := attrString(nodeAttrs(node), "language")
	var b strings.Builder
	for _, child := range nodeContent(node) {
		if text, ok := child["text"].(string); ok {
			b.WriteString(text)
		}
	}
	code := b.String()
	fence := "```"
	if strings.Contains(code, "```") {
		fence = "````"
	}
	return fence + lang + "\n" + code + "\n" + fence
}

func renderADFPanel(node map[string]any, depth int) string {
	panelType := strings.ToUpper(attrString(nodeAttrs(node), "panelType"))
	if panelType == "" {
		panelType = "NOTE"
	}
	body := renderADFBlocks(nodeContent(node), depth, "\n\n")
	if body == "" {
		return "> **" + panelType + ":**"
	}
	return prefixLines("**"+panelType+":**\n"+body, "> ")
}

func renderADFExpand(node map[string]any, depth int) string {
	title := attrString(nodeAttrs(node), "title")
	body := renderADFBlocks(nodeContent(node), depth, "\n\n")
	if title == "" {
		return body
	}
	if body == "" {
		return "**" + title + "**"
	}
	return "**" + title + "**\n\n" + body
}

func renderADFTaskList(items []map[string]any, depth int) string {
	indent := strings.Repeat("  ", depth)
	lines := make([]string, 0, len(items))
	for _, item := range items {
		t, _ := item["type"].(string)
		if t == "taskList" {
			if nested := renderADFTaskList(nodeContent(item), depth+1); nested != "" {
				lines = append(lines, nested)
			}
			continue
		}
		lines = append(lines, indent+renderADFTaskItem(item))
	}
	return strings.Join(lines, "\n")
}

func renderADFTaskItem(node map[string]any) string {
	state := strings.ToUpper(attrString(nodeAttrs(node), "state"))
	box := "[ ]"
	if state == "DONE" {
		box = "[x]"
	}
	return "- " + box + " " + renderADFInlines(nodeContent(node))
}

func renderADFDecisionList(items []map[string]any) string {
	lines := make([]string, 0, len(items))
	for _, item := range items {
		lines = append(lines, "- "+renderADFInlines(nodeContent(item)))
	}
	return strings.Join(lines, "\n")
}

func renderADFTable(rows []map[string]any) string {
	if len(rows) == 0 {
		return ""
	}
	grid := make([][]string, 0, len(rows))
	colCount := 0
	for _, row := range rows {
		cells := nodeContent(row)
		line := make([]string, 0, len(cells))
		for _, cell := range cells {
			txt := renderADFBlocks(nodeContent(cell), 0, " ")
			txt = strings.ReplaceAll(txt, "\n", " ")
			txt = strings.ReplaceAll(txt, "|", `\|`)
			line = append(line, strings.TrimSpace(txt))
		}
		if len(line) > colCount {
			colCount = len(line)
		}
		grid = append(grid, line)
	}
	if colCount == 0 {
		return ""
	}
	var out []string
	out = append(out, formatTableRow(grid[0], colCount))
	sep := make([]string, colCount)
	for i := range sep {
		sep[i] = "---"
	}
	out = append(out, formatTableRow(sep, colCount))
	for _, r := range grid[1:] {
		out = append(out, formatTableRow(r, colCount))
	}
	return strings.Join(out, "\n")
}

func formatTableRow(cells []string, colCount int) string {
	padded := make([]string, colCount)
	copy(padded, cells)
	return "| " + strings.Join(padded, " | ") + " |"
}

func renderADFInlines(nodes []map[string]any) string {
	var b strings.Builder
	for _, node := range nodes {
		b.WriteString(renderADFInline(node))
	}
	return b.String()
}

func renderADFInline(node map[string]any) string {
	nodeType, _ := node["type"].(string)
	switch nodeType {
	case "text":
		return renderADFText(node)
	case "hardBreak":
		return "\n"
	case "mention":
		return renderADFMention(node)
	case "emoji":
		return renderADFEmoji(node)
	case "inlineCard", "blockCard", "embedCard":
		return renderADFCard(node)
	case "status":
		return renderADFStatus(node)
	case "date":
		return renderADFDate(node)
	case "media":
		return renderADFMedia(node)
	default:
		return renderADFUnknown(node, 0)
	}
}

func renderADFText(node map[string]any) string {
	text, _ := node["text"].(string)
	marks, ok := node["marks"].([]any)
	if !ok || len(marks) == 0 {
		return text
	}
	for _, rawMark := range marks {
		m, okMap := rawMark.(map[string]any)
		if !okMap {
			continue
		}
		text = applyADFMark(text, m)
	}
	return text
}

func applyADFMark(text string, mark map[string]any) string {
	markType, _ := mark["type"].(string)
	switch markType {
	case "code":
		return "`" + text + "`"
	case "strong":
		return "**" + text + "**"
	case "em":
		return "*" + text + "*"
	case "strike":
		return "~~" + text + "~~"
	case "link":
		href := attrString(nodeAttrs(mark), "href")
		if href == "" {
			return text
		}
		return "[" + text + "](" + href + ")"
	case "underline", "subsup", "textColor":
		return text
	default:
		return text
	}
}

func renderADFMention(node map[string]any) string {
	attrs := nodeAttrs(node)
	text := attrString(attrs, "text")
	if text == "" {
		text = attrString(attrs, "displayName")
	}
	if text == "" {
		text = attrString(attrs, "id")
	}
	if text == "" {
		return "@unknown"
	}
	if strings.HasPrefix(text, "@") {
		return text
	}
	return "@" + text
}

func renderADFEmoji(node map[string]any) string {
	attrs := nodeAttrs(node)
	if text := attrString(attrs, "text"); text != "" {
		return text
	}
	return attrString(attrs, "shortName")
}

func renderADFCard(node map[string]any) string {
	attrs := nodeAttrs(node)
	url := attrString(attrs, "url")
	if url != "" {
		return url
	}
	if data, ok := attrs["data"].(map[string]any); ok {
		if u, okURL := data["url"].(string); okURL && u != "" {
			return u
		}
		if name, okName := data["name"].(string); okName && name != "" {
			return name
		}
	}
	return ""
}

func renderADFStatus(node map[string]any) string {
	text := attrString(nodeAttrs(node), "text")
	if text == "" {
		return ""
	}
	return "[" + text + "]"
}

func renderADFDate(node map[string]any) string {
	raw := attrString(nodeAttrs(node), "timestamp")
	if raw == "" {
		return ""
	}
	ms, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return raw
	}
	return time.UnixMilli(ms).UTC().Format("2006-01-02")
}

func renderADFMedia(node map[string]any) string {
	attrs := nodeAttrs(node)
	label := attrString(attrs, "alt")
	if label == "" {
		label = attrString(attrs, "fileName")
	}
	if label == "" {
		label = attrString(attrs, "id")
	}
	if label == "" {
		label = attrString(attrs, "type")
	}
	if label == "" {
		return "[media]"
	}
	return fmt.Sprintf("[media: %s]", label)
}

func renderADFUnknown(node map[string]any, depth int) string {
	if children := nodeContent(node); len(children) > 0 {
		return renderADFBlocks(children, depth, " ")
	}
	if text, ok := node["text"].(string); ok {
		return text
	}
	attrs := nodeAttrs(node)
	if text := attrString(attrs, "text"); text != "" {
		return text
	}
	return attrString(attrs, "url")
}

func prefixLines(text, prefix string) string {
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = prefix + line
	}
	return strings.Join(lines, "\n")
}

// normalizeIssueForArtifact converts ADF fields to Markdown strings and compacts
// embedded comments so search_issues.json stays small and readable.
func normalizeIssueForArtifact(issue apiIssue) apiIssue {
	if issue.Fields == nil {
		return issue
	}
	out := maps.Clone(issue.Fields)
	for k, v := range out {
		if k == "comment" {
			if normalized, ok := normalizeCommentField(v); ok {
				out[k] = normalized
			}
			continue
		}
		if isADFDocument(v) {
			out[k] = adfToMarkdown(v)
		}
	}
	return apiIssue{
		ID:     issue.ID,
		Key:    issue.Key,
		Fields: out,
	}
}

func normalizeCommentField(raw any) (map[string]any, bool) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	comments, total := parseEmbeddedComments(m)
	items := make([]map[string]any, 0, len(comments))
	for _, c := range comments {
		author := ""
		if c.Author != nil {
			author = c.Author.DisplayName
		}
		items = append(items, map[string]any{
			"id":      c.ID,
			"author":  author,
			"created": c.Created,
			"updated": c.Updated,
			"body":    adfToMarkdown(c.Body),
		})
	}
	return map[string]any{
		"total":    total,
		"shown":    len(items),
		"comments": items,
	}, true
}

// textToADF converts plain text into a minimal Atlassian Document Format v1 document.
func textToADF(text string) map[string]any {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	rawParagraphs := strings.Split(normalized, "\n\n")
	content := make([]any, 0, len(rawParagraphs))
	for _, para := range rawParagraphs {
		lines := strings.Split(para, "\n")
		inline := make([]any, 0, len(lines)*2)
		for i, line := range lines {
			if i > 0 {
				inline = append(inline, map[string]any{"type": "hardBreak"})
			}
			if line != "" {
				inline = append(inline, map[string]any{"type": "text", "text": line})
			}
		}
		if len(inline) > 0 {
			content = append(content, map[string]any{
				"type":    "paragraph",
				"content": inline,
			})
		}
	}
	return map[string]any{
		"type":    "doc",
		"version": 1,
		"content": content,
	}
}
