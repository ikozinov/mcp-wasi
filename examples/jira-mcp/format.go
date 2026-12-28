package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

var defaultCoreFields = []string{
	"summary", "status", "issuetype", "project",
	"assignee", "reporter", "priority", "labels",
	"description", "created", "updated", "parent",
}

var defaultGetIssueFields = append(append([]string(nil), defaultCoreFields...),
	"attachment", "issuelinks", "subtasks", "comment",
)

var defaultGetIssuesFields = append(append([]string(nil), defaultCoreFields...),
	"attachment", "issuelinks", "subtasks",
)

var defaultSearchFields = append([]string(nil), defaultCoreFields...)

var knownIssueFields = map[string]struct{}{
	"summary": {}, "status": {}, "issuetype": {}, "project": {},
	"assignee": {}, "reporter": {}, "priority": {}, "labels": {},
	"description": {}, "created": {}, "updated": {}, "parent": {}, "epic": {},
	"attachment": {}, "issuelinks": {}, "subtasks": {}, "comment": {},
}

// resolveRequestedFields implements replacing semantics across get_issue,
// get_issues, and search_issues: empty input uses defaults, otherwise exact
// deduplicated caller-provided list is returned in order.
func resolveRequestedFields(raw string, defaults []string) []string {
	if strings.TrimSpace(raw) == "" {
		return append([]string(nil), defaults...)
	}
	parts := splitCSV(raw)
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, f := range parts {
		if _, ok := seen[f]; ok {
			continue
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	return out
}

func formatFieldValue(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case map[string]any:
		return formatFieldObject(t)
	case []any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			if s := formatFieldValue(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprint(t)
		}
		return string(b)
	}
}

func formatFieldObject(t map[string]any) string {
	if isADFDocument(t) {
		return adfToMarkdown(t)
	}
	if name, ok := t["displayName"].(string); ok && name != "" {
		return name
	}
	if name, ok := t["name"].(string); ok && name != "" {
		if key, okKey := t["key"].(string); okKey && key != "" {
			return fmt.Sprintf("%s (%s)", key, name)
		}
		if state, okState := t["state"].(string); okState && state != "" {
			return fmt.Sprintf("%s (%s)", name, state)
		}
		return name
	}
	if key, ok := t["key"].(string); ok && key != "" {
		return key
	}
	if value, ok := t["value"].(string); ok && value != "" {
		return value
	}
	b, err := json.Marshal(t)
	if err != nil {
		return fmt.Sprint(t)
	}
	return string(b)
}

func mapString(fields map[string]any, key string) string {
	if fields == nil {
		return ""
	}
	return formatFieldValue(fields[key])
}

func nestedString(fields map[string]any, key, nested string) string {
	if fields == nil {
		return ""
	}
	raw, ok := fields[key]
	if !ok || raw == nil {
		return ""
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return formatFieldValue(raw)
	}
	if v, okStr := m[nested].(string); okStr {
		return v
	}
	return formatFieldValue(m[nested])
}

func hasField(fields map[string]any, key string) bool {
	if fields == nil {
		return false
	}
	_, ok := fields[key]
	return ok
}

func (js *JiraServer) formatIssueView(
	key string,
	fields map[string]any,
	requestedFields []string,
	commentPreview []apiComment,
	commentTotal int,
	linkedMRs []devPullRequest,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Issue %s:\n", key)
	fmt.Fprintf(&b, "Web Link: %s", js.getWebLink(key))

	writeCoreIssueLines(&b, fields)
	writeDescriptionLine(&b, fields)
	if hasField(fields, "attachment") {
		b.WriteString(formatAttachmentsFromIssue(fields["attachment"]))
	}
	if hasField(fields, "issuelinks") {
		b.WriteString(formatIssueLinks(fields["issuelinks"]))
	}
	if hasField(fields, "subtasks") {
		b.WriteString(formatSubtasks(fields["subtasks"]))
	}
	writeExtraFields(&b, fields, requestedFields)
	if len(commentPreview) > 0 {
		b.WriteString(formatCommentPreviewSection(commentPreview, commentTotal))
	}
	b.WriteString(formatLinkedMRs(linkedMRs))
	return b.String()
}

func writeCoreIssueLines(b *strings.Builder, fields map[string]any) {
	if hasField(fields, "summary") {
		fmt.Fprintf(b, "\nSummary: %s", mapString(fields, "summary"))
	}
	if hasField(fields, "status") {
		if status := nestedString(fields, "status", "name"); status != "" {
			fmt.Fprintf(b, "\nStatus: %s", status)
		}
	}
	if hasField(fields, "issuetype") {
		if issueType := nestedString(fields, "issuetype", "name"); issueType != "" {
			fmt.Fprintf(b, "\nType: %s", issueType)
		}
	}
	writeProjectLine(b, fields)
	writeUserLine(b, fields, "assignee", "Assignee", "Unassigned")
	writeUserLine(b, fields, "reporter", "Reporter", "Unknown")
	writeOptionalIssueLines(b, fields)
}

func writeUserLine(b *strings.Builder, fields map[string]any, key, label, fallback string) {
	if !hasField(fields, key) {
		return
	}
	name := nestedString(fields, key, "displayName")
	if name == "" {
		name = fallback
	}
	fmt.Fprintf(b, "\n%s: %s", label, name)
}

func writeProjectLine(b *strings.Builder, fields map[string]any) {
	if !hasField(fields, "project") {
		return
	}
	project := nestedString(fields, "project", "key")
	if project == "" {
		return
	}
	if name := nestedString(fields, "project", "name"); name != "" {
		fmt.Fprintf(b, "\nProject: %s (%s)", project, name)
		return
	}
	fmt.Fprintf(b, "\nProject: %s", project)
}

func writeOptionalIssueLines(b *strings.Builder, fields map[string]any) {
	if priority := nestedString(fields, "priority", "name"); priority != "" {
		fmt.Fprintf(b, "\nPriority: %s", priority)
	}
	if labels := mapString(fields, "labels"); labels != "" {
		fmt.Fprintf(b, "\nLabels: %s", labels)
	}
	if parent := nestedString(fields, "parent", "key"); parent != "" {
		fmt.Fprintf(b, "\nParent: %s", parent)
	}
	writeEpicLine(b, fields)
	if created := mapString(fields, "created"); created != "" {
		fmt.Fprintf(b, "\nCreated: %s", created)
	}
	if updated := mapString(fields, "updated"); updated != "" {
		fmt.Fprintf(b, "\nUpdated: %s", updated)
	}
}

func writeEpicLine(b *strings.Builder, fields map[string]any) {
	epicKey := nestedString(fields, "epic", "key")
	if epicKey == "" {
		return
	}
	label := nestedString(fields, "epic", "summary")
	if label == "" {
		label = nestedString(fields, "epic", "name")
	}
	if label != "" {
		fmt.Fprintf(b, "\nEpic: %s — %s", epicKey, label)
		return
	}
	fmt.Fprintf(b, "\nEpic: %s", epicKey)
}

func writeDescriptionLine(b *strings.Builder, fields map[string]any) {
	if !hasField(fields, "description") {
		return
	}
	desc := adfToMarkdown(fields["description"])
	if desc == "" {
		return
	}
	fmt.Fprintf(b, "\nDescription: %s", desc)
}

func writeExtraFields(b *strings.Builder, fields map[string]any, requestedFields []string) {
	if len(fields) == 0 {
		return
	}
	printed := make(map[string]struct{})
	for _, id := range requestedFields {
		if writeSingleExtraField(b, fields, id, printed) {
			printed[id] = struct{}{}
		}
	}

	remaining := sortedRemainingFields(fields, printed)
	for _, id := range remaining {
		writeSingleExtraField(b, fields, id, printed)
	}
}

func writeSingleExtraField(b *strings.Builder, fields map[string]any, id string, printed map[string]struct{}) bool {
	if _, skip := knownIssueFields[id]; skip {
		return false
	}
	if _, done := printed[id]; done {
		return false
	}
	val, ok := fields[id]
	if !ok || val == nil {
		return false
	}
	formatted := formatFieldValue(val)
	if formatted == "" {
		return false
	}
	fmt.Fprintf(b, "\n%s: %s", id, formatted)
	return true
}

func sortedRemainingFields(fields map[string]any, printed map[string]struct{}) []string {
	remaining := make([]string, 0, len(fields))
	for id := range fields {
		if _, skip := knownIssueFields[id]; skip {
			continue
		}
		if _, done := printed[id]; done {
			continue
		}
		remaining = append(remaining, id)
	}
	sort.Strings(remaining)
	return remaining
}

func formatIssueLinks(raw any) string {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return ""
	}
	lines := make([]string, 0, len(items))
	for _, item := range items {
		m, okMap := item.(map[string]any)
		if !okMap {
			continue
		}
		if line := formatSingleIssueLink(m); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "\nIssue Links:\n" + strings.Join(lines, "\n")
}

func formatSingleIssueLink(m map[string]any) string {
	linkType, _ := m["type"].(map[string]any)
	var relation string
	var target map[string]any

	if out, ok := m["outwardIssue"].(map[string]any); ok {
		target = out
		relation = stringFromMap(linkType, "outward")
	} else if in, okIn := m["inwardIssue"].(map[string]any); okIn {
		target = in
		relation = stringFromMap(linkType, "inward")
	}
	if target == nil {
		return ""
	}
	if relation == "" {
		relation = stringFromMap(linkType, "name")
	}
	if relation == "" {
		relation = "relates to"
	}
	return "- " + relation + " " + formatRelatedIssueRef(target)
}

func formatSubtasks(raw any) string {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return ""
	}
	lines := make([]string, 0, len(items))
	for _, item := range items {
		m, okMap := item.(map[string]any)
		if !okMap {
			continue
		}
		if ref := formatRelatedIssueRef(m); ref != "" {
			lines = append(lines, "- "+ref)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "\nSubtasks:\n" + strings.Join(lines, "\n")
}

func formatRelatedIssueRef(issue map[string]any) string {
	key := stringFromMap(issue, "key")
	fields, _ := issue["fields"].(map[string]any)
	status := nestedString(fields, "status", "name")
	summary := stringFromMap(fields, "summary")

	var parts []string
	if key != "" {
		parts = append(parts, key)
	}
	if status != "" {
		parts = append(parts, "["+status+"]")
	}
	if summary != "" {
		parts = append(parts, summary)
	}
	return strings.Join(parts, " ")
}

func stringFromMap(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}
