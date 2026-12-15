package main

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// quoteIdentifier validates and double-quotes a single Snowflake identifier.
func quoteIdentifier(ident string) (string, error) {
	segs, err := parseIdentifierSegments(ident, 1)
	if err != nil {
		return "", err
	}
	return formatQuotedSegments(segs), nil
}

// quoteFQN validates and double-quotes a 1..3-part Snowflake table/view reference,
// filling missing schema/database qualifiers from defaultDB and defaultSchema.
func quoteFQN(table, defaultDB, defaultSchema string) (string, error) {
	segs, err := parseIdentifierSegments(table, 3)
	if err != nil {
		return "", err
	}
	switch len(segs) {
	case 1:
		if strings.TrimSpace(defaultSchema) != "" {
			schemaSegs, sErr := parseIdentifierSegments(defaultSchema, 1)
			if sErr != nil {
				return "", fmt.Errorf("invalid schema %q: %w", defaultSchema, sErr)
			}
			segs = append(schemaSegs, segs...)
		}
		if len(segs) == 2 && strings.TrimSpace(defaultDB) != "" {
			dbSegs, dErr := parseIdentifierSegments(defaultDB, 1)
			if dErr != nil {
				return "", fmt.Errorf("invalid database %q: %w", defaultDB, dErr)
			}
			segs = append(dbSegs, segs...)
		}
	case 2:
		if strings.TrimSpace(defaultDB) != "" {
			dbSegs, dErr := parseIdentifierSegments(defaultDB, 1)
			if dErr != nil {
				return "", fmt.Errorf("invalid database %q: %w", defaultDB, dErr)
			}
			segs = append(dbSegs, segs...)
		}
	}
	return formatQuotedSegments(segs), nil
}

func parseIdentifierSegments(raw string, maxParts int) ([]string, error) {
	if err := checkNoControlChars(raw, "identifier"); err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("identifier must not be empty")
	}

	var segs []string
	i := 0
	for i < len(trimmed) {
		seg, nextIdx, err := readIdentifierSegment(trimmed, i)
		if err != nil {
			return nil, err
		}
		segs = append(segs, seg)
		if len(segs) > maxParts {
			return nil, fmt.Errorf("identifier %q has too many parts (max %d)", raw, maxParts)
		}
		if nextIdx == len(trimmed) {
			return segs, nil
		}
		if trimmed[nextIdx] != '.' {
			return nil, fmt.Errorf("unexpected character %q in identifier %q", trimmed[nextIdx], raw)
		}
		i = nextIdx + 1
		if i == len(trimmed) {
			return nil, fmt.Errorf("trailing dot in identifier %q", raw)
		}
	}
	return segs, nil
}

func readIdentifierSegment(s string, start int) (string, int, error) {
	if start >= len(s) {
		return "", start, errors.New("empty identifier segment")
	}
	if s[start] == '"' {
		return readQuotedIdentifierSegment(s, start)
	}

	dotIdx := strings.IndexByte(s[start:], '.')
	end := len(s)
	if dotIdx >= 0 {
		end = start + dotIdx
	}
	seg := s[start:end]
	if !isValidUnquotedIdentifier(seg) {
		return "", end, fmt.Errorf("invalid unquoted identifier %q", seg)
	}
	return strings.ToUpper(seg), end, nil
}

func readQuotedIdentifierSegment(s string, start int) (string, int, error) {
	var b strings.Builder
	i := start + 1
	for i < len(s) {
		if s[i] != '"' {
			b.WriteByte(s[i])
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == '"' {
			b.WriteByte('"')
			i += 2
			continue
		}
		if b.Len() == 0 {
			return "", i + 1, errors.New("empty quoted identifier segment")
		}
		return b.String(), i + 1, nil
	}
	return "", i, errors.New("unterminated quoted identifier")
}

func isValidUnquotedIdentifier(seg string) bool {
	if seg == "" || !isWordStart(seg[0]) {
		return false
	}
	for i := 1; i < len(seg); i++ {
		if !isWordContinue(seg[i]) {
			return false
		}
	}
	return true
}

func isWordStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func isWordContinue(ch byte) bool {
	return isWordStart(ch) || (ch >= '0' && ch <= '9') || ch == '$'
}

func formatQuotedSegments(segs []string) string {
	quoted := make([]string, len(segs))
	for i, seg := range segs {
		quoted[i] = `"` + strings.ReplaceAll(seg, `"`, `""`) + `"`
	}
	return strings.Join(quoted, ".")
}

// quoteLikeLiteral validates and single-quotes a LIKE pattern literal.
func quoteLikeLiteral(pattern string) (string, error) {
	if err := checkNoControlChars(pattern, "LIKE pattern"); err != nil {
		return "", err
	}
	escaped := strings.ReplaceAll(pattern, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `'`, `''`)
	return "'" + escaped + "'", nil
}

func checkNoControlChars(s, label string) error {
	for _, r := range s {
		if r == 0 || r == '\n' || r == '\r' || (unicode.IsControl(r) && r != '\t') {
			return fmt.Errorf("%s contains forbidden control character", label)
		}
	}
	return nil
}
