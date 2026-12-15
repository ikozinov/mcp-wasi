package main

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

var allowedReadOnlyKeywords = map[string]struct{}{
	"SELECT":   {},
	"WITH":     {},
	"SHOW":     {},
	"DESCRIBE": {},
	"DESC":     {},
	"EXPLAIN":  {},
	"VALUES":   {},
}

var forbiddenWithDMLKeywords = map[string]struct{}{
	"INSERT": {},
	"UPDATE": {},
	"DELETE": {},
	"MERGE":  {},
}

// validateSQL enforces single-statement execution and, when readOnly is true,
// restricts the statement to read-only Snowflake operations.
func validateSQL(sql string, readOnly bool) error {
	trimmed := strings.TrimSpace(sql)
	if trimmed == "" {
		return errors.New("sql query is required")
	}

	firstKeyword, err := scanSQL(trimmed, readOnly)
	if err != nil {
		return err
	}
	if firstKeyword == "" {
		return errors.New("sql query contains no executable statement")
	}
	if !readOnly {
		return nil
	}
	if _, ok := allowedReadOnlyKeywords[firstKeyword]; !ok {
		return fmt.Errorf(
			"read-only mode is enabled: statement starting with %q is not allowed (grant tools.mode: \"rw\" or \"query:write\" scope in policy.yaml to allow write statements)",
			firstKeyword,
		)
	}
	return nil
}

type sqlScanner struct {
	src           string
	pos           int
	parenDepth    int
	seenSemicolon bool
	firstKeyword  string
	readOnly      bool
}

func scanSQL(sql string, readOnly bool) (string, error) {
	sc := &sqlScanner{
		src:      sql,
		readOnly: readOnly,
	}
	for sc.pos < len(sc.src) {
		if err := sc.step(); err != nil {
			return "", err
		}
	}
	return sc.firstKeyword, nil
}

func (s *sqlScanner) step() error {
	ch := s.src[s.pos]
	if isASCIISpace(ch) {
		s.pos++
		return nil
	}
	if skipped, err := s.trySkipCommentOrQuote(); skipped || err != nil {
		return err
	}
	if s.seenSemicolon {
		return errors.New("multiple SQL statements are not allowed")
	}
	return s.consumeToken(ch)
}

func (s *sqlScanner) trySkipCommentOrQuote() (bool, error) {
	ch := s.src[s.pos]
	switch ch {
	case '-':
		if s.peekNext() == '-' {
			s.skipLineComment()
			return true, nil
		}
	case '/':
		next := s.peekNext()
		if next == '/' {
			s.skipLineComment()
			return true, nil
		}
		if next == '*' {
			return true, s.skipBlockComment()
		}
	case '\'':
		if s.seenSemicolon {
			return false, errors.New("multiple SQL statements are not allowed")
		}
		s.markNonKeywordFirst()
		return true, s.skipSingleQuoted()
	case '"':
		if s.seenSemicolon {
			return false, errors.New("multiple SQL statements are not allowed")
		}
		s.markNonKeywordFirst()
		return true, s.skipDoubleQuoted()
	case '$':
		if s.peekNext() == '$' {
			if s.seenSemicolon {
				return false, errors.New("multiple SQL statements are not allowed")
			}
			s.markNonKeywordFirst()
			return true, s.skipDollarQuoted()
		}
	}
	return false, nil
}

func (s *sqlScanner) consumeToken(ch byte) error {
	switch {
	case ch == ';':
		if s.firstKeyword == "" {
			return errors.New("empty SQL statement before semicolon")
		}
		s.seenSemicolon = true
		s.pos++
	case ch == '(':
		s.markNonKeywordFirst()
		s.parenDepth++
		s.pos++
	case ch == ')':
		s.markNonKeywordFirst()
		if s.parenDepth > 0 {
			s.parenDepth--
		}
		s.pos++
	case isWordStart(ch):
		word := s.readWordUpper()
		if s.firstKeyword == "" {
			s.firstKeyword = word
			return nil
		}
		if s.readOnly && s.firstKeyword == "WITH" && s.parenDepth == 0 {
			if _, banned := forbiddenWithDMLKeywords[word]; banned {
				return fmt.Errorf(
					"read-only mode is enabled: statement containing %q inside WITH is not allowed (grant tools.mode: \"rw\" or \"query:write\" scope in policy.yaml to allow write statements)",
					word,
				)
			}
		}
	default:
		s.markNonKeywordFirst()
		s.pos++
	}
	return nil
}

func (s *sqlScanner) markNonKeywordFirst() {
	if s.firstKeyword == "" {
		s.firstKeyword = string(s.src[s.pos])
	}
}

func (s *sqlScanner) peekNext() byte {
	idx := s.pos + 1
	if idx >= len(s.src) {
		return 0
	}
	return s.src[idx]
}

func (s *sqlScanner) skipLineComment() {
	s.pos += 2
	for s.pos < len(s.src) && s.src[s.pos] != '\n' {
		s.pos++
	}
}

func (s *sqlScanner) skipBlockComment() error {
	s.pos += 2
	depth := 1
	for s.pos < len(s.src) && depth > 0 {
		if s.src[s.pos] == '/' && s.peekNext() == '*' {
			depth++
			s.pos += 2
			continue
		}
		if s.src[s.pos] == '*' && s.peekNext() == '/' {
			depth--
			s.pos += 2
			continue
		}
		s.pos++
	}
	if depth > 0 {
		return errors.New("unterminated block comment in SQL")
	}
	return nil
}

func (s *sqlScanner) skipSingleQuoted() error {
	s.pos++
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch == '\\' {
			if s.pos+1 >= len(s.src) {
				return errors.New("unterminated escape sequence in SQL string literal")
			}
			s.pos += 2
			continue
		}
		if ch == '\'' {
			if s.peekNext() == '\'' {
				s.pos += 2
				continue
			}
			s.pos++
			return nil
		}
		s.pos++
	}
	return errors.New("unterminated string literal in SQL")
}

func (s *sqlScanner) skipDoubleQuoted() error {
	s.pos++
	for s.pos < len(s.src) {
		if s.src[s.pos] == '"' {
			if s.peekNext() == '"' {
				s.pos += 2
				continue
			}
			s.pos++
			return nil
		}
		s.pos++
	}
	return errors.New("unterminated quoted identifier in SQL")
}

func (s *sqlScanner) skipDollarQuoted() error {
	s.pos += 2
	for s.pos < len(s.src) {
		if s.src[s.pos] == '$' && s.peekNext() == '$' {
			s.pos += 2
			return nil
		}
		s.pos++
	}
	return errors.New("unterminated dollar-quoted literal in SQL")
}

func (s *sqlScanner) readWordUpper() string {
	start := s.pos
	for s.pos < len(s.src) && isWordContinue(s.src[s.pos]) {
		s.pos++
	}
	return strings.ToUpper(s.src[start:s.pos])
}

func isASCIISpace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v'
}

func isWordStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func isWordContinue(ch byte) bool {
	return isWordStart(ch) || (ch >= '0' && ch <= '9') || ch == '$'
}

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
