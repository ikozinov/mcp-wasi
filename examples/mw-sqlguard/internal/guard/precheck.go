package guard

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

type lexPassResult struct {
	spans           []byteSpan
	hasUnicodeWS    bool
	unicodeWSOffset int
	firstTemplate   int
	unterminated    bool
	untermOffset    int
	untermKind      string
	maxParenDepth   int
	parenOverflowAt int
	fatal           *Decision
}

type byteSpan struct {
	start int
	end   int
}

type lexScanner struct {
	dialect        string
	src            string
	pos            int
	backslashEsc   bool
	templateMode   TemplateGuardMode
	maxParenDepth  int
	parenDepth     int
	res            lexPassResult
	isWriteKeyword func(string) bool
}

// RunPreCheck executes Stage 1 (Pre-Parse Lexical Ambiguity Gate) identically across SQL dialects.
// Returns (decision, hasBackslash, rejected).
func RunPreCheck(dialectName, input string, cfg Config, isWriteKW func(string) bool) (Decision, bool, bool) {
	mode := cfg.TemplateGuard
	if mode == "" {
		mode = TemplateGuardStrict
	}
	if mode == TemplateGuardStrict {
		if idx, marker, found := findTemplateMarker(input); found {
			return templateDecision(dialectName, idx, marker), false, true
		}
	}

	maxParen := cfg.Limits.MaxParenDepth
	if maxParen <= 0 {
		maxParen = DefaultMaxParenDepth
	}

	runA := runLexPass(dialectName, input, false, mode, maxParen, isWriteKW)
	if runA.fatal != nil {
		return *runA.fatal, false, true
	}

	if runA.hasUnicodeWS {
		dec := handleUnicodeWhitespace(dialectName, input, runA.unicodeWSOffset, isWriteKW)
		return dec, false, true
	}

	if runA.maxParenDepth > maxParen {
		return Decision{
			Dialect:    dialectName,
			Class:      ClassUnclassified,
			ReasonCode: ReasonUnclassified,
			SubReason:  "paren_depth_exceeded",
			ByteOffset: runA.parenOverflowAt,
			Message:    fmt.Sprintf("parenthesis nesting depth exceeds max_paren_depth=%d at byte=%d", maxParen, runA.parenOverflowAt),
			Advice:     "reduce nested parenthesis depth or send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		}, false, true
	}

	hasBackslash := strings.ContainsRune(input, '\\')
	if hasBackslash {
		runB := runLexPass(dialectName, input, true, mode, maxParen, isWriteKW)
		if dec, rejected := compareDualQuotePasses(dialectName, input, runA, runB, isWriteKW); rejected {
			return dec, hasBackslash, true
		}
	}

	if runA.unterminated {
		return unterminatedDecision(dialectName, runA), hasBackslash, true
	}

	return Decision{}, hasBackslash, false
}

func runLexPass(
	dialectName, input string,
	backslashEsc bool,
	mode TemplateGuardMode,
	maxParen int,
	isWriteKW func(string) bool,
) lexPassResult {
	sc := &lexScanner{
		dialect:        dialectName,
		src:            input,
		backslashEsc:   backslashEsc,
		templateMode:   mode,
		maxParenDepth:  maxParen,
		isWriteKeyword: isWriteKW,
		res: lexPassResult{
			firstTemplate:   -1,
			unicodeWSOffset: -1,
			untermOffset:    -1,
			parenOverflowAt: -1,
		},
	}
	sc.scan()
	return sc.res
}

func (s *lexScanner) scan() {
	for s.pos < len(s.src) {
		if s.res.fatal != nil {
			return
		}
		if s.templateMode == TemplateGuardUnquoted && isTemplateStartAt(s.src, s.pos) {
			s.setFatal(templateDecision(s.dialect, s.pos, s.src[s.pos:s.pos+2]))
			return
		}
		b := s.src[s.pos]
		if b >= 0x80 {
			s.scanNonASCII()
			continue
		}
		if s.tryCommentOrLiteral(b) {
			continue
		}
		s.trackParen(b)
		s.pos++
	}
}

func (s *lexScanner) scanNonASCII() {
	r, size := utf8.DecodeRuneInString(s.src[s.pos:])
	if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
		if !s.res.hasUnicodeWS {
			s.res.hasUnicodeWS = true
			s.res.unicodeWSOffset = s.pos
		}
	}
	s.pos += size
}

func (s *lexScanner) trackParen(b byte) {
	if b == '(' {
		s.parenDepth++
		if s.parenDepth > s.res.maxParenDepth {
			s.res.maxParenDepth = s.parenDepth
			if s.parenDepth > s.maxParenDepth && s.res.parenOverflowAt < 0 {
				s.res.parenOverflowAt = s.pos
			}
		}
		return
	}
	if b == ')' && s.parenDepth > 0 {
		s.parenDepth--
	}
}

func (s *lexScanner) tryCommentOrLiteral(b byte) bool {
	switch b {
	case '-':
		if s.peek(1) == '-' {
			s.scanDashComment()
			return true
		}
	case '/':
		if s.peek(1) == '/' {
			s.handleSlashSlash()
			return true
		}
		if s.peek(1) == '*' {
			s.scanBlockComment()
			return true
		}
	case 'u', 'U':
		if s.isUnicodeEscapeStart() {
			s.setFatal(Decision{
				Dialect:    s.dialect,
				Class:      ClassAmbiguousText,
				ReasonCode: ReasonAmbiguousText,
				SubReason:  "unicode_escape_quote",
				ByteOffset: s.pos,
				Message:    fmt.Sprintf("unicode escape literal U& is disallowed at byte=%d", s.pos),
				Advice:     "send a single read-only statement without Unicode-escaped quotes or identifiers",
			})
			return true
		}
	case 'e', 'E':
		if s.peek(1) == '\'' && !s.prevIsIdent() {
			start := s.pos
			s.pos += 2
			s.scanSingleQuotedBody(start, true)
			return true
		}
	case '\'':
		start := s.pos
		s.pos++
		s.scanSingleQuotedBody(start, s.backslashEsc)
		return true
	case '"':
		s.scanDoubleQuoted()
		return true
	case '$':
		if tag, tagLen, ok := parseDollarTag(s.src, s.pos); ok {
			s.scanDollarQuoted(tag, tagLen)
			return true
		}
	}
	return false
}

func (s *lexScanner) isUnicodeEscapeStart() bool {
	if s.prevIsIdent() {
		return false
	}
	if s.peek(1) != '&' {
		return false
	}
	q := s.peek(2)
	return q == '"' || q == '\''
}

func (s *lexScanner) handleSlashSlash() {
	if s.isPutGetFileURI() {
		for s.pos < len(s.src) && s.src[s.pos] == '/' {
			s.pos++
		}
		return
	}
	s.setFatal(Decision{
		Dialect:    s.dialect,
		Class:      ClassAmbiguousText,
		ReasonCode: ReasonAmbiguousText,
		SubReason:  "slash_line_comment",
		ByteOffset: s.pos,
		Message:    fmt.Sprintf("C-style '//' comment is disallowed at byte=%d", s.pos),
		Advice:     "use standard SQL '--' line comments instead of '//'",
	})
}

func (s *lexScanner) isPutGetFileURI() bool {
	if s.pos < 5 || !strings.EqualFold(s.src[s.pos-5:s.pos], "file:") {
		return false
	}
	if s.pos > 5 && isIdentContinueByte(s.src[s.pos-6]) {
		return false
	}
	kw := leadingKeywordBeforeComments(s.src)
	return kw == "PUT" || kw == "GET"
}

func leadingKeywordBeforeComments(sql string) string {
	i := 0
	for i < len(sql) {
		if isASCIISpaceByte(sql[i]) {
			i++
			continue
		}
		if next, skipped := skipSQLCommentAt(sql, i); skipped {
			i = next
			continue
		}
		if !isWordStartByte(sql[i]) {
			return ""
		}
		start := i
		i++
		for i < len(sql) && isWordContByte(sql[i]) {
			i++
		}
		return strings.ToUpper(sql[start:i])
	}
	return ""
}

func skipSQLCommentAt(sql string, pos int) (int, bool) {
	if pos+1 >= len(sql) {
		return pos, false
	}
	if sql[pos] == '-' && sql[pos+1] == '-' {
		pos += 2
		for pos < len(sql) && sql[pos] != '\n' {
			pos++
		}
		return pos, true
	}
	if sql[pos] == '/' && sql[pos+1] == '*' {
		pos += 2
		for pos+1 < len(sql) && (sql[pos] != '*' || sql[pos+1] != '/') {
			pos++
		}
		if pos+1 < len(sql) {
			return pos + 2, true
		}
		return len(sql), true
	}
	return pos, false
}

func (s *lexScanner) prevIsIdent() bool {
	if s.pos == 0 {
		return false
	}
	return isIdentContinueByte(s.src[s.pos-1])
}

func (s *lexScanner) scanDashComment() {
	start := s.pos
	s.pos += 2
	hasSpaceAfterMarker := s.hasDashCommentMarkerSpace()

	seenSemicolon := false
	semicolonPos := -1

	for s.pos < len(s.src) {
		if stop, semiPos := s.stepDashCommentChar(); stop {
			return
		} else if semiPos >= 0 && !seenSemicolon {
			seenSemicolon = true
			semicolonPos = semiPos
		}
	}

	if !hasSpaceAfterMarker && seenSemicolon {
		s.setFatal(Decision{
			Dialect:    s.dialect,
			Class:      ClassAmbiguousText,
			ReasonCode: ReasonAmbiguousText,
			SubReason:  "dash_comment_no_space_semicolon",
			ByteOffset: semicolonPos,
			Message:    fmt.Sprintf("semicolon inside '--' comment without leading space at byte=%d (comment marker offset=%d)", semicolonPos, start),
			Advice:     "add a space after '--' and send a single read-only statement",
		})
	}
}

func (s *lexScanner) hasDashCommentMarkerSpace() bool {
	if s.pos >= len(s.src) {
		return true
	}
	first := s.src[s.pos]
	return first == ' ' || first == '\t' || first == '\n' || (first == '\r' && s.peek(1) == '\n')
}

func (s *lexScanner) stepDashCommentChar() (bool, int) {
	b := s.src[s.pos]
	switch {
	case b == '\n':
		s.pos++
		return true, -1
	case b == '\r':
		if s.peek(1) == '\n' {
			s.pos += 2
			return true, -1
		}
		s.checkExoticNewlineCode(s.pos, 1)
		return true, -1
	case b == '\f' || b == '\v':
		s.checkExoticNewlineCode(s.pos, 1)
		return true, -1
	case b >= 0x80:
		r, sz := utf8.DecodeRuneInString(s.src[s.pos:])
		if r == '\u2028' || r == '\u2029' {
			s.checkExoticNewlineCode(s.pos, sz)
			return true, -1
		}
		s.pos += sz
		return false, -1
	case b == ';':
		semiPos := s.pos
		s.pos++
		return false, semiPos
	default:
		s.pos++
		return false, -1
	}
}

func (s *lexScanner) checkExoticNewlineCode(nlPos, nlLen int) {
	rest := s.src[nlPos+nlLen:]
	if hasNonWhitespaceCode(rest) {
		s.setFatal(Decision{
			Dialect:    s.dialect,
			Class:      ClassAmbiguousText,
			ReasonCode: ReasonAmbiguousText,
			SubReason:  "exotic_comment_newline",
			ByteOffset: nlPos,
			Message:    fmt.Sprintf("ambiguous line terminator inside '--' comment before code at byte=%d", nlPos),
			Advice:     "use standard LF or CRLF line endings inside SQL comments",
		})
		return
	}
	s.pos = len(s.src)
}

func hasNonWhitespaceCode(s string) bool {
	for i := 0; i < len(s); {
		r, sz := utf8.DecodeRuneInString(s[i:])
		if !unicode.IsSpace(r) && !unicode.Is(unicode.Cf, r) {
			return true
		}
		i += sz
	}
	return false
}

func (s *lexScanner) scanBlockComment() {
	start := s.pos
	if s.peek(2) == '!' || ((s.peek(2) == 'M' || s.peek(2) == 'm') && s.peek(3) == '!') {
		s.setFatal(Decision{
			Dialect:    s.dialect,
			Class:      ClassAmbiguousText,
			ReasonCode: ReasonAmbiguousText,
			SubReason:  "conditional_comment",
			ByteOffset: start,
			Message:    fmt.Sprintf("executable conditional block comment is disallowed at byte=%d", start),
			Advice:     "remove executable conditional comments and send a single read-only statement",
		})
		return
	}
	s.pos += 2
	for s.pos < len(s.src) {
		if s.src[s.pos] == '/' && s.peek(1) == '*' {
			s.setFatal(Decision{
				Dialect:    s.dialect,
				Class:      ClassAmbiguousText,
				ReasonCode: ReasonAmbiguousText,
				SubReason:  "nested_block_comment",
				ByteOffset: s.pos,
				Message:    fmt.Sprintf("nested block comment '/*' is disallowed at byte=%d", s.pos),
				Advice:     "remove nested block comments from the SQL query",
			})
			return
		}
		if s.src[s.pos] == '*' && s.peek(1) == '/' {
			s.pos += 2
			return
		}
		s.pos++
	}
	s.markUnterminated(start, "comment")
}

func (s *lexScanner) scanSingleQuotedBody(start int, allowBackslash bool) {
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if allowBackslash && ch == '\\' {
			if s.pos+1 >= len(s.src) {
				s.pos++
				s.markUnterminated(start, "literal")
				return
			}
			s.pos += 2
			continue
		}
		if ch == '\'' {
			if s.peek(1) == '\'' {
				s.pos += 2
				continue
			}
			s.pos++
			s.res.spans = append(s.res.spans, byteSpan{start: start, end: s.pos})
			return
		}
		s.pos++
	}
	s.markUnterminated(start, "literal")
}

func (s *lexScanner) scanDoubleQuoted() {
	start := s.pos
	s.pos++
	for s.pos < len(s.src) {
		if s.src[s.pos] == '"' {
			if s.peek(1) == '"' {
				s.pos += 2
				continue
			}
			s.pos++
			return
		}
		s.pos++
	}
	s.markUnterminated(start, "literal")
}

func (s *lexScanner) scanDollarQuoted(tag string, tagLen int) {
	start := s.pos
	s.pos += tagLen
	for s.pos < len(s.src) {
		if s.src[s.pos] == '$' && strings.HasPrefix(s.src[s.pos:], tag) {
			s.pos += tagLen
			return
		}
		s.pos++
	}
	s.markUnterminated(start, "literal")
}

func (s *lexScanner) markUnterminated(offset int, kind string) {
	if !s.res.unterminated {
		s.res.unterminated = true
		s.res.untermOffset = offset
		s.res.untermKind = kind
	}
}

func (s *lexScanner) setFatal(d Decision) {
	if s.res.fatal == nil {
		s.res.fatal = &d
	}
}

func (s *lexScanner) peek(offset int) byte {
	idx := s.pos + offset
	if idx >= len(s.src) {
		return 0
	}
	return s.src[idx]
}

func parseDollarTag(src string, pos int) (string, int, bool) {
	if pos >= len(src) || src[pos] != '$' {
		return "", 0, false
	}
	if pos > 0 && isIdentContinueByte(src[pos-1]) {
		return "", 0, false
	}
	if pos+1 < len(src) && src[pos+1] == '$' {
		return "$$", 2, true
	}
	if pos+1 >= len(src) || !isDollarTagStart(src[pos+1]) {
		return "", 0, false
	}
	end := pos + 2
	for end < len(src) && isDollarTagCont(src[end]) {
		end++
	}
	if end < len(src) && src[end] == '$' {
		return src[pos : end+1], end + 1 - pos, true
	}
	return "", 0, false
}

func isDollarTagStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isDollarTagCont(b byte) bool {
	return isDollarTagStart(b) || (b >= '0' && b <= '9')
}

func isIdentContinueByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func findTemplateMarker(s string) (int, string, bool) {
	for i := 0; i+1 < len(s); i++ {
		if isTemplateStartAt(s, i) {
			return i, s[i : i+2], true
		}
	}
	return -1, "", false
}

func isTemplateStartAt(s string, i int) bool {
	if i+1 >= len(s) || s[i] != '{' {
		return false
	}
	next := s[i+1]
	return next == '{' || next == '%' || next == '#'
}

func templateDecision(dialect string, offset int, marker string) Decision {
	return Decision{
		Dialect:    dialect,
		Class:      ClassAmbiguousText,
		ReasonCode: ReasonAmbiguousText,
		SubReason:  "unrendered_template",
		ByteOffset: offset,
		Message:    fmt.Sprintf("unrendered template syntax %q detected at byte=%d", marker, offset),
		Advice:     "render all query template parameters before execution",
	}
}

func unterminatedDecision(dialect string, res lexPassResult) Decision {
	sub := "unterminated_literal"
	msg := fmt.Sprintf("unterminated literal starting at byte=%d", res.untermOffset)
	if res.untermKind == "comment" {
		sub = "unterminated_comment"
		msg = fmt.Sprintf("unterminated block comment starting at byte=%d", res.untermOffset)
	}
	return Decision{
		Dialect:    dialect,
		Class:      ClassAmbiguousText,
		ReasonCode: ReasonAmbiguousText,
		SubReason:  sub,
		ByteOffset: res.untermOffset,
		Message:    msg,
		Advice:     "send a valid, syntactically complete read-only statement",
	}
}

func handleUnicodeWhitespace(dialect, input string, offset int, isWriteKW func(string) bool) Decision {
	normalized := normalizeUnicodeWhitespace(input)
	if kw, found := findAnyWriteLeadingKeyword(normalized, false, isWriteKW); found {
		return Decision{
			Dialect:    dialect,
			Class:      ClassWrite,
			ReasonCode: ReasonWriteToken,
			SubReason:  "unicode_whitespace_write",
			ByteOffset: offset,
			Message:    fmt.Sprintf("write statement %q disguised with non-ASCII or invisible whitespace at byte=%d", kw, offset),
		}
	}
	return Decision{
		Dialect:    dialect,
		Class:      ClassAmbiguousText,
		ReasonCode: ReasonAmbiguousText,
		SubReason:  "unicode_whitespace",
		ByteOffset: offset,
		Message:    fmt.Sprintf("non-ASCII or invisible formatting whitespace outside literals at byte=%d", offset),
		Advice:     "replace non-ASCII or invisible whitespace with standard ASCII spaces",
	}
}

func normalizeUnicodeWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r >= 0x80 && (unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)) {
			b.WriteByte(' ')
		} else {
			b.WriteString(s[i : i+sz])
		}
		i += sz
	}
	return b.String()
}

func compareDualQuotePasses(
	dialect, input string,
	runA, runB lexPassResult,
	isWriteKW func(string) bool,
) (Decision, bool) {
	if kw, found := findAnyWriteLeadingKeyword(input, false, isWriteKW); found {
		if runA.unterminated != runB.unterminated || !equalSpans(runA.spans, runB.spans) {
			return Decision{
				Dialect:    dialect,
				Class:      ClassWrite,
				ReasonCode: ReasonWriteToken,
				SubReason:  "escape_quote_differential_write",
				ByteOffset: findQuoteOffset(runA, runB),
				Message:    fmt.Sprintf("quote-escape differential reveals write keyword %q", kw),
			}, true
		}
	}
	if kw, found := findAnyWriteLeadingKeyword(input, true, isWriteKW); found {
		if runA.unterminated != runB.unterminated || !equalSpans(runA.spans, runB.spans) {
			return Decision{
				Dialect:    dialect,
				Class:      ClassWrite,
				ReasonCode: ReasonWriteToken,
				SubReason:  "escape_quote_differential_write",
				ByteOffset: findQuoteOffset(runA, runB),
				Message:    fmt.Sprintf("quote-escape differential reveals write keyword %q", kw),
			}, true
		}
	}

	if runA.unterminated != runB.unterminated || !equalSpans(runA.spans, runB.spans) {
		return Decision{
			Dialect:    dialect,
			Class:      ClassAmbiguousText,
			ReasonCode: ReasonAmbiguousText,
			SubReason:  "escape_quote_differential",
			ByteOffset: findQuoteOffset(runA, runB),
			Message:    fmt.Sprintf("ambiguous backslash-quote escaping in string literal at byte=%d", findQuoteOffset(runA, runB)),
			Advice:     "use doubled single quotes ('') instead of backslash escaping inside string literals",
		}, true
	}
	return Decision{}, false
}

func findQuoteOffset(runA, runB lexPassResult) int {
	if len(runA.spans) > 0 {
		return runA.spans[0].start
	}
	if len(runB.spans) > 0 {
		return runB.spans[0].start
	}
	if runA.untermOffset >= 0 {
		return runA.untermOffset
	}
	if runB.untermOffset >= 0 {
		return runB.untermOffset
	}
	return 0
}

func equalSpans(a, b []byteSpan) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func findAnyWriteLeadingKeyword(input string, backslashEsc bool, isWriteKW func(string) bool) (string, bool) {
	if isWriteKW == nil {
		return "", false
	}
	split := splitStatementsWithEscape(input, backslashEsc)
	for _, st := range split.Statements {
		if st.LeadingKeyword != "" && isWriteKW(st.LeadingKeyword) {
			return st.LeadingKeyword, true
		}
	}
	return "", false
}
