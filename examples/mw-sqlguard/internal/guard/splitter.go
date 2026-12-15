package guard

import (
	"fmt"
	"strings"
)

// SplitStatement represents a single top-level SQL statement extracted by Stage 2.
type SplitStatement struct {
	SQL            string
	StartOffset    int
	LeadingKeyword string
	HasTokens      bool
}

// SplitResult holds all top-level statements and empty-statement diagnostics.
type SplitResult struct {
	Statements          []SplitStatement
	HasEmptyStatement   bool
	EmptyStatementAt    int
	OnlyWhitespaceOrCmt bool
}

// SplitStatements splits SQL text into top-level statements by ';' respecting quotes and comments.
func SplitStatements(sql string) SplitResult {
	return splitStatementsWithEscape(sql, false)
}

func splitStatementsWithEscape(sql string, backslashEsc bool) SplitResult {
	sp := &sqlSplitter{
		src:          sql,
		backslashEsc: backslashEsc,
		stmtStart:    0,
		emptyAt:      -1,
	}
	sp.run()
	return sp.result()
}

type sqlSplitter struct {
	src           string
	pos           int
	backslashEsc  bool
	stmtStart     int
	curHasTokens  bool
	curLeadingKW  string
	stmts         []SplitStatement
	hasEmptyStmt  bool
	emptyAt       int
	seenSemicolon bool
}

func (s *sqlSplitter) run() {
	for s.pos < len(s.src) {
		b := s.src[s.pos]
		if isASCIISpaceByte(b) {
			s.pos++
			continue
		}
		if s.skipComment(b) {
			continue
		}
		if b == ';' {
			s.handleSemicolon()
			continue
		}
		s.consumeTokenOrLiteral(b)
	}
	s.finalizeTail()
}

func (s *sqlSplitter) skipComment(b byte) bool {
	if b == '-' && s.peekNext() == '-' {
		s.pos += 2
		for s.pos < len(s.src) && s.src[s.pos] != '\n' && s.src[s.pos] != '\r' {
			s.pos++
		}
		return true
	}
	if b == '/' && s.peekNext() == '*' {
		s.pos += 2
		for s.pos < len(s.src) {
			if s.src[s.pos] == '*' && s.peekNext() == '/' {
				s.pos += 2
				return true
			}
			s.pos++
		}
		return true
	}
	return false
}

func (s *sqlSplitter) handleSemicolon() {
	if !s.curHasTokens {
		s.hasEmptyStmt = true
		if s.emptyAt < 0 {
			s.emptyAt = s.pos
		}
		s.pos++
		s.stmtStart = s.pos
		s.seenSemicolon = true
		return
	}

	rawStmt := strings.TrimSpace(s.src[s.stmtStart:s.pos])
	s.stmts = append(s.stmts, SplitStatement{
		SQL:            rawStmt,
		StartOffset:    s.stmtStart,
		LeadingKeyword: s.curLeadingKW,
		HasTokens:      true,
	})
	s.pos++
	s.stmtStart = s.pos
	s.curHasTokens = false
	s.curLeadingKW = ""
	s.seenSemicolon = true
}

func (s *sqlSplitter) finalizeTail() {
	if !s.curHasTokens {
		return
	}
	rawStmt := strings.TrimSpace(s.src[s.stmtStart:])
	s.stmts = append(s.stmts, SplitStatement{
		SQL:            rawStmt,
		StartOffset:    s.stmtStart,
		LeadingKeyword: s.curLeadingKW,
		HasTokens:      true,
	})
}

func (s *sqlSplitter) consumeTokenOrLiteral(b byte) {
	if !s.curHasTokens {
		s.stmtStart = s.pos
		s.curHasTokens = true
	}

	switch {
	case (b == 'e' || b == 'E') && s.peekNext() == '\'':
		s.pos += 2
		s.skipSingleQuoted(true)
	case b == '\'':
		s.pos++
		s.skipSingleQuoted(s.backslashEsc)
	case b == '"':
		s.skipDoubleQuoted()
	case b == '$':
		if tag, tagLen, ok := parseDollarTag(s.src, s.pos); ok {
			s.skipDollarQuoted(tag, tagLen)
			return
		}
		s.pos++
	case isWordStartByte(b):
		start := s.pos
		s.pos++
		for s.pos < len(s.src) && isWordContByte(s.src[s.pos]) {
			s.pos++
		}
		if s.curLeadingKW == "" && start == s.stmtStart {
			s.curLeadingKW = strings.ToUpper(s.src[start:s.pos])
		}
	default:
		s.pos++
	}
}

func (s *sqlSplitter) skipSingleQuoted(allowBackslash bool) {
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if allowBackslash && ch == '\\' {
			if s.pos+1 >= len(s.src) {
				s.pos++
				return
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
			return
		}
		s.pos++
	}
}

func (s *sqlSplitter) skipDoubleQuoted() {
	s.pos++
	for s.pos < len(s.src) {
		if s.src[s.pos] == '"' {
			if s.peekNext() == '"' {
				s.pos += 2
				continue
			}
			s.pos++
			return
		}
		s.pos++
	}
}

func (s *sqlSplitter) skipDollarQuoted(tag string, tagLen int) {
	s.pos += tagLen
	for s.pos < len(s.src) {
		if s.src[s.pos] == '$' && strings.HasPrefix(s.src[s.pos:], tag) {
			s.pos += tagLen
			return
		}
		s.pos++
	}
}

func (s *sqlSplitter) peekNext() byte {
	idx := s.pos + 1
	if idx >= len(s.src) {
		return 0
	}
	return s.src[idx]
}

func (s *sqlSplitter) result() SplitResult {
	return SplitResult{
		Statements:          s.stmts,
		HasEmptyStatement:   s.hasEmptyStmt,
		EmptyStatementAt:    s.emptyAt,
		OnlyWhitespaceOrCmt: len(s.stmts) == 0 && !s.seenSemicolon,
	}
}

func isASCIISpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func isWordStartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isWordContByte(b byte) bool {
	return isWordStartByte(b) || (b >= '0' && b <= '9') || b == '$'
}

// EmptyOrSplitDecision checks Stage 2 empty/empty-statement cases and returns (decision, true) if terminal.
func EmptyOrSplitDecision(dialect string, sr SplitResult) (Decision, bool) {
	if len(sr.Statements) == 0 {
		sub := "empty_input"
		msg := "query contains no executable SQL statement"
		if sr.HasEmptyStatement {
			sub = "empty_statement"
			msg = fmt.Sprintf("empty SQL statement at byte=%d", sr.EmptyStatementAt)
		}
		return Decision{
			Dialect:    dialect,
			Class:      ClassEmpty,
			ReasonCode: ReasonEmpty,
			SubReason:  sub,
			ByteOffset: sr.EmptyStatementAt,
			Message:    msg,
			Advice:     "send a single read-only statement (SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN)",
		}, true
	}

	if sr.HasEmptyStatement {
		return Decision{
			Dialect:        dialect,
			Class:          ClassAmbiguousText,
			ReasonCode:     ReasonAmbiguousText,
			SubReason:      "empty_statement",
			ByteOffset:     sr.EmptyStatementAt,
			Message:        fmt.Sprintf("empty statement around semicolon at byte=%d", sr.EmptyStatementAt),
			Advice:         "remove redundant semicolons and send a single read-only statement",
			StatementCount: len(sr.Statements),
			MultiStatement: len(sr.Statements) > 1,
		}, true
	}

	return Decision{}, false
}
