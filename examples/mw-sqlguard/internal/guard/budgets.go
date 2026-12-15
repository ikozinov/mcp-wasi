package guard

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// CheckInputBudget validates Stage 0 input size, UTF-8 validity, and NUL byte absence.
// Returns (decision, true) when Stage 0 rejects the input, or (zero, false) to continue.
func CheckInputBudget(dialect, input string, limits Limits) (Decision, bool) {
	maxBytes := limits.MaxQueryBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxQueryBytes
	}
	if len(input) > maxBytes {
		return Decision{
			Dialect:    dialect,
			Class:      ClassAmbiguousText,
			ReasonCode: ReasonAmbiguousText,
			SubReason:  "query_too_large",
			ByteOffset: maxBytes,
			Message:    fmt.Sprintf("query length %d bytes exceeds limit %d bytes", len(input), maxBytes),
			Advice:     "split or simplify the read-only query to stay within the size budget",
		}, true
	}

	if idx, bad := firstInvalidUTF8Byte(input); bad {
		return Decision{
			Dialect:    dialect,
			Class:      ClassAmbiguousText,
			ReasonCode: ReasonAmbiguousText,
			SubReason:  "invalid_utf8",
			ByteOffset: idx,
			Message:    fmt.Sprintf("invalid UTF-8 byte sequence at byte=%d", idx),
			Advice:     "send valid UTF-8 encoded query text",
		}, true
	}

	if idx := strings.IndexByte(input, 0); idx >= 0 {
		return Decision{
			Dialect:    dialect,
			Class:      ClassAmbiguousText,
			ReasonCode: ReasonAmbiguousText,
			SubReason:  "nul_byte",
			ByteOffset: idx,
			Message:    fmt.Sprintf("forbidden NUL byte at byte=%d", idx),
			Advice:     "remove NUL bytes from query text",
		}, true
	}

	return Decision{}, false
}

func firstInvalidUTF8Byte(s string) (int, bool) {
	if utf8.ValidString(s) {
		return -1, false
	}
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return i, true
		}
		i += size
	}
	return 0, true
}
