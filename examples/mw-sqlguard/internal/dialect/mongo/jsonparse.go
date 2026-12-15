// Package mongo implements a pure encoding/json MongoDB command and pipeline guard.
package mongo

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

type jsonValue struct {
	kind   jsonKind
	str    string
	object *jsonObject
	array  []jsonValue
}

type jsonKind int

const (
	kindNull jsonKind = iota
	kindBool
	kindNumber
	kindString
	kindObject
	kindArray
)

type jsonObject struct {
	keys   []string
	fields map[string]jsonValue
}

type jsonParseState struct {
	dec      *json.Decoder
	maxDepth int
	maxNodes int
	nodes    int
}

func parseStrictJSON(raw string, limits guard.Limits) (jsonValue, *guard.Decision) {
	maxDepth := limits.MaxJSONDepth
	if maxDepth <= 0 {
		maxDepth = guard.DefaultMaxJSONDepth
	}
	maxNodes := limits.MaxASTNodes
	if maxNodes <= 0 {
		maxNodes = guard.DefaultMaxASTNodes
	}

	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()

	st := &jsonParseState{
		dec:      dec,
		maxDepth: maxDepth,
		maxNodes: maxNodes,
	}

	val, failDec := st.readValue(1)
	if failDec != nil {
		return jsonValue{}, failDec
	}

	// Reject any trailing JSON values or junk after the root value.
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return jsonValue{}, &guard.Decision{
				Dialect:    "mongo",
				Class:      guard.ClassAmbiguousText,
				ReasonCode: guard.ReasonAmbiguousText,
				SubReason:  "trailing_json_data",
				ByteOffset: int(dec.InputOffset()),
				Message:    fmt.Sprintf("unexpected trailing JSON token at byte=%d", dec.InputOffset()),
				Advice:     "send a single valid MongoDB JSON object or array",
			}
		}
		return jsonValue{}, &guard.Decision{
			Dialect:    "mongo",
			Class:      guard.ClassAmbiguousText,
			ReasonCode: guard.ReasonAmbiguousText,
			SubReason:  "trailing_json_data",
			ByteOffset: int(dec.InputOffset()),
			Message:    fmt.Sprintf("trailing data after JSON document at byte=%d (%v)", dec.InputOffset(), err),
			Advice:     "send a single valid MongoDB JSON object or array",
		}
	}

	return val, nil
}

func (s *jsonParseState) readValue(depth int) (jsonValue, *guard.Decision) {
	if depth > s.maxDepth {
		return jsonValue{}, s.budgetDecision("json_depth_exceeded", fmt.Sprintf("JSON nesting depth exceeds max_json_depth=%d", s.maxDepth))
	}
	tok, err := s.dec.Token()
	if err != nil {
		return jsonValue{}, invalidJSONDecision(int(s.dec.InputOffset()), err)
	}
	return s.parseToken(tok, depth)
}

func (s *jsonParseState) parseToken(tok json.Token, depth int) (jsonValue, *guard.Decision) {
	s.nodes++
	if s.nodes > s.maxNodes {
		return jsonValue{}, s.budgetDecision("json_budget_exceeded", fmt.Sprintf("JSON node count exceeds limit %d", s.maxNodes))
	}

	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			return s.readObject(depth)
		case '[':
			return s.readArray(depth)
		default:
			return jsonValue{}, invalidJSONDecision(int(s.dec.InputOffset()), fmt.Errorf("unexpected delimiter %q", v))
		}
	case string:
		return jsonValue{kind: kindString, str: v}, nil
	case json.Number:
		return jsonValue{kind: kindNumber, str: v.String()}, nil
	case bool:
		return jsonValue{kind: kindBool}, nil
	case nil:
		return jsonValue{kind: kindNull}, nil
	default:
		return jsonValue{}, invalidJSONDecision(int(s.dec.InputOffset()), fmt.Errorf("unexpected JSON token %T", tok))
	}
}

func (s *jsonParseState) readObject(depth int) (jsonValue, *guard.Decision) {
	obj := &jsonObject{
		fields: make(map[string]jsonValue),
	}
	for s.dec.More() {
		keyTok, err := s.dec.Token()
		if err != nil {
			return jsonValue{}, invalidJSONDecision(int(s.dec.InputOffset()), err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return jsonValue{}, invalidJSONDecision(int(s.dec.InputOffset()), fmt.Errorf("expected object key string, got %T", keyTok))
		}
		if _, dup := obj.fields[key]; dup {
			return jsonValue{}, &guard.Decision{
				Dialect:    "mongo",
				Class:      guard.ClassAmbiguousText,
				ReasonCode: guard.ReasonAmbiguousText,
				SubReason:  "duplicate_json_key",
				ByteOffset: int(s.dec.InputOffset()),
				Message:    fmt.Sprintf("duplicate JSON key %q at byte=%d", key, s.dec.InputOffset()),
				Advice:     "remove duplicate keys from the MongoDB JSON document",
			}
		}
		val, failDec := s.readValue(depth + 1)
		if failDec != nil {
			return jsonValue{}, failDec
		}
		obj.keys = append(obj.keys, key)
		obj.fields[key] = val
	}

	endTok, err := s.dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return jsonValue{}, invalidJSONDecision(int(s.dec.InputOffset()), err)
	}
	return jsonValue{kind: kindObject, object: obj}, nil
}

func (s *jsonParseState) readArray(depth int) (jsonValue, *guard.Decision) {
	var items []jsonValue
	for s.dec.More() {
		val, failDec := s.readValue(depth + 1)
		if failDec != nil {
			return jsonValue{}, failDec
		}
		items = append(items, val)
	}
	endTok, err := s.dec.Token()
	if err != nil || endTok != json.Delim(']') {
		return jsonValue{}, invalidJSONDecision(int(s.dec.InputOffset()), err)
	}
	return jsonValue{kind: kindArray, array: items}, nil
}

func (s *jsonParseState) budgetDecision(sub, msg string) *guard.Decision {
	return &guard.Decision{
		Dialect:    "mongo",
		Class:      guard.ClassUnclassified,
		ReasonCode: guard.ReasonUnclassified,
		SubReason:  sub,
		ByteOffset: int(s.dec.InputOffset()),
		Message:    msg,
		Advice:     "simplify the MongoDB query document to stay within resource budgets",
	}
}

func invalidJSONDecision(offset int, err error) *guard.Decision {
	detail := "malformed JSON"
	if err != nil {
		detail = err.Error()
	}
	return &guard.Decision{
		Dialect:    "mongo",
		Class:      guard.ClassUnclassified,
		ReasonCode: guard.ReasonUnclassified,
		SubReason:  "invalid_json",
		ByteOffset: offset,
		Message:    fmt.Sprintf("invalid JSON payload (%s)", detail),
		Advice:     "send valid JSON for the MongoDB command, pipeline, or filter",
	}
}
