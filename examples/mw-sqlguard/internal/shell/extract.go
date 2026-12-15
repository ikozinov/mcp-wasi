package shell

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

// ExtractionError describes a fail-closed failure while locating or typing query arguments.
type ExtractionError struct {
	SubReason string
	Message   string
}

func (e ExtractionError) Error() string {
	return e.Message
}

// ExtractTargets locates all present configured paths in rawArgs and converts them to guard.Targets.
func ExtractTargets(rawArgs json.RawMessage, dialect string, cfg Config) ([]guard.Target, error) {
	obj, err := decodeArgsObject(rawArgs)
	if err != nil {
		return nil, err
	}
	if dialect == "mongo" {
		return extractMongoTargets(obj, cfg.Mongo)
	}
	return extractSQLTargets(obj, cfg.ArgPaths)
}

func decodeArgsObject(rawArgs json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, ExtractionError{
			SubReason: "missing_query_argument",
			Message:   "missing tool arguments object",
		}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, ExtractionError{
			SubReason: "invalid_query_argument_type",
			Message:   "tool arguments must be a JSON object",
		}
	}
	return obj, nil
}

func extractSQLTargets(obj map[string]json.RawMessage, paths []string) ([]guard.Target, error) {
	var targets []guard.Target
	for _, path := range paths {
		raw, found := lookupDotPath(obj, path)
		if !found {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, ExtractionError{
				SubReason: "invalid_query_argument_type",
				Message:   fmt.Sprintf("argument %q must be a string", path),
			}
		}
		targets = append(targets, guard.Target{
			Kind: guard.TargetSQL,
			Path: path,
			Text: s,
		})
	}
	if len(targets) == 0 {
		return nil, ExtractionError{
			SubReason: "missing_query_argument",
			Message:   fmt.Sprintf("none of configured arg_paths (%s) are present in tool arguments", strings.Join(paths, ", ")),
		}
	}
	return targets, nil
}

func extractMongoTargets(obj map[string]json.RawMessage, mcfg MongoConfig) ([]guard.Target, error) {
	var targets []guard.Target

	for _, path := range mcfg.CommandPaths {
		raw, found := lookupDotPath(obj, path)
		if !found {
			continue
		}
		t, err := decodeMongoTarget(guard.TargetMongoCommand, path, raw, true, false)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}

	for _, path := range mcfg.PipelinePaths {
		raw, found := lookupDotPath(obj, path)
		if !found {
			continue
		}
		t, err := decodeMongoTarget(guard.TargetMongoPipeline, path, raw, false, true)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}

	for _, path := range mcfg.FilterPaths {
		raw, found := lookupDotPath(obj, path)
		if !found {
			continue
		}
		t, err := decodeMongoTarget(guard.TargetMongoFilter, path, raw, true, false)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}

	if len(targets) == 0 {
		return nil, ExtractionError{
			SubReason: "missing_query_argument",
			Message:   "no configured MongoDB command, pipeline, or filter argument found in tool arguments",
		}
	}
	return targets, nil
}

func decodeMongoTarget(
	kind guard.TargetKind,
	path string,
	raw json.RawMessage,
	allowObj bool,
	allowArr bool,
) (guard.Target, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return guard.Target{}, ExtractionError{
			SubReason: "invalid_query_argument_type",
			Message:   fmt.Sprintf("argument %q must not be null", path),
		}
	}
	switch trimmed[0] {
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return guard.Target{}, ExtractionError{
				SubReason: "invalid_query_argument_type",
				Message:   fmt.Sprintf("argument %q has invalid string encoding", path),
			}
		}
		return guard.Target{
			Kind:    kind,
			Path:    path,
			Text:    s,
			RawJSON: []byte(s),
		}, nil
	case '{':
		if allowObj {
			return guard.Target{
				Kind:    kind,
				Path:    path,
				Text:    string(trimmed),
				RawJSON: trimmed,
			}, nil
		}
	case '[':
		if allowArr {
			return guard.Target{
				Kind:    kind,
				Path:    path,
				Text:    string(trimmed),
				RawJSON: trimmed,
			}, nil
		}
	}
	return guard.Target{}, ExtractionError{
		SubReason: "invalid_query_argument_type",
		Message:   fmt.Sprintf("argument %q has unsupported JSON type for %s", path, kind),
	}
}

func lookupDotPath(root map[string]json.RawMessage, path string) (json.RawMessage, bool) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || root == nil {
		return nil, false
	}
	parts := strings.Split(trimmed, ".")
	cur := root
	for i, part := range parts {
		raw, ok := cur[part]
		if !ok {
			return nil, false
		}
		if i == len(parts)-1 {
			return raw, true
		}
		var next map[string]json.RawMessage
		if err := json.Unmarshal(bytes.TrimSpace(raw), &next); err != nil || next == nil {
			return nil, false
		}
		cur = next
	}
	return nil, false
}
