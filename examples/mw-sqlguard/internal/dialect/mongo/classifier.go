package mongo

import (
	"fmt"
	"strings"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
)

// Classifier implements guard.Classifier for MongoDB using pure encoding/json.
type Classifier struct{}

// NewClassifier creates a new MongoDB Classifier.
func NewClassifier() Classifier {
	return Classifier{}
}

// Dialect returns "mongo".
func (Classifier) Dialect() string { return "mongo" }

// ValidateConfig validates MongoDB-specific guard config.
func (Classifier) ValidateConfig(_ guard.Config) error { return nil }

// Classify inspects a MongoDB command, pipeline, or filter payload fail-closed.
func (Classifier) Classify(target guard.Target, cfg guard.Config) (out guard.Decision) {
	defer func() {
		if r := recover(); r != nil {
			out = guard.Decision{
				Dialect:    "mongo",
				Class:      guard.ClassUnclassified,
				ReasonCode: guard.ReasonUnclassified,
				SubReason:  "internal_panic_recovered",
				ByteOffset: -1,
				Message:    fmt.Sprintf("MongoDB classifier recovered from unexpected error (%v)", r),
				Advice:     "send a single read-only MongoDB command, BI query document, or read-only aggregation pipeline",
			}
		}
	}()

	raw := target.Text
	if raw == "" && len(target.RawJSON) > 0 {
		raw = string(target.RawJSON)
	}

	if dec, rejected := guard.CheckInputBudget("mongo", raw, cfg.Limits); rejected {
		return dec
	}

	if strings.TrimSpace(raw) == "" {
		return guard.Decision{
			Dialect:    "mongo",
			Class:      guard.ClassEmpty,
			ReasonCode: guard.ReasonEmpty,
			SubReason:  "empty_input",
			ByteOffset: -1,
			Message:    "MongoDB payload is empty",
			Advice:     "send a single read-only MongoDB command, BI query document, or read-only aggregation pipeline",
		}
	}

	if dec, rejected := checkTemplateMarkers(raw, cfg.TemplateGuard); rejected {
		return dec
	}

	val, failDec := parseStrictJSON(raw, cfg.Limits)
	if failDec != nil {
		return *failDec
	}

	ext := newExtensions(cfg)
	switch target.Kind {
	case guard.TargetMongoCommand:
		return classifyCommandValue(val, cfg, ext, 0)
	case guard.TargetMongoPipeline:
		return classifyPipelineValue(val, cfg, ext)
	case guard.TargetMongoFilter:
		return classifyFilterValue(val)
	case guard.TargetSQL:
		return guard.Decision{
			Dialect:    "mongo",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  "unsupported_target_kind",
			ByteOffset: -1,
			Message:    "unexpected SQL target kind for MongoDB classifier",
			Advice:     "send a single read-only MongoDB command, BI query document, or read-only aggregation pipeline",
		}
	default:
		return guard.Decision{
			Dialect:    "mongo",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  "unsupported_target_kind",
			ByteOffset: -1,
			Message:    fmt.Sprintf("unsupported target kind %q", target.Kind),
			Advice:     "send a single read-only MongoDB command, BI query document, or read-only aggregation pipeline",
		}
	}
}

type mongoExtensions struct {
	extraWriteCommands map[string]struct{}
	extraWriteStages   map[string]struct{}
}

func newExtensions(cfg guard.Config) mongoExtensions {
	cmds := make(map[string]struct{}, len(cfg.ExtraDeniedMongoCommands))
	for _, c := range cfg.ExtraDeniedMongoCommands {
		if t := strings.ToLower(strings.TrimSpace(c)); t != "" {
			cmds[t] = struct{}{}
		}
	}
	stages := make(map[string]struct{}, len(cfg.ExtraDeniedMongoStages))
	for _, s := range cfg.ExtraDeniedMongoStages {
		if t := strings.ToLower(strings.TrimSpace(s)); t != "" {
			stages[t] = struct{}{}
		}
	}
	return mongoExtensions{
		extraWriteCommands: cmds,
		extraWriteStages:   stages,
	}
}

func checkTemplateMarkers(raw string, mode guard.TemplateGuardMode) (guard.Decision, bool) {
	if mode == guard.TemplateGuardOff {
		return guard.Decision{}, false
	}
	for i := 0; i+1 < len(raw); i++ {
		if raw[i] == '{' && (raw[i+1] == '{' || raw[i+1] == '%' || raw[i+1] == '#') {
			return guard.Decision{
				Dialect:    "mongo",
				Class:      guard.ClassAmbiguousText,
				ReasonCode: guard.ReasonAmbiguousText,
				SubReason:  "unrendered_template",
				ByteOffset: i,
				Message:    fmt.Sprintf("unrendered template syntax %q detected at byte=%d", raw[i:i+2], i),
				Advice:     "render all query template parameters before execution",
			}, true
		}
	}
	return guard.Decision{}, false
}

func classifyCommandValue(val jsonValue, cfg guard.Config, ext mongoExtensions, explainDepth int) guard.Decision {
	if val.kind != kindObject || val.object == nil {
		return guard.Decision{
			Dialect:    "mongo",
			Class:      guard.ClassUnclassified,
			ReasonCode: guard.ReasonUnclassified,
			SubReason:  "expected_json_object",
			ByteOffset: -1,
			Message:    "MongoDB command must be a JSON object",
			Advice:     "send a single read-only MongoDB command or BI query document",
		}
	}

	obj := val.object
	if len(obj.keys) == 0 {
		return guard.Decision{
			Dialect:    "mongo",
			Class:      guard.ClassEmpty,
			ReasonCode: guard.ReasonEmpty,
			SubReason:  "empty_object",
			ByteOffset: -1,
			Message:    "MongoDB command object is empty",
			Advice:     "send a single read-only MongoDB command or BI query document",
		}
	}

	// Check ALL top-level keys against the explicit write/admin key set first.
	for _, k := range obj.keys {
		lower := strings.ToLower(k)
		if _, isWrite := mongoWriteCommands[lower]; isWrite {
			return writeCommandDecision(k)
		}
		if _, isExtra := ext.extraWriteCommands[lower]; isExtra {
			return writeCommandDecision(k)
		}
	}

	// Form 1B: BI / Driver JSON with root "collection".
	if _, hasCol := obj.fields["collection"]; hasCol {
		return classifyBICollectionDoc(obj, cfg, ext)
	}

	// Form 1A: Wire RunCommand (leading key defines command).
	return classifyWireRunCommand(obj, cfg, ext, explainDepth)
}

func writeCommandDecision(key string) guard.Decision {
	return guard.Decision{
		Dialect:        "mongo",
		Class:          guard.ClassWrite,
		ReasonCode:     guard.ReasonWriteStatement,
		SubReason:      "write_command",
		ByteOffset:     -1,
		Message:        fmt.Sprintf("MongoDB write/admin command %q is disallowed in read-only mode", key),
		StatementCount: 1,
		DetectedKinds:  []string{"cmd:" + key},
	}
}

func classifyBICollectionDoc(obj *jsonObject, cfg guard.Config, ext mongoExtensions) guard.Decision {
	colVal := obj.fields["collection"]
	if colVal.kind != kindString || strings.TrimSpace(colVal.str) == "" {
		return guard.Decision{
			Dialect:        "mongo",
			Class:          guard.ClassUnclassified,
			ReasonCode:     guard.ReasonUnclassified,
			SubReason:      "invalid_collection_name",
			ByteOffset:     -1,
			Message:        "BI/driver document field \"collection\" must be a non-empty string",
			Advice:         "send a valid read-only BI/driver query document",
			StatementCount: 1,
		}
	}

	dec := guard.Decision{
		Dialect:        "mongo",
		Class:          guard.ClassRead,
		ReasonCode:     guard.ReasonRead,
		ByteOffset:     -1,
		StatementCount: 1,
	}

	for _, k := range obj.keys {
		if _, allowed := biCollectionAllowedKeys[k]; !allowed {
			return guard.Decision{
				Dialect:        "mongo",
				Class:          guard.ClassUnclassified,
				ReasonCode:     guard.ReasonUnclassified,
				SubReason:      "unknown_bi_key",
				ByteOffset:     -1,
				Message:        fmt.Sprintf("unknown field %q in BI/driver MongoDB document", k),
				Advice:         "send only allowlisted read-only fields in BI/driver MongoDB documents",
				StatementCount: 1,
				DetectedKinds:  []string{"bi_key:" + k},
			}
		}
		v := obj.fields[k]
		switch k {
		case "query", "filter":
			dec = guard.CombineDecisions(dec, scanServerJSValue(v))
		case "aggregate", "pipeline":
			dec = guard.CombineDecisions(dec, classifyPipelineValue(v, cfg, ext))
		default:
			dec = guard.CombineDecisions(dec, scanServerJSValue(v))
		}
	}
	return dec
}

func classifyWireRunCommand(obj *jsonObject, cfg guard.Config, ext mongoExtensions, explainDepth int) guard.Decision {
	cmdKey := obj.keys[0]
	switch cmdKey {
	case "aggregate":
		pipeVal, hasPipe := obj.fields["pipeline"]
		if !hasPipe {
			return guard.Decision{
				Dialect:        "mongo",
				Class:          guard.ClassUnclassified,
				ReasonCode:     guard.ReasonUnclassified,
				SubReason:      "missing_aggregate_pipeline",
				ByteOffset:     -1,
				Message:        "aggregate command requires a pipeline array",
				Advice:         "send an aggregate command with a read-only pipeline array",
				StatementCount: 1,
			}
		}
		dec := classifyPipelineValue(pipeVal, cfg, ext)
		for _, k := range obj.keys {
			if k != "pipeline" {
				dec = guard.CombineDecisions(dec, scanServerJSValue(obj.fields[k]))
			}
		}
		dec.StatementCount = 1
		return dec

	case "explain":
		maxDepth := cfg.Limits.MaxNestedSQLDepth
		if maxDepth <= 0 {
			maxDepth = guard.DefaultMaxNestedSQLDepth
		}
		if explainDepth >= maxDepth {
			return guard.Decision{
				Dialect:        "mongo",
				Class:          guard.ClassUnclassified,
				ReasonCode:     guard.ReasonUnclassified,
				SubReason:      "explain_depth_exceeded",
				ByteOffset:     -1,
				Message:        fmt.Sprintf("nested explain depth exceeds limit %d", maxDepth),
				Advice:         "send a single read-only MongoDB command",
				StatementCount: 1,
			}
		}
		return classifyCommandValue(obj.fields[cmdKey], cfg, ext, explainDepth+1)

	default:
		if _, allowed := allowedWireReadCommands[cmdKey]; !allowed {
			return guard.Decision{
				Dialect:        "mongo",
				Class:          guard.ClassUnclassified,
				ReasonCode:     guard.ReasonUnclassified,
				SubReason:      "unknown_mongo_command",
				ByteOffset:     -1,
				Message:        fmt.Sprintf("MongoDB command %q is not in the read-only allowlist", cmdKey),
				Advice:         "send a single allowlisted read-only MongoDB command",
				StatementCount: 1,
				DetectedKinds:  []string{"cmd:" + cmdKey},
			}
		}
		dec := guard.Decision{
			Dialect:        "mongo",
			Class:          guard.ClassRead,
			ReasonCode:     guard.ReasonRead,
			ByteOffset:     -1,
			StatementCount: 1,
		}
		for _, k := range obj.keys {
			dec = guard.CombineDecisions(dec, scanServerJSValue(obj.fields[k]))
		}
		return dec
	}
}

func classifyPipelineValue(val jsonValue, cfg guard.Config, ext mongoExtensions) guard.Decision {
	if val.kind != kindArray {
		return guard.Decision{
			Dialect:        "mongo",
			Class:          guard.ClassUnclassified,
			ReasonCode:     guard.ReasonUnclassified,
			SubReason:      "expected_pipeline_array",
			ByteOffset:     -1,
			Message:        "MongoDB pipeline must be a JSON array of stage objects",
			Advice:         "send a valid aggregation pipeline array",
			StatementCount: 1,
		}
	}

	maxStages := cfg.Limits.MaxPipelineStages
	if maxStages <= 0 {
		maxStages = guard.DefaultMaxPipelineStages
	}
	if len(val.array) > maxStages {
		return guard.Decision{
			Dialect:        "mongo",
			Class:          guard.ClassUnclassified,
			ReasonCode:     guard.ReasonUnclassified,
			SubReason:      "pipeline_stage_limit_exceeded",
			ByteOffset:     -1,
			Message:        fmt.Sprintf("aggregation pipeline has %d stages, exceeding max_pipeline_stages=%d", len(val.array), maxStages),
			Advice:         "simplify the aggregation pipeline to stay within stage limits",
			StatementCount: 1,
		}
	}

	dec := guard.Decision{
		Dialect:        "mongo",
		Class:          guard.ClassRead,
		ReasonCode:     guard.ReasonRead,
		ByteOffset:     -1,
		StatementCount: 1,
	}
	for _, stage := range val.array {
		dec = guard.CombineDecisions(dec, classifyPipelineStage(stage, cfg, ext))
	}
	return dec
}

func classifyPipelineStage(stage jsonValue, cfg guard.Config, ext mongoExtensions) guard.Decision {
	if stage.kind != kindObject || stage.object == nil || len(stage.object.keys) != 1 {
		return guard.Decision{
			Dialect:        "mongo",
			Class:          guard.ClassAmbiguousText,
			ReasonCode:     guard.ReasonAmbiguousText,
			SubReason:      "malformed_pipeline_stage",
			ByteOffset:     -1,
			Message:        "each MongoDB aggregation stage must be a JSON object with exactly one '$' operator key",
			Advice:         "ensure every pipeline stage is an object with a single $-prefixed operator",
			StatementCount: 1,
		}
	}

	op := stage.object.keys[0]
	if !strings.HasPrefix(op, "$") {
		return guard.Decision{
			Dialect:        "mongo",
			Class:          guard.ClassAmbiguousText,
			ReasonCode:     guard.ReasonAmbiguousText,
			SubReason:      "malformed_pipeline_stage",
			ByteOffset:     -1,
			Message:        fmt.Sprintf("aggregation stage key %q must start with '$'", op),
			Advice:         "ensure every pipeline stage is an object with a single $-prefixed operator",
			StatementCount: 1,
		}
	}

	opLower := strings.ToLower(op)
	if opLower == "$out" || opLower == "$merge" {
		return writeStageDecision(op)
	}
	if _, extra := ext.extraWriteStages[opLower]; extra {
		return writeStageDecision(op)
	}
	if opLower == "$where" || opLower == "$function" || opLower == "$accumulator" {
		return serverJSDecision(op)
	}

	body := stage.object.fields[op]
	dec := scanServerJSValue(body)
	dec = guard.CombineDecisions(dec, inspectSubPipelines(opLower, body, cfg, ext))
	return dec
}

func inspectSubPipelines(opLower string, body jsonValue, cfg guard.Config, ext mongoExtensions) guard.Decision {
	if body.kind != kindObject || body.object == nil {
		return guard.Decision{Dialect: "mongo", Class: guard.ClassRead, ReasonCode: guard.ReasonRead, ByteOffset: -1, StatementCount: 1}
	}
	switch opLower {
	case "$lookup", "$unionwith":
		if subPipe, ok := body.object.fields["pipeline"]; ok {
			return classifyPipelineValue(subPipe, cfg, ext)
		}
	case "$facet":
		dec := guard.Decision{Dialect: "mongo", Class: guard.ClassRead, ReasonCode: guard.ReasonRead, ByteOffset: -1, StatementCount: 1}
		for _, branch := range body.object.keys {
			dec = guard.CombineDecisions(dec, classifyPipelineValue(body.object.fields[branch], cfg, ext))
		}
		return dec
	}
	return guard.Decision{Dialect: "mongo", Class: guard.ClassRead, ReasonCode: guard.ReasonRead, ByteOffset: -1, StatementCount: 1}
}

func classifyFilterValue(val jsonValue) guard.Decision {
	if val.kind != kindObject || val.object == nil {
		return guard.Decision{
			Dialect:        "mongo",
			Class:          guard.ClassUnclassified,
			ReasonCode:     guard.ReasonUnclassified,
			SubReason:      "expected_filter_object",
			ByteOffset:     -1,
			Message:        "MongoDB filter must be a JSON object",
			Advice:         "send a valid MongoDB filter JSON object",
			StatementCount: 1,
		}
	}
	return scanServerJSValue(val)
}

func scanServerJSValue(val jsonValue) guard.Decision {
	switch val.kind {
	case kindObject:
		if val.object == nil {
			return readDecision()
		}
		dec := readDecision()
		for _, k := range val.object.keys {
			lower := strings.ToLower(k)
			if lower == "$where" || lower == "$function" || lower == "$accumulator" {
				return serverJSDecision(k)
			}
			dec = guard.CombineDecisions(dec, scanServerJSValue(val.object.fields[k]))
		}
		return dec
	case kindArray:
		dec := readDecision()
		for _, item := range val.array {
			dec = guard.CombineDecisions(dec, scanServerJSValue(item))
		}
		return dec
	case kindNull, kindBool, kindNumber, kindString:
		return readDecision()
	default:
		return readDecision()
	}
}

func readDecision() guard.Decision {
	return guard.Decision{
		Dialect:        "mongo",
		Class:          guard.ClassRead,
		ReasonCode:     guard.ReasonRead,
		ByteOffset:     -1,
		StatementCount: 1,
	}
}

func writeStageDecision(op string) guard.Decision {
	return guard.Decision{
		Dialect:        "mongo",
		Class:          guard.ClassWrite,
		ReasonCode:     guard.ReasonWriteStatement,
		SubReason:      "write_pipeline_stage",
		ByteOffset:     -1,
		Message:        fmt.Sprintf("aggregation stage %q writes data and is disallowed in read-only mode", op),
		StatementCount: 1,
		DetectedKinds:  []string{"stage:" + op},
	}
}

func serverJSDecision(op string) guard.Decision {
	return guard.Decision{
		Dialect:        "mongo",
		Class:          guard.ClassServerFunction,
		ReasonCode:     guard.ReasonServerFunction,
		SubReason:      "server_js_operator",
		ByteOffset:     -1,
		Message:        fmt.Sprintf("server-side JavaScript/custom operator %q is disallowed by read-only safety policy", op),
		Advice:         "remove JavaScript/custom operators and send a pure read-only MongoDB query",
		StatementCount: 1,
		DetectedKinds:  []string{"operator:" + op},
	}
}

var allowedWireReadCommands = map[string]struct{}{
	"find":            {},
	"count":           {},
	"distinct":        {},
	"listCollections": {},
	"listDatabases":   {},
	"listIndexes":     {},
	"collStats":       {},
	"dbStats":         {},
	"ping":            {},
	"hello":           {},
	"isMaster":        {},
	"ismaster":        {},
	"buildInfo":       {},
	"getParameter":    {},
}

var biCollectionAllowedKeys = map[string]struct{}{
	"collection":     {},
	"query":          {},
	"filter":         {},
	"aggregate":      {},
	"pipeline":       {},
	"fields":         {},
	"projection":     {},
	"sort":           {},
	"limit":          {},
	"skip":           {},
	"count":          {},
	"distinct":       {},
	"allowDiskUse":   {},
	"hint":           {},
	"collation":      {},
	"maxTimeMS":      {},
	"batchSize":      {},
	"readPreference": {},
}

// Lowercased explicit write/admin command and driver method keys.
var mongoWriteCommands = map[string]struct{}{
	"insert":                  {},
	"update":                  {},
	"delete":                  {},
	"remove":                  {},
	"findandmodify":           {},
	"bulkwrite":               {},
	"insertone":               {},
	"insertmany":              {},
	"updateone":               {},
	"updatemany":              {},
	"replaceone":              {},
	"deleteone":               {},
	"deletemany":              {},
	"drop":                    {},
	"dropdatabase":            {},
	"create":                  {},
	"createcollection":        {},
	"createview":              {},
	"createindex":             {},
	"createindexes":           {},
	"dropindex":               {},
	"dropindexes":             {},
	"renamecollection":        {},
	"collmod":                 {},
	"converttocapped":         {},
	"clonecollectionascapped": {},
	"emptycapped":             {},
	"compact":                 {},
	"reindex":                 {},
	"shardcollection":         {},
	"movechunk":               {},
	"mapreduce":               {},
	"eval":                    {},
	"applyops":                {},
	"killop":                  {},
	"createuser":              {},
	"updateuser":              {},
	"dropuser":                {},
	"grantrolestouser":        {},
	"revokerolestouser":       {},
	"createrole":              {},
	"droprole":                {},
	"setparameter":            {},
	"shutdown":                {},
	"fsync":                   {},
	"fsyncunlock":             {},
	"replsetreconfig":         {},
}
