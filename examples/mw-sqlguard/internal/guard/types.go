package guard

// Class represents the mode-less classification of an inspected query or payload.
type Class string

const (
	ClassRead           Class = "read"
	ClassWrite          Class = "write"
	ClassServerFunction Class = "server_function"
	ClassAmbiguousText  Class = "ambiguous_text"
	ClassUnclassified   Class = "unclassified"
	ClassEmpty          Class = "empty"
)

// Closed set of machine-readable reason codes.
const (
	ReasonRead           = "read"
	ReasonWriteStatement = "write_statement"
	ReasonWriteToken     = "write_token"
	ReasonServerFunction = "server_function"
	ReasonAmbiguousText  = "ambiguous_text"
	ReasonUnclassified   = "unclassified"
	ReasonEmpty          = "empty"
	ReasonMultiStatement = "multi_statement"
)

// TemplateGuardMode controls detection of unrendered template syntax ({{, {%, {#).
type TemplateGuardMode string

const (
	TemplateGuardStrict   TemplateGuardMode = "strict"
	TemplateGuardUnquoted TemplateGuardMode = "unquoted"
	TemplateGuardOff      TemplateGuardMode = "off"
)

// Default analytical resource budgets.
const (
	DefaultMaxQueryBytes     = 262144
	DefaultMaxParenDepth     = 500
	DefaultMaxASTDepth       = 128
	DefaultMaxASTNodes       = 50000
	DefaultMaxNestedSQLDepth = 3
	DefaultMaxJSONDepth      = 64
	DefaultMaxPipelineStages = 128

	HardMaxQueryBytes     = 4 * 1024 * 1024
	HardMaxParenDepth     = 2000
	HardMaxASTDepth       = 512
	HardMaxASTNodes       = 500000
	HardMaxNestedSQLDepth = 10
	HardMaxJSONDepth      = 256
	HardMaxPipelineStages = 1000
)

// Limits bounds input size, lexical nesting, AST traversal, and JSON/Mongo traversal.
type Limits struct {
	MaxQueryBytes     int `json:"max_query_bytes"`
	MaxParenDepth     int `json:"max_paren_depth"`
	MaxASTDepth       int `json:"max_ast_depth"`
	MaxASTNodes       int `json:"max_ast_nodes"`
	MaxNestedSQLDepth int `json:"max_nested_sql_depth"`
	MaxJSONDepth      int `json:"max_json_depth"`
	MaxPipelineStages int `json:"max_pipeline_stages"`
}

// DefaultLimits returns the default analytical budgets per REQ-008.
func DefaultLimits() Limits {
	return Limits{
		MaxQueryBytes:     DefaultMaxQueryBytes,
		MaxParenDepth:     DefaultMaxParenDepth,
		MaxASTDepth:       DefaultMaxASTDepth,
		MaxASTNodes:       DefaultMaxASTNodes,
		MaxNestedSQLDepth: DefaultMaxNestedSQLDepth,
		MaxJSONDepth:      DefaultMaxJSONDepth,
		MaxPipelineStages: DefaultMaxPipelineStages,
	}
}

// WithDefaults fills zero-valued limits with defaults.
func (l Limits) WithDefaults() Limits {
	def := DefaultLimits()
	if l.MaxQueryBytes <= 0 {
		l.MaxQueryBytes = def.MaxQueryBytes
	}
	if l.MaxParenDepth <= 0 {
		l.MaxParenDepth = def.MaxParenDepth
	}
	if l.MaxASTDepth <= 0 {
		l.MaxASTDepth = def.MaxASTDepth
	}
	if l.MaxASTNodes <= 0 {
		l.MaxASTNodes = def.MaxASTNodes
	}
	if l.MaxNestedSQLDepth <= 0 {
		l.MaxNestedSQLDepth = def.MaxNestedSQLDepth
	}
	if l.MaxJSONDepth <= 0 {
		l.MaxJSONDepth = def.MaxJSONDepth
	}
	if l.MaxPipelineStages <= 0 {
		l.MaxPipelineStages = def.MaxPipelineStages
	}
	return l
}

// Config holds classifier-level knobs derived from config.json / policy.yaml.
type Config struct {
	AllowMultiRead           bool
	AllowMultiWrite          bool
	AllowExplainAnalyze      bool
	TemplateGuard            TemplateGuardMode
	Limits                   Limits
	ExtraWriteFunctions      []string
	ExtraServerFunctions     []string
	ExtraNestedSQLFunctions  map[string]int
	AllowFunctions           []string
	ExtraDeniedMongoStages   []string
	ExtraDeniedMongoCommands []string
}

// DefaultConfig returns safe default classifier configuration.
func DefaultConfig() Config {
	return Config{
		AllowExplainAnalyze: true,
		TemplateGuard:       TemplateGuardStrict,
		Limits:              DefaultLimits(),
	}
}

// TargetKind identifies the shape of an extracted argument payload.
type TargetKind string

const (
	TargetSQL           TargetKind = "sql"
	TargetMongoCommand  TargetKind = "mongo_command"
	TargetMongoPipeline TargetKind = "mongo_pipeline"
	TargetMongoFilter   TargetKind = "mongo_filter"
)

// Target is one extracted query/command/pipeline/filter payload to classify.
type Target struct {
	Kind    TargetKind
	Path    string
	Text    string
	RawJSON []byte
}

// Decision is the deterministic output of the pure classifier.
type Decision struct {
	Dialect        string
	Class          Class
	ReasonCode     string
	SubReason      string
	ByteOffset     int
	Message        string
	Advice         string
	StatementCount int
	MultiStatement bool
	DetectedKinds  []string
}

// Classifier is implemented by SQL pipeline wrappers and the MongoDB classifier.
type Classifier interface {
	Dialect() string
	ValidateConfig(cfg Config) error
	Classify(target Target, cfg Config) Decision
}

// SQLDialect is implemented by dialect-specific AST analyzers (postgres, snowflake).
type SQLDialect interface {
	Dialect() string
	IsWriteKeyword(upperKW string) bool
	WriteKeywords() []string
	ValidateConfig(cfg Config) error
	AnalyzeStatement(stmtSQL string, ctx *SQLContext) Decision
}

// SQLContext carries shared pipeline configuration and nested-SQL recursion state.
type SQLContext struct {
	Config            Config
	OuterHasBackslash bool
	NestedDepth       int
	LeadingKeyword    string
	CheckNestedSQL    func(innerSQL string) Decision
}

// ClassPriority returns the severity rank used when combining decisions:
// ambiguous_text > write > server_function > unclassified > empty > read.
func ClassPriority(c Class) int {
	switch c {
	case ClassAmbiguousText:
		return 6
	case ClassWrite:
		return 5
	case ClassServerFunction:
		return 4
	case ClassUnclassified:
		return 3
	case ClassEmpty:
		return 2
	case ClassRead:
		return 1
	default:
		return 3
	}
}

// CombineDecisions merges two decisions, selecting the stricter class and preserving MultiStatement.
func CombineDecisions(a, b Decision) Decision {
	if a.Class == "" {
		return b
	}
	if b.Class == "" {
		return a
	}

	multi := a.MultiStatement || b.MultiStatement
	maxStmts := max(a.StatementCount, b.StatementCount)

	pa := ClassPriority(a.Class)
	pb := ClassPriority(b.Class)

	winner := a
	if pb > pa {
		winner = b
	} else if pb == pa && winner.ReasonCode == ReasonRead && b.ReasonCode != ReasonRead {
		winner = b
	}

	winner.MultiStatement = multi
	winner.StatementCount = maxStmts
	return winner
}
