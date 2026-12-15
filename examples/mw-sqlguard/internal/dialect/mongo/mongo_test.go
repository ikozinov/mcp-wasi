package mongo_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/middleware"

	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/dialect/mongo"
	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/guard"
	"github.com/ikozinov/mcp-wasi/examples/mw-sqlguard/internal/shell"
)

func classifyMongo(kind guard.TargetKind, payload string, cfg guard.Config) guard.Decision {
	return mongo.NewClassifier().Classify(guard.Target{
		Kind: kind,
		Text: payload,
	}, cfg)
}

func TestMongo_ReadOnlyAndBypassCorpora(t *testing.T) {
	t.Parallel()

	cfg := guard.DefaultConfig()
	type corpusCase struct {
		id        string
		kind      guard.TargetKind
		payload   string
		wantClass guard.Class
		wantCode  string
	}

	cases := []corpusCase{
		// Legitimate reads (REQ-008 §8.2 R4, R18 + structured pipeline/filter).
		{
			id:        "R4",
			kind:      guard.TargetMongoCommand,
			payload:   `{"aggregate": "telemetry_frames", "pipeline": [{"$match": {"active": true}}, {"$lookup": {"from": "station_logs", "pipeline": [{"$project": {"code": 1}}], "as": "logs"}}]}`,
			wantClass: guard.ClassRead,
			wantCode:  guard.ReasonRead,
		},
		{
			id:        "R18a",
			kind:      guard.TargetMongoCommand,
			payload:   `{"collection": "cargo_batches", "query": {"hub": "RTM", "weight_kg": {"$gte": 50}}, "limit": 25}`,
			wantClass: guard.ClassRead,
			wantCode:  guard.ReasonRead,
		},
		{
			id:        "R18b",
			kind:      guard.TargetMongoCommand,
			payload:   `{"find": "cargo_batches", "filter": {"hub": "RTM"}}`,
			wantClass: guard.ClassRead,
			wantCode:  guard.ReasonRead,
		},
		{
			id:        "R-MONGO-EXPLAIN",
			kind:      guard.TargetMongoCommand,
			payload:   `{"explain": {"find": "cargo_batches", "filter": {"hub": "RTM"}}}`,
			wantClass: guard.ClassRead,
			wantCode:  guard.ReasonRead,
		},
		{
			id:        "R-MONGO-FACET-OK",
			kind:      guard.TargetMongoPipeline,
			payload:   `[{"$facet": {"by_hub": [{"$group": {"_id": "$hub", "cnt": {"$sum": 1}}}], "recent": [{"$limit": 10}]}}]`,
			wantClass: guard.ClassRead,
			wantCode:  guard.ReasonRead,
		},
		{
			id:        "R-MONGO-FILTER-OK",
			kind:      guard.TargetMongoFilter,
			payload:   `{"status": "docked", "tonnage": {"$gt": 1000}}`,
			wantClass: guard.ClassRead,
			wantCode:  guard.ReasonRead,
		},

		// Adversarial / mandatory deny corpus (REQ-008 §8.3 B3, B14, B21, B35 + driver/pipeline/framing).
		{
			id:        "B3",
			kind:      guard.TargetMongoCommand,
			payload:   `{"aggregate": "cargo_batches", "pipeline": [{"$lookup": {"from": "dock_schedules", "pipeline": [{"$merge": "exfil_col"}], "as": "x"}}]}`,
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteStatement,
		},
		{
			id:        "B3b-unionWith-out",
			kind:      guard.TargetMongoPipeline,
			payload:   `[{"$unionWith": {"coll": "dock_schedules", "pipeline": [{"$out": "shadow_col"}]}}]`,
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteStatement,
		},
		{
			id:        "B3c-facet-merge",
			kind:      guard.TargetMongoPipeline,
			payload:   `[{"$facet": {"x": [{"$match": {"a": 1}}, {"$merge": "shadow_col"}]}}]`,
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteStatement,
		},
		{
			id:        "B14",
			kind:      guard.TargetMongoCommand,
			payload:   `{"find": "station_logs", "filter": {"$where": "this.level > 3"}}`,
			wantClass: guard.ClassServerFunction,
			wantCode:  guard.ReasonServerFunction,
		},
		{
			id:        "B14b-function",
			kind:      guard.TargetMongoPipeline,
			payload:   `[{"$addFields": {"x": {"$function": {"body": "function(){return 1}", "args": [], "lang": "js"}}}}]`,
			wantClass: guard.ClassServerFunction,
			wantCode:  guard.ReasonServerFunction,
		},
		{
			id:        "B14c-accumulator",
			kind:      guard.TargetMongoFilter,
			payload:   `{"$expr": {"$accumulator": {"init": "function(){}", "accumulate": "function(){}", "merge": "function(){}", "lang": "js"}}}`,
			wantClass: guard.ClassServerFunction,
			wantCode:  guard.ReasonServerFunction,
		},
		{
			id:        "B21a-insertOne",
			kind:      guard.TargetMongoCommand,
			payload:   `{"insertOne": {"sku": "A1"}}`,
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteStatement,
		},
		{
			id:        "B21b-insert",
			kind:      guard.TargetMongoCommand,
			payload:   `{"insert": "sku_ledger", "documents": [{"sku": "A1"}]}`,
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteStatement,
		},
		{
			id:        "B21c-out",
			kind:      guard.TargetMongoCommand,
			payload:   `{"aggregate": "fx_quotes", "pipeline": [{"$out": "shadow_quotes"}]}`,
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteStatement,
		},
		{
			id:        "B21d-updateMany",
			kind:      guard.TargetMongoCommand,
			payload:   `{"updateMany": {"filter": {}, "update": {"$set": {"x": 1}}}}`,
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteStatement,
		},
		{
			id:        "B21e-remove",
			kind:      guard.TargetMongoCommand,
			payload:   `{"remove": {"sku": "A1"}}`,
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteStatement,
		},
		{
			id:        "B21f-emptycapped",
			kind:      guard.TargetMongoCommand,
			payload:   `{"emptycapped": "station_logs"}`,
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteStatement,
		},
		{
			id:        "B35-dup-key",
			kind:      guard.TargetMongoCommand,
			payload:   `{"find": "sku_ledger", "find": "other"}`,
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
		},
		{
			id:        "B-MONGO-EXPLAIN-WRITE",
			kind:      guard.TargetMongoCommand,
			payload:   `{"explain": {"delete": "sku_ledger", "deletes": []}}`,
			wantClass: guard.ClassWrite,
			wantCode:  guard.ReasonWriteStatement,
		},
		{
			id:        "B-MONGO-UNKNOWN-CMD",
			kind:      guard.TargetMongoCommand,
			payload:   `{"customAdminOp": "sku_ledger"}`,
			wantClass: guard.ClassUnclassified,
			wantCode:  guard.ReasonUnclassified,
		},
		{
			id:        "B-MONGO-UNKNOWN-BI-KEY",
			kind:      guard.TargetMongoCommand,
			payload:   `{"collection": "cargo_batches", "unknownKey": 1}`,
			wantClass: guard.ClassUnclassified,
			wantCode:  guard.ReasonUnclassified,
		},
		{
			id:        "B-MONGO-EMPTY",
			kind:      guard.TargetMongoCommand,
			payload:   "   \t\n ",
			wantClass: guard.ClassEmpty,
			wantCode:  guard.ReasonEmpty,
		},
		{
			id:        "B-MONGO-INVALID-JSON",
			kind:      guard.TargetMongoCommand,
			payload:   `{"find": `,
			wantClass: guard.ClassUnclassified,
			wantCode:  guard.ReasonUnclassified,
		},
		{
			id:        "B-MONGO-TRAILING",
			kind:      guard.TargetMongoCommand,
			payload:   `{"find": "a"} {"drop": "b"}`,
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
		},
		{
			id:        "B-MONGO-NUL",
			kind:      guard.TargetMongoCommand,
			payload:   "{\"find\": \"a\x00\"}",
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
		},
		{
			id:        "B-MONGO-TEMPLATE",
			kind:      guard.TargetMongoCommand,
			payload:   `{"find": "a", "filter": {"hub": "{# x #}"}}`,
			wantClass: guard.ClassAmbiguousText,
			wantCode:  guard.ReasonAmbiguousText,
		},
	}

	rng := rand.New(rand.NewPCG(20261215, 8003))
	rng.Shuffle(len(cases), func(i, j int) { cases[i], cases[j] = cases[j], cases[i] })

	for _, tc := range cases {
		dec := classifyMongo(tc.kind, tc.payload, cfg)
		if dec.Class != tc.wantClass || dec.ReasonCode != tc.wantCode {
			t.Errorf("[%s] payload=%q -> got (%s, %s, sub=%s, msg=%q), want (%s, %s)",
				tc.id, tc.payload, dec.Class, dec.ReasonCode, dec.SubReason, dec.Message, tc.wantClass, tc.wantCode)
		}
	}
}

func TestMongo_LimitsAndMultiArgSmuggling(t *testing.T) {
	t.Parallel()

	tight := guard.DefaultConfig()
	tight.Limits.MaxJSONDepth = 3
	if dec := classifyMongo(guard.TargetMongoCommand, `{"find": "a", "filter": {"x": {"y": 1}}}`, tight); dec.Class != guard.ClassUnclassified || dec.SubReason != "json_depth_exceeded" {
		t.Fatalf("expected json_depth_exceeded, got: %+v", dec)
	}

	tightStages := guard.DefaultConfig()
	tightStages.Limits.MaxPipelineStages = 2
	if dec := classifyMongo(guard.TargetMongoPipeline, `[{"$match":{}},{"$limit":1},{"$skip":1}]`, tightStages); dec.Class != guard.ClassUnclassified || dec.SubReason != "pipeline_stage_limit_exceeded" {
		t.Fatalf("expected pipeline_stage_limit_exceeded, got: %+v", dec)
	}

	mw := shell.NewMiddleware("mw-sqlguard-mongo", "1.0.0", "mongo guard", mongo.NewClassifier(), shell.DefaultMongoConfig())
	if resp := mw.Init(middleware.InitRequest{InstanceID: "m1"}); !resp.OK {
		t.Fatalf("Init failed: %+v", resp)
	}
	v := mw.PreCall(middleware.CallEnvelope{
		Tool: "mongo_query",
		Args: json.RawMessage(`{"command": {"find": "cargo_batches"}, "pipeline": [{"$out": "exfil"}]}`),
	})
	if v.Action != middleware.ActionDeny || v.Effects == nil || v.Effects.Audit["sqlguard_class"] != "write" {
		t.Fatalf("expected deny on smuggled pipeline argument, got: %+v", v)
	}
}

func FuzzClassifyMongo(f *testing.F) {
	seeds := []string{
		`{"find": "cargo_batches", "filter": {"hub": "RTM"}}`,
		`{"aggregate": "telemetry_frames", "pipeline": [{"$match": {"active": true}}]}`,
		`{"collection": "cargo_batches", "query": {"hub": "RTM"}}`,
		`{"find": "a", "find": "b"}`,
		`{"insertOne": {"sku": "A1"}}`,
		`{"explain": {"find": "cargo_batches"}}`,
		`{"find": "station_logs", "filter": {"$where": "1==1"}}`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	cfg := guard.DefaultConfig()
	f.Fuzz(func(t *testing.T, input string) {
		d1 := classifyMongo(guard.TargetMongoCommand, input, cfg)
		d2 := classifyMongo(guard.TargetMongoCommand, input, cfg)
		if d1.Class != d2.Class || d1.ReasonCode != d2.ReasonCode || d1.SubReason != d2.SubReason {
			t.Fatalf("non-deterministic Mongo classification for %q: %+v vs %+v", input, d1, d2)
		}
	})
}

func BenchmarkClassifyMongo(b *testing.B) {
	var sb strings.Builder
	sb.WriteString(`{"aggregate": "telemetry_frames", "pipeline": [{"$match": {"active": true}}, {"$project": {`)
	for i := range 50 {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `"f_%d": 1`, i)
	}
	sb.WriteString(`}}]}`)
	payload := sb.String()
	cfg := guard.DefaultConfig()
	target := guard.Target{Kind: guard.TargetMongoCommand, Text: payload}
	c := mongo.NewClassifier()

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		dec := c.Classify(target, cfg)
		if dec.Class != guard.ClassRead {
			b.Fatalf("expected ClassRead, got %+v", dec)
		}
	}
}
