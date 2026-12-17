package abi

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateScope(t *testing.T) {
	t.Parallel()

	valid := []string{
		"read",
		"write",
		"delete",
		"admin",
		"pages:read",
		"merge_requests:read",
		"query-v2:write",
		"a:b",
		strings.Repeat("a", MaxScopeLength),
	}
	for _, s := range valid {
		if err := ValidateScope(s); err != nil {
			t.Errorf("ValidateScope(%q) unexpected error: %v", s, err)
		}
	}

	invalid := []string{
		"",
		" ",
		"Read",
		"pages:Read",
		"pages read",
		" read",
		"read ",
		"*",
		"*:read",
		"pages:*",
		"pages:re?d",
		"pages:[a]",
		":read",
		"pages:",
		"a:b:c",
		"1read",
		"pages:1read",
		"_read",
		"-read",
		"pages:_read",
		"pages:read/write",
		strings.Repeat("a", MaxScopeLength+1),
	}
	for _, s := range invalid {
		if err := ValidateScope(s); err == nil {
			t.Errorf("ValidateScope(%q) expected error, got nil", s)
		}
	}
}

func TestScopePredicates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		scope      string
		wantRead   bool
		wantWrite  bool
		wantDelete bool
	}{
		{"read", true, false, false},
		{"pages:read", true, false, false},
		{"write", false, true, false},
		{"comments:write", false, true, false},
		{"delete", false, false, true},
		{"attachments:delete", false, false, true},
		{"admin", false, false, false},
		{"pipelines:trigger", false, false, false},
		{"read_only", false, false, false},
	}
	for _, tc := range cases {
		if got := IsReadScope(tc.scope); got != tc.wantRead {
			t.Errorf("IsReadScope(%q) = %v, want %v", tc.scope, got, tc.wantRead)
		}
		if got := IsWriteScope(tc.scope); got != tc.wantWrite {
			t.Errorf("IsWriteScope(%q) = %v, want %v", tc.scope, got, tc.wantWrite)
		}
		if got := IsDeleteScope(tc.scope); got != tc.wantDelete {
			t.Errorf("IsDeleteScope(%q) = %v, want %v", tc.scope, got, tc.wantDelete)
		}
	}
}

func TestABIJSONOmitemptyBackwardCompat(t *testing.T) {
	t.Parallel()

	spec := ToolSpec{
		Name:        "ping",
		InputSchema: json.RawMessage(`{"type":"object"}`),
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("Marshal ToolSpec: %v", err)
	}
	s := string(raw)
	for _, unexpected := range []string{"scopes", "optional_scopes", "keywords", "annotations"} {
		if strings.Contains(s, unexpected) {
			t.Errorf("expected omitempty for %q, got JSON: %s", unexpected, s)
		}
	}

	fullSpec := ToolSpec{
		Name:           "execute_query",
		Description:    "Run SQL",
		InputSchema:    json.RawMessage(`{"type":"object"}`),
		Scopes:         []string{"query:read"},
		OptionalScopes: []string{"query:write"},
		Keywords:       []string{"sql", "запрос"},
		Annotations: &ToolAnnotations{
			Title:           "Execute Query",
			DestructiveHint: new(true),
		},
	}
	fullRaw, err := json.Marshal(fullSpec)
	if err != nil {
		t.Fatalf("Marshal full ToolSpec: %v", err)
	}
	var decoded ToolSpec
	if err := json.Unmarshal(fullRaw, &decoded); err != nil {
		t.Fatalf("Unmarshal ToolSpec: %v", err)
	}
	if len(decoded.Scopes) != 1 || decoded.Scopes[0] != "query:read" ||
		len(decoded.OptionalScopes) != 1 || decoded.OptionalScopes[0] != "query:write" ||
		len(decoded.Keywords) != 2 || decoded.Keywords[1] != "запрос" ||
		decoded.Annotations == nil || decoded.Annotations.DestructiveHint == nil || !*decoded.Annotations.DestructiveHint {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
}
