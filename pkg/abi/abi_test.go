package abi_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

func TestHostCapabilitiesAndArtifactsABIRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("InitRequest omitempty and round-trip", func(t *testing.T) {
		t.Parallel()

		legacy := abi.InitRequest{
			Config:        map[string]string{"A": "1"},
			GrantedScopes: []string{"read"},
		}
		rawLegacy, err := json.Marshal(legacy)
		if err != nil {
			t.Fatalf("Marshal legacy: %v", err)
		}
		if strings.Contains(string(rawLegacy), "host_capabilities") {
			t.Fatalf("expected host_capabilities omitted when nil, got %s", rawLegacy)
		}

		// Legacy JSON decodes cleanly with nil HostCapabilities.
		var decodedLegacy abi.InitRequest
		if uErr := json.Unmarshal([]byte(`{"config":{"A":"1"},"granted_scopes":["read"]}`), &decodedLegacy); uErr != nil {
			t.Fatalf("Unmarshal legacy JSON: %v", uErr)
		}
		if decodedLegacy.HostCapabilities != nil {
			t.Fatalf("expected nil HostCapabilities, got %+v", decodedLegacy.HostCapabilities)
		}

		withCaps := abi.InitRequest{
			Config:           map[string]string{"A": "1"},
			GrantedScopes:    []string{"read"},
			HostCapabilities: &abi.HostCapabilities{ArtifactSink: true, MaxInlineBytes: 16384},
		}
		rawCaps, err := json.Marshal(withCaps)
		if err != nil {
			t.Fatalf("Marshal withCaps: %v", err)
		}
		var gotCaps abi.InitRequest
		if uErr := json.Unmarshal(rawCaps, &gotCaps); uErr != nil {
			t.Fatalf("Unmarshal withCaps: %v", uErr)
		}
		if !reflect.DeepEqual(withCaps, gotCaps) {
			t.Fatalf("got %+v, want %+v", gotCaps, withCaps)
		}
	})

	t.Run("CallToolRequest and CallToolResponse backward compatibility", func(t *testing.T) {
		t.Parallel()

		req := abi.CallToolRequest{
			Name:             "execute_query",
			Arguments:        json.RawMessage(`{"sql":"SELECT 1"}`),
			HostCapabilities: &abi.HostCapabilities{ArtifactSink: true, MaxInlineBytes: 8192},
		}
		rawReq, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("Marshal req: %v", err)
		}
		var gotReq abi.CallToolRequest
		if uErr := json.Unmarshal(rawReq, &gotReq); uErr != nil {
			t.Fatalf("Unmarshal req: %v", uErr)
		}
		if !reflect.DeepEqual(req, gotReq) {
			t.Fatalf("got %+v, want %+v", gotReq, req)
		}

		legacyReq := abi.CallToolRequest{Name: "ping"}
		rawLegacyReq, err := json.Marshal(legacyReq)
		if err != nil {
			t.Fatalf("Marshal legacyReq: %v", err)
		}
		if strings.Contains(string(rawLegacyReq), "host_capabilities") {
			t.Fatalf("expected host_capabilities omitted, got %s", rawLegacyReq)
		}

		resp := abi.CallToolResponse{
			Content: []abi.ContentBlock{{Type: "text", Text: "preview"}},
			Artifacts: []abi.Artifact{
				{
					Name:        "execute_query.jsonl",
					MIMEType:    "application/x-ndjson",
					Kind:        abi.ArtifactKindData,
					Text:        "{\"id\":1}\n",
					MustPersist: false,
					Metadata:    map[string]string{"rows": "1"},
				},
				{
					Name:        "report.pdf",
					MIMEType:    "application/pdf",
					Kind:        abi.ArtifactKindBinary,
					DataBase64:  "JVBERi0xLjc=",
					MustPersist: true,
				},
			},
		}
		rawResp, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("Marshal resp: %v", err)
		}
		var gotResp abi.CallToolResponse
		if uErr := json.Unmarshal(rawResp, &gotResp); uErr != nil {
			t.Fatalf("Unmarshal resp: %v", uErr)
		}
		if !reflect.DeepEqual(resp, gotResp) {
			t.Fatalf("got %+v, want %+v", gotResp, resp)
		}

		legacyResp := abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "ok"}}}
		rawLegacyResp, err := json.Marshal(legacyResp)
		if err != nil {
			t.Fatalf("Marshal legacyResp: %v", err)
		}
		if strings.Contains(string(rawLegacyResp), "artifacts") {
			t.Fatalf("expected artifacts omitted when empty, got %s", rawLegacyResp)
		}
	})
}
