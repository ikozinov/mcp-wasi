package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func TestHelloArtifactContract_TC_EX_11(t *testing.T) {
	srv, err := guest.GetDefault()
	if err != nil {
		t.Fatalf("GetDefault: %v", err)
	}

	if initResp := srv.Init(guest.InitRequest{
		GrantedScopes:    []string{"read"},
		HostCapabilities: &guest.HostCapabilities{ArtifactSink: true, MaxInlineBytes: 512},
	}); !initResp.OK {
		t.Fatalf("Init failed: %+v", initResp)
	}

	for _, name := range []string{"World", strings.Repeat("LongName", 200)} {
		args, _ := json.Marshal(map[string]string{"name": name})
		stdResp := srv.CallTool(guest.CallToolRequest{
			Name:             "hello_world",
			Arguments:        args,
			HostCapabilities: &guest.HostCapabilities{ArtifactSink: false},
		})
		artResp := srv.CallTool(guest.CallToolRequest{
			Name:             "hello_world",
			Arguments:        args,
			HostCapabilities: &guest.HostCapabilities{ArtifactSink: true, MaxInlineBytes: 512},
		})
		if stdResp.IsError || artResp.IsError {
			t.Fatalf("unexpected error: std=%+v art=%+v", stdResp, artResp)
		}
		if len(stdResp.Artifacts) != 0 || len(artResp.Artifacts) != 0 {
			t.Fatalf("expected no guest artifacts, got std=%d art=%d", len(stdResp.Artifacts), len(artResp.Artifacts))
		}
		if !reflect.DeepEqual(stdResp.Content, artResp.Content) {
			t.Fatalf("expected identical Content across modes: std=%+v art=%+v", stdResp.Content, artResp.Content)
		}
	}
}
