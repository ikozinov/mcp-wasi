package main

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

func TestSlackArtifactContract_TC_EX_10(t *testing.T) {
	ss := newTestSlackServer(t, map[string]string{
		"SLACK_DEFAULT_CHANNEL": "#alerts",
	}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"channel":"C0123","ts":"1700.1"}`))
	})

	args := json.RawMessage(`{"text":"Deployment complete"}`)
	stdResp := ss.postMessage(guest.CallRequest{
		Name:             "post_message",
		Raw:              args,
		HostCapabilities: guest.HostCapabilities{ArtifactSink: false},
	})
	artResp := ss.postMessage(guest.CallRequest{
		Name:             "post_message",
		Raw:              args,
		HostCapabilities: guest.HostCapabilities{ArtifactSink: true, MaxInlineBytes: 16384},
	})

	if stdResp.IsError || artResp.IsError {
		t.Fatalf("unexpected errors: std=%+v art=%+v", stdResp, artResp)
	}
	if len(stdResp.Artifacts) != 0 || len(artResp.Artifacts) != 0 {
		t.Fatalf("expected zero guest artifacts for post_message, got std=%d art=%d", len(stdResp.Artifacts), len(artResp.Artifacts))
	}
	if !reflect.DeepEqual(stdResp.Content, artResp.Content) {
		t.Fatalf("expected identical PostMessageResult across modes: std=%+v art=%+v", stdResp.Content, artResp.Content)
	}
}
