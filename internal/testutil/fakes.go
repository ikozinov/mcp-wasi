package testutil

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/ikozinov/mcp-wasi/internal/bundle"
	"github.com/ikozinov/mcp-wasi/internal/provider"
)

// MapProvider is an in-memory provider.Provider fake for component tests.
type MapProvider struct {
	ProviderName string
	Values       map[string]string
}

// Name returns the provider identifier.
func (m *MapProvider) Name() string {
	if m.ProviderName == "" {
		return "map-fake"
	}
	return m.ProviderName
}

// Resolve looks up key in the in-memory map.
func (m *MapProvider) Resolve(_ context.Context, key string, _ provider.ValueKind) (*provider.ResolvedValue, bool, error) {
	v, ok := m.Values[key]
	if !ok {
		return nil, false, nil
	}
	return &provider.ResolvedValue{
		Value:        []byte(v),
		ProviderName: m.Name(),
	}, true, nil
}

// KeyMaterial holds generated Ed25519 keys and file paths for tests.
type KeyMaterial struct {
	KeyID   string
	Priv    ed25519.PrivateKey
	Pub     ed25519.PublicKey
	PrivPem string
	PubPem  string
}

// GenerateTestKeys creates a temporary Ed25519 keypair in dir.
func GenerateTestKeys(t *testing.T, dir, keyID string) KeyMaterial {
	t.Helper()
	privPath, pubPath, err := bundle.GenerateKeyPair(dir, keyID)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	priv, err := bundle.LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}
	pub, err := bundle.LoadPublicKeyFile(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKeyFile: %v", err)
	}
	return KeyMaterial{
		KeyID:   keyID,
		Priv:    priv,
		Pub:     pub,
		PrivPem: privPath,
		PubPem:  pubPath,
	}
}

// PackBundleFile packs wasmPath and rawManifestYAML into outPath signed with keys.
func PackBundleFile(t *testing.T, wasmPath, rawManifestYAML string, keys KeyMaterial, outPath string) {
	t.Helper()
	tmpDir := t.TempDir()
	manPath := filepath.Join(tmpDir, "manifest.yaml")
	if err := os.WriteFile(manPath, []byte(rawManifestYAML), 0o600); err != nil {
		t.Fatalf("write temp manifest: %v", err)
	}
	if _, err := bundle.Pack(bundle.PackOptions{
		WasmPath:     wasmPath,
		ManifestPath: manPath,
		PrivateKey:   keys.Priv,
		KeyID:        keys.KeyID,
		OutPath:      outPath,
	}); err != nil {
		t.Fatalf("bundle.Pack(%s): %v", outPath, err)
	}
}

// RecordedRequest captures incoming HTTP method, path, and headers on a fake upstream server.
type RecordedRequest struct {
	Method  string
	Path    string
	Headers http.Header
}

// RecordingHTTPServer wraps an httptest.Server and records every request received.
type RecordingHTTPServer struct {
	Server   *httptest.Server
	mu       sync.Mutex
	Requests []RecordedRequest
}

// NewRecordingTLSServer starts an httptest TLS server using handler and recording all requests.
func NewRecordingTLSServer(handler http.HandlerFunc) *RecordingHTTPServer {
	rec := &RecordingHTTPServer{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.Requests = append(rec.Requests, RecordedRequest{
			Method:  r.Method,
			Path:    r.URL.RequestURI(),
			Headers: r.Header.Clone(),
		})
		rec.mu.Unlock()
		handler(w, r)
	}))
	rec.Server = srv
	return rec
}

// Snapshot returns a copy of all recorded requests.
func (r *RecordingHTTPServer) Snapshot() []RecordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RecordedRequest, len(r.Requests))
	copy(out, r.Requests)
	return out
}
