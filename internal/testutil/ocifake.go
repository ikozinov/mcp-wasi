package testutil

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const mediaTypeOCIEmptyConfig = "application/vnd.oci.empty.v1+json"

// FakeOCIRegistryOptions configures an in-memory OCI Distribution v2 test server.
type FakeOCIRegistryOptions struct {
	UseTLS      bool
	NexusStrict bool
	AuthMode    string // "", "none", "basic", "bearer"
	Username    string
	Password    string
}

type storedManifest struct {
	mediaType string
	raw       []byte
	digest    string
}

// FakeOCIRegistry is an in-memory OCI Distribution v2 registry backed by httptest.Server.
// It supports Basic/Bearer auth, monolithic and chunked blob uploads, and Nexus-strict
// manifest validation (rejecting top-level artifactType and empty.v1+json config).
type FakeOCIRegistry struct {
	Server *httptest.Server
	opts   FakeOCIRegistryOptions

	mu           sync.Mutex
	blobs        map[string][]byte
	corruptBlobs map[string][]byte
	manifests    map[string]storedManifest // key: "<repo>|<ref>"
	uploads      map[string][]byte
	blobGets     map[string]int
	blobHeads    map[string]int
	uploadSeq    int
	bearerToken  string
}

// NewFakeOCIRegistry starts a fake OCI Distribution v2 registry server for tests.
func NewFakeOCIRegistry(t *testing.T, opts FakeOCIRegistryOptions) *FakeOCIRegistry {
	t.Helper()
	if opts.AuthMode == "" {
		opts.AuthMode = "none"
	}
	reg := &FakeOCIRegistry{
		opts:         opts,
		blobs:        make(map[string][]byte),
		corruptBlobs: make(map[string][]byte),
		manifests:    make(map[string]storedManifest),
		uploads:      make(map[string][]byte),
		blobGets:     make(map[string]int),
		blobHeads:    make(map[string]int),
		bearerToken:  "fake-bearer-token-xyz",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", reg.handleToken)
	mux.HandleFunc("/v2/", reg.handleV2)
	mux.HandleFunc("/v2", reg.handleV2)

	if opts.UseTLS {
		reg.Server = httptest.NewTLSServer(mux)
	} else {
		reg.Server = httptest.NewServer(mux)
	}
	t.Cleanup(reg.Close)
	return reg
}

// Close shuts down the underlying httptest.Server.
func (f *FakeOCIRegistry) Close() {
	if f != nil && f.Server != nil {
		f.Server.Close()
	}
}

// Host returns the registry host:port without scheme.
func (f *FakeOCIRegistry) Host() string {
	u := strings.TrimPrefix(f.Server.URL, "https://")
	u = strings.TrimPrefix(u, "http://")
	return u
}

// WriteCACertPEM writes the TLS server certificate to a PEM file in dir and returns its path.
func (f *FakeOCIRegistry) WriteCACertPEM(t *testing.T, dir string) string {
	t.Helper()
	cert := f.Server.Certificate()
	if cert == nil {
		t.Fatal("FakeOCIRegistry was not started with UseTLS: true")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
	caPath := filepath.Join(dir, "fake-registry-ca.pem")
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write fake CA PEM: %v", err)
	}
	return caPath
}

// BlobGetCount returns the number of GET requests served for digest.
func (f *FakeOCIRegistry) BlobGetCount(digest string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.blobGets[digest]
}

// BlobHeadCount returns the number of HEAD requests served for digest.
func (f *FakeOCIRegistry) BlobHeadCount(digest string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.blobHeads[digest]
}

// PutRawBlob seeds a blob directly into the fake registry.
func (f *FakeOCIRegistry) PutRawBlob(digest string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]byte, len(data))
	copy(cp, data)
	f.blobs[digest] = cp
}

// SetCorruptBlob causes subsequent GET requests for digest to return badBytes instead of stored bytes.
func (f *FakeOCIRegistry) SetCorruptBlob(digest string, badBytes []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]byte, len(badBytes))
	copy(cp, badBytes)
	f.corruptBlobs[digest] = cp
}

// PutRawManifest seeds a manifest directly under repo and reference (plus its sha256 digest).
func (f *FakeOCIRegistry) PutRawManifest(repo, ref, mediaType string, raw []byte) string {
	dgst := sha256Digest(raw)
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]byte, len(raw))
	copy(cp, raw)
	sm := storedManifest{mediaType: mediaType, raw: cp, digest: dgst}
	f.manifests[repo+"|"+ref] = sm
	f.manifests[repo+"|"+dgst] = sm
	return dgst
}

func (f *FakeOCIRegistry) handleToken(w http.ResponseWriter, r *http.Request) {
	if !f.checkBasicHeader(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="fake-token"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"token":%q,"access_token":%q}`, f.bearerToken, f.bearerToken)
}

func (f *FakeOCIRegistry) checkBasicHeader(r *http.Request) bool {
	u, p, ok := r.BasicAuth()
	if !ok {
		return false
	}
	return u == f.opts.Username && p == f.opts.Password
}

func (f *FakeOCIRegistry) authorize(w http.ResponseWriter, r *http.Request, repo string) bool {
	switch f.opts.AuthMode {
	case "", "none":
		return true
	case "basic":
		if f.checkBasicHeader(r) {
			return true
		}
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		w.Header().Set("WWW-Authenticate", `Basic realm="fake-registry"`)
		writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return false
	case "bearer":
		authz := r.Header.Get("Authorization")
		if strings.HasPrefix(authz, "Bearer ") && strings.TrimPrefix(authz, "Bearer ") == f.bearerToken {
			return true
		}
		scope := "registry:catalog:*"
		if repo != "" {
			scope = fmt.Sprintf("repository:%s:pull,push", repo)
		}
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="fake-registry",scope="%s"`, f.Server.URL, scope))
		writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "bearer token required")
		return false
	default:
		http.Error(w, "invalid fake auth mode", http.StatusInternalServerError)
		return false
	}
}

func (f *FakeOCIRegistry) handleV2(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	path := r.URL.Path
	if path == "/v2" || path == "/v2/" {
		if !f.authorize(w, r, "") {
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	rest := strings.TrimPrefix(path, "/v2/")
	if repo, tail, ok := splitRepoSuffix(rest, "/blobs/"); ok {
		f.routeBlob(w, r, repo, tail)
		return
	}
	if repo, ref, ok := splitRepoSuffix(rest, "/manifests/"); ok {
		if !f.authorize(w, r, repo) {
			return
		}
		f.handleManifest(w, r, repo, ref)
		return
	}
	writeOCIError(w, http.StatusNotFound, "NAME_UNKNOWN", "unknown endpoint")
}

func (f *FakeOCIRegistry) routeBlob(w http.ResponseWriter, r *http.Request, repo, tail string) {
	if !f.authorize(w, r, repo) {
		return
	}
	if id, ok := strings.CutPrefix(tail, "uploads/"); ok {
		f.handleUploadSession(w, r, id)
		return
	}
	if tail == "uploads" {
		f.handleUploadStart(w, r, repo)
		return
	}
	f.handleBlob(w, r, tail)
}

func splitRepoSuffix(rest, marker string) (repo, tail string, ok bool) {
	idx := strings.LastIndex(rest, marker)
	if idx <= 0 {
		return "", "", false
	}
	repo = rest[:idx]
	tail = strings.TrimSuffix(rest[idx+len(marker):], "/")
	return repo, tail, true
}

func (f *FakeOCIRegistry) handleBlob(w http.ResponseWriter, r *http.Request, digest string) {
	f.mu.Lock()
	switch r.Method {
	case http.MethodHead:
		f.blobHeads[digest]++
	case http.MethodGet:
		f.blobGets[digest]++
	}
	data, ok := f.blobs[digest]
	corrupt, hasCorrupt := f.corruptBlobs[digest]
	f.mu.Unlock()

	if !ok {
		writeOCIError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob not found")
		return
	}
	if hasCorrupt && r.Method == http.MethodGet {
		data = corrupt
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Docker-Content-Digest", digest)
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (f *FakeOCIRegistry) handleUploadStart(w http.ResponseWriter, r *http.Request, repo string) {
	if r.Method != http.MethodPost {
		writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return
	}
	if dgst := r.URL.Query().Get("digest"); dgst != "" {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeOCIError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", err.Error())
			return
		}
		if sha256Digest(body) != dgst {
			writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", "digest mismatch")
			return
		}
		f.mu.Lock()
		f.blobs[dgst] = body
		f.mu.Unlock()
		w.Header().Set("Docker-Content-Digest", dgst)
		w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/%s", repo, dgst))
		w.WriteHeader(http.StatusCreated)
		return
	}

	f.mu.Lock()
	f.uploadSeq++
	id := fmt.Sprintf("upload-%d", f.uploadSeq)
	f.uploads[id] = nil
	f.mu.Unlock()

	w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/uploads/%s", repo, id))
	w.Header().Set("Docker-Upload-UUID", id)
	w.Header().Set("Range", "0-0")
	w.WriteHeader(http.StatusAccepted)
}

func (f *FakeOCIRegistry) handleUploadSession(w http.ResponseWriter, r *http.Request, id string) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeOCIError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", err.Error())
		return
	}
	f.mu.Lock()
	cur, ok := f.uploads[id]
	if !ok {
		f.mu.Unlock()
		writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "unknown upload id")
		return
	}
	cur = append(cur, body...)
	f.uploads[id] = cur
	f.mu.Unlock()

	if r.Method == http.MethodPatch {
		w.Header().Set("Location", r.URL.Path)
		w.Header().Set("Docker-Upload-UUID", id)
		if len(cur) > 0 {
			w.Header().Set("Range", fmt.Sprintf("0-%d", len(cur)-1))
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if r.Method == http.MethodPut {
		dgst := r.URL.Query().Get("digest")
		if dgst == "" || sha256Digest(cur) != dgst {
			writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", "digest mismatch")
			return
		}
		f.mu.Lock()
		delete(f.uploads, id)
		f.blobs[dgst] = cur
		f.mu.Unlock()

		w.Header().Set("Docker-Content-Digest", dgst)
		w.WriteHeader(http.StatusCreated)
		return
	}
	writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
}

func (f *FakeOCIRegistry) handleManifest(w http.ResponseWriter, r *http.Request, repo, ref string) {
	switch r.Method {
	case http.MethodPut:
		f.handlePutManifest(w, r, repo, ref)
	case http.MethodGet, http.MethodHead:
		f.handleGetManifest(w, r, repo, ref)
	default:
		writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
	}
}

func (f *FakeOCIRegistry) handlePutManifest(w http.ResponseWriter, r *http.Request, repo, ref string) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeOCIError(w, http.StatusBadRequest, "MANIFEST_INVALID", err.Error())
		return
	}
	var doc map[string]any
	if uErr := json.Unmarshal(raw, &doc); uErr != nil {
		writeOCIError(w, http.StatusBadRequest, "MANIFEST_INVALID", uErr.Error())
		return
	}
	if nexusErr := f.validateNexusStrict(doc); nexusErr != "" {
		writeOCIError(w, http.StatusBadRequest, "MANIFEST_INVALID", nexusErr)
		return
	}
	mt, _ := doc["mediaType"].(string)
	if mt == "" {
		mt = r.Header.Get("Content-Type")
	}
	dgst := f.PutRawManifest(repo, ref, mt, raw)
	w.Header().Set("Docker-Content-Digest", dgst)
	w.WriteHeader(http.StatusCreated)
}

func (f *FakeOCIRegistry) validateNexusStrict(doc map[string]any) string {
	if !f.opts.NexusStrict {
		return ""
	}
	if _, hasArtifactType := doc["artifactType"]; hasArtifactType {
		return "nexus-strict: top-level artifactType is rejected"
	}
	if cfg, ok := doc["config"].(map[string]any); ok {
		if cfg["mediaType"] == mediaTypeOCIEmptyConfig {
			return "nexus-strict: empty.v1+json config is rejected"
		}
	}
	return ""
}

func (f *FakeOCIRegistry) handleGetManifest(w http.ResponseWriter, r *http.Request, repo, ref string) {
	f.mu.Lock()
	sm, ok := f.manifests[repo+"|"+ref]
	f.mu.Unlock()
	if !ok {
		writeOCIError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest not found")
		return
	}
	w.Header().Set("Content-Type", sm.mediaType)
	w.Header().Set("Content-Length", strconv.Itoa(len(sm.raw)))
	w.Header().Set("Docker-Content-Digest", sm.digest)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(sm.raw)
	}
}

func writeOCIError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{
			{"code": code, "message": msg},
		},
	})
}

func sha256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DockerBasicAuthValue returns base64("username:password") for Docker config.json auths entries.
func DockerBasicAuthValue(username, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
}
