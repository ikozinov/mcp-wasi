package oci

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/registry"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/credentials"
	"oras.land/oras-go/v2/registry/remote/errcode"

	"github.com/ikozinov/mcp-wasi/internal/bundle"
	"github.com/ikozinov/mcp-wasi/internal/wasmlint"
)

const (
	defaultClientTimeout = 2 * time.Minute
	defaultUserAgent     = "mcp-wasi"
	reservedAnnotPrefix  = "io.mcpw."
)

// Client performs Push, Inspect, and Pull operations against OCI Distribution v2 registries.
type Client struct {
	authClient *auth.Client
	plainHTTP  bool
}

// NewClient constructs an OCI registry client with TLS hardening and credential resolution.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.Password != "" && opts.Username == "" {
		return nil, errors.New("registry password requires a username")
	}

	httpClient, err := buildHTTPClient(opts)
	if err != nil {
		return nil, err
	}

	credFn, err := buildCredentialFunc(opts)
	if err != nil {
		return nil, err
	}

	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = defaultUserAgent
	}
	headers := make(http.Header)
	headers.Set("User-Agent", ua)

	authClient := &auth.Client{
		Client:     httpClient,
		Cache:      auth.NewCache(),
		Header:     headers,
		Credential: credFn,
	}

	return &Client{
		authClient: authClient,
		plainHTTP:  opts.PlainHTTP,
	}, nil
}

func buildHTTPClient(opts ClientOptions) (*http.Client, error) {
	if opts.HTTPClient != nil {
		return opts.HTTPClient, nil
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}

	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	var transport *http.Transport
	if ok {
		transport = baseTransport.Clone()
	} else {
		transport = &http.Transport{}
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(opts.CAFile) != "" {
		pool, poolErr := loadCAPool(opts.CAFile)
		if poolErr != nil {
			return nil, poolErr
		}
		tlsCfg.RootCAs = pool
	}
	transport.TLSClientConfig = tlsCfg

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}, nil
}

func loadCAPool(caFile string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(filepath.Clean(caFile))
	if err != nil {
		return nil, fmt.Errorf("read ca file %s: %w", caFile, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("parse ca certificates from %s: no valid PEM certificates found", caFile)
	}
	return pool, nil
}

func buildCredentialFunc(opts ClientOptions) (auth.CredentialFunc, error) {
	if opts.Username != "" {
		cred := auth.Credential{
			Username: opts.Username,
			Password: opts.Password,
		}
		return func(_ context.Context, _ string) (auth.Credential, error) {
			return cred, nil
		}, nil
	}

	if strings.TrimSpace(opts.DockerConfigPath) != "" {
		store, err := credentials.NewStore(filepath.Clean(opts.DockerConfigPath), credentials.StoreOptions{})
		if err != nil {
			return nil, fmt.Errorf("open docker config %s: %w", opts.DockerConfigPath, err)
		}
		return credentials.Credential(store), nil
	}

	if store, storeErr := credentials.NewStoreFromDocker(credentials.StoreOptions{
		DetectDefaultNativeStore: true,
	}); storeErr == nil {
		return credentials.Credential(store), nil
	}
	// Fall back transparently to anonymous access when Docker config is absent.
	return credentials.Credential(credentials.NewMemoryStore()), nil
}

func (c *Client) openRepo(ref registry.Reference) (*remote.Repository, error) {
	repo, err := remote.NewRepository(ref.Registry + "/" + ref.Repository)
	if err != nil {
		return nil, fmt.Errorf("open oci repository: %w", err)
	}
	repo.Client = c.authClient
	repo.PlainHTTP = c.plainHTTP
	return repo, nil
}

// Push validates a signed .mcpw bundle, packs an OCI 1.0 manifest, pushes config and layer blobs,
// and tags the manifest at opts.Ref.
func (c *Client) Push(ctx context.Context, opts PushOptions) (PushResult, error) {
	parsedRef, err := ParseRef(opts.Ref, true)
	if err != nil {
		return PushResult{}, err
	}
	if len(opts.BundleBytes) == 0 {
		return PushResult{}, errors.New("bundle is empty")
	}
	if int64(len(opts.BundleBytes)) > MaxBundleArchiveBytes {
		return PushResult{}, fmt.Errorf("bundle size %d exceeds max %d bytes", len(opts.BundleBytes), MaxBundleArchiveBytes)
	}
	if err = validateUserAnnotations(opts.Annotations); err != nil {
		return PushResult{}, err
	}

	b, configMediaType, layerMediaType, ext, err := inspectAndLintForPush(ctx, opts.BundleBytes)
	if err != nil {
		return PushResult{}, err
	}

	cfgBytes, err := json.Marshal(artifactConfigFromBundle(b))
	if err != nil {
		return PushResult{}, fmt.Errorf("marshal oci config: %w", err)
	}
	if int64(len(cfgBytes)) > MaxConfigBytes {
		return PushResult{}, fmt.Errorf("oci config size %d exceeds max %d bytes", len(cfgBytes), MaxConfigBytes)
	}

	configDesc := ocispec.Descriptor{
		MediaType: configMediaType,
		Digest:    digest.FromBytes(cfgBytes),
		Size:      int64(len(cfgBytes)),
	}
	layerDesc := ocispec.Descriptor{
		MediaType: layerMediaType,
		Digest:    digest.FromBytes(opts.BundleBytes),
		Size:      int64(len(opts.BundleBytes)),
		Annotations: map[string]string{
			ocispec.AnnotationTitle: fmt.Sprintf("%s-%s%s", b.Manifest.Name, b.Manifest.Version, ext),
		},
	}

	repo, err := c.openRepo(parsedRef)
	if err != nil {
		return PushResult{}, err
	}

	if err = pushBlobIfMissing(ctx, repo, configDesc, cfgBytes); err != nil {
		return PushResult{}, wrapRegistryErr(parsedRef.Registry, "push config blob", err)
	}
	if err = pushBlobIfMissing(ctx, repo, layerDesc, opts.BundleBytes); err != nil {
		return PushResult{}, wrapRegistryErr(parsedRef.Registry, "push bundle layer", err)
	}

	annotations := buildManifestAnnotations(b, opts)
	manifestDesc, err := oras.PackManifest(ctx, repo, oras.PackManifestVersion1_0, "", oras.PackManifestOptions{
		ConfigDescriptor:    &configDesc,
		Layers:              []ocispec.Descriptor{layerDesc},
		ManifestAnnotations: annotations,
	})
	if err != nil {
		return PushResult{}, wrapRegistryErr(parsedRef.Registry, "pack and push manifest", err)
	}
	if err = repo.Tag(ctx, manifestDesc, parsedRef.Reference); err != nil {
		return PushResult{}, wrapRegistryErr(parsedRef.Registry, "tag manifest", err)
	}

	return PushResult{
		Reference:      FormatOCIRef(parsedRef),
		ManifestDigest: manifestDesc.Digest.String(),
		ConfigDigest:   configDesc.Digest.String(),
		LayerDigest:    layerDesc.Digest.String(),
		LayerSize:      layerDesc.Size,
		Name:           b.Manifest.Name,
		Version:        b.Manifest.Version,
		KeyID:          b.Signature.KeyID,
	}, nil
}

func inspectAndLintForPush(ctx context.Context, bundleBytes []byte) (*bundle.Bundle, string, string, string, error) {
	b, err := bundle.InspectAnyUnverified(bundleBytes)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("inspect bundle before push: %w", err)
	}
	switch b.Manifest.Kind {
	case bundle.KindTool:
		if _, lintErr := wasmlint.Check(ctx, b.WasmBytes); lintErr != nil {
			return nil, "", "", "", fmt.Errorf("wasmlint failed before push: %w", lintErr)
		}
		return b, MediaTypeConfig, MediaTypeBundleLayer, ".mcpw", nil
	case bundle.KindMiddleware:
		lintRes, lintErr := wasmlint.CheckMiddleware(ctx, b.WasmBytes)
		if lintErr != nil {
			return nil, "", "", "", fmt.Errorf("wasmlint failed before push: %w", lintErr)
		}
		if b.Manifest.Middleware != nil {
			if hookErr := wasmlint.CheckMiddlewareHooks(lintRes, b.Manifest.Middleware.Hooks); hookErr != nil {
				return nil, "", "", "", fmt.Errorf("wasmlint failed before push: %w", hookErr)
			}
		}
		return b, MediaTypeMiddlewareConfig, MediaTypeMiddlewareLayer, ".mcpwm", nil
	default:
		return nil, "", "", "", fmt.Errorf("unsupported bundle kind %q", b.Manifest.Kind)
	}
}

func validateUserAnnotations(annots map[string]string) error {
	for k := range annots {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" {
			return errors.New("annotation key cannot be empty")
		}
		if strings.HasPrefix(strings.ToLower(trimmed), reservedAnnotPrefix) {
			return fmt.Errorf("annotation key %q is reserved (%s*)", k, reservedAnnotPrefix)
		}
	}
	return nil
}

func buildManifestAnnotations(b *bundle.Bundle, opts PushOptions) map[string]string {
	desc := strings.TrimSpace(opts.Description)
	if desc == "" {
		if b.Manifest.Kind == bundle.KindMiddleware {
			desc = DefaultMiddlewareDescription
		} else {
			desc = DefaultDescription
		}
	}
	annots := make(map[string]string, 10+len(opts.Annotations))
	for k, v := range opts.Annotations {
		annots[strings.TrimSpace(k)] = v
	}
	annots[ocispec.AnnotationTitle] = b.Manifest.Name
	annots[ocispec.AnnotationVersion] = b.Manifest.Version
	annots[ocispec.AnnotationCreated] = b.Manifest.BuiltAt
	annots[ocispec.AnnotationDescription] = desc
	if src := strings.TrimSpace(opts.Source); src != "" {
		annots[ocispec.AnnotationSource] = src
	}
	annots["io.mcpw.schema.version"] = b.Manifest.SchemaVersion
	annots["io.mcpw.kind"] = b.Manifest.Kind
	annots["io.mcpw.abi.version"] = strconv.FormatUint(uint64(b.Manifest.ABIVersion), 10)
	annots["io.mcpw.key.id"] = b.Signature.KeyID
	annots["io.mcpw.wasm.sha256"] = b.Manifest.WasmSHA256
	return annots
}

func pushBlobIfMissing(ctx context.Context, repo *remote.Repository, desc ocispec.Descriptor, data []byte) error {
	exists, err := repo.Exists(ctx, desc)
	if err == nil && exists {
		return nil
	}
	return repo.Push(ctx, desc, bytes.NewReader(data))
}

// Inspect fetches and validates the OCI manifest and informational config blob without downloading the .mcpw layer.
func (c *Client) Inspect(ctx context.Context, rawRef string) (InspectResult, error) {
	parsedRef, err := ParseRef(rawRef, false)
	if err != nil {
		return InspectResult{}, err
	}
	repo, err := c.openRepo(parsedRef)
	if err != nil {
		return InspectResult{}, err
	}

	manifestDesc, manifest, cfg, err := fetchManifestAndConfig(ctx, repo, parsedRef.Registry, parsedRef.Reference)
	if err != nil {
		return InspectResult{}, err
	}

	return InspectResult{
		Reference:      FormatOCIRef(parsedRef),
		ManifestDigest: manifestDesc.Digest.String(),
		LayerDigest:    manifest.Layers[0].Digest.String(),
		LayerSize:      manifest.Layers[0].Size,
		Config:         cfg,
		Annotations:    manifest.Annotations,
	}, nil
}

// Pull downloads a .mcpw bundle from an OCI registry, validates manifest media types/limits,
// verifies layer digest, checks strict .mcpw structure, and verifies ArtifactConfig consistency.
func (c *Client) Pull(ctx context.Context, rawRef string) (PullResult, error) {
	parsedRef, err := ParseRef(rawRef, false)
	if err != nil {
		return PullResult{}, err
	}
	repo, err := c.openRepo(parsedRef)
	if err != nil {
		return PullResult{}, err
	}

	manifestDesc, manifest, cfg, err := fetchManifestAndConfig(ctx, repo, parsedRef.Registry, parsedRef.Reference)
	if err != nil {
		return PullResult{}, err
	}

	layerDesc := manifest.Layers[0]
	layerBytes, err := fetchBoundedBlob(ctx, repo, parsedRef.Registry, layerDesc, MaxBundleArchiveBytes, "bundle layer")
	if err != nil {
		return PullResult{}, err
	}

	var b *bundle.Bundle
	switch cfg.Kind {
	case bundle.KindTool:
		b, err = bundle.InspectUnverified(layerBytes)
	case bundle.KindMiddleware:
		b, err = bundle.InspectUnverifiedMiddleware(layerBytes)
	default:
		return PullResult{}, fmt.Errorf("unsupported bundle kind %q", cfg.Kind)
	}
	if err != nil {
		return PullResult{}, fmt.Errorf("invalid pulled bundle: %w", err)
	}
	if err = verifyConfigConsistency(cfg, b); err != nil {
		return PullResult{}, err
	}

	return PullResult{
		Reference:      FormatOCIRef(parsedRef),
		ManifestDigest: manifestDesc.Digest.String(),
		LayerDigest:    layerDesc.Digest.String(),
		LayerSize:      layerDesc.Size,
		BundleSHA256:   b.BundleSHA256,
		Config:         cfg,
		Bundle:         b,
		BundleBytes:    layerBytes,
		Annotations:    manifest.Annotations,
	}, nil
}

func fetchManifestAndConfig(
	ctx context.Context,
	repo *remote.Repository,
	registryHost string,
	ref string,
) (ocispec.Descriptor, ocispec.Manifest, ArtifactConfig, error) {
	manifestDesc, rc, err := repo.FetchReference(ctx, ref)
	if err != nil {
		return ocispec.Descriptor{}, ocispec.Manifest{}, ArtifactConfig{}, wrapRegistryErr(registryHost, "fetch manifest", err)
	}
	manifestBytes, readErr := readLimitedAndClose(rc, MaxManifestBytes)
	if readErr != nil {
		return ocispec.Descriptor{}, ocispec.Manifest{}, ArtifactConfig{}, fmt.Errorf("read oci manifest: %w", readErr)
	}
	if manifestDesc.Digest != "" && digest.FromBytes(manifestBytes) != manifestDesc.Digest {
		return ocispec.Descriptor{}, ocispec.Manifest{}, ArtifactConfig{}, errors.New("oci manifest digest mismatch")
	}

	var manifest ocispec.Manifest
	if uErr := json.Unmarshal(manifestBytes, &manifest); uErr != nil {
		return ocispec.Descriptor{}, ocispec.Manifest{}, ArtifactConfig{}, fmt.Errorf("parse oci manifest: %w", uErr)
	}
	expectedKind, valErr := validateOCIManifest(manifest)
	if valErr != nil {
		return ocispec.Descriptor{}, ocispec.Manifest{}, ArtifactConfig{}, valErr
	}

	cfgBytes, err := fetchBoundedBlob(ctx, repo, registryHost, manifest.Config, MaxConfigBytes, "oci config")
	if err != nil {
		return ocispec.Descriptor{}, ocispec.Manifest{}, ArtifactConfig{}, err
	}
	var cfg ArtifactConfig
	if uErr := json.Unmarshal(cfgBytes, &cfg); uErr != nil {
		return ocispec.Descriptor{}, ocispec.Manifest{}, ArtifactConfig{}, fmt.Errorf("parse oci config: %w", uErr)
	}
	if cfg.Kind != expectedKind {
		return ocispec.Descriptor{}, ocispec.Manifest{}, ArtifactConfig{}, fmt.Errorf("oci config kind %q does not match manifest mediaType (expected %q)", cfg.Kind, expectedKind)
	}
	return manifestDesc, manifest, cfg, nil
}

func validateOCIManifest(m ocispec.Manifest) (string, error) {
	if m.SchemaVersion != 2 {
		return "", fmt.Errorf("unsupported oci manifest schemaVersion %d (expected 2)", m.SchemaVersion)
	}
	var expectedKind, wantLayerType string
	switch m.Config.MediaType {
	case MediaTypeConfig:
		expectedKind = bundle.KindTool
		wantLayerType = MediaTypeBundleLayer
	case MediaTypeMiddlewareConfig:
		expectedKind = bundle.KindMiddleware
		wantLayerType = MediaTypeMiddlewareLayer
	default:
		return "", fmt.Errorf("unsupported oci config mediaType %q (expected %q or %q)", m.Config.MediaType, MediaTypeConfig, MediaTypeMiddlewareConfig)
	}
	if m.Config.Size <= 0 || m.Config.Size > MaxConfigBytes {
		return "", fmt.Errorf("oci config size %d out of bounds (1..%d)", m.Config.Size, MaxConfigBytes)
	}
	if err := m.Config.Digest.Validate(); err != nil {
		return "", fmt.Errorf("invalid oci config digest %q: %w", m.Config.Digest, err)
	}
	if len(m.Layers) != 1 {
		return "", fmt.Errorf("unsupported oci manifest layer count %d (expected 1)", len(m.Layers))
	}
	layer := m.Layers[0]
	if layer.MediaType != wantLayerType {
		return "", fmt.Errorf("unsupported oci layer mediaType %q (expected %q)", layer.MediaType, wantLayerType)
	}
	if layer.Size <= 0 || layer.Size > MaxBundleArchiveBytes {
		return "", fmt.Errorf("oci layer size %d out of bounds (1..%d)", layer.Size, MaxBundleArchiveBytes)
	}
	if err := layer.Digest.Validate(); err != nil {
		return "", fmt.Errorf("invalid oci layer digest %q: %w", layer.Digest, err)
	}
	return expectedKind, nil
}

func fetchBoundedBlob(
	ctx context.Context,
	repo *remote.Repository,
	registryHost string,
	desc ocispec.Descriptor,
	maxBytes int64,
	label string,
) ([]byte, error) {
	rc, err := repo.Blobs().Fetch(ctx, desc)
	if err != nil {
		return nil, wrapRegistryErr(registryHost, "fetch "+label, err)
	}
	data, readErr := readLimitedAndClose(rc, maxBytes)
	if readErr != nil {
		return nil, fmt.Errorf("read %s: %w", label, readErr)
	}
	actual := digest.FromBytes(data)
	if actual != desc.Digest {
		return nil, fmt.Errorf("%s digest mismatch: got %s, want %s", label, actual, desc.Digest)
	}
	return data, nil
}

func readLimitedAndClose(rc io.ReadCloser, maxBytes int64) ([]byte, error) {
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("payload exceeds limit of %d bytes", maxBytes)
	}
	return data, nil
}

func verifyConfigConsistency(cfg ArtifactConfig, b *bundle.Bundle) error {
	if cfg.SchemaVersion != b.Manifest.SchemaVersion {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: schema_version %q != %q", cfg.SchemaVersion, b.Manifest.SchemaVersion)
	}
	if cfg.Kind != b.Manifest.Kind {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: kind %q != %q", cfg.Kind, b.Manifest.Kind)
	}
	if cfg.Name != b.Manifest.Name {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: name %q != %q", cfg.Name, b.Manifest.Name)
	}
	if cfg.Version != b.Manifest.Version {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: version %q != %q", cfg.Version, b.Manifest.Version)
	}
	if cfg.ABIVersion != b.Manifest.ABIVersion {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: abi_version %d != %d", cfg.ABIVersion, b.Manifest.ABIVersion)
	}
	if !strings.EqualFold(cfg.WasmSHA256, b.Manifest.WasmSHA256) {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: wasm_sha256 %q != %q", cfg.WasmSHA256, b.Manifest.WasmSHA256)
	}
	if !strings.EqualFold(cfg.ConfigSHA256, b.Manifest.ConfigSHA256) {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: config_sha256 %q != %q", cfg.ConfigSHA256, b.Manifest.ConfigSHA256)
	}
	if cfg.Signature.KeyID != b.Signature.KeyID {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: key_id %q != %q", cfg.Signature.KeyID, b.Signature.KeyID)
	}
	if cfg.Signature.Algorithm != b.Signature.Algorithm {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: algorithm %q != %q", cfg.Signature.Algorithm, b.Signature.Algorithm)
	}
	if err := verifyMiddlewareConfigConsistency(cfg, b); err != nil {
		return err
	}
	cfgScopes := slices.Clone(cfg.Capabilities.Tools.Scopes)
	manScopes := slices.Clone(b.Manifest.Capabilities.Tools.Scopes)
	slices.Sort(cfgScopes)
	slices.Sort(manScopes)
	if !slices.Equal(cfgScopes, manScopes) {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: tools.scopes %v != %v", cfgScopes, manScopes)
	}
	return nil
}

func verifyMiddlewareConfigConsistency(cfg ArtifactConfig, b *bundle.Bundle) error {
	if b.Manifest.Kind != bundle.KindMiddleware {
		if cfg.Middleware != nil {
			return errors.New("oci config metadata mismatch with inner manifest: unexpected middleware metadata on tool bundle")
		}
		return nil
	}
	if cfg.Middleware == nil || b.Manifest.Middleware == nil {
		return errors.New("oci config metadata mismatch with inner manifest: missing middleware metadata")
	}
	cfgHooks := slices.Clone(cfg.Middleware.Hooks)
	manHooks := slices.Clone(b.Manifest.Middleware.Hooks)
	slices.Sort(cfgHooks)
	slices.Sort(manHooks)
	if !slices.Equal(cfgHooks, manHooks) {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: middleware.hooks %v != %v", cfgHooks, manHooks)
	}
	if cfg.Middleware.DefaultFailurePolicy != b.Manifest.Middleware.DefaultFailurePolicy {
		return fmt.Errorf("oci config metadata mismatch with inner manifest: default_failure_policy %q != %q",
			cfg.Middleware.DefaultFailurePolicy, b.Manifest.Middleware.DefaultFailurePolicy)
	}
	return nil
}

func wrapRegistryErr(registryHost, op string, err error) error {
	if isUnauthorizedErr(err) {
		return fmt.Errorf("%s failed (401 unauthorized for %s; authenticate with `docker login %s`, MCP_WASI_REGISTRY_USERNAME/MCP_WASI_REGISTRY_PASSWORD, or `--username ... --password-stdin`): %w",
			op, registryHost, registryHost, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func isUnauthorizedErr(err error) bool {
	var errResp *errcode.ErrorResponse
	if errors.As(err, &errResp) && errResp.StatusCode == http.StatusUnauthorized {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unauthorized") ||
		strings.Contains(msg, "401") ||
		strings.Contains(msg, "credential not found")
}
