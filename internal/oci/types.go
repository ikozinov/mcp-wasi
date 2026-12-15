package oci

import (
	"net/http"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/bundle"
)

const (
	// MediaTypeManifest is the standard OCI Image Manifest v1 media type.
	MediaTypeManifest = "application/vnd.oci.image.manifest.v1+json"
	// MediaTypeConfig identifies the informational .mcpw JSON config blob (OCI 1.0 compatible).
	MediaTypeConfig = "application/vnd.mcpw.config.v1+json"
	// MediaTypeBundleLayer identifies the byte-for-byte signed .mcpw (tar.gz) archive layer.
	MediaTypeBundleLayer = "application/vnd.mcpw.bundle.v1+tar+gzip"

	// MediaTypeMiddlewareConfig identifies the informational .mcpwm JSON config blob (OCI 1.0 compatible).
	MediaTypeMiddlewareConfig = "application/vnd.mcpwm.config.v1+json"
	// MediaTypeMiddlewareLayer identifies the byte-for-byte signed .mcpwm (tar.gz) archive layer.
	MediaTypeMiddlewareLayer = "application/vnd.mcpwm.bundle.v1+tar+gzip"

	// DefaultDescription is the default OCI manifest description annotation for .mcpw bundles.
	DefaultDescription = "Signed mcp-wasi (.mcpw) WASI MCP server bundle"
	// DefaultMiddlewareDescription is the default OCI manifest description annotation for .mcpwm bundles.
	DefaultMiddlewareDescription = "Signed mcp-wasi (.mcpwm) WASI middleware bundle"

	// MaxManifestBytes caps OCI manifest JSON size fetched from a registry (1 MiB).
	MaxManifestBytes int64 = 1 * 1024 * 1024
	// MaxConfigBytes caps OCI config JSON size fetched from a registry (1 MiB).
	MaxConfigBytes int64 = 1 * 1024 * 1024
	// MaxBundleArchiveBytes caps compressed .mcpw layer size (64 MiB, aligned with bundle.MaxUncompressedBytes).
	MaxBundleArchiveBytes int64 = bundle.MaxUncompressedBytes

	// SchemaVersion is the mcpw OCI profile schema version.
	SchemaVersion = "1"
)

// ArtifactConfig is the non-authoritative JSON metadata stored in the OCI config blob.
// Security decisions MUST rely exclusively on the signed manifest.yaml inside the bundle layer.
type ArtifactConfig struct {
	SchemaVersion string                  `json:"schema_version"`
	Kind          string                  `json:"kind"`
	Name          string                  `json:"name"`
	Version       string                  `json:"version"`
	ABIVersion    uint32                  `json:"abi_version"`
	WasmSHA256    string                  `json:"wasm_sha256"`
	ConfigSHA256  string                  `json:"config_sha256,omitempty"`
	BuiltAt       string                  `json:"built_at"`
	Signature     ArtifactSignature       `json:"signature"`
	Middleware    *ArtifactMiddlewareMeta `json:"middleware,omitempty"`
	Capabilities  ArtifactCapabilities    `json:"capabilities,omitzero"`
}

// ArtifactMiddlewareMeta mirrors bundle.MiddlewareSpec with JSON tags.
type ArtifactMiddlewareMeta struct {
	Hooks                []string `json:"hooks"`
	DefaultFailurePolicy string   `json:"default_failure_policy,omitempty"`
}

// ArtifactSignature records informational signature metadata from manifest.sig.
type ArtifactSignature struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
}

// ArtifactCapabilities mirrors bundle.Capabilities with snake_case JSON tags.
type ArtifactCapabilities struct {
	HTTP      ArtifactHTTPCapability      `json:"http,omitzero"`
	Config    ArtifactConfigCapability    `json:"config,omitzero"`
	Secrets   ArtifactSecretsCapability   `json:"secrets,omitzero"`
	FS        ArtifactFSCapability        `json:"fs,omitzero"`
	Tools     ArtifactToolsCapability     `json:"tools,omitzero"`
	Resources ArtifactResourcesCapability `json:"resources,omitzero"`
}

// ArtifactToolsCapability mirrors bundle.ToolsCapability.
type ArtifactToolsCapability struct {
	Scopes []string `json:"scopes,omitempty"`
}

// ArtifactHTTPCapability mirrors bundle.HTTPCapability.
type ArtifactHTTPCapability struct {
	Domains          []string `json:"domains,omitempty"`
	DomainFromConfig []string `json:"domain_from_config,omitempty"`
	AuthProfiles     []string `json:"auth_profiles,omitempty"`
}

// ArtifactConfigCapability mirrors bundle.ConfigCapability.
type ArtifactConfigCapability struct {
	Required []string `json:"required,omitempty"`
	Optional []string `json:"optional,omitempty"`
}

// ArtifactSecretsCapability mirrors bundle.SecretsCapability.
type ArtifactSecretsCapability struct {
	ExposeToGuest []string `json:"expose_to_guest,omitempty"`
}

// ArtifactFSCapability mirrors bundle.FSCapability.
type ArtifactFSCapability struct {
	Mounts []ArtifactFSMountCapability `json:"mounts,omitempty"`
}

// ArtifactFSMountCapability mirrors bundle.FSMountCapability.
type ArtifactFSMountCapability struct {
	GuestPath string `json:"guest_path"`
	Mode      string `json:"mode"`
	Optional  bool   `json:"optional,omitempty"`
}

// ArtifactResourcesCapability mirrors bundle.ResourcesCapability.
type ArtifactResourcesCapability struct {
	RecommendedMemoryMB uint32 `json:"recommended_memory_mb,omitempty"`
}

func artifactConfigFromBundle(b *bundle.Bundle) ArtifactConfig {
	mounts := make([]ArtifactFSMountCapability, 0, len(b.Manifest.Capabilities.FS.Mounts))
	for _, m := range b.Manifest.Capabilities.FS.Mounts {
		mounts = append(mounts, ArtifactFSMountCapability{
			GuestPath: m.GuestPath,
			Mode:      m.Mode,
			Optional:  m.Optional,
		})
	}
	var mwMeta *ArtifactMiddlewareMeta
	if b.Manifest.Middleware != nil {
		mwMeta = &ArtifactMiddlewareMeta{
			Hooks:                append([]string(nil), b.Manifest.Middleware.Hooks...),
			DefaultFailurePolicy: b.Manifest.Middleware.DefaultFailurePolicy,
		}
	}
	return ArtifactConfig{
		SchemaVersion: b.Manifest.SchemaVersion,
		Kind:          b.Manifest.Kind,
		Name:          b.Manifest.Name,
		Version:       b.Manifest.Version,
		ABIVersion:    b.Manifest.ABIVersion,
		WasmSHA256:    b.Manifest.WasmSHA256,
		ConfigSHA256:  b.Manifest.ConfigSHA256,
		BuiltAt:       b.Manifest.BuiltAt,
		Signature: ArtifactSignature{
			KeyID:     b.Signature.KeyID,
			Algorithm: b.Signature.Algorithm,
		},
		Middleware: mwMeta,
		Capabilities: ArtifactCapabilities{
			HTTP: ArtifactHTTPCapability{
				Domains:          append([]string(nil), b.Manifest.Capabilities.HTTP.Domains...),
				DomainFromConfig: append([]string(nil), b.Manifest.Capabilities.HTTP.DomainFromConfig...),
				AuthProfiles:     append([]string(nil), b.Manifest.Capabilities.HTTP.AuthProfiles...),
			},
			Config: ArtifactConfigCapability{
				Required: append([]string(nil), b.Manifest.Capabilities.Config.Required...),
				Optional: append([]string(nil), b.Manifest.Capabilities.Config.Optional...),
			},
			Secrets: ArtifactSecretsCapability{
				ExposeToGuest: append([]string(nil), b.Manifest.Capabilities.Secrets.ExposeToGuest...),
			},
			FS: ArtifactFSCapability{
				Mounts: mounts,
			},
			Tools: ArtifactToolsCapability{
				Scopes: append([]string(nil), b.Manifest.Capabilities.Tools.Scopes...),
			},
			Resources: ArtifactResourcesCapability{
				RecommendedMemoryMB: b.Manifest.Capabilities.Resources.RecommendedMemoryMB,
			},
		},
	}
}

// ClientOptions configures an OCI registry client.
type ClientOptions struct {
	Username         string
	Password         string
	DockerConfigPath string
	CAFile           string
	PlainHTTP        bool
	Timeout          time.Duration
	UserAgent        string
	HTTPClient       *http.Client
}

// PushOptions configures publishing a signed .mcpw bundle to an OCI registry.
type PushOptions struct {
	Ref         string
	BundleBytes []byte
	Source      string
	Description string
	Annotations map[string]string
}

// PushResult describes the published OCI artifact.
type PushResult struct {
	Reference      string `json:"reference"`
	ManifestDigest string `json:"manifest_digest"`
	ConfigDigest   string `json:"config_digest"`
	LayerDigest    string `json:"layer_digest"`
	LayerSize      int64  `json:"layer_size"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	KeyID          string `json:"key_id"`
}

// InspectResult holds unverified OCI manifest and config metadata for a bundle artifact.
type InspectResult struct {
	Reference      string            `json:"reference"`
	ManifestDigest string            `json:"manifest_digest"`
	LayerDigest    string            `json:"layer_digest"`
	LayerSize      int64             `json:"layer_size"`
	Config         ArtifactConfig    `json:"config"`
	Annotations    map[string]string `json:"annotations,omitempty"`
}

// PullResult contains the downloaded .mcpw archive bytes alongside validated OCI metadata.
type PullResult struct {
	Reference      string
	ManifestDigest string
	LayerDigest    string
	LayerSize      int64
	BundleSHA256   string
	Config         ArtifactConfig
	Bundle         *bundle.Bundle
	BundleBytes    []byte
	Annotations    map[string]string
}
