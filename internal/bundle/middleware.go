package bundle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ikozinov/mcp-wasi/internal/abi"
)

// PackMiddlewareOptions configures building and signing a .mcpwm middleware archive.
type PackMiddlewareOptions struct {
	WasmPath     string
	ManifestPath string
	ConfigPath   string
	PrivateKey   ed25519.PrivateKey
	KeyID        string
	OutPath      string
	ValidateWasm func(wasmBytes []byte) error
}

// PackMiddleware builds, signs, and atomically writes a .mcpwm middleware bundle.
func PackMiddleware(opts PackMiddlewareOptions) (Manifest, error) {
	if err := validatePackMiddlewareOpts(opts); err != nil {
		return Manifest{}, err
	}

	wasmBytes, err := readAndValidateMiddlewareWasm(opts.WasmPath, opts.ValidateWasm)
	if err != nil {
		return Manifest{}, err
	}
	configBytes, err := readAndValidateMiddlewareConfig(opts.ConfigPath)
	if err != nil {
		return Manifest{}, err
	}
	m, rawManifest, err := buildCanonicalMiddlewareManifest(opts.ManifestPath, wasmBytes, configBytes)
	if err != nil {
		return Manifest{}, err
	}
	rawSig, err := signManifest(rawManifest, opts.PrivateKey, opts.KeyID)
	if err != nil {
		return Manifest{}, err
	}

	entries := make([]tarEntry, 0, 4)
	entries = append(entries,
		tarEntry{name: fileManifestYAML, data: rawManifest, mode: 0o644},
		tarEntry{name: fileManifestSig, data: rawSig, mode: 0o644},
		tarEntry{name: fileModuleWasm, data: wasmBytes, mode: 0o644},
	)
	if len(configBytes) > 0 {
		entries = append(entries, tarEntry{name: fileConfigJSON, data: configBytes, mode: 0o644})
	}
	if err = writeAtomicTarGzEntries(opts.OutPath, entries); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func validatePackMiddlewareOpts(opts PackMiddlewareOptions) error {
	if opts.WasmPath == "" || opts.ManifestPath == "" || opts.OutPath == "" {
		return errors.New("wasm, manifest, and out paths are required")
	}
	if opts.KeyID == "" {
		return errors.New("key_id is required")
	}
	if len(opts.PrivateKey) != ed25519.PrivateKeySize {
		return errors.New("invalid Ed25519 private key")
	}
	return nil
}

func readAndValidateMiddlewareWasm(wasmPath string, validateFn func([]byte) error) ([]byte, error) {
	wasmBytes, err := os.ReadFile(filepath.Clean(wasmPath))
	if err != nil {
		return nil, fmt.Errorf("read wasm: %w", err)
	}
	if int64(len(wasmBytes)) > MaxUncompressedBytes {
		return nil, fmt.Errorf("wasm size %d exceeds max %d", len(wasmBytes), MaxUncompressedBytes)
	}
	if validateFn != nil {
		if valErr := validateFn(wasmBytes); valErr != nil {
			return nil, fmt.Errorf("wasm static validation failed: %w", valErr)
		}
	}
	return wasmBytes, nil
}

func readAndValidateMiddlewareConfig(configPath string) ([]byte, error) {
	if strings.TrimSpace(configPath) == "" {
		return nil, nil
	}
	configBytes, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		return nil, fmt.Errorf("read config.json: %w", err)
	}
	if int64(len(configBytes)) > MaxConfigJSONBytes {
		return nil, fmt.Errorf("config.json size %d exceeds max %d", len(configBytes), MaxConfigJSONBytes)
	}
	if valErr := validateJSONObject(configBytes); valErr != nil {
		return nil, fmt.Errorf("invalid config.json: %w", valErr)
	}
	return configBytes, nil
}

func buildCanonicalMiddlewareManifest(manifestPath string, wasmBytes, configBytes []byte) (Manifest, []byte, error) {
	rawManifestIn, err := os.ReadFile(filepath.Clean(manifestPath))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("read manifest: %w", err)
	}
	var m Manifest
	if uErr := yaml.Unmarshal(rawManifestIn, &m); uErr != nil {
		return Manifest{}, nil, fmt.Errorf("parse manifest.yaml: %w", uErr)
	}
	if m.SchemaVersion == "" {
		m.SchemaVersion = SchemaVersion
	}
	if m.ABIVersion == 0 {
		m.ABIVersion = abi.MiddlewareABIVersion
	}
	if err = validateMiddlewareManifestFields(m); err != nil {
		return Manifest{}, nil, err
	}
	m.WasmSHA256 = sha256Hex(wasmBytes)
	if len(configBytes) > 0 {
		m.ConfigSHA256 = sha256Hex(configBytes)
	} else {
		m.ConfigSHA256 = ""
	}
	m.BuiltAt = time.Now().UTC().Format(time.RFC3339)

	rawManifest, err := yaml.Marshal(&m)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("marshal canonical manifest.yaml: %w", err)
	}
	return m, rawManifest, nil
}

// InspectUnverifiedMiddleware extracts and structurally validates a .mcpwm archive
// without verifying the Ed25519 signature against trusted public keys.
func InspectUnverifiedMiddleware(bundleBytes []byte) (*Bundle, error) {
	if len(bundleBytes) == 0 {
		return nil, errors.New("bundle is empty")
	}
	files, err := extractStrictTarGz(bundleBytes, true)
	if err != nil {
		return nil, err
	}
	sig, err := parseAndValidateSignatureFormat(files[fileManifestSig])
	if err != nil {
		return nil, err
	}
	return buildVerifiedMiddlewareBundle(bundleBytes, files, sig)
}

// OpenAndVerifyMiddleware extracts and cryptographically verifies a .mcpwm archive in memory
// prior to any Wasm compilation or execution.
func OpenAndVerifyMiddleware(bundleBytes []byte, trustedKeys map[string]ed25519.PublicKey) (*Bundle, error) {
	if len(bundleBytes) == 0 {
		return nil, errors.New("bundle is empty")
	}
	if len(trustedKeys) == 0 {
		return nil, errors.New("no trusted keys configured")
	}
	files, err := extractStrictTarGz(bundleBytes, true)
	if err != nil {
		return nil, err
	}
	sig, err := verifyManifestSignature(files[fileManifestYAML], files[fileManifestSig], trustedKeys)
	if err != nil {
		return nil, err
	}
	return buildVerifiedMiddlewareBundle(bundleBytes, files, sig)
}

// InspectAnyUnverified peeks manifest.yaml kind and inspects either a .mcpw or .mcpwm archive.
func InspectAnyUnverified(bundleBytes []byte) (*Bundle, error) {
	kind, err := peekBundleKind(bundleBytes)
	if err != nil {
		return nil, err
	}
	switch kind {
	case KindTool:
		return InspectUnverified(bundleBytes)
	case KindMiddleware:
		return InspectUnverifiedMiddleware(bundleBytes)
	default:
		return nil, fmt.Errorf("manifest kind is required: expected %q or %q (got %q)", KindTool, KindMiddleware, kind)
	}
}

// OpenAndVerifyAny peeks manifest.yaml kind and cryptographically verifies either a .mcpw or .mcpwm archive.
func OpenAndVerifyAny(bundleBytes []byte, trustedKeys map[string]ed25519.PublicKey) (*Bundle, error) {
	kind, err := peekBundleKind(bundleBytes)
	if err != nil {
		return nil, err
	}
	switch kind {
	case KindTool:
		return OpenAndVerify(bundleBytes, trustedKeys)
	case KindMiddleware:
		return OpenAndVerifyMiddleware(bundleBytes, trustedKeys)
	default:
		return nil, fmt.Errorf("manifest kind is required: expected %q or %q (got %q)", KindTool, KindMiddleware, kind)
	}
}

func peekBundleKind(bundleBytes []byte) (string, error) {
	if len(bundleBytes) == 0 {
		return "", errors.New("bundle is empty")
	}
	files, err := extractStrictTarGz(bundleBytes, true)
	if err != nil {
		return "", err
	}
	var m Manifest
	if err := yaml.Unmarshal(files[fileManifestYAML], &m); err != nil {
		return "", fmt.Errorf("parse %s: %w", fileManifestYAML, err)
	}
	if m.Kind != KindTool && m.Kind != KindMiddleware {
		return "", fmt.Errorf("manifest kind is required: expected %q or %q (got %q)", KindTool, KindMiddleware, m.Kind)
	}
	return m.Kind, nil
}

func buildVerifiedMiddlewareBundle(bundleBytes []byte, files map[string][]byte, sig Signature) (*Bundle, error) {
	rawManifest := files[fileManifestYAML]
	wasmBytes := files[fileModuleWasm]

	var manifest Manifest
	if err := yaml.Unmarshal(rawManifest, &manifest); err != nil {
		return nil, fmt.Errorf("parse %s: %w", fileManifestYAML, err)
	}
	if err := validateMiddlewareManifestFields(manifest); err != nil {
		return nil, err
	}
	if err := verifyWasmSHA256(wasmBytes, manifest.WasmSHA256); err != nil {
		return nil, err
	}

	configBytes, err := verifyMiddlewareConfigJSON(files, manifest)
	if err != nil {
		return nil, err
	}

	return &Bundle{
		Manifest:     manifest,
		RawManifest:  rawManifest,
		Signature:    sig,
		WasmBytes:    wasmBytes,
		ConfigJSON:   configBytes,
		BundleSHA256: sha256Hex(bundleBytes),
	}, nil
}

func verifyMiddlewareConfigJSON(files map[string][]byte, manifest Manifest) ([]byte, error) {
	configBytes, hasConfig := files[fileConfigJSON]
	if !hasConfig {
		if strings.TrimSpace(manifest.ConfigSHA256) != "" {
			return nil, errors.New("manifest declares config_sha256 but config.json is missing from bundle")
		}
		return nil, nil
	}
	if strings.TrimSpace(manifest.ConfigSHA256) == "" {
		return nil, errors.New("config.json present in bundle but manifest config_sha256 is empty")
	}
	if err := verifySHA256Hex(fileConfigJSON, configBytes, manifest.ConfigSHA256); err != nil {
		return nil, err
	}
	if err := validateJSONObject(configBytes); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", fileConfigJSON, err)
	}
	return configBytes, nil
}

func validateMiddlewareManifestFields(m Manifest) error {
	if err := validateCommonManifestFields(m); err != nil {
		return err
	}
	if m.Kind != KindMiddleware {
		return fmt.Errorf("expected middleware manifest kind %q, got %q", KindMiddleware, m.Kind)
	}
	if m.ABIVersion != abi.MiddlewareABIVersion {
		return fmt.Errorf("unsupported middleware manifest abi_version %d", m.ABIVersion)
	}
	if m.Middleware == nil {
		return errors.New("middleware manifest requires middleware section")
	}
	if len(m.Middleware.Hooks) == 0 {
		return errors.New("middleware.hooks must declare at least one hook")
	}
	seenHooks := make(map[string]struct{}, len(m.Middleware.Hooks))
	for _, h := range m.Middleware.Hooks {
		switch h {
		case abi.MWHookFilterTools, abi.MWHookPreCall, abi.MWHookPostCall:
		default:
			return fmt.Errorf("unsupported middleware hook %q", h)
		}
		if _, dup := seenHooks[h]; dup {
			return fmt.Errorf("duplicate middleware hook %q", h)
		}
		seenHooks[h] = struct{}{}
	}
	switch m.Middleware.DefaultFailurePolicy {
	case "", "fail_closed", "require_approval", "fail_open":
	default:
		return fmt.Errorf("unsupported middleware.default_failure_policy %q", m.Middleware.DefaultFailurePolicy)
	}
	return validateMiddlewareZeroIO(m.Capabilities)
}

func validateMiddlewareZeroIO(caps Capabilities) error {
	if len(caps.HTTP.Domains) > 0 || len(caps.HTTP.DomainFromConfig) > 0 || len(caps.HTTP.AuthProfiles) > 0 {
		return errors.New("middleware bundles must not declare http capabilities (Zero I/O)")
	}
	if len(caps.Config.Required) > 0 || len(caps.Config.Optional) > 0 {
		return errors.New("middleware bundles must not declare host config capabilities (use signed config.json)")
	}
	if len(caps.Secrets.ExposeToGuest) > 0 {
		return errors.New("middleware bundles must not declare secrets capabilities (Zero Secrets)")
	}
	if len(caps.FS.Mounts) > 0 {
		return errors.New("middleware bundles must not declare fs capabilities (Zero I/O)")
	}
	if len(caps.Tools.Scopes) > 0 {
		return errors.New("middleware bundles must not declare tools.scopes")
	}
	return nil
}

func validateJSONObject(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return fmt.Errorf("must be a JSON object: %w", err)
	}
	if obj == nil {
		return errors.New("must be a non-null JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}
