package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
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

const (
	// MaxUncompressedBytes caps total tar payload extraction at 64 MiB (tar-bomb guard).
	MaxUncompressedBytes int64 = 64 * 1024 * 1024

	fileManifestYAML = "manifest.yaml"
	fileManifestSig  = "manifest.sig"
	fileModuleWasm   = "module.wasm"
	fileConfigJSON   = "config.json"
)

// Bundle holds a verified, unpacked .mcpw or .mcpwm module archive in memory.
type Bundle struct {
	Manifest     Manifest
	RawManifest  []byte
	Signature    Signature
	WasmBytes    []byte
	ConfigJSON   []byte
	BundleSHA256 string
}

// PackOptions configures building and signing a .mcpw archive.
type PackOptions struct {
	WasmPath     string
	ManifestPath string
	PrivateKey   ed25519.PrivateKey
	KeyID        string
	OutPath      string
	ValidateWasm func(wasmBytes []byte) error
}

// Pack builds, signs, and atomically writes a .mcpw bundle.
func Pack(opts PackOptions) (Manifest, error) {
	if opts.WasmPath == "" || opts.ManifestPath == "" || opts.OutPath == "" {
		return Manifest{}, errors.New("wasm, manifest, and out paths are required")
	}
	if opts.KeyID == "" {
		return Manifest{}, errors.New("key_id is required")
	}
	if len(opts.PrivateKey) != ed25519.PrivateKeySize {
		return Manifest{}, errors.New("invalid Ed25519 private key")
	}

	wasmBytes, err := os.ReadFile(filepath.Clean(opts.WasmPath))
	if err != nil {
		return Manifest{}, fmt.Errorf("read wasm: %w", err)
	}
	if int64(len(wasmBytes)) > MaxUncompressedBytes {
		return Manifest{}, fmt.Errorf("wasm size %d exceeds max %d", len(wasmBytes), MaxUncompressedBytes)
	}
	if opts.ValidateWasm != nil {
		if valErr := opts.ValidateWasm(wasmBytes); valErr != nil {
			return Manifest{}, fmt.Errorf("wasm static validation failed: %w", valErr)
		}
	}

	rawManifestIn, err := os.ReadFile(filepath.Clean(opts.ManifestPath))
	if err != nil {
		return Manifest{}, fmt.Errorf("read manifest: %w", err)
	}
	var m Manifest
	if uErr := yaml.Unmarshal(rawManifestIn, &m); uErr != nil {
		return Manifest{}, fmt.Errorf("parse manifest.yaml: %w", uErr)
	}
	if m.SchemaVersion == "" {
		m.SchemaVersion = SchemaVersion
	}
	if m.ABIVersion == 0 {
		m.ABIVersion = abi.Version
	}
	if err = validateToolManifestFields(m); err != nil {
		return Manifest{}, err
	}

	m.WasmSHA256 = sha256Hex(wasmBytes)
	m.BuiltAt = time.Now().UTC().Format(time.RFC3339)

	rawManifest, err := yaml.Marshal(&m)
	if err != nil {
		return Manifest{}, fmt.Errorf("marshal canonical manifest.yaml: %w", err)
	}

	rawSig, err := signManifest(rawManifest, opts.PrivateKey, opts.KeyID)
	if err != nil {
		return Manifest{}, err
	}

	entries := []tarEntry{
		{name: fileManifestYAML, data: rawManifest, mode: 0o644},
		{name: fileManifestSig, data: rawSig, mode: 0o644},
		{name: fileModuleWasm, data: wasmBytes, mode: 0o644},
	}
	if err = writeAtomicTarGzEntries(opts.OutPath, entries); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func signManifest(rawManifest []byte, privKey ed25519.PrivateKey, keyID string) ([]byte, error) {
	sigBytes := ed25519.Sign(privKey, rawManifest)
	sigDoc := Signature{
		KeyID:           keyID,
		Algorithm:       SupportedAlgorithm,
		SignatureBase64: base64.StdEncoding.EncodeToString(sigBytes),
	}
	rawSig, err := yaml.Marshal(&sigDoc)
	if err != nil {
		return nil, fmt.Errorf("marshal manifest.sig: %w", err)
	}
	return rawSig, nil
}

type tarEntry struct {
	name string
	data []byte
	mode int64
}

func writeAtomicTarGzEntries(outPath string, entries []tarEntry) error {
	return writeAtomicStream(outPath, func(w io.Writer) error {
		return writeTarGzEntriesStream(w, entries)
	})
}

// WriteAtomic writes data to outPath atomically using a temporary file, fsync,
// 0600 permissions, and os.Rename so readers (e.g., OnCallStatTrigger) never
// observe a partially written file.
func WriteAtomic(outPath string, data []byte) error {
	return writeAtomicStream(outPath, func(w io.Writer) error {
		for len(data) > 0 {
			n, err := w.Write(data)
			if err != nil {
				return fmt.Errorf("write temp bundle: %w", err)
			}
			data = data[n:]
		}
		return nil
	})
}

func writeAtomicStream(outPath string, writeFn func(io.Writer) error) error {
	if strings.TrimSpace(outPath) == "" {
		return errors.New("output path is required")
	}
	cleanOut := filepath.Clean(outPath)
	outDir := filepath.Dir(cleanOut)
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	tmpFile, err := os.CreateTemp(outDir, ".mcpw-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp bundle file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := writeFn(tmpFile); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp bundle: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp bundle: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return fmt.Errorf("chmod temp bundle: %w", err)
	}
	if err := os.Rename(tmpPath, cleanOut); err != nil {
		return fmt.Errorf("atomic rename bundle: %w", err)
	}
	cleanup = false
	return nil
}

func writeTarGzEntriesStream(w io.Writer, entries []tarEntry) error {
	gzw := gzip.NewWriter(w)
	tw := tar.NewWriter(gzw)

	now := time.Now().UTC()
	for _, e := range entries {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     e.name,
			Size:     int64(len(e.data)),
			Mode:     e.mode,
			ModTime:  now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			return fmt.Errorf("write tar header %s: %w", e.name, err)
		}
		if _, err := tw.Write(e.data); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			return fmt.Errorf("write tar body %s: %w", e.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		_ = gzw.Close()
		return fmt.Errorf("close tar writer: %w", err)
	}
	if err := gzw.Close(); err != nil {
		return fmt.Errorf("close gzip writer: %w", err)
	}
	return nil
}

// InspectUnverified extracts and structurally validates a .mcpw archive without
// verifying the Ed25519 signature against trusted public keys.
//
// SECURITY WARNING: Do NOT rely on InspectUnverified for trust or execution
// decisions; always call OpenAndVerify with trusted public keys.
func InspectUnverified(bundleBytes []byte) (*Bundle, error) {
	if len(bundleBytes) == 0 {
		return nil, errors.New("bundle is empty")
	}

	files, err := extractStrictTarGz(bundleBytes, false)
	if err != nil {
		return nil, err
	}

	rawManifest := files[fileManifestYAML]
	rawSig := files[fileManifestSig]
	wasmBytes := files[fileModuleWasm]

	sig, err := parseAndValidateSignatureFormat(rawSig)
	if err != nil {
		return nil, err
	}

	manifest, err := parseAndValidateToolManifest(rawManifest)
	if err != nil {
		return nil, err
	}

	if err := verifyWasmSHA256(wasmBytes, manifest.WasmSHA256); err != nil {
		return nil, err
	}

	return &Bundle{
		Manifest:     manifest,
		RawManifest:  rawManifest,
		Signature:    sig,
		WasmBytes:    wasmBytes,
		BundleSHA256: sha256Hex(bundleBytes),
	}, nil
}

// OpenAndVerify extracts and cryptographically verifies a .mcpw archive in memory
// prior to any Wasm compilation or execution.
func OpenAndVerify(bundleBytes []byte, trustedKeys map[string]ed25519.PublicKey) (*Bundle, error) {
	if len(bundleBytes) == 0 {
		return nil, errors.New("bundle is empty")
	}
	if len(trustedKeys) == 0 {
		return nil, errors.New("no trusted keys configured")
	}

	files, err := extractStrictTarGz(bundleBytes, false)
	if err != nil {
		return nil, err
	}

	rawManifest := files[fileManifestYAML]
	rawSig := files[fileManifestSig]
	wasmBytes := files[fileModuleWasm]

	sig, err := verifyManifestSignature(rawManifest, rawSig, trustedKeys)
	if err != nil {
		return nil, err
	}

	manifest, err := parseAndValidateToolManifest(rawManifest)
	if err != nil {
		return nil, err
	}

	if err := verifyWasmSHA256(wasmBytes, manifest.WasmSHA256); err != nil {
		return nil, err
	}

	return &Bundle{
		Manifest:     manifest,
		RawManifest:  rawManifest,
		Signature:    sig,
		WasmBytes:    wasmBytes,
		BundleSHA256: sha256Hex(bundleBytes),
	}, nil
}

func verifyManifestSignature(rawManifest, rawSig []byte, trustedKeys map[string]ed25519.PublicKey) (Signature, error) {
	var sig Signature
	if err := yaml.Unmarshal(rawSig, &sig); err != nil {
		return Signature{}, fmt.Errorf("parse %s: %w", fileManifestSig, err)
	}
	if sig.Algorithm != SupportedAlgorithm {
		return Signature{}, fmt.Errorf("unsupported signature algorithm %q", sig.Algorithm)
	}
	pubKey, ok := trustedKeys[sig.KeyID]
	if !ok || len(pubKey) != ed25519.PublicKeySize {
		return Signature{}, fmt.Errorf("untrusted or unknown key_id %q", sig.KeyID)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig.SignatureBase64))
	if err != nil {
		return Signature{}, fmt.Errorf("decode signature_base64: %w", err)
	}
	if !ed25519.Verify(pubKey, rawManifest, sigBytes) {
		return Signature{}, errors.New("ed25519 signature verification failed")
	}
	return sig, nil
}

func parseAndValidateSignatureFormat(rawSig []byte) (Signature, error) {
	var sig Signature
	if err := yaml.Unmarshal(rawSig, &sig); err != nil {
		return Signature{}, fmt.Errorf("parse %s: %w", fileManifestSig, err)
	}
	if sig.Algorithm != SupportedAlgorithm {
		return Signature{}, fmt.Errorf("unsupported signature algorithm %q", sig.Algorithm)
	}
	if strings.TrimSpace(sig.KeyID) == "" {
		return Signature{}, errors.New("signature key_id is required")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig.SignatureBase64))
	if err != nil {
		return Signature{}, fmt.Errorf("decode signature_base64: %w", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return Signature{}, fmt.Errorf("invalid ed25519 signature length %d (want %d)", len(sigBytes), ed25519.SignatureSize)
	}
	return sig, nil
}

func parseAndValidateToolManifest(rawManifest []byte) (Manifest, error) {
	var manifest Manifest
	if err := yaml.Unmarshal(rawManifest, &manifest); err != nil {
		return Manifest{}, fmt.Errorf("parse %s: %w", fileManifestYAML, err)
	}
	if err := validateToolManifestFields(manifest); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func verifyWasmSHA256(wasmBytes []byte, wantHex string) error {
	return verifySHA256Hex(fileModuleWasm, wasmBytes, wantHex)
}

func verifySHA256Hex(label string, data []byte, wantHex string) error {
	actualSHA := sha256Hex(data)
	wantSHA := strings.ToLower(strings.TrimSpace(wantHex))
	if len(actualSHA) != len(wantSHA) || subtle.ConstantTimeCompare([]byte(actualSHA), []byte(wantSHA)) != 1 {
		return fmt.Errorf("%s sha256 mismatch: got %s, want %s", label, actualSHA, wantSHA)
	}
	return nil
}

func extractStrictTarGz(bundleBytes []byte, allowConfigJSON bool) (map[string][]byte, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(bundleBytes))
	if err != nil {
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gzr.Close() }()

	limited := io.LimitReader(gzr, MaxUncompressedBytes+1)
	tr := tar.NewReader(limited)

	files := make(map[string][]byte, 4)
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		if valErr := validateTarEntryHeader(hdr, files, allowConfigJSON); valErr != nil {
			return nil, valErr
		}

		remaining := MaxUncompressedBytes - totalBytes
		if hdr.Size > remaining {
			return nil, fmt.Errorf("bundle exceeds uncompressed limit of %d bytes", MaxUncompressedBytes)
		}

		data, err := io.ReadAll(io.LimitReader(tr, remaining+1))
		if err != nil {
			return nil, fmt.Errorf("read tar entry %s: %w", hdr.Name, err)
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxUncompressedBytes {
			return nil, fmt.Errorf("bundle exceeds uncompressed limit of %d bytes", MaxUncompressedBytes)
		}
		if hdr.Name == fileConfigJSON && int64(len(data)) > MaxConfigJSONBytes {
			return nil, fmt.Errorf("%s size %d exceeds max %d bytes", fileConfigJSON, len(data), MaxConfigJSONBytes)
		}
		files[hdr.Name] = data
	}

	for _, req := range []string{fileManifestYAML, fileManifestSig, fileModuleWasm} {
		if _, ok := files[req]; !ok {
			return nil, fmt.Errorf("bundle missing required file %q", req)
		}
	}
	return files, nil
}

func validateTarEntryHeader(hdr *tar.Header, seen map[string][]byte, allowConfigJSON bool) error {
	if hdr.Typeflag != tar.TypeReg {
		return fmt.Errorf("disallowed non-regular tar entry %q (type %q)", hdr.Name, hdr.Typeflag)
	}
	name := hdr.Name
	if strings.Contains(name, "..") || strings.Contains(name, "/") || strings.Contains(name, `\`) {
		return fmt.Errorf("disallowed path in bundle %q", name)
	}
	switch name {
	case fileManifestYAML, fileManifestSig, fileModuleWasm:
	case fileConfigJSON:
		if !allowConfigJSON {
			return fmt.Errorf("unexpected file %q in bundle", name)
		}
	default:
		return fmt.Errorf("unexpected file %q in bundle", name)
	}
	if _, dup := seen[name]; dup {
		return fmt.Errorf("duplicate file %q in bundle", name)
	}
	if hdr.Size < 0 {
		return fmt.Errorf("negative size for entry %q", name)
	}
	return nil
}

func validateCommonManifestFields(m Manifest) error {
	if m.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported manifest schema_version %q", m.SchemaVersion)
	}
	if m.Kind != KindTool && m.Kind != KindMiddleware {
		return fmt.Errorf("manifest kind is required: expected %q or %q (got %q)", KindTool, KindMiddleware, m.Kind)
	}
	if strings.TrimSpace(m.Name) == "" {
		return errors.New("manifest name is required")
	}
	if strings.TrimSpace(m.Version) == "" {
		return errors.New("manifest version is required")
	}
	return nil
}

func validateToolManifestFields(m Manifest) error {
	if err := validateCommonManifestFields(m); err != nil {
		return err
	}
	if m.Kind != KindTool {
		return fmt.Errorf("expected tool manifest kind %q, got %q", KindTool, m.Kind)
	}
	if m.ABIVersion != abi.Version {
		return fmt.Errorf("unsupported manifest abi_version %d", m.ABIVersion)
	}
	if strings.TrimSpace(m.ConfigSHA256) != "" {
		return errors.New("tool manifest must not declare config_sha256")
	}
	if m.Middleware != nil {
		return errors.New("tool manifest must not declare middleware section")
	}
	seenScopes := make(map[string]struct{}, len(m.Capabilities.Tools.Scopes))
	for _, s := range m.Capabilities.Tools.Scopes {
		if err := abi.ValidateScope(s); err != nil {
			return fmt.Errorf("invalid manifest capabilities.tools.scopes entry %q: %w", s, err)
		}
		if _, dup := seenScopes[s]; dup {
			return fmt.Errorf("duplicate manifest capabilities.tools.scopes entry %q", s)
		}
		seenScopes[s] = struct{}{}
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
