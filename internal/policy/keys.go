package policy

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/ikozinov/mcp-wasi/internal/bundle"
)

// TrustedKeySpec defines an Ed25519 public key in policy.yaml.
type TrustedKeySpec struct {
	Algorithm       string `yaml:"algorithm"`
	PublicKeyFile   string `yaml:"public_key_file"`
	PublicKeyBase64 string `yaml:"public_key_base64"`
}

// LoadTrustedKeys loads and validates trusted_keys from a policy.yaml file.
func LoadTrustedKeys(policyPath string) (map[string]ed25519.PublicKey, error) {
	cleanPath := filepath.Clean(policyPath)
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	var doc struct {
		TrustedKeys map[string]TrustedKeySpec `yaml:"trusted_keys"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse policy trusted_keys: %w", err)
	}
	return resolveTrustedKeys(doc.TrustedKeys, filepath.Dir(cleanPath))
}

func resolveTrustedKeys(specs map[string]TrustedKeySpec, baseDir string) (map[string]ed25519.PublicKey, error) {
	if len(specs) == 0 {
		return nil, errors.New("policy trusted_keys cannot be empty")
	}
	out := make(map[string]ed25519.PublicKey, len(specs))
	for id, spec := range specs {
		if spec.Algorithm != "" && spec.Algorithm != bundle.SupportedAlgorithm {
			return nil, fmt.Errorf("unsupported algorithm %q for key %q", spec.Algorithm, id)
		}
		switch {
		case strings.TrimSpace(spec.PublicKeyFile) != "":
			keyPath := spec.PublicKeyFile
			if !filepath.IsAbs(keyPath) {
				keyPath = filepath.Join(baseDir, keyPath)
			}
			pub, err := bundle.LoadPublicKeyFile(keyPath)
			if err != nil {
				return nil, fmt.Errorf("load public key %q: %w", id, err)
			}
			out[id] = pub
		case strings.TrimSpace(spec.PublicKeyBase64) != "":
			pub, err := bundle.DecodePublicKeyBase64(spec.PublicKeyBase64)
			if err != nil {
				return nil, fmt.Errorf("decode public key %q: %w", id, err)
			}
			out[id] = pub
		default:
			return nil, fmt.Errorf("trusted key %q must specify public_key_file or public_key_base64", id)
		}
	}
	return out, nil
}
