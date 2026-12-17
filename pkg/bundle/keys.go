package bundle

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	privateKeyPEMType = "PRIVATE KEY"
	publicKeyPEMType  = "PUBLIC KEY"
)

// GenerateKeyPair creates an Ed25519 keypair in outDir (<keyID>.key and <keyID>.pub).
func GenerateKeyPair(outDir, keyID string) (privPath, pubPath string, err error) {
	if strings.TrimSpace(keyID) == "" || strings.ContainsAny(keyID, `/\..`) {
		return "", "", fmt.Errorf("invalid key_id %q", keyID)
	}
	if err = os.MkdirAll(outDir, 0o750); err != nil {
		return "", "", fmt.Errorf("create keys directory: %w", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate ed25519 keypair: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("marshal private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("marshal public key: %w", err)
	}

	privPEM := pem.EncodeToMemory(&pem.Block{Type: privateKeyPEMType, Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: publicKeyPEMType, Bytes: pubDER})

	privPath = filepath.Join(outDir, keyID+".key")
	pubPath = filepath.Join(outDir, keyID+".pub")

	if err = os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write private key: %w", err)
	}
	if err = os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write public key: %w", err)
	}
	return privPath, pubPath, nil
}

// LoadPrivateKey loads an Ed25519 private key from PEM (PKCS8) or raw/base64 bytes.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	if block, _ := pem.Decode(raw); block != nil {
		parsed, parseErr := x509.ParsePKCS8PrivateKey(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parse PKCS8 private key: %w", parseErr)
		}
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("private key is not Ed25519")
		}
		return key, nil
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("private key is neither valid PEM nor base64")
	}
	if len(decoded) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(decoded), nil
	}
	if len(decoded) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(decoded), nil
	}
	return nil, fmt.Errorf("unexpected Ed25519 private key length %d", len(decoded))
}

// LoadPublicKeyFile loads an Ed25519 public key from a PEM (PKIX) or base64 file.
func LoadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	if block, _ := pem.Decode(raw); block != nil {
		parsed, parseErr := x509.ParsePKIXPublicKey(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parse PKIX public key: %w", parseErr)
		}
		key, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("public key is not Ed25519")
		}
		return key, nil
	}
	return DecodePublicKeyBase64(strings.TrimSpace(string(raw)))
}

// DecodePublicKeyBase64 decodes a raw 32-byte or PKIX DER base64-encoded Ed25519 public key.
func DecodePublicKeyBase64(b64 string) (ed25519.PublicKey, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("decode base64 public key: %w", err)
	}
	if len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}
	if parsed, parseErr := x509.ParsePKIXPublicKey(decoded); parseErr == nil {
		if key, ok := parsed.(ed25519.PublicKey); ok {
			return key, nil
		}
	}
	return nil, fmt.Errorf("unexpected Ed25519 public key length %d", len(decoded))
}
