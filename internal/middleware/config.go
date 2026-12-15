package middleware

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
)

// MergeConfigs merges bundle config.json, policy middlewares.<id>.config, and
// pipeline[i].config in ascending order of precedence and returns canonical JSON.
func MergeConfigs(bundleConfigJSON []byte, mwDefConfig, stepConfig map[string]any) (json.RawMessage, error) {
	merged := make(map[string]any)
	if len(bundleConfigJSON) > 0 && string(bundleConfigJSON) != "null" {
		var base map[string]any
		if err := json.Unmarshal(bundleConfigJSON, &base); err != nil {
			return nil, fmt.Errorf("parse bundle config.json: %w", err)
		}
		if base == nil {
			return nil, errors.New("bundle config.json must be a JSON object")
		}
		mergeMaps(merged, base)
	}
	if len(mwDefConfig) > 0 {
		mergeMaps(merged, mwDefConfig)
	}
	if len(stepConfig) > 0 {
		mergeMaps(merged, stepConfig)
	}
	if len(merged) == 0 {
		return json.RawMessage(`{}`), nil
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("marshal merged middleware config: %w", err)
	}
	return json.RawMessage(raw), nil
}

func mergeMaps(dst, src map[string]any) {
	for k, v := range src {
		srcSub, srcIsMap := v.(map[string]any)
		dstSub, dstIsMap := dst[k].(map[string]any)
		if srcIsMap && dstIsMap {
			cloned := maps.Clone(dstSub)
			mergeMaps(cloned, srcSub)
			dst[k] = cloned
			continue
		}
		if srcIsMap {
			cloned := make(map[string]any, len(srcSub))
			mergeMaps(cloned, srcSub)
			dst[k] = cloned
			continue
		}
		dst[k] = v
	}
}

// ComputeFingerprint returns the deterministic SHA-256 fingerprint of a middleware
// revision combining its bundle digest and effective merged JSON configuration.
func ComputeFingerprint(bundleSHA256 string, effectiveConfig json.RawMessage) string {
	h := sha256.New()
	_, _ = h.Write([]byte(bundleSHA256))
	_, _ = h.Write([]byte{'|'})
	_, _ = h.Write(effectiveConfig)
	return hex.EncodeToString(h.Sum(nil))
}
