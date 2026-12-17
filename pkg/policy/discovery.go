package policy

import (
	"fmt"
	"path"
	"strings"
)

const (
	defaultDiscoveryLimit    = 5
	defaultDiscoveryMaxLimit = 20
	hardDiscoveryMaxLimit    = 100
)

// DiscoveryPolicy configures deferred tool catalog projection (proxy mode)
// and lexical tool search defaults.
type DiscoveryPolicy struct {
	Enabled      bool     `yaml:"enabled,omitempty"`
	PinnedTools  []string `yaml:"pinned_tools,omitempty"`
	DefaultLimit int      `yaml:"default_limit,omitempty"`
	MaxLimit     int      `yaml:"max_limit,omitempty"`
}

func resolveDiscoveryPolicy(d *DiscoveryPolicy) error {
	if d.MaxLimit < 0 || d.MaxLimit > hardDiscoveryMaxLimit {
		return fmt.Errorf("discovery.max_limit must be between 1 and %d (got %d)", hardDiscoveryMaxLimit, d.MaxLimit)
	}
	if d.MaxLimit == 0 {
		d.MaxLimit = defaultDiscoveryMaxLimit
	}
	if d.DefaultLimit < 0 {
		return fmt.Errorf("discovery.default_limit must be >= 1 (got %d)", d.DefaultLimit)
	}
	if d.DefaultLimit == 0 {
		d.DefaultLimit = min(defaultDiscoveryLimit, d.MaxLimit)
	}
	if d.DefaultLimit > d.MaxLimit {
		return fmt.Errorf("discovery.default_limit (%d) must be <= discovery.max_limit (%d)", d.DefaultLimit, d.MaxLimit)
	}
	for i, pat := range d.PinnedTools {
		if strings.TrimSpace(pat) == "" {
			return fmt.Errorf("discovery.pinned_tools[%d]: pattern must not be empty", i)
		}
		if _, err := path.Match(pat, ""); err != nil {
			return fmt.Errorf("discovery.pinned_tools[%d]: invalid glob pattern %q: %w", i, pat, err)
		}
	}
	return nil
}

// MatchPinnedTool reports whether exposedName matches at least one glob pattern in patterns.
func MatchPinnedTool(patterns []string, exposedName string) bool {
	if exposedName == "" || len(patterns) == 0 {
		return false
	}
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if ok, err := path.Match(pat, exposedName); err == nil && ok {
			return true
		}
	}
	return false
}
