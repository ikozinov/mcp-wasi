package middleware

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/policy"
)

var (
	// ErrStateQuotaExceeded indicates an ApplyPatch exceeded max_state_keys or max_state_bytes.
	ErrStateQuotaExceeded = errors.New("middleware state quota exceeded")
	// ErrTaintsQuotaExceeded indicates AddTaints exceeded max_taints for the session.
	ErrTaintsQuotaExceeded = errors.New("session taints quota exceeded")
)

type sessionBucket struct {
	taints     map[string]struct{}
	namespaces map[string]map[string]json.RawMessage
	lastAccess time.Time
}

// StateStore is a thread-safe host-side Namespaced State Store indexed by
// (session_id, instance_id) with monotonic append-only session taints.
type StateStore struct {
	cfg policy.EffectiveStatePolicy

	mu       sync.RWMutex
	sessions map[string]*sessionBucket
	nowFn    func() time.Time
}

// NewStateStore creates a StateStore enforcing cfg quotas and idle TTL.
func NewStateStore(cfg policy.EffectiveStatePolicy) *StateStore {
	if cfg.MaxStateBytes <= 0 {
		cfg.MaxStateBytes = 64 * 1024
	}
	if cfg.MaxStateKeys <= 0 {
		cfg.MaxStateKeys = 256
	}
	if cfg.MaxTaints <= 0 {
		cfg.MaxTaints = 64
	}
	if cfg.SessionIdleTTL <= 0 {
		cfg.SessionIdleTTL = 30 * time.Minute
	}
	return &StateStore{
		cfg:      cfg,
		sessions: make(map[string]*sessionBucket),
		nowFn:    time.Now,
	}
}

// Snapshot returns a deep copy of the middleware namespace state and sorted session taints.
func (s *StateStore) Snapshot(sessionID, instanceID string) (map[string]json.RawMessage, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn()
	s.sweepExpiredLocked(now)

	b, ok := s.sessions[sessionID]
	if !ok {
		return nil, nil
	}
	b.lastAccess = now
	return cloneNamespace(b.namespaces[instanceID]), sortedTaints(b.taints)
}

// Taints returns sorted monotonic taints currently attached to sessionID.
func (s *StateStore) Taints(sessionID string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	b, ok := s.sessions[sessionID]
	if !ok {
		return nil
	}
	return sortedTaints(b.taints)
}

// ApplyPatch transactionally applies state_patch to (sessionID, instanceID).
// A nil, empty, or JSON `null` value deletes the corresponding key.
// If the resulting namespace violates max_state_keys or max_state_bytes, no changes are committed.
func (s *StateStore) ApplyPatch(sessionID, instanceID string, patch map[string]json.RawMessage) error {
	if len(patch) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn()
	s.sweepExpiredLocked(now)

	b := s.getOrCreateSessionLocked(sessionID, now)
	curNS := b.namespaces[instanceID]
	candidate := make(map[string]json.RawMessage, len(curNS)+len(patch))
	for k, v := range curNS {
		candidate[k] = slices.Clone(v)
	}

	for k, v := range patch {
		if k == "" {
			return fmt.Errorf("%w: empty state key", ErrStateQuotaExceeded)
		}
		trimmed := bytes.TrimSpace(v)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			delete(candidate, k)
			continue
		}
		if !json.Valid(trimmed) {
			return fmt.Errorf("invalid JSON in state_patch for key %q", k)
		}
		candidate[k] = slices.Clone(trimmed)
	}

	if err := s.checkNamespaceQuotas(candidate); err != nil {
		return err
	}

	if len(candidate) == 0 {
		delete(b.namespaces, instanceID)
	} else {
		b.namespaces[instanceID] = candidate
	}
	b.lastAccess = now
	return nil
}

// AddTaints monotonically appends taints to sessionID (existing taints cannot be removed).
func (s *StateStore) AddTaints(sessionID string, taints []string) ([]string, error) {
	if len(taints) == 0 {
		return s.Taints(sessionID), nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn()
	s.sweepExpiredLocked(now)

	b := s.getOrCreateSessionLocked(sessionID, now)
	candidate := make(map[string]struct{}, len(b.taints)+len(taints))
	for k := range b.taints {
		candidate[k] = struct{}{}
	}
	for _, t := range taints {
		if t == "" {
			continue
		}
		candidate[t] = struct{}{}
	}
	if len(candidate) > s.cfg.MaxTaints {
		return nil, fmt.Errorf("%w: %d exceeds max_taints %d", ErrTaintsQuotaExceeded, len(candidate), s.cfg.MaxTaints)
	}
	b.taints = candidate
	b.lastAccess = now
	return sortedTaints(b.taints), nil
}

// DeleteSession immediately removes all state and taints for sessionID.
func (s *StateStore) DeleteSession(sessionID string) {
	s.mu.Lock()
	delete(s.sessions, sessionID)
	s.mu.Unlock()
}

// SweepExpired removes sessions inactive longer than session_idle_ttl.
func (s *StateStore) SweepExpired(now time.Time) {
	s.mu.Lock()
	s.sweepExpiredLocked(now)
	s.mu.Unlock()
}

// SessionCount returns the number of active sessions in memory (for tests/metrics).
func (s *StateStore) SessionCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

func (s *StateStore) getOrCreateSessionLocked(sessionID string, now time.Time) *sessionBucket {
	b, ok := s.sessions[sessionID]
	if !ok {
		b = &sessionBucket{
			taints:     make(map[string]struct{}),
			namespaces: make(map[string]map[string]json.RawMessage),
			lastAccess: now,
		}
		s.sessions[sessionID] = b
	}
	return b
}

func (s *StateStore) sweepExpiredLocked(now time.Time) {
	if s.cfg.SessionIdleTTL <= 0 {
		return
	}
	for sid, b := range s.sessions {
		if now.Sub(b.lastAccess) > s.cfg.SessionIdleTTL {
			delete(s.sessions, sid)
		}
	}
}

func (s *StateStore) checkNamespaceQuotas(ns map[string]json.RawMessage) error {
	if len(ns) > s.cfg.MaxStateKeys {
		return fmt.Errorf("%w: key count %d exceeds max_state_keys %d", ErrStateQuotaExceeded, len(ns), s.cfg.MaxStateKeys)
	}
	totalBytes := 0
	for k, v := range ns {
		totalBytes += len(k) + len(v)
	}
	if totalBytes > s.cfg.MaxStateBytes {
		return fmt.Errorf("%w: total bytes %d exceeds max_state_bytes %d", ErrStateQuotaExceeded, totalBytes, s.cfg.MaxStateBytes)
	}
	return nil
}

func cloneNamespace(ns map[string]json.RawMessage) map[string]json.RawMessage {
	if len(ns) == 0 {
		return nil
	}
	out := make(map[string]json.RawMessage, len(ns))
	for k, v := range ns {
		out[k] = slices.Clone(v)
	}
	return out
}

func sortedTaints(taints map[string]struct{}) []string {
	if len(taints) == 0 {
		return nil
	}
	out := make([]string, 0, len(taints))
	for t := range taints {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}
