package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
)

const (
	defaultMaxFileBytes    int64 = 32 * 1024 * 1024
	defaultMaxSessionBytes int64 = 128 * 1024 * 1024
)

// FileSpillConfig configures FileSpillStore.
type FileSpillConfig struct {
	HostDir         string
	GuestPrefix     string
	MaxFileBytes    int64
	MaxSessionBytes int64
	PreviewBytes    int
	Logger          *slog.Logger
}

// FileSpillStore materializes spilled artifacts into a root-confined host directory
// using os.Root, atomic temp+rename writes (0600), per-session quotas, and guest_prefix mapping.
type FileSpillStore struct {
	cfg    FileSpillConfig
	root   *os.Root
	logger *slog.Logger

	mu   sync.Mutex
	used map[string]int64
}

// NewFileSpillStore creates HostDir (mode 0700) if absent and opens a root-confined FileSpillStore.
func NewFileSpillStore(cfg FileSpillConfig) (*FileSpillStore, error) {
	hostDir := strings.TrimSpace(cfg.HostDir)
	if hostDir == "" {
		return nil, errors.New("FileSpillStore: host_dir is required")
	}
	cleanHostDir := filepath.Clean(hostDir)
	if err := os.MkdirAll(cleanHostDir, 0o700); err != nil {
		return nil, fmt.Errorf("create spill host_dir %q: %w", cleanHostDir, err)
	}
	root, err := os.OpenRoot(cleanHostDir)
	if err != nil {
		return nil, fmt.Errorf("open spill root %q: %w", cleanHostDir, err)
	}

	cfg.HostDir = cleanHostDir
	cfg.GuestPrefix = normalizeGuestPrefix(cfg.GuestPrefix)
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = defaultMaxFileBytes
	}
	if cfg.MaxSessionBytes <= 0 {
		cfg.MaxSessionBytes = defaultMaxSessionBytes
	}
	if cfg.PreviewBytes <= 0 {
		cfg.PreviewBytes = defaultPreviewBytes
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &FileSpillStore{
		cfg:    cfg,
		root:   root,
		logger: logger,
		used:   make(map[string]int64),
	}, nil
}

func normalizeGuestPrefix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ".artifacts"
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." {
		return ".artifacts"
	}
	return cleaned
}

// Spill implements WorkspaceSpillStore by delegating to SpillWithArtifacts.
func (s *FileSpillStore) Spill(ctx context.Context, req SpillRequest) (abi.CallToolResponse, error) {
	res, err := s.SpillWithArtifacts(ctx, req)
	return res.Response, err
}

// SpillWithArtifacts persists eligible payloads under <session>/<module>/<call>-<name>
// inside os.Root and returns compact preview Content + PersistedArtifact metadata.
func (s *FileSpillStore) SpillWithArtifacts(ctx context.Context, req SpillRequest) (SpillResult, error) {
	payloads, hasMustPersist, fromGuestArtifacts, err := collectSpillPayloads(req)
	previewBytes := effectivePreviewBytes(req.Rule.PreviewBytes, s.cfg.PreviewBytes)
	if err != nil {
		return formatDegradedSpillResult(req, nil, hasMustPersist, previewBytes, err.Error()), nil
	}
	if len(payloads) == 0 {
		resp := req.Response
		resp.Artifacts = nil
		return SpillResult{Response: resp}, nil
	}

	sessionSlug := sanitizeSlug(req.SessionID, "default")
	moduleSlug := sanitizeSlug(req.ModuleID, "module")
	callSlug := sanitizeSlug(req.CallID, "call")

	totalBytes, quotaReason := s.checkAndReserveQuota(sessionSlug, payloads)
	if quotaReason != "" {
		s.logger.WarnContext(ctx, "artifact spill quota exceeded",
			"session", sessionSlug,
			"module", moduleSlug,
			"reason", quotaReason,
		)
		return formatDegradedSpillResult(req, payloads, hasMustPersist, previewBytes, quotaReason), nil
	}

	persisted, writeErr := s.writeBatch(sessionSlug, moduleSlug, callSlug, payloads)
	if writeErr != nil {
		s.releaseQuota(sessionSlug, totalBytes)
		s.logger.WarnContext(ctx, "artifact spill write failed",
			"session", sessionSlug,
			"module", moduleSlug,
			"error", writeErr.Error(),
		)
		return formatDegradedSpillResult(req, payloads, hasMustPersist, previewBytes, writeErr.Error()), nil
	}

	resp := formatSpilledResponse(req, persisted, fromGuestArtifacts, previewBytes)
	return SpillResult{
		Response:  resp,
		Artifacts: persisted,
	}, nil
}

func (s *FileSpillStore) checkAndReserveQuota(sessionSlug string, payloads []spillPayload) (int64, string) {
	var batchBytes int64
	for _, p := range payloads {
		n := int64(len(p.data))
		if s.cfg.MaxFileBytes > 0 && n > s.cfg.MaxFileBytes {
			return 0, fmt.Sprintf("artifact %q (%d bytes) exceeds max_file_bytes (%d)", p.name, n, s.cfg.MaxFileBytes)
		}
		batchBytes += n
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.used[sessionSlug]
	if s.cfg.MaxSessionBytes > 0 && cur+batchBytes > s.cfg.MaxSessionBytes {
		return 0, fmt.Sprintf("session spill quota exceeded (%d + %d > %d max_session_bytes)", cur, batchBytes, s.cfg.MaxSessionBytes)
	}
	s.used[sessionSlug] = cur + batchBytes
	return batchBytes, ""
}

func (s *FileSpillStore) releaseQuota(sessionSlug string, delta int64) {
	if delta <= 0 {
		return
	}
	s.mu.Lock()
	if cur := s.used[sessionSlug]; cur > delta {
		s.used[sessionSlug] = cur - delta
	} else {
		delete(s.used, sessionSlug)
	}
	s.mu.Unlock()
}

func (s *FileSpillStore) writeBatch(sessionSlug, moduleSlug, callSlug string, payloads []spillPayload) ([]PersistedArtifact, error) {
	relDir := path.Join(sessionSlug, moduleSlug)
	if err := s.ensureCleanDir(sessionSlug, relDir); err != nil {
		return nil, err
	}

	persisted := make([]PersistedArtifact, 0, len(payloads))
	var createdRels []string

	rollback := func() {
		for _, rel := range createdRels {
			_ = s.root.Remove(rel)
		}
	}

	for i, p := range payloads {
		art, relPath, err := s.writeSinglePayload(relDir, callSlug, i, p)
		if err != nil {
			rollback()
			return nil, err
		}
		createdRels = append(createdRels, relPath)
		persisted = append(persisted, art)
	}
	return persisted, nil
}

func (s *FileSpillStore) ensureCleanDir(sessionSlug, relDir string) error {
	for _, check := range []string{sessionSlug, relDir} {
		info, err := s.root.Lstat(check)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlink directory component %q", check)
			}
			if !info.IsDir() {
				return fmt.Errorf("path component %q is not a directory", check)
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return s.root.MkdirAll(relDir, 0o700)
}

func (s *FileSpillStore) writeSinglePayload(relDir, callSlug string, idx int, p spillPayload) (PersistedArtifact, string, error) {
	baseName := sanitizeFileName(p.name, p.kind, p.mimeType)
	targetName := s.pickUniqueFileName(relDir, callSlug+"-"+baseName)
	dstRel := path.Join(relDir, targetName)
	tmpRel := path.Join(relDir, ".tmp-"+randomHex(8))

	f, err := s.root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return PersistedArtifact{}, "", fmt.Errorf("create temp artifact file: %w", err)
	}
	if _, wErr := f.Write(p.data); wErr != nil {
		_ = f.Close()
		_ = s.root.Remove(tmpRel)
		return PersistedArtifact{}, "", fmt.Errorf("write artifact file: %w", wErr)
	}
	if cErr := f.Close(); cErr != nil {
		_ = s.root.Remove(tmpRel)
		return PersistedArtifact{}, "", fmt.Errorf("close artifact file: %w", cErr)
	}
	if rErr := s.root.Rename(tmpRel, dstRel); rErr != nil {
		_ = s.root.Remove(tmpRel)
		return PersistedArtifact{}, "", fmt.Errorf("commit artifact file: %w", rErr)
	}

	guestPath := path.Join(s.cfg.GuestPrefix, dstRel)
	hostPath := filepath.Join(s.cfg.HostDir, filepath.FromSlash(dstRel))

	return PersistedArtifact{
		ID:        fmt.Sprintf("%s-%d", callSlug, idx+1),
		Name:      targetName,
		Kind:      p.kind,
		MIMEType:  p.mimeType,
		Bytes:     int64(len(p.data)),
		SHA256:    sha256Hex(p.data),
		GuestPath: guestPath,
		HostPath:  hostPath,
		Metadata:  maps.Clone(p.metadata),
	}, dstRel, nil
}

func (s *FileSpillStore) pickUniqueFileName(relDir, candidate string) string {
	ext := path.Ext(candidate)
	stem := strings.TrimSuffix(candidate, ext)
	name := candidate
	for suffix := 2; ; suffix++ {
		if _, err := s.root.Lstat(path.Join(relDir, name)); os.IsNotExist(err) {
			return name
		}
		name = fmt.Sprintf("%s-%d%s", stem, suffix, ext)
	}
}

// CleanupSession removes only the sanitized session subdirectory inside os.Root
// and resets the session's byte quota counter.
func (s *FileSpillStore) CleanupSession(sessionID string) error {
	sessionSlug := sanitizeSlug(sessionID, "default")
	s.mu.Lock()
	delete(s.used, sessionSlug)
	s.mu.Unlock()
	if err := s.root.RemoveAll(sessionSlug); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Close closes the underlying os.Root handle.
func (s *FileSpillStore) Close() error {
	if s.root == nil {
		return nil
	}
	return s.root.Close()
}

func effectivePreviewBytes(rulePreview, cfgPreview int) int {
	if rulePreview > 0 {
		return rulePreview
	}
	if cfgPreview > 0 {
		return cfgPreview
	}
	return defaultPreviewBytes
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
