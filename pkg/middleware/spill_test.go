package middleware_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/middleware"
)

func TestFileSpillStoreSecurityAndQuotas(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("TC-SEC-04 path traversal, NUL, leading dots, and symlink escape blocked", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		secretHostDir := filepath.Join(base, "secret-host-123", "ws", ".artifacts")
		outsideTarget := filepath.Join(base, "outside.txt")
		if err := os.WriteFile(outsideTarget, []byte("untouched"), 0o600); err != nil {
			t.Fatal(err)
		}

		store, err := middleware.NewFileSpillStore(middleware.FileSpillConfig{
			HostDir:     secretHostDir,
			GuestPrefix: "/work/.artifacts",
		})
		if err != nil {
			t.Fatalf("NewFileSpillStore: %v", err)
		}
		defer func() { _ = store.Close() }()

		evilNames := []string{
			"../../../../etc/passwd",
			`..\..\win\evil.txt`,
			"foo\x00bar.json",
			".bashrc",
		}
		for i, name := range evilNames {
			res, spillErr := store.SpillWithArtifacts(ctx, middleware.SpillRequest{
				CallID:    "c-trav-" + string(rune('a'+i)),
				SessionID: "../sess/evil",
				ModuleID:  "mod/../evil",
				Tool:      "mod_emit",
				RawTool:   "emit",
				Rule:      middleware.SpillRule{Mode: "always", PreviewBytes: 256},
				Response: abi.CallToolResponse{
					Content: []abi.ContentBlock{{Type: "text", Text: "preview"}},
					Artifacts: []abi.Artifact{{
						Name:     name,
						Kind:     abi.ArtifactKindText,
						MIMEType: "text/plain",
						Text:     "payload-" + name,
					}},
				},
			})
			if spillErr != nil {
				t.Fatalf("SpillWithArtifacts(%q): %v", name, spillErr)
			}
			if res.Response.IsError || len(res.Artifacts) != 1 {
				t.Fatalf("unexpected result for %q: %+v", name, res)
			}
			art := res.Artifacts[0]
			// TC-SEC-05: host path must NEVER appear in LLM response text.
			llmText := res.Response.Content[0].Text
			if strings.Contains(llmText, "secret-host-123") || strings.Contains(llmText, secretHostDir) {
				t.Fatalf("host path leaked into LLM text: %s", llmText)
			}
			if !strings.HasPrefix(art.GuestPath, "/work/.artifacts/") {
				t.Fatalf("unexpected GuestPath %q", art.GuestPath)
			}
			if !strings.HasPrefix(art.HostPath, secretHostDir+string(filepath.Separator)) {
				t.Fatalf("HostPath %q escaped HostDir %q", art.HostPath, secretHostDir)
			}
			info, stErr := os.Stat(art.HostPath)
			if stErr != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 file at %q, stat=%v err=%v", art.HostPath, info, stErr)
			}
		}

		// Symlink escape planted inside HostDir must fail closed without touching outsideTarget.
		symlinkDir := filepath.Join(secretHostDir, "sym-sess")
		if symErr := os.Symlink(base, symlinkDir); symErr != nil {
			t.Fatalf("Symlink: %v", symErr)
		}
		symRes, err := store.SpillWithArtifacts(ctx, middleware.SpillRequest{
			CallID:    "c-sym",
			SessionID: "sym-sess",
			ModuleID:  "mod",
			Tool:      "mod_emit",
			RawTool:   "emit",
			Rule:      middleware.SpillRule{Mode: "always"},
			Response: abi.CallToolResponse{
				Artifacts: []abi.Artifact{{
					Name:        "escape.pdf",
					Kind:        abi.ArtifactKindBinary,
					MIMEType:    "application/pdf",
					DataBase64:  base64.StdEncoding.EncodeToString([]byte("%PDF-1.7")),
					MustPersist: true,
				}},
			},
		})
		if err != nil {
			t.Fatalf("unexpected error return: %v", err)
		}
		if !symRes.Response.IsError {
			t.Fatalf("expected IsError=true on symlink escape, got %+v", symRes)
		}
		outsideData, _ := os.ReadFile(outsideTarget)
		if string(outsideData) != "untouched" {
			t.Fatalf("outsideTarget modified: %q", string(outsideData))
		}
	})

	t.Run("TC-SEC-06 and TC-SEC-07 quota degrade vs MustPersist", func(t *testing.T) {
		t.Parallel()
		hostDir := filepath.Join(t.TempDir(), ".artifacts")
		store, err := middleware.NewFileSpillStore(middleware.FileSpillConfig{
			HostDir:         hostDir,
			GuestPrefix:     "/work/.artifacts",
			MaxFileBytes:    1024,
			MaxSessionBytes: 1536,
			PreviewBytes:    128,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = store.Close() }()

		// TC-SEC-06: MustPersist=false exceeding MaxFileBytes degrades gracefully (IsError=false).
		bigText := strings.Repeat("й", 600) // 1200 UTF-8 bytes > 1024
		degRes, err := store.SpillWithArtifacts(ctx, middleware.SpillRequest{
			CallID:    "c-deg",
			SessionID: "s1",
			ModuleID:  "mod",
			Tool:      "mod_q",
			RawTool:   "q",
			Rule:      middleware.SpillRule{Mode: "always", PreviewBytes: 128},
			Response: abi.CallToolResponse{
				Content: []abi.ContentBlock{{Type: "text", Text: bigText}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if degRes.Response.IsError || !degRes.Degraded || degRes.Warning == "" {
			t.Fatalf("expected Degrade-to-truncated result, got %+v", degRes)
		}
		txt := degRes.Response.Content[0].Text
		if !strings.Contains(txt, "[spill_warning:") {
			t.Fatalf("expected [spill_warning: ...] in degraded response, got %q", txt)
		}

		// TC-SEC-07: MustPersist=true exceeding MaxFileBytes returns IsError=true.
		binData := make([]byte, 2048)
		errRes, err := store.SpillWithArtifacts(ctx, middleware.SpillRequest{
			CallID:    "c-bin",
			SessionID: "s1",
			ModuleID:  "mod",
			Tool:      "mod_dl",
			RawTool:   "dl",
			Rule:      middleware.SpillRule{Mode: "always"},
			Response: abi.CallToolResponse{
				Artifacts: []abi.Artifact{{
					Name:        "big.pdf",
					Kind:        abi.ArtifactKindBinary,
					MIMEType:    "application/pdf",
					DataBase64:  base64.StdEncoding.EncodeToString(binData),
					MustPersist: true,
				}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !errRes.Response.IsError || len(errRes.Artifacts) != 0 {
			t.Fatalf("expected IsError=true for MustPersist overflow, got %+v", errRes)
		}
	})

	t.Run("TC-SEC-10 CleanupSession preserves sibling session and outside user files", func(t *testing.T) {
		t.Parallel()
		workDir := t.TempDir()
		userFile := filepath.Join(workDir, "notes.txt")
		if err := os.WriteFile(userFile, []byte("keep-me"), 0o600); err != nil {
			t.Fatal(err)
		}
		store, err := middleware.NewFileSpillStore(middleware.FileSpillConfig{
			HostDir:     filepath.Join(workDir, ".artifacts"),
			GuestPrefix: "/work/.artifacts",
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = store.Close() }()

		resA, _ := store.SpillWithArtifacts(ctx, middleware.SpillRequest{
			CallID:    "c1",
			SessionID: "sess-a",
			ModuleID:  "hello",
			Tool:      "hello_world",
			RawTool:   "hello_world",
			Rule:      middleware.SpillRule{Mode: "always"},
			Response:  abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: `{"ok":true}`}}},
		})
		resB, _ := store.SpillWithArtifacts(ctx, middleware.SpillRequest{
			CallID:    "c2",
			SessionID: "sess-b",
			ModuleID:  "hello",
			Tool:      "hello_world",
			RawTool:   "hello_world",
			Rule:      middleware.SpillRule{Mode: "always"},
			Response:  abi.CallToolResponse{Content: []abi.ContentBlock{{Type: "text", Text: "plain text"}}},
		})
		if len(resA.Artifacts) != 1 || resA.Artifacts[0].Name != "c1-hello_world.json" {
			t.Fatalf("expected JSON auto-detection, got %+v", resA.Artifacts)
		}
		if len(resB.Artifacts) != 1 || resB.Artifacts[0].Name != "c2-hello_world.txt" {
			t.Fatalf("expected TXT auto-detection, got %+v", resB.Artifacts)
		}

		if cErr := store.CleanupSession("sess-a"); cErr != nil {
			t.Fatalf("CleanupSession: %v", cErr)
		}
		if _, statA := os.Stat(resA.Artifacts[0].HostPath); !os.IsNotExist(statA) {
			t.Fatalf("expected sess-a artifact deleted, stat err=%v", statA)
		}
		if _, statB := os.Stat(resB.Artifacts[0].HostPath); statB != nil {
			t.Fatalf("expected sess-b artifact preserved, err=%v", statB)
		}
		if _, statUser := os.Stat(userFile); statUser != nil {
			t.Fatalf("expected user file preserved, err=%v", statUser)
		}
	})
}

func TestMCPResourceSpillStoreIsolationAndTTL(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	store := middleware.NewMCPResourceSpillStore(middleware.MCPResourceSpillConfig{
		MaxFileBytes:    1024 * 1024,
		MaxSessionBytes: 2 * 1024 * 1024,
		TTL:             5 * time.Minute,
		Now:             func() time.Time { return now },
	})

	payload := []byte("%PDF-1.7\nbinary-content\x00\x01")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	res, err := store.SpillWithArtifacts(ctx, middleware.SpillRequest{
		CallID:    "c1",
		SessionID: "sess-a",
		ModuleID:  "confluence",
		Tool:      "confluence_download_attachment",
		RawTool:   "confluence_download_attachment",
		Rule:      middleware.SpillRule{Mode: "auto"},
		Response: abi.CallToolResponse{
			Content: []abi.ContentBlock{{Type: "text", Text: `{"filename":"spec.pdf"}`}},
			Artifacts: []abi.Artifact{{
				Name:        "spec.pdf",
				Kind:        abi.ArtifactKindBinary,
				MIMEType:    "application/pdf",
				DataBase64:  base64.StdEncoding.EncodeToString(payload),
				MustPersist: true,
			}},
		},
	})
	if err != nil || res.Response.IsError || len(res.Artifacts) != 1 {
		t.Fatalf("SpillWithArtifacts failed: res=%+v err=%v", res, err)
	}
	art := res.Artifacts[0]
	if art.SHA256 != wantSHA || !strings.HasPrefix(art.URI, "mcpwasi://artifacts/") {
		t.Fatalf("unexpected artifact: %+v", art)
	}

	// TC-SEC-08: cross-session read fails closed.
	if _, handled, readErr := store.ReadResource(ctx, "sess-b", art.URI); !handled || readErr == nil {
		t.Fatalf("expected fail-closed error for sess-b, got handled=%v err=%v", handled, readErr)
	}

	// Owner session reads exact bytes.
	readResp, handled, readErr := store.ReadResource(ctx, "sess-a", art.URI)
	if !handled || readErr != nil || len(readResp.Contents) != 1 {
		t.Fatalf("owner ReadResource failed: resp=%+v handled=%v err=%v", readResp, handled, readErr)
	}
	decoded, decErr := base64.StdEncoding.DecodeString(readResp.Contents[0].BlobBase64)
	if decErr != nil || string(decoded) != string(payload) {
		t.Fatalf("decoded payload mismatch: got %q (err=%v)", decoded, decErr)
	}

	// TTL expiry evicts entry.
	now = now.Add(6 * time.Minute)
	if _, _, expErr := store.ReadResource(ctx, "sess-a", art.URI); expErr == nil {
		t.Fatal("expected expired artifact to be inaccessible")
	}
}
