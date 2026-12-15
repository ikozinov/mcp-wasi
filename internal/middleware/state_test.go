package middleware_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/middleware"
	"github.com/ikozinov/mcp-wasi/internal/policy"
)

func TestStateStoreIsolationQuotasTaintsAndTTL(t *testing.T) {
	t.Parallel()

	store := middleware.NewStateStore(policy.EffectiveStatePolicy{
		MaxStateBytes:  64,
		MaxStateKeys:   3,
		MaxTaints:      3,
		SessionIdleTTL: 100 * time.Millisecond,
	})

	// Isolation across session_id and instance_id.
	if err := store.ApplyPatch("s1", "inst_a", map[string]json.RawMessage{"k": json.RawMessage(`"a1"`)}); err != nil {
		t.Fatalf("ApplyPatch s1/inst_a: %v", err)
	}
	if err := store.ApplyPatch("s1", "inst_b", map[string]json.RawMessage{"k": json.RawMessage(`"b1"`)}); err != nil {
		t.Fatalf("ApplyPatch s1/inst_b: %v", err)
	}
	if err := store.ApplyPatch("s2", "inst_a", map[string]json.RawMessage{"k": json.RawMessage(`"a2"`)}); err != nil {
		t.Fatalf("ApplyPatch s2/inst_a: %v", err)
	}

	st1a, _ := store.Snapshot("s1", "inst_a")
	st1b, _ := store.Snapshot("s1", "inst_b")
	st2a, _ := store.Snapshot("s2", "inst_a")
	if string(st1a["k"]) != `"a1"` || string(st1b["k"]) != `"b1"` || string(st2a["k"]) != `"a2"` {
		t.Fatalf("namespace isolation broken: s1a=%v s1b=%v s2a=%v", st1a, st1b, st2a)
	}

	// Snapshot returns deep copy: mutating returned map does not corrupt store.
	st1a["k"] = json.RawMessage(`"tampered"`)
	st1aAgain, _ := store.Snapshot("s1", "inst_a")
	if string(st1aAgain["k"]) != `"a1"` {
		t.Fatal("expected Snapshot to return deep copy")
	}

	// Delete via JSON null.
	if err := store.ApplyPatch("s1", "inst_b", map[string]json.RawMessage{"k": json.RawMessage(`null`)}); err != nil {
		t.Fatalf("ApplyPatch null delete: %v", err)
	}
	if stDel, _ := store.Snapshot("s1", "inst_b"); len(stDel) != 0 {
		t.Fatalf("expected key to be deleted, got %v", stDel)
	}

	// Transactional rollback on byte quota overflow.
	huge := json.RawMessage(`"` + strings.Repeat("x", 80) + `"`)
	err := store.ApplyPatch("s1", "inst_a", map[string]json.RawMessage{
		"k":   json.RawMessage(`"updated"`),
		"big": huge,
	})
	if !errors.Is(err, middleware.ErrStateQuotaExceeded) {
		t.Fatalf("expected ErrStateQuotaExceeded, got: %v", err)
	}
	stAfterFail, _ := store.Snapshot("s1", "inst_a")
	if string(stAfterFail["k"]) != `"a1"` || len(stAfterFail) != 1 {
		t.Fatalf("expected transactional rollback on quota overflow, got %v", stAfterFail)
	}

	// Key count quota overflow.
	err = store.ApplyPatch("s1", "inst_a", map[string]json.RawMessage{
		"k2": json.RawMessage(`1`),
		"k3": json.RawMessage(`2`),
		"k4": json.RawMessage(`3`),
	})
	if !errors.Is(err, middleware.ErrStateQuotaExceeded) {
		t.Fatalf("expected ErrStateQuotaExceeded for keys, got: %v", err)
	}

	// Monotonic taints + quota.
	taints, err := store.AddTaints("s1", []string{"untrusted", "pii"})
	if err != nil || !slices.Equal(taints, []string{"pii", "untrusted"}) {
		t.Fatalf("unexpected AddTaints: %v err=%v", taints, err)
	}
	taints, err = store.AddTaints("s1", []string{"pii", "secret"})
	if err != nil || !slices.Equal(taints, []string{"pii", "secret", "untrusted"}) {
		t.Fatalf("expected monotonic append-only taints, got %v err=%v", taints, err)
	}
	if _, err = store.AddTaints("s1", []string{"fourth"}); !errors.Is(err, middleware.ErrTaintsQuotaExceeded) {
		t.Fatalf("expected ErrTaintsQuotaExceeded, got: %v", err)
	}

	// DeleteSession removes state and taints.
	store.DeleteSession("s2")
	if st2After, _ := store.Snapshot("s2", "inst_a"); len(st2After) != 0 {
		t.Fatalf("expected deleted session to be empty, got %v", st2After)
	}

	// TTL sweep removes idle sessions.
	time.Sleep(120 * time.Millisecond)
	store.SweepExpired(time.Now())
	if store.SessionCount() != 0 {
		t.Fatalf("expected all expired sessions swept, got count=%d", store.SessionCount())
	}
}

func TestStateStoreConcurrentRace(t *testing.T) {
	t.Parallel()
	store := middleware.NewStateStore(policy.EffectiveStatePolicy{
		MaxStateBytes:  64 * 1024,
		MaxStateKeys:   256,
		MaxTaints:      64,
		SessionIdleTTL: time.Minute,
	})

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sid := fmt.Sprintf("sess-%d", id%4)
			for j := range 20 {
				_ = store.ApplyPatch(sid, "inst", map[string]json.RawMessage{
					fmt.Sprintf("k-%d-%d", id, j): json.RawMessage(`true`),
				})
				_, _ = store.AddTaints(sid, []string{fmt.Sprintf("t-%d", id)})
				_, _ = store.Snapshot(sid, "inst")
			}
		}(i)
	}
	wg.Wait()
}
