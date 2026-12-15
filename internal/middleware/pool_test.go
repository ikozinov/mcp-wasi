package middleware_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/abi"
	"github.com/ikozinov/mcp-wasi/internal/middleware"
	"github.com/ikozinov/mcp-wasi/internal/policy"
)

func loadEvilMWWasm(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join("..", "..", "dist", "fixtures", "evil-mw.wasm")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read evil-mw.wasm (run `task build-fixtures`): %v", err)
	}
	return raw
}

func basePoolLimits() policy.EffectiveMiddlewareLimits {
	return policy.EffectiveMiddlewareLimits{
		InitMode:        policy.MiddlewareInitModeLazy,
		MinWarm:         0,
		PoolSize:        4,
		IdleTimeout:     5 * time.Minute,
		MaxMemoryMB:     64,
		RecycleMemoryMB: 32,
		CallTimeout:     5 * time.Second,
		DrainTimeout:    5 * time.Second,
	}
}

func TestInstancePoolLazyAndWarmupModes(t *testing.T) {
	ctx := t.Context()
	wasmBytes := loadEvilMWWasm(t)
	hooks := []string{"filter_tools", "pre_call", "post_call"}

	t.Run("lazy default creates 0 instances until first Execute", func(t *testing.T) {
		pool := middleware.NewInstancePool(wasmBytes, middleware.PoolConfig{
			InstanceID:      "lazy-pool",
			Limits:          basePoolLimits(),
			EffectiveConfig: json.RawMessage(`{"fail_init":true}`),
			DeclaredHooks:   hooks,
		})
		defer func() { _ = pool.DrainAndClose(ctx, time.Second) }()

		st := pool.Stats()
		if st.Created != 0 || st.Idle != 0 {
			t.Fatalf("expected 0 instances on lazy start, got %+v", st)
		}

		// First call triggers lazy mw_init and fails because fail_init=true.
		_, err := pool.Execute(ctx, abi.ExportMWPreCall, abi.MWCallEnvelope{CallID: "c1"})
		if err == nil {
			t.Fatal("expected lazy mw_init failure")
		}
		if st2 := pool.Stats(); st2.Created != 0 || st2.Poisoned == 0 {
			t.Fatalf("expected poisoned failed init not to remain in pool, got %+v", st2)
		}
	})

	t.Run("Warmup with min_warm=0 verifies and closes probe instance", func(t *testing.T) {
		pool := middleware.NewInstancePool(wasmBytes, middleware.PoolConfig{
			InstanceID:      "eager-probe",
			Limits:          basePoolLimits(),
			EffectiveConfig: json.RawMessage(`{"mode":"passthrough"}`),
			DeclaredHooks:   hooks,
		})
		defer func() { _ = pool.DrainAndClose(ctx, time.Second) }()

		if err := pool.Warmup(ctx); err != nil {
			t.Fatalf("Warmup: %v", err)
		}
		if st := pool.Stats(); st.Created != 0 || st.Idle != 0 {
			t.Fatalf("expected 0 retained instances when min_warm=0, got %+v", st)
		}
	})

	t.Run("Warmup with min_warm=2 retains 2 idle instances", func(t *testing.T) {
		lim := basePoolLimits()
		lim.MinWarm = 2
		lim.PoolSize = 4
		pool := middleware.NewInstancePool(wasmBytes, middleware.PoolConfig{
			InstanceID:      "min-warm-2",
			Limits:          lim,
			EffectiveConfig: json.RawMessage(`{"mode":"passthrough"}`),
			DeclaredHooks:   hooks,
		})
		defer func() { _ = pool.DrainAndClose(ctx, time.Second) }()

		if err := pool.Warmup(ctx); err != nil {
			t.Fatalf("Warmup: %v", err)
		}
		if st := pool.Stats(); st.Created != 2 || st.Idle != 2 {
			t.Fatalf("expected 2 warm idle instances, got %+v", st)
		}
	})
}

func TestInstancePoolConcurrencyBackpressurePoisonAndRecycle(t *testing.T) {
	ctx := t.Context()
	wasmBytes := loadEvilMWWasm(t)
	hooks := []string{"filter_tools", "pre_call", "post_call"}

	t.Run("concurrent execution across bounded pool_size", func(t *testing.T) {
		lim := basePoolLimits()
		lim.PoolSize = 2
		lim.CallTimeout = 10 * time.Second
		pool := middleware.NewInstancePool(wasmBytes, middleware.PoolConfig{
			InstanceID:      "concurrent-pool",
			Limits:          lim,
			EffectiveConfig: json.RawMessage(`{"mode":"respond","init_prefix":"P:"}`),
			DeclaredHooks:   hooks,
		})
		defer func() { _ = pool.DrainAndClose(ctx, time.Second) }()

		var wg sync.WaitGroup
		for i := range 6 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				raw, err := pool.Execute(ctx, abi.ExportMWPreCall, abi.MWCallEnvelope{
					CallID: "c",
					Tool:   "t",
				})
				if err != nil {
					t.Errorf("goroutine %d Execute failed: %v", idx, err)
					return
				}
				var v abi.MWVerdict
				if uErr := json.Unmarshal(raw, &v); uErr != nil {
					t.Errorf("goroutine %d unmarshal: %v", idx, uErr)
					return
				}
				if v.Action != abi.MWActionRespond || len(v.MutatedContent) != 1 || v.MutatedContent[0].Text != "evil-mw respond:P:t" {
					t.Errorf("goroutine %d unexpected verdict: %+v", idx, v)
				}
			}(i)
		}
		wg.Wait()

		st := pool.Stats()
		if st.Created > 2 || st.InFlight != 0 {
			t.Fatalf("expected <=2 created and 0 in-flight, got %+v", st)
		}
	})

	t.Run("backpressure timeout when pool is saturated", func(t *testing.T) {
		lim := basePoolLimits()
		lim.MinWarm = 1
		lim.PoolSize = 1
		lim.CallTimeout = 5 * time.Second
		pool := middleware.NewInstancePool(wasmBytes, middleware.PoolConfig{
			InstanceID:      "bp-pool",
			Limits:          lim,
			EffectiveConfig: json.RawMessage(`{"mode":"sleep_ms"}`),
			DeclaredHooks:   hooks,
		})
		defer func() { _ = pool.DrainAndClose(ctx, time.Second) }()

		if err := pool.Warmup(ctx); err != nil {
			t.Fatalf("Warmup: %v", err)
		}

		done := make(chan struct{})
		started := make(chan struct{})
		go func() {
			defer close(done)
			close(started)
			_, _ = pool.Execute(ctx, abi.ExportMWPreCall, abi.MWCallEnvelope{
				Args: json.RawMessage(`{"__sleep_ms":350}`),
			})
		}()
		<-started
		time.Sleep(40 * time.Millisecond)

		// Second caller times out waiting for the single busy slot.
		shortCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
		defer cancel()
		_, err := pool.Execute(shortCtx, abi.ExportMWPreCall, abi.MWCallEnvelope{
			Args: json.RawMessage(`{"__evil_mode":"passthrough"}`),
		})
		if err == nil || !strings.Contains(err.Error(), "acquire timeout") {
			t.Fatalf("expected backpressure acquire timeout, got: %v", err)
		}
		<-done
	})

	t.Run("poisoning on timeout and OOM isolates fault and recovers next call", func(t *testing.T) {
		lim := basePoolLimits()
		lim.PoolSize = 2
		lim.MaxMemoryMB = 32
		lim.RecycleMemoryMB = 16
		lim.CallTimeout = 120 * time.Millisecond
		pool := middleware.NewInstancePool(wasmBytes, middleware.PoolConfig{
			InstanceID:      "poison-pool",
			Limits:          lim,
			EffectiveConfig: json.RawMessage(`{"mode":"passthrough"}`),
			DeclaredHooks:   hooks,
		})
		defer func() { _ = pool.DrainAndClose(ctx, time.Second) }()

		if _, err := pool.Execute(ctx, abi.ExportMWPreCall, abi.MWCallEnvelope{
			Args: json.RawMessage(`{"__evil_mode":"infinite_loop"}`),
		}); err == nil {
			t.Fatal("expected infinite_loop to time out")
		}
		if _, err := pool.Execute(ctx, abi.ExportMWPreCall, abi.MWCallEnvelope{
			Args: json.RawMessage(`{"__evil_mode":"oom"}`),
		}); err == nil {
			t.Fatal("expected oom to fail")
		}
		if st := pool.Stats(); st.Poisoned < 2 || st.Idle != 0 {
			t.Fatalf("expected poisoned instances discarded, got %+v", st)
		}

		// Subsequent healthy call succeeds on a fresh instance.
		raw, err := pool.Execute(ctx, abi.ExportMWPreCall, abi.MWCallEnvelope{
			Args: json.RawMessage(`{"__evil_mode":"respond"}`),
			Tool: "ok",
		})
		if err != nil {
			t.Fatalf("healthy Execute after poison failed: %v", err)
		}
		var v abi.MWVerdict
		_ = json.Unmarshal(raw, &v)
		if v.Action != abi.MWActionRespond {
			t.Fatalf("unexpected verdict: %+v", v)
		}
	})

	t.Run("recycles instance exceeding recycle_memory_mb", func(t *testing.T) {
		lim := basePoolLimits()
		lim.PoolSize = 2
		lim.MaxMemoryMB = 64
		lim.RecycleMemoryMB = 8
		pool := middleware.NewInstancePool(wasmBytes, middleware.PoolConfig{
			InstanceID:      "recycle-pool",
			Limits:          lim,
			EffectiveConfig: json.RawMessage(`{"mode":"memory_bloat","recycle_alloc_mb":12}`),
			DeclaredHooks:   hooks,
		})
		defer func() { _ = pool.DrainAndClose(ctx, time.Second) }()

		if _, err := pool.Execute(ctx, abi.ExportMWPreCall, abi.MWCallEnvelope{Tool: "t"}); err != nil {
			t.Fatalf("memory_bloat Execute failed: %v", err)
		}
		st := pool.Stats()
		if st.Recycled == 0 || st.Idle != 0 || st.Created != 0 {
			t.Fatalf("expected bloated instance to be recycled, got %+v", st)
		}
	})

	t.Run("evicts idle instances above min_warm after idle_timeout", func(t *testing.T) {
		lim := basePoolLimits()
		lim.MinWarm = 1
		lim.PoolSize = 3
		lim.IdleTimeout = 60 * time.Millisecond
		pool := middleware.NewInstancePool(wasmBytes, middleware.PoolConfig{
			InstanceID:      "idle-evict",
			Limits:          lim,
			EffectiveConfig: json.RawMessage(`{"mode":"sleep_ms"}`),
			DeclaredHooks:   hooks,
		})
		defer func() { _ = pool.DrainAndClose(ctx, time.Second) }()

		// Drive 2 concurrent calls so created == 2 (> min_warm=1).
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() {
				_, _ = pool.Execute(ctx, abi.ExportMWPreCall, abi.MWCallEnvelope{
					Args: json.RawMessage(`{"__sleep_ms":30}`),
				})
			})
		}
		wg.Wait()
		if st := pool.Stats(); st.Created < 2 {
			t.Fatalf("expected >= 2 created instances, got %+v", st)
		}

		deadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(deadline) {
			st := pool.Stats()
			if st.Created == 1 && st.Evicted >= 1 {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("expected idle eviction down to min_warm=1, got %+v", pool.Stats())
	})
}
