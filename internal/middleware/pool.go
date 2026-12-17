package middleware

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
	wapi "github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"

	"github.com/ikozinov/mcp-wasi/internal/runtime"
	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

const (
	mwPagesPerMiB   uint32 = 16
	mwDeallocBudget        = 2 * time.Second
)

var defaultMWCompilationCache = wazero.NewCompilationCache()

// PoolConfig configures an InstancePool for a single verified .mcpwm revision.
type PoolConfig struct {
	InstanceID       string
	Limits           policy.EffectiveMiddlewareLimits
	EffectiveConfig  json.RawMessage
	DeclaredHooks    []string
	CompilationCache *runtime.CompilationCache
	Logger           *slog.Logger
}

// PoolStats exposes runtime counters for observability and testing.
type PoolStats struct {
	Created  int
	Idle     int
	InFlight int
	Recycled uint64
	Poisoned uint64
	Evicted  uint64
}

type mwInstance struct {
	mod        wapi.Module
	lastUsed   time.Time
	activeDone atomic.Pointer[<-chan struct{}]
}

func (i *mwInstance) withActiveDone(ctx context.Context) func() {
	done := ctx.Done()
	prev := i.activeDone.Swap(&done)
	return func() {
		i.activeDone.Store(prev)
	}
}

func (i *mwInstance) nanosleep(ns int64) {
	if ns <= 0 {
		return
	}
	timer := time.NewTimer(time.Duration(ns))
	defer timer.Stop()
	if donePtr := i.activeDone.Load(); donePtr != nil && *donePtr != nil {
		select {
		case <-timer.C:
		case <-*donePtr:
		}
		return
	}
	<-timer.C
}

// InstancePool manages a bounded, lazily-initialized pool of wazero Reactor
// instances for one verified .mcpwm bundle revision.
type InstancePool struct {
	cfg       PoolConfig
	wasmBytes []byte
	logger    *slog.Logger

	compileMu     sync.Mutex
	compiledReady atomic.Bool
	rt            wazero.Runtime
	compiled      wazero.CompiledModule

	mu          sync.Mutex
	closed      bool
	created     int
	inFlight    int
	seq         uint64
	free        []*mwInstance
	notifyCh    chan struct{}
	reaperStop  chan struct{}
	reaperOnce  sync.Once
	describeOK  bool
	inFlightWG  sync.WaitGroup
	recycledCnt uint64
	poisonedCnt uint64
	evictedCnt  uint64
}

// NewInstancePool constructs a lazy InstancePool (0 Wasm instances allocated until
// Warmup or the first Execute call).
func NewInstancePool(wasmBytes []byte, cfg PoolConfig) *InstancePool {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Limits.PoolSize <= 0 {
		cfg.Limits = policy.DefaultEffectiveMiddlewareLimits()
	}
	return &InstancePool{
		cfg:       cfg,
		wasmBytes: wasmBytes,
		logger:    logger,
		notifyCh:  make(chan struct{}),
	}
}

// Stats returns a point-in-time snapshot of pool counters.
func (p *InstancePool) Stats() PoolStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return PoolStats{
		Created:  p.created,
		Idle:     len(p.free),
		InFlight: p.inFlight,
		Recycled: p.recycledCnt,
		Poisoned: p.poisonedCnt,
		Evicted:  p.evictedCnt,
	}
}

// Warmup eagerly compiles, verifies mw_describe.Hooks and mw_init, and leaves
// min_warm ready instances in the pool (or closes the probe instance when min_warm == 0).
func (p *InstancePool) Warmup(ctx context.Context) error {
	target := max(p.cfg.Limits.MinWarm, 1)
	warmed := make([]*mwInstance, 0, target)
	for range target {
		inst, err := p.createAndInitInstance(ctx)
		if err != nil {
			for _, w := range warmed {
				_ = w.mod.Close(context.WithoutCancel(ctx))
			}
			return err
		}
		warmed = append(warmed, inst)
	}

	if p.cfg.Limits.MinWarm == 0 {
		for _, w := range warmed {
			_ = w.mod.Close(context.WithoutCancel(ctx))
		}
		return nil
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		for _, w := range warmed {
			_ = w.mod.Close(context.WithoutCancel(ctx))
		}
		return errors.New("middleware pool is closed")
	}
	now := time.Now()
	for _, w := range warmed {
		w.lastUsed = now
		p.free = append(p.free, w)
		p.created++
	}
	p.ensureReaperLocked(ctx)
	p.mu.Unlock()
	return nil
}

// Execute runs exportName with JSON-encoded payload on a pooled middleware instance.
func (p *InstancePool) Execute(ctx context.Context, exportName string, payload any) ([]byte, error) {
	if !p.compiledReady.Load() {
		if _, _, err := p.ensureCompiled(ctx); err != nil {
			return nil, err
		}
	}

	callCtx, cancel := context.WithTimeout(ctx, p.cfg.Limits.CallTimeout)
	defer cancel()

	inst, err := p.acquire(callCtx)
	if err != nil {
		return nil, err
	}

	raw, execErr := invokeMiddlewareExport(callCtx, inst, exportName, payload)
	if execErr != nil {
		p.poisonInstance(ctx, inst)
		return nil, execErr
	}

	p.releaseInstance(ctx, inst)
	return raw, nil
}

func (p *InstancePool) acquire(callCtx context.Context) (*mwInstance, error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, errors.New("middleware pool is closed")
		}
		p.evictIdleLocked(callCtx, time.Now())

		if n := len(p.free); n > 0 {
			inst := p.free[n-1]
			p.free = p.free[:n-1]
			p.inFlight++
			p.inFlightWG.Add(1)
			p.mu.Unlock()
			return inst, nil
		}

		if p.created < p.cfg.Limits.PoolSize {
			p.created++
			p.inFlight++
			p.inFlightWG.Add(1)
			p.ensureReaperLocked(callCtx)
			p.mu.Unlock()

			inst, err := p.createAndInitInstance(callCtx)
			if err != nil {
				p.mu.Lock()
				p.created--
				p.inFlight--
				p.poisonedCnt++
				p.broadcastLocked()
				p.mu.Unlock()
				p.inFlightWG.Done()
				return nil, err
			}
			return inst, nil
		}

		ch := p.notifyCh
		p.mu.Unlock()

		select {
		case <-ch:
		case <-callCtx.Done():
			return nil, fmt.Errorf("middleware pool acquire timeout: %w", callCtx.Err())
		}
	}
}

func (p *InstancePool) poisonInstance(ctx context.Context, inst *mwInstance) {
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mwDeallocBudget)
	defer cancel()
	_ = inst.mod.Close(closeCtx)

	p.mu.Lock()
	p.created--
	p.inFlight--
	p.poisonedCnt++
	p.broadcastLocked()
	p.mu.Unlock()
	p.inFlightWG.Done()
}

func (p *InstancePool) releaseInstance(ctx context.Context, inst *mwInstance) {
	memBytes := uint64(0)
	if mem := inst.mod.Memory(); mem != nil {
		memBytes = uint64(mem.Size())
	}
	recycleBytes := uint64(p.cfg.Limits.RecycleMemoryMB) * 1024 * 1024

	p.mu.Lock()
	shouldRecycle := p.closed || (recycleBytes > 0 && memBytes > recycleBytes)
	if shouldRecycle {
		p.created--
		p.inFlight--
		if !p.closed {
			p.recycledCnt++
		}
		p.broadcastLocked()
		p.mu.Unlock()
		p.inFlightWG.Done()

		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mwDeallocBudget)
		defer cancel()
		_ = inst.mod.Close(closeCtx)
		if memBytes > recycleBytes {
			p.logger.DebugContext(ctx, "recycled middleware instance exceeding memory threshold",
				"instance_id", p.cfg.InstanceID,
				"memory_bytes", memBytes,
				"recycle_threshold_bytes", recycleBytes,
			)
		}
		return
	}

	inst.lastUsed = time.Now()
	p.free = append(p.free, inst)
	p.inFlight--
	p.broadcastLocked()
	p.mu.Unlock()
	p.inFlightWG.Done()
}

func (p *InstancePool) evictIdleLocked(ctx context.Context, now time.Time) {
	if p.cfg.Limits.IdleTimeout <= 0 || len(p.free) == 0 {
		return
	}
	kept := p.free[:0]
	for _, inst := range p.free {
		excess := p.created > p.cfg.Limits.MinWarm
		if excess && now.Sub(inst.lastUsed) > p.cfg.Limits.IdleTimeout {
			p.created--
			p.evictedCnt++
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mwDeallocBudget)
			_ = inst.mod.Close(closeCtx)
			cancel()
			continue
		}
		kept = append(kept, inst)
	}
	p.free = kept
}

func (p *InstancePool) broadcastLocked() {
	close(p.notifyCh)
	p.notifyCh = make(chan struct{})
}

func (p *InstancePool) ensureReaperLocked(ctx context.Context) {
	if p.cfg.Limits.IdleTimeout <= 0 {
		return
	}
	reaperCtx := context.WithoutCancel(ctx)
	p.reaperOnce.Do(func() {
		stop := make(chan struct{})
		p.reaperStop = stop
		interval := min(max(p.cfg.Limits.IdleTimeout/2, 20*time.Millisecond), 10*time.Second)
		go p.runIdleReaper(reaperCtx, interval, stop)
	})
}

func (p *InstancePool) runIdleReaper(ctx context.Context, interval time.Duration, stop <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				return
			}
			p.evictIdleLocked(ctx, now)
			p.mu.Unlock()
		}
	}
}

func (p *InstancePool) ensureCompiled(ctx context.Context) (wazero.Runtime, wazero.CompiledModule, error) {
	p.compileMu.Lock()
	defer p.compileMu.Unlock()

	if p.compiled != nil {
		return p.rt, p.compiled, nil
	}
	compileCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	compCache := defaultMWCompilationCache
	if p.cfg.CompilationCache != nil {
		compCache = p.cfg.CompilationCache.Raw()
	}
	maxPages := p.cfg.Limits.MaxMemoryMB * mwPagesPerMiB
	rtCfg := wazero.NewRuntimeConfig().
		WithCompilationCache(compCache).
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(maxPages)
	rt := wazero.NewRuntimeWithConfig(compileCtx, rtCfg)

	if _, err := wasi_snapshot_preview1.Instantiate(compileCtx, rt); err != nil {
		_ = rt.Close(context.WithoutCancel(ctx))
		return nil, nil, fmt.Errorf("instantiate wasi_snapshot_preview1: %w", err)
	}
	if err := instantiateMWHostModule(compileCtx, rt, p.cfg.InstanceID, p.logger); err != nil {
		_ = rt.Close(context.WithoutCancel(ctx))
		return nil, nil, fmt.Errorf("instantiate mcpwasi log host module: %w", err)
	}
	compiled, err := rt.CompileModule(compileCtx, p.wasmBytes)
	if err != nil {
		_ = rt.Close(context.WithoutCancel(ctx))
		return nil, nil, fmt.Errorf("compile middleware wasm: %w", err)
	}
	p.rt = rt
	p.compiled = compiled
	p.compiledReady.Store(true)
	return p.rt, p.compiled, nil
}

func (p *InstancePool) createAndInitInstance(ctx context.Context) (*mwInstance, error) {
	rt, compiled, err := p.ensureCompiled(ctx)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	p.seq++
	seq := p.seq
	needDescribe := !p.describeOK
	p.mu.Unlock()

	inst := &mwInstance{}
	modCfg := wazero.NewModuleConfig().
		WithName(fmt.Sprintf("%s-%d", p.cfg.InstanceID, seq)).
		WithStartFunctions(abi.ExportInitialize).
		WithSysWalltime().
		WithSysNanotime().
		WithNanosleep(inst.nanosleep).
		WithRandSource(rand.Reader).
		WithStdout(io.Discard).
		WithStderr(io.Discard)

	initCtx, cancel := context.WithTimeout(ctx, p.cfg.Limits.CallTimeout)
	defer cancel()
	defer inst.withActiveDone(initCtx)()

	mod, err := rt.InstantiateModule(initCtx, compiled, modCfg)
	if err != nil {
		return nil, fmt.Errorf("instantiate middleware reactor: %w", err)
	}
	inst.mod = mod

	cleanup := true
	defer func() {
		if cleanup {
			_ = mod.Close(context.WithoutCancel(ctx))
		}
	}()

	if err := verifyMWABIVersion(initCtx, mod); err != nil {
		return nil, err
	}
	if needDescribe {
		if err := p.verifyMWDescribe(initCtx, inst); err != nil {
			return nil, err
		}
		p.mu.Lock()
		p.describeOK = true
		p.mu.Unlock()
	}
	if err := p.initInstance(initCtx, inst); err != nil {
		return nil, err
	}

	cleanup = false
	inst.lastUsed = time.Now()
	return inst, nil
}

func verifyMWABIVersion(ctx context.Context, mod wapi.Module) error {
	fn := mod.ExportedFunction(abi.ExportMWABIVersion)
	if fn == nil {
		return fmt.Errorf("missing export %s", abi.ExportMWABIVersion)
	}
	res, err := fn.Call(ctx)
	if err != nil {
		return fmt.Errorf("call %s: %w", abi.ExportMWABIVersion, err)
	}
	if len(res) != 1 || wapi.DecodeU32(res[0]) != abi.MiddlewareABIVersion {
		return errors.New("unsupported middleware ABI version")
	}
	return nil
}

func (p *InstancePool) verifyMWDescribe(ctx context.Context, inst *mwInstance) error {
	raw, err := invokeMiddlewareExport(ctx, inst, abi.ExportMWDescribe, nil)
	if err != nil {
		return fmt.Errorf("call %s: %w", abi.ExportMWDescribe, err)
	}
	var desc abi.MWDescribeResponse
	if err := json.Unmarshal(raw, &desc); err != nil {
		return fmt.Errorf("unmarshal MWDescribeResponse: %w", err)
	}
	got := slices.Clone(desc.Hooks)
	want := slices.Clone(p.cfg.DeclaredHooks)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return fmt.Errorf("mw_describe hooks %v do not match signed manifest middleware.hooks %v", desc.Hooks, p.cfg.DeclaredHooks)
	}
	return nil
}

func (p *InstancePool) initInstance(ctx context.Context, inst *mwInstance) error {
	req := abi.MWInitRequest{
		InstanceID: p.cfg.InstanceID,
		Config:     p.cfg.EffectiveConfig,
	}
	raw, err := invokeMiddlewareExport(ctx, inst, abi.ExportMWInit, req)
	if err != nil {
		return fmt.Errorf("call %s: %w", abi.ExportMWInit, err)
	}
	var resp abi.MWInitResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("unmarshal MWInitResponse: %w", err)
	}
	if !resp.OK {
		return fmt.Errorf("mw_init failed: %s", resp.Error)
	}
	return nil
}

func invokeMiddlewareExport(ctx context.Context, inst *mwInstance, exportName string, payload any) ([]byte, error) {
	fn := inst.mod.ExportedFunction(exportName)
	if fn == nil {
		return nil, fmt.Errorf("export %s not found", exportName)
	}
	allocFn := inst.mod.ExportedFunction(abi.ExportAlloc)
	deallocFn := inst.mod.ExportedFunction(abi.ExportDealloc)
	if allocFn == nil || deallocFn == nil {
		return nil, errors.New("missing mcp_alloc/mcp_dealloc exports")
	}

	defer inst.withActiveDone(ctx)()

	var args []uint64
	if payload != nil {
		reqBytes, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("marshal %s request: %w", exportName, err)
		}
		ptr, size, err := mwAllocAndWrite(ctx, inst.mod, allocFn, reqBytes)
		if err != nil {
			return nil, err
		}
		defer mwSafeDealloc(ctx, inst, deallocFn, ptr, size)
		args = []uint64{wapi.EncodeU32(ptr), wapi.EncodeU32(size)}
	}

	results, err := fn.Call(ctx, args...)
	if err != nil {
		return nil, fmt.Errorf("wasm call %s failed: %w", exportName, err)
	}
	if len(results) != 1 {
		return nil, fmt.Errorf("unexpected result count from %s: %d", exportName, len(results))
	}
	respPtr, respSize := abi.UnpackPtrLen(results[0])
	if respPtr == 0 && respSize == 0 {
		return nil, nil
	}
	defer mwSafeDealloc(ctx, inst, deallocFn, respPtr, respSize)

	rawResp, ok := inst.mod.Memory().Read(respPtr, respSize)
	if !ok {
		return nil, fmt.Errorf("invalid guest response pointer from %s", exportName)
	}
	out := make([]byte, len(rawResp))
	copy(out, rawResp)
	return out, nil
}

func mwAllocAndWrite(ctx context.Context, mod wapi.Module, allocFn wapi.Function, data []byte) (uint32, uint32, error) {
	size := uint32(len(data)) //nolint:gosec // JSON ABI payloads are bounded well below MaxUint32
	if size == 0 {
		return 0, 0, nil
	}
	res, err := allocFn.Call(ctx, wapi.EncodeU32(size))
	if err != nil {
		return 0, 0, fmt.Errorf("mcp_alloc(%d): %w", size, err)
	}
	ptr := wapi.DecodeU32(res[0])
	if ptr == 0 || !mod.Memory().Write(ptr, data) {
		return 0, 0, fmt.Errorf("failed writing %d bytes to guest ptr %d", size, ptr)
	}
	return ptr, size, nil
}

func mwSafeDealloc(ctx context.Context, inst *mwInstance, deallocFn wapi.Function, ptr, size uint32) {
	if ptr == 0 || inst.mod == nil || inst.mod.IsClosed() {
		return
	}
	deallocCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mwDeallocBudget)
	defer cancel()
	defer inst.withActiveDone(deallocCtx)()
	_, _ = deallocFn.Call(deallocCtx, wapi.EncodeU32(ptr), wapi.EncodeU32(size))
}

func instantiateMWHostModule(ctx context.Context, rt wazero.Runtime, instanceID string, logger *slog.Logger) error {
	builder := rt.NewHostModuleBuilder(abi.HostModuleName)
	builder.NewFunctionBuilder().
		WithGoModuleFunction(wapi.GoModuleFunc(func(fnCtx context.Context, mod wapi.Module, stack []uint64) {
			level := wapi.DecodeU32(stack[0])
			msgPtr := wapi.DecodeU32(stack[1])
			msgLen := wapi.DecodeU32(stack[2])
			raw, ok := mod.Memory().Read(msgPtr, msgLen)
			if !ok {
				return
			}
			msg := string(raw)
			switch level {
			case abi.LogDebug:
				logger.DebugContext(fnCtx, "middleware log", "instance_id", instanceID, "msg", msg)
			case abi.LogWarn:
				logger.WarnContext(fnCtx, "middleware log", "instance_id", instanceID, "msg", msg)
			case abi.LogError:
				logger.ErrorContext(fnCtx, "middleware log", "instance_id", instanceID, "msg", msg)
			default:
				logger.InfoContext(fnCtx, "middleware log", "instance_id", instanceID, "msg", msg)
			}
		}), []wapi.ValueType{wapi.ValueTypeI32, wapi.ValueTypeI32, wapi.ValueTypeI32}, nil).
		Export(abi.ImportLog)

	_, err := builder.Instantiate(ctx)
	return err
}

// DrainAndClose stops accepting new executions, waits for in-flight calls up to
// drainTimeout, and closes all pooled instances and the wazero Runtime.
func (p *InstancePool) DrainAndClose(ctx context.Context, drainTimeout time.Duration) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.broadcastLocked()
	free := p.free
	p.free = nil
	stop := p.reaperStop
	p.mu.Unlock()

	if stop != nil {
		close(stop)
	}

	done := make(chan struct{})
	go func() {
		p.inFlightWG.Wait()
		close(done)
	}()

	if drainTimeout <= 0 {
		drainTimeout = 10 * time.Second
	}
	timer := time.NewTimer(drainTimeout)
	defer timer.Stop()

	select {
	case <-done:
	case <-timer.C:
		p.logger.WarnContext(ctx, "middleware pool drain timeout elapsed",
			"instance_id", p.cfg.InstanceID,
			"drain_timeout", drainTimeout.String(),
		)
	}

	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, inst := range free {
		_ = inst.mod.Close(closeCtx)
	}

	p.compileMu.Lock()
	rt := p.rt
	p.rt = nil
	p.compiled = nil
	p.compileMu.Unlock()

	if rt != nil {
		return rt.Close(closeCtx)
	}
	return nil
}
