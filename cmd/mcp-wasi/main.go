// Command mcp-wasi runs and manages sandboxed WASI MCP server bundles.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ikozinov/mcp-wasi/internal/bundle"
	"github.com/ikozinov/mcp-wasi/internal/mcphost"
	"github.com/ikozinov/mcp-wasi/internal/middleware"
	"github.com/ikozinov/mcp-wasi/internal/oci"
	"github.com/ikozinov/mcp-wasi/internal/policy"
	"github.com/ikozinov/mcp-wasi/internal/wasmlint"
)

func main() {
	if err := execute(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func execute(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("subcommand required (keygen, pack, verify, push, pull, inspect, run, serve)")
	}
	switch args[0] {
	case "keygen":
		return runKeygen(args[1:], stdout)
	case "pack":
		return runPack(ctx, args[1:], stdout)
	case "verify":
		return runVerify(ctx, args[1:], stdin, stdout)
	case "push":
		return runPush(ctx, args[1:], stdin, stdout)
	case "pull":
		return runPull(ctx, args[1:], stdin, stdout)
	case "inspect":
		return runInspect(ctx, args[1:], stdin, stdout)
	case "run":
		return runSingle(ctx, args[1:], stdin, stdout, stderr)
	case "serve":
		return runServe(ctx, args[1:], stdin, stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: mcp-wasi <keygen|pack|verify|push|pull|inspect|run|serve> [flags]")
}

func runKeygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	outDir := fs.String("out-dir", "./keys", "Output directory for Ed25519 keypair")
	keyID := fs.String("key-id", "local-dev", "Key identifier")
	if err := fs.Parse(args); err != nil {
		return err
	}
	privPath, pubPath, err := bundle.GenerateKeyPair(*outDir, *keyID)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Generated Ed25519 keypair (%s):\n  private: %s\n  public:  %s\n", *keyID, privPath, pubPath)
	return nil
}

func runPack(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	kind := fs.String("kind", bundle.KindTool, "Bundle kind (tool|middleware)")
	wasmPath := fs.String("wasm", "", "Path to compiled module.wasm")
	manifestPath := fs.String("manifest", "", "Path to manifest.yaml")
	configPath := fs.String("config", "", "Optional path to signed config.json (middleware only)")
	keyPath := fs.String("key", "", "Path to Ed25519 private key")
	keyID := fs.String("key-id", "local-dev", "Key identifier")
	outPath := fs.String("out", "", "Output bundle path (.mcpw or .mcpwm)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *wasmPath == "" || *manifestPath == "" || *keyPath == "" || *outPath == "" {
		return errors.New("pack requires --wasm, --manifest, --key, and --out")
	}

	privKey, err := bundle.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}

	var m bundle.Manifest
	var warnings []string
	switch *kind {
	case bundle.KindTool:
		if strings.TrimSpace(*configPath) != "" {
			return errors.New("--config is only supported with --kind middleware")
		}
		m, warnings, err = packToolBundle(ctx, *wasmPath, *manifestPath, privKey, *keyID, *outPath)
	case bundle.KindMiddleware:
		m, warnings, err = packMiddlewareBundle(ctx, *wasmPath, *manifestPath, *configPath, privKey, *keyID, *outPath)
	default:
		return fmt.Errorf("unsupported --kind %q (expected %q or %q)", *kind, bundle.KindTool, bundle.KindMiddleware)
	}
	if err != nil {
		return err
	}
	for _, w := range warnings {
		_, _ = fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	_, _ = fmt.Fprintf(stdout, "Packed %s (%s v%s, kind=%s, sha256=%s)\n", *outPath, m.Name, m.Version, m.Kind, m.WasmSHA256)
	return nil
}

func packToolBundle(
	ctx context.Context,
	wasmPath, manifestPath string,
	privKey ed25519.PrivateKey,
	keyID, outPath string,
) (bundle.Manifest, []string, error) {
	var warnings []string
	m, err := bundle.Pack(bundle.PackOptions{
		WasmPath:     wasmPath,
		ManifestPath: manifestPath,
		PrivateKey:   privKey,
		KeyID:        keyID,
		OutPath:      outPath,
		ValidateWasm: func(wasmBytes []byte) error {
			res, checkErr := wasmlint.Check(ctx, wasmBytes)
			if checkErr != nil {
				return checkErr
			}
			warnings = res.Warnings
			return nil
		},
	})
	return m, warnings, err
}

func packMiddlewareBundle(
	ctx context.Context,
	wasmPath, manifestPath, configPath string,
	privKey ed25519.PrivateKey,
	keyID, outPath string,
) (bundle.Manifest, []string, error) {
	var warnings []string
	var lintRes *wasmlint.MiddlewareLintResult
	m, err := bundle.PackMiddleware(bundle.PackMiddlewareOptions{
		WasmPath:     wasmPath,
		ManifestPath: manifestPath,
		ConfigPath:   configPath,
		PrivateKey:   privKey,
		KeyID:        keyID,
		OutPath:      outPath,
		ValidateWasm: func(wasmBytes []byte) error {
			res, checkErr := wasmlint.CheckMiddleware(ctx, wasmBytes)
			if checkErr != nil {
				return checkErr
			}
			lintRes = res
			warnings = res.Warnings
			return nil
		},
	})
	if err != nil {
		return bundle.Manifest{}, nil, err
	}
	if m.Middleware != nil {
		if hookErr := wasmlint.CheckMiddlewareHooks(lintRes, m.Middleware.Hooks); hookErr != nil {
			return bundle.Manifest{}, nil, hookErr
		}
	}
	return m, warnings, nil
}

func runVerify(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	bundlePath := fs.String("bundle", "", "Path to .mcpw bundle or oci:// reference")
	policyPath := fs.String("policy", "", "Path to policy.yaml")
	pubKeyPath := fs.String("key", "", "Path to Ed25519 public key (optional if --policy is given)")
	keyID := fs.String("key-id", "local-dev", "Key ID for --key")
	moduleID := fs.String("module", "", "Module ID in policy.yaml")
	probe := fs.Bool("probe", false, "Probe .mcpwm middleware in wazero (verify mw_describe and mw_init)")
	ociOptsFlag := registerOCIFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bundlePath == "" {
		return errors.New("verify requires --bundle")
	}
	if *policyPath == "" && *pubKeyPath == "" {
		return errors.New("verify requires --policy or --key")
	}

	trusted, loadedPolicy, err := loadTrustedAndPolicy(*policyPath, *pubKeyPath, *keyID)
	if err != nil {
		return err
	}

	bundleBytes, err := loadBundleBytesForVerify(ctx, *bundlePath, ociOptsFlag, stdin)
	if err != nil {
		return err
	}

	b, wasmSize, err := verifyBundleBytes(ctx, bundleBytes, trusted, loadedPolicy, *moduleID)
	if err != nil {
		return err
	}
	if *probe && b.Manifest.Kind == bundle.KindMiddleware {
		if probeErr := probeMiddlewareBundle(ctx, b); probeErr != nil {
			return fmt.Errorf("middleware probe failed: %w", probeErr)
		}
	}

	_, _ = fmt.Fprintf(stdout, "Verified %s (%s v%s, kind=%s, key=%s, wasm_sha256=%s, size=%d)\n",
		*bundlePath, b.Manifest.Name, b.Manifest.Version, b.Manifest.Kind, b.Signature.KeyID, b.Manifest.WasmSHA256, wasmSize)
	return nil
}

func loadBundleBytesForVerify(ctx context.Context, target string, ociOptsFlag *ociFlags, stdin io.Reader) ([]byte, error) {
	if oci.IsOCIRef(target) {
		clientOpts, err := resolveOCIClientOptions(ociOptsFlag, stdin)
		if err != nil {
			return nil, err
		}
		client, err := oci.NewClient(clientOpts)
		if err != nil {
			return nil, err
		}
		res, err := client.Pull(ctx, target)
		if err != nil {
			return nil, err
		}
		return res.BundleBytes, nil
	}
	bundleBytes, err := os.ReadFile(filepath.Clean(target))
	if err != nil {
		return nil, fmt.Errorf("read bundle: %w", err)
	}
	return bundleBytes, nil
}

func loadTrustedAndPolicy(policyPath, pubKeyPath, keyID string) (map[string]ed25519.PublicKey, *policy.Policy, error) {
	trusted := make(map[string]ed25519.PublicKey)
	if pubKeyPath != "" {
		pub, err := bundle.LoadPublicKeyFile(pubKeyPath)
		if err != nil {
			return nil, nil, err
		}
		trusted[keyID] = pub
	}

	var loadedPolicy *policy.Policy
	if policyPath != "" {
		pol, err := policy.LoadWithOptions(policyPath, policy.LoadOptions{SkipMountHostCheck: true})
		if err != nil {
			return nil, nil, err
		}
		loadedPolicy = pol
		maps.Copy(trusted, pol.ResolvedKeys)
	}
	return trusted, loadedPolicy, nil
}

func verifyBundleBytes(
	ctx context.Context,
	bundleBytes []byte,
	trusted map[string]ed25519.PublicKey,
	loadedPolicy *policy.Policy,
	moduleID string,
) (*bundle.Bundle, int, error) {
	b, err := bundle.OpenAndVerifyAny(bundleBytes, trusted)
	if err != nil {
		return nil, 0, err
	}
	switch b.Manifest.Kind {
	case bundle.KindTool:
		res, lintErr := wasmlint.Check(ctx, b.WasmBytes)
		if lintErr != nil {
			return nil, 0, fmt.Errorf("wasmlint failed: %w", lintErr)
		}
		if loadedPolicy != nil {
			if capErr := checkVerifyCapabilities(loadedPolicy, moduleID, b.Manifest); capErr != nil {
				return nil, 0, capErr
			}
		}
		return b, res.WasmSize, nil
	case bundle.KindMiddleware:
		res, lintErr := wasmlint.CheckMiddleware(ctx, b.WasmBytes)
		if lintErr != nil {
			return nil, 0, fmt.Errorf("wasmlint failed: %w", lintErr)
		}
		if b.Manifest.Middleware != nil {
			if hookErr := wasmlint.CheckMiddlewareHooks(res, b.Manifest.Middleware.Hooks); hookErr != nil {
				return nil, 0, fmt.Errorf("wasmlint failed: %w", hookErr)
			}
		}
		return b, res.WasmSize, nil
	default:
		return nil, 0, fmt.Errorf("unsupported bundle kind %q", b.Manifest.Kind)
	}
}

func probeMiddlewareBundle(ctx context.Context, b *bundle.Bundle) error {
	effectiveCfg, err := middleware.MergeConfigs(b.ConfigJSON, nil, nil)
	if err != nil {
		return err
	}
	limits := policy.DefaultEffectiveMiddlewareLimits()
	limits.InitMode = policy.MiddlewareInitModeEager
	limits.MinWarm = 0
	limits.CallTimeout = 10 * time.Second
	var hooks []string
	if b.Manifest.Middleware != nil {
		hooks = b.Manifest.Middleware.Hooks
	}
	pool := middleware.NewInstancePool(b.WasmBytes, middleware.PoolConfig{
		InstanceID:      "verify-probe",
		Limits:          limits,
		EffectiveConfig: effectiveCfg,
		DeclaredHooks:   hooks,
	})
	defer func() { _ = pool.DrainAndClose(context.WithoutCancel(ctx), 2*time.Second) }()
	return pool.Warmup(ctx)
}

func checkVerifyCapabilities(pol *policy.Policy, moduleID string, manifest bundle.Manifest) error {
	if moduleID != "" {
		mod, ok := pol.Modules[moduleID]
		if !ok {
			return fmt.Errorf("module %q not found in policy.yaml", moduleID)
		}
		return policy.CheckCapabilities(manifest, mod)
	}
	if mod, ok := pol.Modules[manifest.Name]; ok {
		return policy.CheckCapabilities(manifest, mod)
	}
	return nil
}

func newStderrLogger(stderr io.Writer, levelStr string) (*slog.Logger, error) {
	var level slog.Level
	switch strings.ToLower(strings.TrimSpace(levelStr)) {
	case "", "info":
		level = slog.LevelInfo
	case "debug":
		level = slog.LevelDebug
	default:
		return nil, fmt.Errorf("invalid --log-level %q (expected info or debug)", levelStr)
	}
	return slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level})), nil
}

func runSingle(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "Path to policy.yaml")
	moduleID := fs.String("module", "", "Module ID from policy.yaml")
	readOnly := fs.Bool("read-only", false, "Force read-only tool access across all modules")
	eagerInit := fs.Bool("eager-init", false, "Force eager mw_describe/mw_init verification of all middlewares on startup")
	logLevel := fs.String("log-level", "info", "Log level (info|debug)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *policyPath == "" || *moduleID == "" {
		return errors.New("run requires --policy and --module")
	}

	logger, err := newStderrLogger(stderr, *logLevel)
	if err != nil {
		return err
	}
	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	if *readOnly {
		pol.ApplyReadOnlyOverride()
		logger.InfoContext(ctx, "read-only override enabled for all modules")
	}
	if *eagerInit {
		pol.ApplyEagerInitOverride()
		logger.InfoContext(ctx, "eager middleware initialization enabled")
	}

	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	host, err := mcphost.NewHost(sigCtx, mcphost.Config{
		Mode:           mcphost.ModeSingle,
		Policy:         pol,
		SingleModuleID: *moduleID,
		Logger:         logger,
	})
	if err != nil {
		return err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = host.Close(shutCtx)
	}()

	err = host.ServeStdio(sigCtx, stdin, stdout)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func runServe(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "Path to policy.yaml")
	transport := fs.String("transport", "http", "Transport (http|stdio)")
	addr := fs.String("addr", "127.0.0.1:8080", "HTTP listen address")
	endpoint := fs.String("endpoint", "/mcp", "Streamable HTTP endpoint path")
	readOnly := fs.Bool("read-only", false, "Force read-only tool access across all modules")
	eagerInit := fs.Bool("eager-init", false, "Force eager mw_describe/mw_init verification of all middlewares on startup")
	logLevel := fs.String("log-level", "info", "Log level (info|debug)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *policyPath == "" {
		return errors.New("serve requires --policy")
	}

	logger, err := newStderrLogger(stderr, *logLevel)
	if err != nil {
		return err
	}
	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	if *readOnly {
		pol.ApplyReadOnlyOverride()
		logger.InfoContext(ctx, "read-only override enabled for all modules")
	}
	if *eagerInit {
		pol.ApplyEagerInitOverride()
		logger.InfoContext(ctx, "eager middleware initialization enabled")
	}

	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	host, err := mcphost.NewHost(sigCtx, mcphost.Config{
		Mode:   mcphost.ModeGateway,
		Policy: pol,
		Logger: logger,
	})
	if err != nil {
		return err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = host.Close(shutCtx)
	}()

	switch *transport {
	case "http":
		return host.ServeHTTP(sigCtx, *addr, *endpoint)
	case "stdio":
		serveErr := host.ServeStdio(sigCtx, stdin, stdout)
		if errors.Is(serveErr, context.Canceled) {
			return nil
		}
		return serveErr
	default:
		return fmt.Errorf("unsupported --transport %q (expected http or stdio)", *transport)
	}
}
