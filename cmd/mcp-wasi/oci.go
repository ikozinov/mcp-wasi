package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ikozinov/mcp-wasi/internal/bundle"
	"github.com/ikozinov/mcp-wasi/internal/oci"
)

const maxStdinPasswordBytes = 64 * 1024

type ociFlags struct {
	username      *string
	passwordStdin *bool
	caFile        *string
	plainHTTP     *bool
}

func registerOCIFlags(fs *flag.FlagSet) *ociFlags {
	return &ociFlags{
		username:      fs.String("username", "", "OCI registry username (fallback: MCP_WASI_REGISTRY_USERNAME)"),
		passwordStdin: fs.Bool("password-stdin", false, "Read OCI registry password/token from stdin"),
		caFile:        fs.String("ca-file", "", "Path to corporate root CA PEM file for HTTPS registries"),
		plainHTTP:     fs.Bool("plain-http", false, "Allow unencrypted HTTP registries (development/testing only)"),
	}
}

func resolveOCIClientOptions(f *ociFlags, stdin io.Reader) (oci.ClientOptions, error) {
	username := strings.TrimSpace(*f.username)
	if username == "" {
		username = strings.TrimSpace(os.Getenv("MCP_WASI_REGISTRY_USERNAME"))
	}

	var password string
	if *f.passwordStdin {
		var passErr error
		password, passErr = readPasswordFromStdin(stdin)
		if passErr != nil {
			return oci.ClientOptions{}, passErr
		}
	} else {
		password = strings.TrimRight(os.Getenv("MCP_WASI_REGISTRY_PASSWORD"), "\r\n")
	}

	return oci.ClientOptions{
		Username:  username,
		Password:  password,
		CAFile:    strings.TrimSpace(*f.caFile),
		PlainHTTP: *f.plainHTTP,
	}, nil
}

func readPasswordFromStdin(stdin io.Reader) (string, error) {
	if stdin == nil {
		return "", errors.New("--password-stdin requires readable stdin")
	}
	rawPass, err := io.ReadAll(io.LimitReader(stdin, maxStdinPasswordBytes+1))
	if err != nil {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	if len(rawPass) > maxStdinPasswordBytes {
		return "", errors.New("password from stdin exceeds 64 KiB limit")
	}
	password := strings.TrimRight(string(rawPass), "\r\n")
	if password == "" {
		return "", errors.New("--password-stdin received empty input")
	}
	return password, nil
}

type annotationListFlag []string

func (a *annotationListFlag) String() string {
	return strings.Join(*a, ",")
}

func (a *annotationListFlag) Set(val string) error {
	*a = append(*a, val)
	return nil
}

func parseAnnotations(items []string) (map[string]string, error) {
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid --annotation %q (expected key=value)", item)
		}
		out[k] = v
	}
	return out, nil
}

func runPush(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	bundlePath := fs.String("bundle", "", "Path to signed .mcpw bundle")
	ref := fs.String("ref", "", "Target OCI reference (e.g. oci://ghcr.io/org/mod:1.0.0)")
	policyPath := fs.String("policy", "", "Optional path to policy.yaml to verify bundle before pushing")
	pubKeyPath := fs.String("key", "", "Optional path to Ed25519 public key to verify bundle before pushing")
	keyID := fs.String("key-id", "local-dev", "Key ID for --key")
	moduleID := fs.String("module", "", "Module ID in policy.yaml for Capability Diff check")
	source := fs.String("source", "", "Optional org.opencontainers.image.source URL annotation")
	description := fs.String("description", "", "Optional org.opencontainers.image.description annotation")
	var annots annotationListFlag
	fs.Var(&annots, "annotation", "Custom OCI manifest annotation key=value (repeatable)")
	ociOptsFlag := registerOCIFlags(fs)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*bundlePath) == "" || strings.TrimSpace(*ref) == "" {
		return errors.New("push requires --bundle and --ref")
	}

	annotMap, err := parseAnnotations(annots)
	if err != nil {
		return err
	}

	bundleBytes, err := os.ReadFile(filepath.Clean(*bundlePath))
	if err != nil {
		return fmt.Errorf("read bundle: %w", err)
	}

	if *policyPath != "" || *pubKeyPath != "" {
		trusted, loadedPolicy, loadErr := loadTrustedAndPolicy(*policyPath, *pubKeyPath, *keyID)
		if loadErr != nil {
			return loadErr
		}
		if _, _, vErr := verifyBundleBytes(ctx, bundleBytes, trusted, loadedPolicy, *moduleID); vErr != nil {
			return fmt.Errorf("pre-push verification failed: %w", vErr)
		}
	}

	clientOpts, err := resolveOCIClientOptions(ociOptsFlag, stdin)
	if err != nil {
		return err
	}
	client, err := oci.NewClient(clientOpts)
	if err != nil {
		return err
	}

	res, err := client.Push(ctx, oci.PushOptions{
		Ref:         *ref,
		BundleBytes: bundleBytes,
		Source:      *source,
		Description: *description,
		Annotations: annotMap,
	})
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "Pushed %s (%s v%s, key=%s, manifest=%s, layer=%s, size=%d)\n",
		res.Reference, res.Name, res.Version, res.KeyID, res.ManifestDigest, res.LayerDigest, res.LayerSize)
	return nil
}

func runPull(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	ref := fs.String("ref", "", "Source OCI reference (e.g. oci://ghcr.io/org/mod:1.0.0)")
	outPath := fs.String("out", "", "Destination local .mcpw file path")
	policyPath := fs.String("policy", "", "Optional path to policy.yaml for pre-write verification")
	pubKeyPath := fs.String("key", "", "Optional path to Ed25519 public key for pre-write verification")
	keyID := fs.String("key-id", "local-dev", "Key ID for --key")
	moduleID := fs.String("module", "", "Module ID in policy.yaml for Capability Diff check")
	ociOptsFlag := registerOCIFlags(fs)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*ref) == "" || strings.TrimSpace(*outPath) == "" {
		return errors.New("pull requires --ref and --out")
	}

	trusted, loadedPolicy, err := loadTrustedAndPolicy(*policyPath, *pubKeyPath, *keyID)
	if err != nil {
		return err
	}

	clientOpts, err := resolveOCIClientOptions(ociOptsFlag, stdin)
	if err != nil {
		return err
	}
	client, err := oci.NewClient(clientOpts)
	if err != nil {
		return err
	}

	res, err := client.Pull(ctx, *ref)
	if err != nil {
		return err
	}

	verified := false
	if *policyPath != "" || *pubKeyPath != "" {
		if _, _, vErr := verifyBundleBytes(ctx, res.BundleBytes, trusted, loadedPolicy, *moduleID); vErr != nil {
			return fmt.Errorf("pulled bundle verification failed (existing file untouched): %w", vErr)
		}
		verified = true
	}

	if err = bundle.WriteAtomic(*outPath, res.BundleBytes); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "Pulled %s -> %s (%s v%s, verified=%t, manifest=%s, bundle_sha256=%s)\n",
		res.Reference, *outPath, res.Bundle.Manifest.Name, res.Bundle.Manifest.Version,
		verified, res.ManifestDigest, res.BundleSHA256)
	return nil
}

func runInspect(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	ref := fs.String("ref", "", "Target OCI reference (e.g. oci://ghcr.io/org/mod:1.0.0)")
	jsonOut := fs.Bool("json", false, "Emit structured JSON output")
	ociOptsFlag := registerOCIFlags(fs)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*ref) == "" {
		return errors.New("inspect requires --ref")
	}

	clientOpts, err := resolveOCIClientOptions(ociOptsFlag, stdin)
	if err != nil {
		return err
	}
	client, err := oci.NewClient(clientOpts)
	if err != nil {
		return err
	}

	res, err := client.Inspect(ctx, *ref)
	if err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	printInspectHuman(stdout, res)
	return nil
}

func printInspectHuman(w io.Writer, res oci.InspectResult) {
	_, _ = fmt.Fprintf(w, "Reference:       %s\n", res.Reference)
	_, _ = fmt.Fprintf(w, "ManifestDigest:  %s\n", res.ManifestDigest)
	_, _ = fmt.Fprintf(w, "LayerDigest:     %s\n", res.LayerDigest)
	_, _ = fmt.Fprintf(w, "LayerSize:       %d\n", res.LayerSize)
	_, _ = fmt.Fprintf(w, "Kind:            %s\n", res.Config.Kind)
	_, _ = fmt.Fprintf(w, "Name:            %s\n", res.Config.Name)
	_, _ = fmt.Fprintf(w, "Version:         %s\n", res.Config.Version)
	_, _ = fmt.Fprintf(w, "SchemaVersion:   %s\n", res.Config.SchemaVersion)
	_, _ = fmt.Fprintf(w, "ABIVersion:      %d\n", res.Config.ABIVersion)
	_, _ = fmt.Fprintf(w, "BuiltAt:         %s\n", res.Config.BuiltAt)
	_, _ = fmt.Fprintf(w, "WasmSHA256:      %s\n", res.Config.WasmSHA256)
	if res.Config.ConfigSHA256 != "" {
		_, _ = fmt.Fprintf(w, "ConfigSHA256:    %s\n", res.Config.ConfigSHA256)
	}
	if res.Config.Middleware != nil {
		_, _ = fmt.Fprintf(w, "Middleware:      hooks=%v default_failure_policy=%s\n",
			res.Config.Middleware.Hooks, res.Config.Middleware.DefaultFailurePolicy)
	}
	_, _ = fmt.Fprintf(w, "Signature:       key_id=%s algorithm=%s (unverified metadata; run mcp-wasi verify to validate signature)\n",
		res.Config.Signature.KeyID, res.Config.Signature.Algorithm)

	caps := res.Config.Capabilities
	_, _ = fmt.Fprintln(w, "Capabilities:")
	_, _ = fmt.Fprintf(w, "  http.domains:                %v\n", caps.HTTP.Domains)
	_, _ = fmt.Fprintf(w, "  http.domain_from_config:     %v\n", caps.HTTP.DomainFromConfig)
	_, _ = fmt.Fprintf(w, "  http.auth_profiles:          %v\n", caps.HTTP.AuthProfiles)
	_, _ = fmt.Fprintf(w, "  config.required:             %v\n", caps.Config.Required)
	_, _ = fmt.Fprintf(w, "  config.optional:             %v\n", caps.Config.Optional)
	_, _ = fmt.Fprintf(w, "  secrets.expose_to_guest:     %v\n", caps.Secrets.ExposeToGuest)
	_, _ = fmt.Fprintf(w, "  fs.mounts:                   %v\n", caps.FS.Mounts)
	_, _ = fmt.Fprintf(w, "  tools.scopes:                %v\n", caps.Tools.Scopes)
	_, _ = fmt.Fprintf(w, "  resources.recommended_mem:   %d MiB\n", caps.Resources.RecommendedMemoryMB)

	if len(res.Annotations) > 0 {
		_, _ = fmt.Fprintln(w, "Annotations:")
		keys := make([]string, 0, len(res.Annotations))
		for k := range res.Annotations {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			_, _ = fmt.Fprintf(w, "  %s: %s\n", k, res.Annotations[k])
		}
	}
}
