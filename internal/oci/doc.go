// Package oci implements OCI Distribution v2 client operations (Push, Inspect, Pull)
// for signed .mcpw bundles using the OCI 1.0-compatible "mcpw OCI Profile v1"
// via oras.land/oras-go/v2.
//
// Security model: OCI registries are treated as untrusted transport. The config
// blob and manifest annotations are informational metadata only; trust decisions
// must rely on Ed25519 signature verification of the inner manifest.yaml via
// bundle.OpenAndVerify.
package oci
