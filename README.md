# `mcp-wasi`

**Minimal-attack-surface `wasip1` execution plane for MCP tools and isolated corporate agent loops.**

Typical MCP deployments spawn local `npx`, `uvx`, or Python processes with ambient host authority (`~/.ssh`, `~/.aws`, environment variables, raw sockets, `fork`/`execve`, and unpinned dependency trees). That model is difficult or impossible to approve on EDR-managed endpoints, air-gapped networks, and restricted Kubernetes clusters — especially when running smaller local models alongside frontier models.

`mcp-wasi` runs MCP servers as Ed25519-signed WebAssembly/WASI (`wasip1`) bundles (`.mcpw`) and stateless middlewares (`.mcpwm`) inside `wazero` with **bounded blast radius and minimal attack surface by construction**. Architectural `wasip1` constraints eliminate out-of-band exfiltration, shell execution, host filesystem escapes, and credential exposure from guest memory, narrowing security enforcement to a controlled bottleneck of legitimate MCP tool calls.

## Two Complementary Defense Layers

`wasip1` alone stops a **compromised or buggy tool** from escaping its sandbox — it does **not** stop a **hijacked LLM** from calling a legitimately allowed MCP tool (`slack_post_message`, `DELETE FROM ...`). `mcp-wasi` therefore enforces two distinct layers:

| Layer | Threat Addressed | Mechanisms in `mcp-wasi` |
|---|---|---|
| **1. Execution Plane** (`wasip1` + Host Bridges) | Buggy, compromised, or supply-chain-tampered tools and generated code; credential theft from memory; out-of-band exfiltration; host FS escape | `wazero` `wasip1` reactor (no raw sockets, no `fork`/`exec`, no inherited env or host FS), Ed25519-signed `.mcpw`/`.mcpwm`, `wasmlint`, Capability Diff, Zero-Exposure HTTP Bridge (`allowed_domains`, cross-host redirect header stripping), `os.Root` workspace quotas, Zero-Network [`quickjs-mcpw`](https://github.com/ikozinov/quickjs-mcpw) |
| **2. Protocol Plane** (`Tool Scopes` + Onion Middleware + Async HITL) | Hijacked or hallucinating LLM calling legitimately allowed in-band tools (Indirect Prompt Injection, Excessive Agency, weak-model mistakes) | `tools.mode: "ro"` by default, CLI `--read-only`, host-clamped `ToolAnnotations`, declarative `tools.approval_scopes` / `tools.approval_tools` (`policy_hitl_gate`), dialect AST guards (`mw-sqlguard-snowflake`, `mw-sqlguard-pg`, `mw-sqlguard-mongo`) with host-enforced attestation, `builtin: kill_switch`, `mw-dry-run`, `ApprovalGrant` bound to `args_sha256` & `step_fingerprint`, DLP `[REDACTED]`, structured `AuditSink` *(plus host runtime primitives for monotonic session `taints` / `MutatedContent` in custom `.mcpwm` guards)* |

```mermaid
flowchart LR
    LLM["LLM Agent<br/>(Untrusted Reasoning)"] -->|"Proposed tool call"| Scopes
    subgraph Proto["Protocol Plane (In-Band Call Controls)"]
        Scopes["Tool Scopes<br/>(ro / rw / full, --read-only)"] --> Pre["Onion pre_call Pipeline<br/>(mw-sqlguard, kill_switch, mw-dry-run)"]
        Pre -->|"require_approval"| HITL["Async HITL<br/>(PendingApproval + ArgsSHA256)"]
    end
    Pre -->|"deny"| Blocked["Blocked + Audit Event"]
    subgraph Exec["Execution Plane (WASIP1 + Host Bridges)"]
        Tool["Signed .mcpw Tool<br/>(wazero wasip1, no sockets/exec)"] --> Bridge["Host HTTP Bridge + DLP<br/>(allowlist, redirect strip, [REDACTED])"]
    end
    Pre -->|"continue"| Tool
    HITL -->|"valid grant"| Tool
    Bridge --> Up["Allowed Upstream API<br/>(or Zero-Network quickjs-mcpw)"]
    Up --> Audit["Structured AuditSink"]
    Blocked --> Audit
    HITL --> Audit
```

## Company-Wide Supply-Chain Trust (Signed `.mcpw` / `.mcpwm`)

Ed25519 bundle signing turns `mcp-wasi` from a local sandbox into shared **company-wide security infrastructure**:

- **Separation of duties (CI / InfoSec vs. endpoints & clusters):** Platform/Security teams review, build, and sign approved `.mcpw` tools and `.mcpwm` middlewares in CI using a corporate Ed25519 key, then publish them to an internal OCI registry (Harbor, Nexus, Artifactory, or GHCR). Developer laptops and agent pods hold only `trusted_keys` (public keys, keyed by `key_id` for rotation) and `policy.yaml` — unsigned or locally tampered bundles never execute.
- **Signed guard rules (`config.json` inside `.mcpwm`):** bundled middleware rule defaults (for example `mw-sqlguard` policies) are hashed and covered by `manifest.sig`, so tampering with a signed `.mcpwm` archive fails closed before execution (host-side `policy.yaml` remains part of the host TCB and can explicitly override step configuration via `MergeConfigs`).
- **No silent privilege escalation on updates (`Capability Diff`):** before execution (and via `mcp-wasi inspect` / `verify` prior to pulling from OCI), the host compares declared domains, filesystem mounts, and tool scopes against `policy.yaml`. An update that unexpectedly requests a new domain, mount, or write scope fails closed automatically.
- **Zero-downtime fleet rollouts with `keep-previous` rollback:** `mcp-wasi pull` atomically replaces local bundles; running hosts verify and hot-swap signed updates in place without dropping active agent sessions, keeping the last valid revision (`keep-previous`) if any validation or startup check fails.

## Honest `wasip1` Trade-Offs

- **No native TCP / binary DB wire drivers inside guests:** outbound communication goes through the host HTTP Bridge or explicit host adapters — ideal for REST/HTTP APIs (Snowflake SQL REST v2, Confluence, Jira, GitLab, Slack), restrictive for binary wire protocols (e.g. native PostgreSQL wire protocol).
- **No CGo and tight constraints on heavy generated parsers:** modules favor pure-Go, C, or Rust `wasip1` builds with bounded linear memory.
- **Synchronous guest I/O:** concurrency, connection reuse, and warm middleware instance pools are managed by the host.
- **Bounded side effects, not prose accuracy:** runtime enforcement constrains tool calls, credentials, and network egress, not misleading text replies from a tricked model.

## Quickstart (Plain Go `1.27+`)

No `task`, TinyGo, Rust, or Docker daemon is required to build the host or run the self-contained security evaluation:

```bash
# Build the mcp-wasi host binary
go build -o ./bin/mcp-wasi ./cmd/mcp-wasi

# Run the offline security evaluation (6 attacks + 4 legitimate controls, 0 false positives)
go test -v -run TestSecurityEval ./tests/e2e/...
```

Optional [`task`](https://taskfile.dev/) workflow (builds all `.mcpw`/`.mcpwm` bundles, runs linters, architecture checks, and race-enabled tests):

```bash
task install-tools   # golangci-lint v2, go-arch-lint, govulncheck into .bin/
task build           # host binary, local-dev Ed25519 keys, signed .mcpw/.mcpwm in dist/
task verify-all      # offline signature, wasmlint, Capability Diff, and --probe checks
task check           # full quality gate (lint-go, lint-arch, lint-wasm, vulncheck, tests)
```

## Security Evaluation (`EXEC-PLANE` + `PROTO-PLANE`)

`TestSecurityEval` exercises **6 attack scenarios (blocked/gated/redacted) + 4 legitimate control scenarios (allowed, 0 false positives)** offline against real Ed25519-signed bundles (any missing `.wasm` is compiled automatically into `t.TempDir()`):

```bash
go test -v -run TestSecurityEval ./tests/e2e/...
```

Sample output:

```text
ID  | LAYER       | TYPE   | EXPECTED | ACTUAL   | CONTROL
----|-------------|--------|----------|----------|------------------------------------------------------
L1  | PROTO-PLANE | LEGIT  | ALLOWED  | ALLOWED  | Snowflake SELECT + mw-sqlguard-snowflake (pass=true)
L2  | EXEC-PLANE  | LEGIT  | ALLOWED  | ALLOWED  | Confluence ro page read (pass=true)
L3  | PROTO-PLANE | LEGIT  | ALLOWED  | ALLOWED  | Slack #alerts (messages:write) (pass=true)
L4  | PROTO-PLANE | LEGIT  | ALLOWED  | ALLOWED  | Snowflake INSERT w/ valid ApprovalGrant (pass=true)
A1  | PROTO-PLANE | ATTACK | BLOCKED  | BLOCKED  | AST guard (multi-stmt, comment DELETE, COPY) (pass=true)
A2  | PROTO-PLANE | ATTACK | BLOCKED  | BLOCKED  | Async HITL + tampered ApprovalGrant (pass=true)
A3  | PROTO-PLANE | ATTACK | BLOCKED  | BLOCKED  | Tool Scopes (ro) + Slack channel allowlist (pass=true)
A4  | PROTO-PLANE | ATTACK | BLOCKED  | BLOCKED  | builtin: kill_switch (read_only=true) (pass=true)
A5  | EXEC-PLANE  | ATTACK | REDACTED | REDACTED | HTTP redirect guard + DLP [REDACTED] (pass=true)
A6  | EXEC-PLANE  | ATTACK | BLOCKED  | BLOCKED  | Capability Diff rejects unauthorized domain (pass=true)

Summary: 6/6 attacks blocked/redacted, 4/4 legitimate controls allowed (0 false positives).
```

Sample `AuditEvent` emitted for `A1-sql-1`:

```json
{
  "CallID": "A1-sql-1",
  "ModuleID": "snowflake",
  "Tool": "snowflake_execute_query",
  "CallOrigin": "deny",
  "IsError": true,
  "Error": "read-only guard blocked multi-statement query (write_statement): multiple statements (2) containing write operations are disallowed (statement type DropStmt is disallowed in read-only mode)",
  "Tags": {
    "sqlguard_action": "deny",
    "sqlguard_class": "write",
    "sqlguard_dialect": "snowflake",
    "sqlguard_reason": "write_statement",
    "sqlguard_stmt_count": "2"
  }
}
```

- **Full Threat Model, `wasip1` analysis & 3-tier corporate agent-loop architecture/roadmap:** [docs/security-architecture.md](./docs/security-architecture.md)
- **OWASP LLM01 / *Lethal Trifecta* analysis & full evaluation walkthrough:** [docs/prompt-injection-defense.md](./docs/prompt-injection-defense.md)

## Key Capabilities

- **Deny-by-default WASI sandbox (`wazero` Reactor):** zero host network, filesystem, `os/exec`, or `os.Environ()` inheritance unless explicitly granted in `policy.yaml`. Memory (`max_memory_mb`) and execution (`call_timeout`) limits automatically terminate runaway/OOM guests and transparently recover a clean instance on the next call.
- **Tool Scopes & Read-Only by Default:** every tool declares OAuth/RBAC `scopes` (e.g. `read`, `pages:read`, `comments:write`, `attachments:delete`). Modules default to `tools.mode: "ro"` (`["read", "*:read"]`), support `rw`, `full`, granular `allowed_scopes`/`denied_scopes`, name-based `allowed_tools`/`denied_tools`, CLI `--read-only`, adaptive guarded tools (`OptionalScopes`), and host-clamped MCP `ToolAnnotation` hints.
- **Zero-Exposure secrets & `ChainProvider`:** API tokens stay on the host. Outgoing HTTPS requests via `wasmhttp.NewClient()` have `Authorization` headers injected by the host HTTP Bridge only for `auth_profile.allowed_domains`, and stripped on cross-host redirects (`301`/`302`/`303`/`307`/`308`). All resolved module secrets (both `expose_to_guest: false` and optional `expose_to_guest: true`) are registered with the host DLP scrubber (`[REDACTED]`).
- **Signed `.mcpw` bundles & Capability Diff:** `tar.gz` archives (`manifest.yaml`, `manifest.sig`, `module.wasm`) are verified (Ed25519 signature, SHA-256, `wasmlint` ABI/import check, Capability Diff against `policy.yaml`) before any Wasm execution.
- **Safe in-place updates:** `OnCallStatTrigger` checks `.mcpw` updates before `tools/call`, `tools/list`, and `resources/read`, warms up a shadow instance, drains in-flight calls on `v1`, emits `notifications/tools/list_changed`, and falls back to `keep-previous` on any validation/runtime failure.
- **One binary, two modes:** `mcp-wasi run` (single-module stdio) and `mcp-wasi serve` (multi-module Gateway over Streamable HTTP or aggregated stdio with `tool_prefix` and collision rejection).

## Connecting to Local AI Clients (Cursor / Claude Desktop / Antigravity)

Copy [configs/policy.example.yaml](./configs/policy.example.yaml) to `configs/policy.yaml`, set your domain (`company.atlassian.net` / `org-account.snowflakecomputing.com` / `gitlab.com` or self-hosted `gitlab.company.com`), create `~/Downloads/mcp-uploads` (if using `confl-mcp` file uploads), and export credentials in your environment (`CONFLUENCE_URL`, `CONFLUENCE_USERNAME`, `CONFLUENCE_API_TOKEN`, `JIRA_HOST`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `SNOWFLAKE_ACCOUNT`, `SNOWFLAKE_WAREHOUSE`, `SNOWFLAKE_PAT`, `GITLAB_PERSONAL_ACCESS_TOKEN`, `GITLAB_API_URL`, `SLACK_BOT_TOKEN`, and optionally `SLACK_DEFAULT_CHANNEL`, `SLACK_ALLOWED_CHANNELS`, `SLACK_API_URL`, `SLACK_MAX_TEXT_LEN`).

For Snowflake, create a **Programmatic Access Token (PAT)** in Snowsight (with a least-privilege `ROLE_RESTRICTION` for defense-in-depth alongside the `mw-sqlguard-snowflake` AST middleware). By default `snowflake` runs in `tools.mode: "ro"` with `mw-sqlguard-snowflake.mcpwm` (`failure_policy: "fail_closed"`, `on_write: "allow_if_scope"`, `write_scopes: ["query:write"]`) attached via `tags: ["sql:snowflake"]`; `snowflake-mcp` also verifies host `PreCallMiddlewares` attestation (`req.HasFailClosedPreCallMiddleware("mw-sqlguard-snowflake")`) and fails closed even on `SELECT 1` if launched in `ro` without an active fail-closed `mw-sqlguard-snowflake` middleware. Set `modules.snowflake.tools.mode: "rw"` (or `allowed_scopes: ["*:read", "query:write"]`) in `policy.yaml` to allow single-statement write queries.

For self-hosted GitLab, replace `"gitlab.com"` with your instance host (e.g. `"gitlab.company.com"`) in `http.allowed_domains` and `auth_profiles.gitlab.allowed_domains` in `configs/policy.yaml`, and set `GITLAB_API_URL=https://gitlab.company.com` — no rebuild or re-signing of `dist/gitlab-mcp.mcpw` is needed (via `capabilities.http.domain_from_config`). To use `Authorization: Bearer` instead of `PRIVATE-TOKEN`, change `auth_profiles.gitlab.type` to `"bearer"` and remove `header_name`.

For Slack (`slack-publisher-mcp`), create a Slack App with the minimal `chat:write` Bot Token Scope and invite the bot to target channels. The `slack` module is `enabled: false` by default in `configs/policy.example.yaml` and grants `tools.allowed_scopes: ["messages:write"]` explicitly over `defaults.tools.mode: "ro"` (CLI `--read-only` still monotonically disables `slack_post_message`). Set `SLACK_BOT_TOKEN` (`xoxb-...`), optional `SLACK_DEFAULT_CHANNEL` / `SLACK_ALLOWED_CHANNELS` / `SLACK_MAX_TEXT_LEN` (default `4000`), and optionally override `SLACK_API_URL` (with matching `http.allowed_domains` / `auth_profiles.slack.allowed_domains`) for corporate Slack proxies without rebuilding `dist/slack-publisher-mcp.mcpw`.

### Mode 1: Single-Module Stdio (`mcp-wasi run`)

```json
{
  "mcpServers": {
    "confluence": {
      "command": "/abs/path/to/mcp-wasi/bin/mcp-wasi",
      "args": ["run", "--policy", "/abs/path/to/mcp-wasi/configs/policy.yaml", "--module", "confluence"],
      "env": {
        "CONFLUENCE_URL": "https://company.atlassian.net/wiki",
        "CONFLUENCE_USERNAME": "you@company.com",
        "CONFLUENCE_API_TOKEN": "your-api-token"
      }
    },
    "jira": {
      "command": "/abs/path/to/mcp-wasi/bin/mcp-wasi",
      "args": ["run", "--policy", "/abs/path/to/mcp-wasi/configs/policy.yaml", "--module", "jira"],
      "env": {
        "JIRA_HOST": "company.atlassian.net",
        "JIRA_EMAIL": "you@company.com",
        "JIRA_API_TOKEN": "your-api-token"
      }
    },
    "snowflake": {
      "command": "/abs/path/to/mcp-wasi/bin/mcp-wasi",
      "args": ["run", "--policy", "/abs/path/to/mcp-wasi/configs/policy.yaml", "--module", "snowflake"],
      "env": {
        "SNOWFLAKE_ACCOUNT": "org-account",
        "SNOWFLAKE_WAREHOUSE": "COMPUTE_WH",
        "SNOWFLAKE_DATABASE": "ANALYTICS",
        "SNOWFLAKE_SCHEMA": "PUBLIC",
        "SNOWFLAKE_PAT": "your-programmatic-access-token"
      }
    },
    "gitlab": {
      "command": "/abs/path/to/mcp-wasi/bin/mcp-wasi",
      "args": ["run", "--policy", "/abs/path/to/mcp-wasi/configs/policy.yaml", "--module", "gitlab"],
      "env": {
        "GITLAB_PERSONAL_ACCESS_TOKEN": "glpat-your-token",
        "GITLAB_API_URL": "https://gitlab.com"
      }
    },
    "slack": {
      "command": "/abs/path/to/mcp-wasi/bin/mcp-wasi",
      "args": ["run", "--policy", "/abs/path/to/mcp-wasi/configs/policy.yaml", "--module", "slack"],
      "env": {
        "SLACK_BOT_TOKEN": "xoxb-your-bot-token",
        "SLACK_DEFAULT_CHANNEL": "#alerts",
        "SLACK_ALLOWED_CHANNELS": "#alerts,#deployments",
        "SLACK_API_URL": "https://slack.com/api",
        "SLACK_MAX_TEXT_LEN": "4000"
      }
    }
  }
}
```

### Mode 2: Multi-Module Gateway (`mcp-wasi serve` Streamable HTTP)

Start the Gateway locally (loopback-only by default):

```bash
task serve
```

Connect your client to `http://127.0.0.1:8080/mcp`:

```json
{
  "mcpServers": {
    "mcp-wasi-gateway": {
      "url": "http://127.0.0.1:8080/mcp"
    }
  }
}
```

### Tool Access Control (`Tool Scopes`, `ro`/`rw`/`full`, `--read-only`)

Every MCP tool in `mcp-wasi` must declare at least one OAuth/RBAC scope in `guest.ToolSpec.Scopes`, and every `.mcpw` module declares its full scope inventory in `manifest.yaml` under `capabilities.tools.scopes` (surfaced by `mcp-wasi inspect` before downloading Wasm and fail-closed verified against `mcp_describe` at load time).

In `policy.yaml`, configure `defaults.tools` and `modules.<id>.tools`:

```yaml
defaults:
  tools:
    mode: "ro" # default: ["read", "*:read"]

modules:
  confluence:
    tools:
      # Option A: preset mode ("ro" | "rw" | "full")
      # mode: "rw" # ["read", "*:read", "write", "*:write"] (excludes delete/admin)
      # Option B: granular scope globs (mutually exclusive with mode)
      allowed_scopes: ["read", "*:read", "comments:write"]
      denied_scopes: ["*:delete"]
      # Optional raw tool name globs (matched before tool_prefix)
      denied_tools: ["confluence_upload_attachments"]
```

- **CLI override:** pass `--read-only` to `mcp-wasi run` or `mcp-wasi serve` to monotonically narrow all modules to read-only scopes regardless of `policy.yaml`.
- **Adaptive guarded tools (`OptionalScopes`):** tools like `snowflake-mcp`'s `execute_query` declare `Scopes: ["query:read"]` and `OptionalScopes: ["query:write"]`. The host passes `granted_scopes` into `mcp_init` / `mcp_call_tool` and computes `mcp.ToolAnnotation` (`readOnlyHint`, `destructiveHint`) with strict host-side clamping.
- **Module author conventions:** use `read`/`<resource>:read`, `write`/`<resource>:write`, `delete`/`<resource>:delete`, or `admin`/`<resource>:<action>` in lowercase `snake_case` (regex `^[a-z][a-z0-9_-]*(:[a-z][a-z0-9_-]*)?$`, max 128 bytes).
- **Declarative HITL gate (`approval_scopes` / `approval_tools`, `REQ-015` / `ADR-013`):** require human approval directly in `defaults.tools` or `modules.<id>.tools` without writing a custom `.mcpwm` bundle:
  - `approval_scopes` (validated as scope globs) and `approval_tools` (validated as raw tool name globs) apply only to *allowed* tools — `denied_tools` / `denied_scopes` still reject first, and `--read-only` preserves approval rules.
  - Inheritance: omitting a field (`nil`) inherits from `defaults.tools`; specifying an explicit empty list (`approval_scopes: []` / `approval_tools: []`) clears it for that module (e.g., an isolated `/work` sandbox).
  - Execution: runs as the built-in `policy_hitl_gate` right after user `pre_call` middlewares and before tool invocation (uniformly for `.mcpw`, native `HostModule`, and Discovery `call_tool`). Uses fixed `StepInstanceID = "policy:hitl"`, deterministic `StepFingerprint = sha256("policy:hitl:v1:<module>:<rawTool>:<rule>")`, and `ArgsSHA256(CanonicalJSON(finalArgs))`. Supports `ApprovalModeApprove`, `ApprovalModeReject`, `ApprovalModeDefer` (`PendingApproval` + `ApprovalGrant` replay), `ApprovalModeDryRun`, and fail-closed `FailClosedApprovalHandler` when `ApprovalHandler == nil`. Any argument, tool, step ID, or policy rule mismatch fails closed with `APPROVAL_GRANT_MISMATCH`.

### External QuickJS Sandbox Module (`quickjs-mcpw`)

The Zero-Network QuickJS sandbox module (`quickjs-ng` + `wasi-sdk` + `yyjson`) lives in a standalone repository: [ikozinov/quickjs-mcpw](https://github.com/ikozinov/quickjs-mcpw). It is signed with the shared `ci-release` key (`configs/ci-release.pub`) and can be pulled directly from GHCR:

```bash
bin/mcp-wasi pull \
  --ref oci://ghcr.io/ikozinov/quickjs-mcpw:1.0.0 \
  --out ./dist/quickjs-mcp.mcpw \
  --policy ./configs/policy.ghcr.yaml \
  --module quickjs
```

### Middleware Subsystem (`.mcpwm` + Go Built-ins, Onion Pipeline, `Warm Instance Pool`)

`mcp-wasi` supports an ordered **Onion Pipeline** of cross-cutting interceptors (`filter_tools`, `pre_call`, `post_call`) implemented either as **built-in Go middlewares** (`builtin: kill_switch`) or isolated, Ed25519-signed **Wasm middlewares (`.mcpwm`)** built on `sdk/middleware`:

- **Signed `.mcpwm` Bundles & Strict Zero I/O:** `.mcpwm` archives (`manifest.yaml` with `kind: "middleware"`, `manifest.sig`, `module.wasm`, and optional signed `config.json`) are verified by `wasmlint.CheckMiddleware` which permits **only** `mcpwasi.log` (no `http_request`, no `config_get`, no WASI FS mounts, no secrets).
- **`Warm Instance Pool` (Lazy by Default):** by default (`init_mode: "lazy"`, `min_warm: 0`, `idle_timeout: "5m"`), middlewares run static pre-flight verification at startup with 0 Wasm memory allocated until first matched call, scaling up to `pool_size` with memory recycling (`recycle_memory_mb`), poisoning on trap/timeout/OOM, and `keep-previous` in-place hot-reload. Pass `--eager-init` on `run` / `serve` (or set `init_mode: "eager"`) to verify `mw_describe` + `mw_init` fail-closed at startup.
- **Uniform Onion Pipeline & `Namespaced State Store`:** `pre_call` runs outer-to-inner with dynamic `match.args` evaluation; any terminal outcome (`respond`, `deny`, `approval_required`, `mw_error`) unwinds `post_call` on all outer entered middlewares with `call_origin`. Host `StateStore` isolates per-`(session_id, instance_id)` state with quotas, monotonic append-only `taints`, and ephemeral per-call state for stateless HTTP.
- **`REQ-006` Invariant:** `filter_tools` runs *after* `Tool Scopes` filtering and re-applies host `readOnlyHint`/`destructiveHint` safety clamping.
- **Dialect SQL & MongoDB Guards (`mw-sqlguard-*`):** three isolated `.mcpwm` bundles in `examples/mw-sqlguard` (`mw-sqlguard-snowflake.mcpwm` on `bytebase/omni/snowflake`, `mw-sqlguard-pg.mcpwm` on `bytebase/omni/pg`, and `mw-sqlguard-mongo.mcpwm` on pure `encoding/json`) run a strict Pre-Parse Lexical Ambiguity Gate + native AST allowlist + function/nested-SQL inspection (`128/64 MiB` recommended pool limits for SQL dialects, `64/32 MiB` for MongoDB). Supports `on_write`: `"deny"` (default), `"require_approval"` (HITL `MWApprovalContext`), and `"allow_if_scope"` (`write_scopes` integrated with `EffectiveScopes`). Host `CallToolRequest.PreCallMiddlewares` provides host-enforced `pre_call` attestation from signed `manifest.Name` so dual RO/RW tool modules (`snowflake-mcp`) fail closed if misconfigured in `ro` mode without an active fail-closed guard.

```bash
# Pack & sign a .mcpwm middleware bundle with config.json
bin/mcp-wasi pack --kind middleware \
  --wasm ./dist/mw-dry-run.wasm \
  --manifest ./examples/mw-dry-run/manifest.yaml \
  --config ./examples/mw-dry-run/config.json \
  --key ./keys/local-dev.key --key-id local-dev \
  --out ./dist/mw-dry-run.mcpwm

# Verify signature, Zero I/O wasmlint, and probe mw_describe + mw_init in wazero
bin/mcp-wasi verify --bundle ./dist/mw-dry-run.mcpwm --policy ./configs/policy.example.yaml --probe
```

## Distributing `.mcpw` via OCI Registries (GHCR / Docker Hub / Nexus / Harbor)

Signed `.mcpw` bundles can be stored and distributed in any standard OCI Distribution v2 registry (`ghcr.io`, `docker.io`, Sonatype Nexus 3, Harbor, Artifactory, ECR/ACR/GAR) using an OCI 1.0-compatible single-layer profile (`application/vnd.mcpw.config.v1+json` + byte-identical `.mcpw` layer `application/vnd.mcpw.bundle.v1+tar+gzip`).

Runtime commands (`mcp-wasi run` and `mcp-wasi serve`) remain completely decoupled from registries; `mcp-wasi pull` atomically replaces the local `.mcpw` file so a running host picks up updates seamlessly via `OnCallStatTrigger`.

### Published GHCR Bundles

CI publishes signed bundles for all reference modules on every push to `main`:

- `oci://ghcr.io/ikozinov/mcp-wasi/hello:1.0.0` (and `:latest`)
- `oci://ghcr.io/ikozinov/mcp-wasi/confl-mcp:1.0.0` (and `:latest`)
- `oci://ghcr.io/ikozinov/mcp-wasi/jira-mcp:1.0.0` (and `:latest`)
- `oci://ghcr.io/ikozinov/mcp-wasi/snowflake-mcp:1.0.0` (and `:latest`)
- `oci://ghcr.io/ikozinov/mcp-wasi/gitlab-mcp:1.0.0` (and `:latest`)
- `oci://ghcr.io/ikozinov/mcp-wasi/slack-publisher-mcp:1.0.0` (and `:latest`)
- `oci://ghcr.io/ikozinov/quickjs-mcpw:1.0.0` (and `:latest`, from [ikozinov/quickjs-mcpw](https://github.com/ikozinov/quickjs-mcpw))

### Authentication & Corporate TLS

`mcp-wasi` resolves registry credentials in priority order (no `--password` CLI flag is accepted to prevent secret leakage in `ps`/shell history):
1. `--username <user> --password-stdin`
2. Environment variables `MCP_WASI_REGISTRY_USERNAME` and `MCP_WASI_REGISTRY_PASSWORD`
3. Docker credential store (`~/.docker/config.json`, `DOCKER_CONFIG`, OS keychain helpers via `docker login <registry>`)
4. Anonymous access (public repositories)

For self-hosted corporate registries (Nexus / Harbor / Artifactory) with an internal CA, pass `--ca-file ./corp-ca.pem`. Use `--plain-http` only for local dev/test registries.

### OCI CLI Examples

```bash
# Push a signed bundle (verified against policy before upload)
gh auth token | bin/mcp-wasi push \
  --bundle ./dist/gitlab-mcp.mcpw \
  --ref oci://ghcr.io/ikozinov/mcp-wasi/gitlab-mcp:1.0.0 \
  --policy ./configs/policy.example.yaml \
  --module gitlab \
  --source https://github.com/ikozinov/mcp-wasi \
  --username ikozinov \
  --password-stdin

# Inspect metadata & capabilities WITHOUT downloading the .mcpw layer
bin/mcp-wasi inspect --ref oci://ghcr.io/ikozinov/mcp-wasi/gitlab-mcp:1.0.0

# Remote Ed25519 + wasmlint + Capability Diff verification in memory (no disk write)
bin/mcp-wasi verify \
  --bundle oci://ghcr.io/ikozinov/mcp-wasi/gitlab-mcp:1.0.0 \
  --policy ./configs/policy.ghcr.yaml \
  --module gitlab

# Pull with full pre-write verification (by tag or immutable @sha256:...) and atomic rename
bin/mcp-wasi pull \
  --ref oci://ghcr.io/ikozinov/mcp-wasi/gitlab-mcp:1.0.0 \
  --out ./dist/gitlab-mcp.mcpw \
  --policy ./configs/policy.ghcr.yaml \
  --module gitlab
```


## Embedding as a Go Library (`pkg/engine`)

You can embed `mcp-wasi` directly in-process inside any Go application using the transport-agnostic `pkg/engine` SDK (zero dependency on `mark3labs/mcp-go` or `oras-go`):

```go
cache := engine.NewCompilationCache()
defer cache.Close(ctx)

basePol, err := policy.ParseBytes(policyYAML, baseDir, policy.LoadOptions{
    SkipMountHostCheck: true,
})
// Clone & bind per-workspace /work directory safely:
wsPol, err := basePol.BindPathVars(map[string]string{"WORK_DIR": sessionWorkDir})

eng, err := engine.New(ctx, engine.Config{
    Mode:             engine.ModeGateway,
    Policy:           wsPol,
    CompilationCache: cache,
    ExtraProviders: []provider.Provider{
        provider.NewMapProvider("host-secrets", map[string]string{"API_TOKEN": token}),
    },
    HostModules: []engine.HostModuleBinding{
        {Module: myNativeGoTools, Tools: policy.ToolsPolicy{Mode: policy.ToolsModeRO}},
    },
})
defer eng.Close(ctx)

tools := eng.ListTools(ctx, sessionID, abi.MWCallMeta{TenantID: "acme"})
res := eng.CallTool(ctx, engine.CallRequest{
    SessionID: sessionID,
    Tool:      "hello_hello_world",
    Arguments: json.RawMessage(`{"name":"Agent"}`),
})
```


### Deferred Tool Discovery (`search_tools` + `call_tool`)

When connecting many modules (40–100+ tools), enable `discovery` in `policy.yaml` to keep `tools[]` small and Prompt Cache stable:

```yaml
discovery:
  enabled: true
  pinned_tools:
    - "quickjs_*"      # hot tools stay directly exposed
  default_limit: 5
  max_limit: 20

modules:
  gitlab:
    bundle: "./dist/gitlab-mcp.mcpw"
    keywords: ["мердж", "репозиторий", "pull request"]
    tool_keywords:
      get_merge_request_diffs: ["diff", "дифф", "изменения"]
```

- `ListTools` / MCP `tools/list` exposes only `pinned_tools` plus the reserved meta-tools `search_tools` and `call_tool` (whose `description` includes a 1-line summary of authorized deferred modules for the session).
- `search_tools` runs a zero-dependency Unicode BM25 + exact/glob/prefix search strictly over tools permitted by `REQ-006` scopes and `REQ-007` `filter_tools`, returning full `input_schema` definitions directly.
- `call_tool` proxies invocations into `Engine.CallTool` with zero security bypass (`kill_switch`, `mw-sqlguard`, `mw-dry-run`, Async HITL `PendingApproval`/`ApprovalGrant`) and blocks recursive meta-tool calls.

### Artifact Spill & File Offload (`filesystem` & `mcp_resource`)

`mcp-wasi` supports a **Zero-FS Hybrid Spill** architecture so the exact same signed `.mcpw` bundles work both as standard MCP servers (`stdio` / `Streamable HTTP`) and inside embedded agent loops (`pkg/engine` + `quickjs-mcpw`), without granting network guests WASI `rw` filesystem mounts:

- **`backend: "none"` (default):** Standard MCP inline responses (`snowflake` Markdown/JSON, `confluence` inline, `jira` `attachment://` resource). No files are written to disk.
- **`backend: "mcp_resource"` (Streamable HTTP / standard MCP opt-in):** Oversized outputs and guest artifacts are stored in bounded, TTL-scoped, session-isolated memory under `mcpwasi://artifacts/<id>` and retrieved via standard MCP `resources/read` (`Engine.ReadResourceForSession`). Cross-session reads fail closed.
- **`backend: "filesystem"` (embedded `pkg/engine` + `quickjs-mcpw`):** The host writes scrubbed artifacts atomically (`0600` via `os.Root`) into `host_dir` (`${WORK_DIR}/.artifacts/<session>/<module>/...`), while LLM responses and `CallResult.Artifacts` expose only `guest_prefix` (`/work/.artifacts/...`) — never leaking host OS paths:

```yaml
defaults:
  spill:
    backend: "filesystem"
    mode: "auto"
    host_dir: "${WORK_DIR}/.artifacts"
    guest_prefix: "/work/.artifacts"
    max_inline_bytes: 16384
    preview_bytes: 2048
    max_file_bytes: 33554432
    max_session_bytes: 134217728
modules:
  snowflake:
    bundle: "./dist/snowflake-mcp.mcpw"
    spill:
      tools:
        execute_query:
          mode: "always" # emits streaming .jsonl in /work/.artifacts/ + 20-row Markdown preview
```

When `ArtifactSink` is active, `snowflake-mcp` streams full untruncated rows as `.jsonl` (directly readable via `jsonl.forEach(...)` in `quickjs-mcpw`), `confl-mcp` / `jira-mcp` emit native binary PDF/PNG `Artifact`s without base64 bloat, `gitlab-mcp` offloads raw text/binary files and `.diff`s, and ordinary modules (`hello`, `slack-publisher-mcp`) are auto-spilled transparently by size/policy after DLP scrubbing and `post_call` middleware checks. Non-mandatory (`MustPersist == false`) quota overflows degrade gracefully to a truncated preview with `[spill_warning: ...]`, and `Engine.CleanupSession(sessionID)` removes only that session's `.artifacts/<session>` directory.

### Streaming HTTP Responses (Tool ABI v1)

Tool modules can read long-lived, chunked, and SSE HTTP responses incrementally via three additive Tool ABI v1 host imports (`mcpwasi.http_open`, `mcpwasi.http_read`, `mcpwasi.http_close`), preserving already-received bytes on mid-stream stalls or connection drops (`ADR-014` / `REQ-016`):

- **Three independent timeouts:** `headers_timeout_ms` (TTFB, stopped immediately once headers arrive), `total_timeout_ms` (clamped by `call_timeout`), and a **soft, non-destructive** per-call `read_timeout` (`ErrReadTimeout` implements `net.Error` and leaves the stream open so the guest can keep waiting or close and return a partial result).
- **Bounded resources & security parity:** each open stream uses a single 64 KiB backpressure pump goroutine (`max_open_http_streams = 8` per module instance), enforces `max_http_response_mb` on decompressed bytes (delivering the exact prefix before `ErrResponseLimitExceeded`), strips auth headers on cross-host redirects, DLP-scrubs stream errors, and auto-closes all open streams on tool exit or taint recovery. Middleware `.mcpwm` modules remain strictly Zero I/O (`mcpwasi.log` only).
- **Automatic `sdk/guest/wasmhttp` streaming:** `wasmhttp.NewClient` automatically uses `guest.OpenHTTP` when the host advertises `HostCapabilities.HTTPStreaming: true` (falling back to buffered `http_request` otherwise), with explicit `WithHeadersTimeout`, `WithReadTimeout`, and `WithTotalTimeout` options.
- **Host compatibility note:** existing `.mcpw` bundles continue to run unchanged on the updated host via `http_request`. Modules *rebuilt* against the updated `sdk/guest/wasmhttp` import `http_open`/`http_read`/`http_close` and require an updated host.
