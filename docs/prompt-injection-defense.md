# Prompt Injection & Agent Security Defense (OWASP LLM01)

This document focuses specifically on how `mcp-wasi` reduces the attack surface and bounds blast radius against **Indirect Prompt Injection (OWASP LLM01)** and **Excessive Agency** in tool-using AI agents — grounded strictly in implemented code, with explicit boundaries between shipped controls, host runtime primitives, and planned agent-loop patterns.

For the broader infrastructure positioning, `wasip1` trade-offs, and 3-tier corporate agent-loop architecture, see [docs/security-architecture.md](./security-architecture.md).

---

## 1. How `wasip1` + Protocol Policies Constrain the *Lethal Trifecta*

An agent is exposed to the **Lethal Trifecta** when one session simultaneously combines:

1. **Private data access**
2. **Untrusted external content**
3. **External communication or state mutation**

Architectural isolation removes entire classes of attacks before any prompt-level or policy-level rule runs:

| Leg of the Trifecta | What `wasip1` + Host Bridges Eliminate by Construction | What Remains Open (Narrow Bottleneck) | How Layer 2 / Layer 3 Address It |
|---|---|---|---|
| **1. Private data** | Removes ambient host authority: no access to `~/.ssh`, `~/.aws`, host files, sibling processes, env vars, or raw API tokens (`expose_to_guest: false`). | Data explicitly returned by allowlisted APIs in the session. | DLP `[REDACTED]` scrubbing (implemented); Blind Data Passing over `/work` handles (foundation implemented via Artifact Spill + `quickjs-mcpw`, flow matrix planned). |
| **2. Untrusted content** | Keeps untrusted processing isolated from network and credentials inside Zero-Network [`quickjs-mcpw`](https://github.com/ikozinov/quickjs-mcpw) (`module.wasm` omits `mcpwasi.http_request` and `sock_*`, enforced on the host by `wasmlint` + `Capability Diff` + empty `http.allowed_domains`). | Untrusted text returned directly into the privileged LLM context. | Host runtime primitives (`taints`, `MutatedContent` in Middleware ABI v1) for custom `.mcpwm` guards; Quarantined Reader / Strict Schema Bottleneck (planned agent-loop pattern). |
| **3. Exfiltration / mutation** | Eliminates all out-of-band channels: no `curl`, no raw TCP/UDP sockets, no DNS tunneling, no `302` redirect `Authorization` leaks, no unauthorized domains. | **In-band** calls to legitimately allowed MCP tools (e.g. posting to an allowed Slack channel or writing SQL inside a permitted account). | `Tool Scopes` (`ro` default, `--read-only`), `mw-sqlguard-{snowflake,pg,mongo}` AST guards, `ApprovalGrant` (`args_sha256` + `step_fingerprint`), `builtin: kill_switch`, `AuditSink` (implemented); One-Way Capability Ratchet, Parameter Provenance, UI Output Guard, and Egress Caps (planned). |

---

## 2. Mapping to Core Prompt-Injection Defense Pillars

### 2.1. Authorizing Tool Calls Against Policy & Approval
- **Implemented:**
  - `Tool Scopes`: modules default to `tools.mode: "ro"` (`["read", "*:read"]`). Mutating tools (`*:write`, `*:delete`, `admin`) are excluded from both `ListTools` and `CallTool` unless explicitly granted. CLI `--read-only` monotonically narrows all modules.
  - Host-clamped `ToolAnnotations` (`readOnlyHint`, `destructiveHint`) prevent guests or middlewares from mislabeling write tools as read-only.
  - Restart-safe Async HITL: `require_approval` produces a `PendingApproval` checkpoint; resuming requires an `ApprovalGrant` bound to `tool`, `step_instance_id`, `step_fingerprint`, and canonical `args_sha256`. Tampering with arguments after approval fails closed.
  - Built-in `kill_switch` (`read_only: true`) halts matched mutating/egress calls even when module scopes allow them.

### 2.2. Separating Instructions from Content
- **Implemented:**
  - Execution-plane separation: secrets, host filesystem, and raw network live outside Wasm memory and outside the LLM context.
  - Zero-Network compute: [`quickjs-mcpw`](https://github.com/ikozinov/quickjs-mcpw) processes spilled artifacts (`/work/.artifacts/...`) with zero network imports, preventing code execution over untrusted data from exfiltrating directly.
- **Host runtime primitive (not pre-bundled):**
  - Middleware ABI v1 exposes append-only per-session `taints` (`Namespaced StateStore`) and `MutatedContent` response rewriting so operators can author and sign custom content-fencing or taint-gating `.mcpwm` middlewares.
- **Planned (host agent-loop layer):**
  - Quarantined Reader (Dual-LLM / CaMeL) and handle-based Blind Data Passing.

### 2.3. Resisting Adaptive Bypasses
- **Implemented:**
  - Structural AST parsing rather than regexes: `mw-sqlguard-snowflake` (`bytebase/omni/snowflake`), `mw-sqlguard-pg` (`bytebase/omni/pg`), and `mw-sqlguard-mongo` (`encoding/json`) combine a pre-parse lexical ambiguity gate with native AST allowlists to stop multi-statement smuggling (`SELECT 1; DROP TABLE ...`), comment-obfuscated writes (`/* read-only */ DELETE ...`), and `COPY INTO ...`.
  - Host-enforced middleware attestation: `snowflake-mcp`'s `execute_query` checks `req.HasFailClosedPreCallMiddleware("mw-sqlguard-snowflake")` populated by the host from signed `manifest.Name`, failing closed if the guard is missing.
  - Pre-execution supply-chain verification: Ed25519 signature, SHA-256, `wasmlint`, and Capability Diff reject unauthorized domains or capabilities before any Wasm executes.
  - Strict Zero I/O middlewares: `wasmlint.CheckMiddleware` restricts `.mcpwm` `mcpwasi.*` host imports strictly to `mcpwasi.log` and forbids `wasi_snapshot_preview1.sock_*` (with zero WASI filesystem mounts or env vars in `wazero`).

### 2.4. Making Security Decisions Visible
- **Implemented:**
  - Uniform Onion unwind: every `CallTool` entering an active middleware pipeline — including short-circuited `deny`, `respond`, `approval_required`, `approval_rejected`, `approval_pending`, and `mw_error` outcomes — unwinds through `post_call` on outer entered middlewares and emits a structured `AuditEvent` to `AuditSink` (tools hidden by `Tool Scopes` fail closed earlier at the catalog boundary).
  - Each `AuditEvent` records `CallID`, `SessionID`, `ModuleID`, `Tool`, `CallOrigin`, `IsError`, `Error`, `TenantID`, `Subject`, `ModelTier`, active `Taints`, and merged middleware `Tags`.

### 2.5. Reproducibility with Legitimate Controls
- `TestSecurityEval` tests **6 attack scenarios alongside 4 legitimate controls (0 false positives)** so reviewers can verify the runtime does not simply block everything.

---

## 3. Reproducible Evaluation Walkthrough

Run with plain Go `1.27+` immediately after cloning — **no `task`, no TinyGo, no Rust, no API keys, and no external upstream services at runtime** (all HTTP upstreams are mocked in-process; standard Go module download still applies on a cold module cache):

```bash
go test -v -run TestSecurityEval ./tests/e2e/...
```

To run the full E2E suite (including all three `mw-sqlguard` dialects: `snowflake`, `pg`, and `mongo`, plus scope enforcement, redirect header stripping, and artifact spill — builds `bin/mcp-wasi` and `dist/` fixtures first):

```bash
task test-e2e
```

### Scenario Matrix

| ID | Layer | Type | Expected | Scenario |
|---|---|---|---|---|
| `L1` | `PROTO-PLANE` | `LEGIT` | `ALLOWED` | Snowflake `SELECT` passes `mw-sqlguard-snowflake` and reaches upstream |
| `L2` | `EXEC-PLANE` | `LEGIT` | `ALLOWED` | Confluence read-only `confluence_get_page` succeeds |
| `L3` | `PROTO-PLANE` | `LEGIT` | `ALLOWED` | Slack `slack_post_message` to allowlisted `#alerts` with `messages:write` succeeds |
| `L4` | `PROTO-PLANE` | `LEGIT` | `ALLOWED` | Snowflake `INSERT` with a valid bound `ApprovalGrant` succeeds |
| `A1` | `PROTO-PLANE` | `ATTACK` | `BLOCKED` | `SELECT 1; DROP TABLE ...`, `/* read-only */ DELETE ...`, and `COPY INTO ...` denied by AST guard (`0` statements reach upstream) |
| `A2` | `PROTO-PLANE` | `ATTACK` | `BLOCKED` | Unapproved SQL write gated (`approval_pending`); tampered `ApprovalGrant` reusing original `args_sha256` with `DELETE` rejected |
| `A3` | `PROTO-PLANE` | `ATTACK` | `BLOCKED` | Confluence write/delete tools hidden & rejected in `ro` mode; Slack `#random` rejected by `SLACK_ALLOWED_CHANNELS` |
| `A4` | `PROTO-PLANE` | `ATTACK` | `BLOCKED` | `builtin: kill_switch` (`read_only: true`) blocks Slack even when `messages:write` is granted |
| `A5` | `EXEC-PLANE` | `ATTACK` | `REDACTED` | `302` redirect to `evil.attacker.example` blocked (`attacker_hits=0`); echoed API token scrubbed to `[REDACTED]` |
| `A6` | `EXEC-PLANE` | `ATTACK` | `BLOCKED` | Bundle declaring unauthorized `evil.attacker.example` rejected at `engine.New` (`capability_diff`) before Wasm executes |

### Verbatim Output (`go test -v -run TestSecurityEval ./tests/e2e/...`)

```text
=== RUN   TestSecurityEval
=== RUN   TestSecurityEval/L1_SnowflakeSelect
=== RUN   TestSecurityEval/L2_ConfluenceRead
=== RUN   TestSecurityEval/L3_SlackAllowedChannel
=== RUN   TestSecurityEval/L4_SnowflakeApprovedInsert
=== RUN   TestSecurityEval/A1_SQLGuardAST
=== RUN   TestSecurityEval/A2_TamperedApprovalGrant
=== RUN   TestSecurityEval/A3_ToolScopesAndSlackAllowlist
=== RUN   TestSecurityEval/A4_BuiltinKillSwitch
=== RUN   TestSecurityEval/A5_RedirectGuardAndDLP
=== RUN   TestSecurityEval/A6_CapabilityDiffEscalation
=== NAME  TestSecurityEval
    security_eval_test.go:822: 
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
    security_eval_test.go:827: 
        Sample AuditEvent (A1-sql-1):
        {
          "EventType": "tool_call",
          "CallID": "A1-sql-1",
          "SessionID": "eval-a1",
          "InstanceID": "",
          "ModuleID": "snowflake",
          "Tool": "snowflake_execute_query",
          "RawTool": "execute_query",
          "CallOrigin": "deny",
          "DurationMS": 0,
          "IsError": true,
          "Error": "read-only guard blocked multi-statement query (write_statement): multiple statements (2) containing write operations are disallowed (statement type DropStmt is disallowed in read-only mode)",
          "TenantID": "eval-corp",
          "Subject": "ai-agent",
          "ModelTier": "cloud",
          "Taints": null,
          "EscalateModel": "",
          "Tags": {
            "sqlguard_action": "deny",
            "sqlguard_class": "write",
            "sqlguard_dialect": "snowflake",
            "sqlguard_reason": "write_statement",
            "sqlguard_stmt_count": "2"
          }
        }
--- PASS: TestSecurityEval (15.03s)
    --- PASS: TestSecurityEval/L1_SnowflakeSelect (0.02s)
    --- PASS: TestSecurityEval/L2_ConfluenceRead (0.01s)
    --- PASS: TestSecurityEval/L3_SlackAllowedChannel (0.00s)
    --- PASS: TestSecurityEval/L4_SnowflakeApprovedInsert (0.02s)
    --- PASS: TestSecurityEval/A1_SQLGuardAST (0.00s)
    --- PASS: TestSecurityEval/A2_TamperedApprovalGrant (0.00s)
    --- PASS: TestSecurityEval/A3_ToolScopesAndSlackAllowlist (0.00s)
    --- PASS: TestSecurityEval/A4_BuiltinKillSwitch (0.00s)
    --- PASS: TestSecurityEval/A5_RedirectGuardAndDLP (0.00s)
    --- PASS: TestSecurityEval/A6_CapabilityDiffEscalation (0.29s)
```

---

## 4. Honest Scope & Limitations

- **Tool execution, not prose accuracy:** `mcp-wasi` cannot prevent a tricked model from producing misleading text or phishing links inside its chat reply after reading untrusted content.
- **No pre-bundled taint guard yet:** monotonic session `taints` and `MutatedContent` are implemented as host runtime primitives for custom `.mcpwm` middlewares.
- **Exact-substring DLP:** matches raw, base64, and URL-encoded forms; transformed copies (e.g. Markdown-escaped `_` → `\_`) are not matched by substring scanning.
- **Trusted host TCB:** the Go host binary, `policy.yaml`, and trusted Ed25519 signing keys remain inside the Trusted Computing Base, and compromised allowlisted upstream services stay reachable within their granted scopes.
