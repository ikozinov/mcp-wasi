---
type: Topic
title: Architecture Overview — mcp-wasi
status: active
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [architecture, overview, mvp, enterprise, wasm, wasi, wazero]
---

# Architecture Overview — `mcp-wasi`

## 1. Что это такое

**`mcp-wasi`** — это security-first Go-рантайм (на базе `wazero`) и инструментарий для запуска MCP-серверов в виде изолированных **WebAssembly / WASI** бандлов (`.mcpw`).

Проект решает главные проблемы эксплуатации MCP-серверов в локальной разработке и корпоративном секторе:
- **Изоляция по умолчанию (Deny-by-Default Sandbox):** MCP-модуль запускается в `wazero` (`wasip1`) без доступа к сети, файловой системе, переменным окружения хоста и процессам (`os/exec`). Любой доступ выдаётся точечно через `policy.yaml`.
- **Zero-Exposure секреты:** API-токены и пароли по умолчанию не попадают в память Wasm-модуля — хост подставляет аутентификацию в исходящие HTTP-запросы только для allowlist-доменов.
- **Безопасное in-place обновление:** замена версии модуля происходит без перезапуска хоста и без разрыва MCP-сессии клиента, с предварительной криптографической верификацией (Ed25519 + SHA-256), проверкой на эскалацию привилегий (Capability Diff), shadow warm-up и автоматическим откатом (`keep-previous`) при любой ошибке.
- **Единый стек на Go без CGo:** хост на `wazero` + `mark3labs/mcp-go`, гостевые модули собираются стандартным Go (`GOOS=wasip1 GOARCH=wasm -buildmode=c-shared`).

---

## 2. Целевая эволюция: от локального Mac MVP к Enterprise

| Аспект | Фаза 1 — Local Mac MVP | Фаза 2 — Corporate Hardening & Scale |
|---|---|---|
| **Аудитория** | Single-user локально на macOS (`darwin/arm64`) | Multi-team / Enterprise deployment |
| **Запуск** | Единый бинарник: `run` (single-module stdio) + `serve` (Gateway: Streamable HTTP / stdio) | Gateway за корпоративным OIDC/mTLS + централизованный Control Plane |
| **Бандл** | `.mcpw` (`tar.gz`: `module.wasm` + `manifest.yaml` + Ed25519 `manifest.sig`) | Тот же формат как OCI-артефакт в Harbor/Artifactory + Sigstore/KMS подписи |
| **Провайдеры** | `ChainProvider` с `EnvProvider` (+ опционально `StaticConfig`) | + `DotEnvProvider`, `KeychainProvider` (macOS), `VaultProvider` (leases/TTL), AWS/GCP SM |
| **In-Place Update** | Проверка изменения `.mcpw` по `stat` перед каждым вызовом тула / `tools/list` | + `--watch`, защищённый Admin API, pull-синхронизация из OCI-реестра |
| **Security Controls** | Ed25519 + SHA-256, Capability Diff, HTTP domain allowlist, Zero-Exposure HTTP Auth + DLP, WASI FS (`off` / `ro` / `rw`), `wazero` memory & timeout | + SSRF DNS pinning (private IP block), tool-level RBAC (`allowed_tools`/`denied_tools`), SIEM JSONL аудит-лог, downgrade protection, egress quotas |

---

## 3. Высокоуровневая архитектура

```mermaid
flowchart LR
    Client["AI Client (Cursor / Claude / Antigravity)"]
    subgraph Host["mcp-wasi Host Binary (Go + wazero + mark3labs/mcp-go)"]
        Transport["MCP Transport (Stdio / Streamable HTTP)"]
        Router["Gateway Router & Tool Namespacing"]
        Updater["Safe In-Place Updater (stat -> verify -> shadow -> swap)"]
        Policy["Policy Engine (policy.yaml, Deny-by-Default)"]
        Providers["ChainProvider (EnvProvider -> ...)"]
        HTTPBridge["Host HTTP Bridge (Domain Allowlist + Zero-Exposure Auth + DLP)"]
        Wazero["wazero Runtime (wasip1 Reactor, Memory/Timeout Limits)"]
    end

    Bundle[".mcpw Signed Bundle (module.wasm + manifest.yaml + manifest.sig)"]
    Wasm["Wasm Module (confl-mcp / jira-mcp)"]
    Upstream["External APIs (Confluence / Jira HTTPS)"]
    FS["Allowed Host Dir (optional WASI ro/rw mount)"]

    Client <-->|"MCP JSON-RPC"| Transport
    Transport <--> Router
    Router --> Updater
    Updater -->|"Verify Ed25519 + SHA-256 + Capability Diff"| Bundle
    Updater --> Policy
    Router <-->|"Tool ABI (describe/init/call_tool/read_resource)"| Wazero
    Wazero <--> Wasm
    Wasm -->|"wasmimport: http_request"| HTTPBridge
    HTTPBridge --> Policy
    HTTPBridge --> Providers
    HTTPBridge <-->|"HTTPS + Injected Auth"| Upstream
    Wasm -.->|"Optional preopened dir"| FS
```

---

## 4. Архитектурные решения (ADRs)

Подробная проработка каждого слоя зафиксирована в ADR и тематических заметках:
- [ADR-001: Собственный Tool-level Guest-Host ABI (Go wasip1 Reactor)](./adr-001-guest-host-abi.md)
- [ADR-002: Модель безопасности, Zero-Exposure секреты и ChainProvider](./adr-002-security-secrets-providers.md)
- [ADR-003: Подписанный формат бандла `.mcpw` и движок безопасного In-Place обновления](./adr-003-bundle-and-inplace-update.md)
- [ADR-004: Стратегия тестирования с фейками, статический анализ Go/WASI и архитектурные линтеры](./adr-004-quality-testing-linting.md)
- [Анализ эталонных серверов `mcp-servers-go` и план портирования `confl-mcp` и `jira-mcp`](./reference-mcp-servers-analysis.md)

---

## 5. Структура монорепозитория (планируемая)

```text
mcp-wasi/
├── .fcontext/                 # OKF база знаний и спецификации (SDD)
├── .golangci.yml              # golangci-lint v2 (host, modern security-first + depguard + forbidigo)
├── .golangci-wasm.yml         # golangci-lint v2 (GOOS=wasip1 GOARCH=wasm для sdk/guest и examples)
├── .go-arch-lint.yml          # Матрица архитектурных слоёв и запрет «беспризорных» пакетов
├── go.mod                     # github.com/ikozinov/mcp-wasi
├── Taskfile.yml               # install-tools, lint (go/arch/wasm/vulncheck), build, pack, test -race, check
├── cmd/
│   └── mcp-wasi/              # Единый CLI: run, serve, keygen, pack, verify
├── internal/
│   ├── abi/                   # Zero-dep JSON-структуры контракта Host <-> Guest (только stdlib)
│   ├── bundle/                # Формат .mcpw (tar.gz), manifest.yaml, Ed25519 sign/verify
│   ├── wasmlint/              # Pure-Go бинарный статический анализатор .wasm (ABI v1, импорты, размер)
│   ├── policy/                # Парсер policy.yaml, Capability Diff, Domain/FS/Limits проверки
│   ├── provider/              # Интерфейс Provider, ChainProvider, EnvProvider, ScopedResolver
│   ├── dlp/                   # Маскировка секретов (scrubbing) для ответов и логов
│   ├── httpbridge/            # Host HTTP RoundTripper: allowlist + Zero-Exposure Auth Injection
│   ├── runtime/               # wazero Engine, Reactor instance, memory/timeout, WASI FS
│   ├── updater/               # Safe In-Place Update Engine (stat trigger, shadow warm-up, drain, keep-previous)
│   ├── mcphost/               # Интеграция mark3labs/mcp-go: single-module stdio & Gateway (HTTP/stdio), tool_prefix
│   └── testutil/              # Лёгкие рукописные фейки для компонентных тестов (Fake HTTP/CDN, MapProvider, keygen helpers)
├── sdk/
│   └── guest/                 # Zero-dep Go Guest SDK (+ wasmhttp RoundTripper) для авторов Wasm MCP-модулей
├── examples/
│   ├── hello/                 # Zero-capability тестовый модуль (фикстура)
│   ├── confl-mcp/             # Портированный Confluence MCP-сервер (17 tools, HTTP + optional RO FS)
│   └── jira-mcp/              # Портированный Jira MCP-сервер (7 tools + 1 resource template, go-jira)
├── tests/
│   └── e2e/                   # Сквозные хостовые E2E-тесты (stdio run, Streamable HTTP serve, live in-place update)
└── configs/
    └── policy.example.yaml    # Пример локальной конфигурации для macOS
```

---

## 6. Связанные спецификации

- [REQ-001: Спецификация реализации MVP `mcp-wasi`](../_requirements/docs/REQ-001.md)
