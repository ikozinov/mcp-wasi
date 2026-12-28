---
type: Index
title: "mcp-wasi Knowledge Graph Index"
status: active
created_at: 2026-12-14
updated_at: 2026-12-28
tags: [index, okf, mcp-wasi]
---

# `mcp-wasi` — Root Knowledge Index

Корневой узел графа знаний (OKF + SDD) проекта **`mcp-wasi`** — security-first Go-рантайма на базе `wazero` для запуска MCP-серверов как изолированных подписанных Wasm/WASI бандлов (`.mcpw`) с безопасным in-place обновлением.

## Навигация

- [Project Summary & Concepts](./_README.md)
- [Architecture & Decision Changelog](./log.md)
- [Workspace Map](./_workspace.map)

## Архитектура и ADR (`_topics/`)

- [Architecture Overview — `mcp-wasi`](./_topics/architecture-overview.md)
- [ADR-001: Tool-level Guest-Host ABI (Go `wasip1` Reactor)](./_topics/adr-001-guest-host-abi.md)
- [ADR-002: Security-First модель, Zero-Exposure секреты и `ChainProvider`](./_topics/adr-002-security-secrets-providers.md)
- [ADR-003: Формат подписанного бандла `.mcpw` и безопасное In-Place обновление](./_topics/adr-003-bundle-and-inplace-update.md)
- [ADR-004: Стратегия тестирования с фейками, статический анализ Go/WASI и архитектурные линтеры](./_topics/adr-004-quality-testing-linting.md)
- [ADR-005: Хранение и дистрибуция бандлов `.mcpw` в стандартных OCI-реестрах](./_topics/adr-005-oci-bundle-distribution.md)
- [ADR-006: Модель доступа к тулам (`Tool Scopes`, режимы `ro`/`rw`/`full`, адаптивные Guards и MCP `ToolAnnotations`)](./_topics/adr-006-tool-scopes-and-access-control.md)
- [ADR-007: Подсистема мидлварей (`.mcpwm` + Go Built-ins, Onion Pipeline, `Warm Instance Pool`, Zero I/O и `Namespaced State Store`)](./_topics/adr-007-middleware-subsystem.md)
- [ADR-008: Диалектные SQL/MongoDB мидлвари `mw-sqlguard` на базе `bytebase/omni`](./_topics/adr-008-mw-sqlguard.md)
- [ADR-010: Встраиваемый Go Runtime SDK (`pkg/engine`), ленивые `.mcpw`, нативные Go-тулы и Async HITL](./_topics/adr-010-embeddable-runtime-sdk.md)
- [ADR-011: Отложенный каталог инструментов и лексический поиск (`search_tools` + `call_tool`, Zero-Embedding BM25 и Prompt-Cache Stability)](./_topics/adr-011-tool-discovery-and-search.md)
- [ADR-012: Сохранение результатов MCP-тулов в файлы и артефакты (Zero-FS Hybrid Spill, MCP Resource Fallback и Dual-Mode совместимость)](./_topics/adr-012-artifact-spill-and-file-offload.md)
- [ADR-013: Декларативный HITL-гейт в `policy.yaml` (`tools.approval_scopes` / `tools.approval_tools`)](./_topics/adr-013-declarative-policy-hitl-gate.md)
- [ADR-014: Потоковое чтение HTTP-ответов в Tool ABI v1 (`http_open` / `http_read` / `http_close`)](./_topics/adr-014-streaming-http-response-abi.md)
- [ADR-015: Унификация чтения `examples/jira-mcp` на Jira REST API v3 (`ADF → Markdown`, комментарии, связи, `bulkfetch` и `dev-status`)](./_topics/adr-015-jira-mcp-v3-adf-comments-links-devstatus.md)
- [Анализ эталонных серверов `mcp-servers-go` и план портирования `confl-mcp` / `jira-mcp`](./_topics/reference-mcp-servers-analysis.md)

## Спецификации и задачи (`_requirements/`)

- **[REQ-001](./_requirements/docs/REQ-001.md)** `[P0]` — Спецификация реализации MVP `mcp-wasi`
  - [TASK-007](./_requirements/docs/TASK-007.md) `[P0]` — M0: Quality Gate & Tooling Bootstrap (`golangci-lint v2`, `go-arch-lint`, `govulncheck`, `.golangci-wasm.yml`, `Taskfile.yml`)
  - [TASK-001](./_requirements/docs/TASK-001.md) `[P0]` — M1: Tool-level ABI v1, Go Guest SDK (`sdk/guest`), `wazero` Reactor Engine, `hello` & `evil` fixtures
  - [TASK-002](./_requirements/docs/TASK-002.md) `[P0]` — M2: Подписанный бандл `.mcpw` (Ed25519 + SHA-256), `internal/wasmlint` & CLI (`keygen`/`pack`/`verify`)
  - [TASK-003](./_requirements/docs/TASK-003.md) `[P0]` — M3: `ChainProvider` (`EnvProvider`), Policy Engine, Host HTTP Bridge (Zero-Exposure Auth + DLP) & WASI FS
  - [TASK-004](./_requirements/docs/TASK-004.md) `[P0]` — M4: Движок безопасного In-Place обновления (`OnCallStatTrigger`, Shadow Warm-up, Drain, `keep-previous`)
  - [TASK-005](./_requirements/docs/TASK-005.md) `[P0]` — M5: MCP Host (`mark3labs/mcp-go`) — `run` (stdio) & `serve` (Gateway: Streamable HTTP / stdio)
  - [TASK-006](./_requirements/docs/TASK-006.md) `[P1]` — M6: Портирование `confl-mcp` & `jira-mcp` в `.mcpw` + `Taskfile.yml` и E2E на macOS
- **[REQ-002](./_requirements/docs/REQ-002.md)** `[P2]` — Фаза 2 Roadmap: Corporate Hardening (SSRF, Tool RBAC, SIEM Audit, Vault/Keychain, OCI & Admin API)
- **[REQ-003](./_requirements/docs/REQ-003.md)** `[P1]` — Пример сервера `examples/snowflake-mcp` (Snowflake SQL REST API v2 + Zero-Exposure PAT Auth)
  - [TASK-008](./_requirements/docs/TASK-008.md) `[P1]` — Context-aware WASI `WithNanosleep` в `internal/runtime` + тесты таймаута спящего гостя
  - [TASK-009](./_requirements/docs/TASK-009.md) `[P1]` — Реализация `examples/snowflake-mcp` (SQL API v2, PAT, 202 polling + cancel, multi-partition + gzip, Read-Only guard, `jsonv2` декодер, форматтеры, 5 тулов)
  - [TASK-010](./_requirements/docs/TASK-010.md) `[P1]` — Интеграция в `policy.example.yaml`, `Taskfile.yml`, `README.md` и E2E-тесты с Fake Snowflake SQL API v2
- **[REQ-004](./_requirements/docs/REQ-004.md)** `[P1]` — Портирование `gitlab-mcp-go` -> `examples/gitlab-mcp` (`client-go` + Zero-Exposure `PRIVATE-TOKEN` + Self-Hosted `domain_from_config`)
  - [TASK-011](./_requirements/docs/TASK-011.md) `[P1]` — `capabilities.http.domain_from_config` в `internal/bundle`, `internal/policy` и `internal/updater` + тесты
  - [TASK-012](./_requirements/docs/TASK-012.md) `[P1]` — Реализация `examples/gitlab-mcp` (`client-go` поверх `wasmhttp`, 4 тула, пагинация, защита файлов, unit-тесты)
  - [TASK-013](./_requirements/docs/TASK-013.md) `[P1]` — Интеграция в `policy.example.yaml`, `Taskfile.yml`, `README.md` и E2E-тесты с Fake GitLab API v4
- **[REQ-005](./_requirements/docs/REQ-005.md)** `[P1]` — Поддержка OCI-реестров для `.mcpw` (GHCR, Docker Hub, Nexus, Harbor): формат, CLI (`push`/`pull`/`inspect`/`verify oci://`) и демо на `ghcr.io`
  - [TASK-014](./_requirements/docs/TASK-014.md) `[P1]` — Расширение `internal/bundle` и пакет `internal/oci` (`oras-go v2`, Auth, TLS, Fake Registry с Nexus-strict)
  - [TASK-015](./_requirements/docs/TASK-015.md) `[P1]` — CLI-команды `push`, `pull`, `inspect` и поддержка `oci://` в `verify` + CLI-тесты
  - [TASK-016](./_requirements/docs/TASK-016.md) `[P1]` — E2E-тесты OCI (+ живой in-place update), `README.md`/`Taskfile.yml` и живое демо на `ghcr.io/ikozinov`
- **[REQ-006](./_requirements/docs/REQ-006.md)** `[P1]` — Контроль доступа к инструментам (`Tool Scopes`, режимы `ro`/`rw`/`full`, адаптивные Guards `OptionalScopes`, MCP `ToolAnnotations` и CLI `--read-only`)
  - [TASK-017](./_requirements/docs/TASK-017.md) `[P1]` — Фундамент `Tool Scopes` (`internal/abi`, `sdk/guest`, `internal/bundle`, `internal/oci`, `internal/policy`)
  - [TASK-018](./_requirements/docs/TASK-018.md) `[P1]` — Исполнение в `internal/runtime` (taint recovery), `internal/updater` (fail-closed enforcement), `internal/mcphost` (`ToolAnnotations`) и CLI (`--read-only`, `inspect`)
  - [TASK-019](./_requirements/docs/TASK-019.md) `[P1]` — Миграция 5 эталонных серверов (`snowflake-mcp` без `SNOWFLAKE_READ_ONLY`), фикстур, конфигов, E2E-тестов и `README.md`
- **[REQ-007](./_requirements/docs/REQ-007.md)** `[P1]` — Подсистема мидлварей (`Core`: `.mcpwm` + Go Built-ins, Middleware ABI v1, `Warm Instance Pool`, Onion Pipeline и `Namespaced State Store`)
  - [TASK-020](./_requirements/docs/TASK-020.md) `[P1]` — Middleware ABI v1, `sdk/middleware`, `.mcpwm` формат, `wasmlint`, OCI `vnd.mcpwm.*` и CLI
  - [TASK-021](./_requirements/docs/TASK-021.md) `[P1]` — Схема `policy.yaml` (`context`, `middlewares`, `pipeline`, Matchers), `Warm Instance Pool` и `MiddlewareSlot`
  - [TASK-022](./_requirements/docs/TASK-022.md) `[P1]` — `Onion Pipeline`, `Namespaced State Store`, монотонные `taints`, Pluggable Hooks, `builtin: kill_switch` и интеграция в `mcphost`
  - [TASK-023](./_requirements/docs/TASK-023.md) `[P1]` — Эталонная мидлварь `examples/mw-dry-run` (`.mcpwm`), фикстура `evil-mw`, конфиги, E2E-тесты и Quality Gate
- **[REQ-008](./_requirements/docs/REQ-008.md)** `[P1]` — Диалектные мидлвари `mw-sqlguard` (`mw-sqlguard-snowflake`, `mw-sqlguard-pg`, `mw-sqlguard-mongo`) на базе `bytebase/omni`
  - [TASK-024](./_requirements/docs/TASK-024.md) `[P1]` — Ядро классификатора (`internal/guard`) и оболочка мидлвари (`internal/shell`)
  - [TASK-025](./_requirements/docs/TASK-025.md) `[P1]` — Диалекты PostgreSQL и Snowflake (`bytebase/omni`), точки входа `.mcpwm`, корпуса, консистентность и фаззинг
  - [TASK-026](./_requirements/docs/TASK-026.md) `[P1]` — Диалект MongoDB (`internal/dialect/mongo` и `cmd/mw-sqlguard-mongo`, RunCommand + `pipeline`/`filter`)
  - [TASK-027](./_requirements/docs/TASK-027.md) `[P1]` — Миграция `examples/snowflake-mcp`, интеграция в `policy.yaml` / `Taskfile.yml`, E2E-тесты и Quality Gate
- **[REQ-010](./_requirements/docs/REQ-010.md)** `[P1]` — Минималистичный модуль `examples/slack-publisher-mcp` (`chat.postMessage`, Zero-Exposure Bearer Auth, allowlist каналов и авторазбиение по границе слов)
  - [TASK-031](./_requirements/docs/TASK-031.md) `[P1]` — Реализация `examples/slack-publisher-mcp` (манифест, Zero-Deps stdlib поверх `wasmhttp`, allowlist каналов, чанкинг, `429` retry и unit-тесты)
  - [TASK-032](./_requirements/docs/TASK-032.md) `[P1]` — Интеграция в `policy`, `Taskfile.yml`, CI (GHCR), `README.md` и E2E-тесты с Fake Slack Web API
- **[REQ-011](./_requirements/docs/REQ-011.md)** `[P1]` — Встраиваемый Go Runtime SDK (`pkg/engine` + `pkg/*`, общий `CompilationCache`, ленивый `.mcpw` + `idle_timeout`, `HostModule`, рестарт-устойчивый Async HITL и `DiffCapabilities`)
  - [TASK-033](./_requirements/docs/TASK-033.md) `[P1]` — M1 (1/3): Публичные контракты (`pkg/abi`, `pkg/bundle`, `pkg/policy`, `pkg/provider`, `pkg/middleware`)
  - [TASK-034](./_requirements/docs/TASK-034.md) `[P1]` — M1 (2/3): Транспорт-независимый `pkg/engine`, общий `CompilationCache`, ленивый `.mcpw` + `idle_timeout` и `HostModule`
  - [TASK-035](./_requirements/docs/TASK-035.md) `[P1]` — M1 (3/3): Рефакторинг `internal/mcphost` поверх `pkg/engine`, `.go-arch-lint.yml` / `depguard` и E2E
  - [TASK-036](./_requirements/docs/TASK-036.md) `[P1]` — M2 (1/2): Рестарт-устойчивый Async HITL (`PendingApproval`, `ApprovalGrant` с `ArgsSHA256`, `DryRun`)
  - [TASK-037](./_requirements/docs/TASK-037.md) `[P1]` — M2 (2/2): Структурированный `policy.DiffCapabilities` и динамический Hot-Register / Hot-Swap бандлов в `pkg/engine`
- **[REQ-012](./_requirements/docs/REQ-012.md)** `[P1]` — Отложенный каталог инструментов и лексический поиск (`search_tools` + `call_tool` в режиме `proxy`, `ToolSpec.Keywords`, Zero-Embedding BM25)
  - [TASK-038](./_requirements/docs/TASK-038.md) `[P1]` — `ToolSpec.Keywords`, схема `discovery:` / `keywords` в `policy.yaml` и Zero-Dep лексический поиск (`BM25`)
  - [TASK-039](./_requirements/docs/TASK-039.md) `[P1]` — Интеграция `Engine.SearchTools`, мета-тулов `search_tools`/`call_tool`, защиты от коллизий и проекции в `internal/mcphost`
  - [TASK-040](./_requirements/docs/TASK-040.md) `[P1]` — Security/Adversarial тесты, сквозные E2E (`tests/e2e/discovery_test.go`), примеры конфига и `README.md`
- **[REQ-013](./_requirements/docs/REQ-013.md)** `[P1]` — Сохранение результатов MCP-тулов в файлы и артефакты (`Zero-FS Hybrid Spill`, `FileSpillStore` & `MCPResourceSpillStore`, Dual-Mode совместимость и эталонная конформанс-матрица на фейках)
  - [TASK-041](./_requirements/docs/TASK-041.md) `[P1]` — Tool & Middleware ABI v1 (`HostCapabilities`, `Artifact`, `MWArtifactMeta`), `sdk/guest`, DLP-скраббинг, Runtime taint recovery и схема `spill:` + `BindPathVars` в `pkg/policy`
  - [TASK-042](./_requirements/docs/TASK-042.md) `[P1]` — `FileSpillStore` & `MCPResourceSpillStore`, `Degrade-to-truncated`, интеграция в `middleware`, `pkg/engine`, `internal/mcphost` и security/adversarial тесты (`TC-SEC-01..11`)
  - [TASK-043](./_requirements/docs/TASK-043.md) `[P1]` — Адаптация всех 6 `examples/*` (`snowflake-mcp` JSONL, `confl-mcp`, `jira-mcp`, `gitlab-mcp`, `slack`, `hello`) и Tier-1 контрактные тесты на фейках (`TC-EX-01..11`)
  - [TASK-044](./_requirements/docs/TASK-044.md) `[P1]` — Сквозная Tier-2/3 E2E конформанс-матрица (`tests/e2e/artifacts_test.go`), `configs/policy.example.yaml`, `README.md` и Quality Gate
- **[REQ-014](./_requirements/docs/REQ-014.md)** `[P1]` — Скрытие инструментов в Discovery (`discovery.hidden_tools`) и гарантии исключения `tools.denied_tools` в Discovery
  - [TASK-045](./_requirements/docs/TASK-045.md) `[P1]` — `pkg/policy` (`discovery.hidden_tools`, `MatchHiddenTool`), `pkg/engine` (`HasHiddenTools`, `filterHiddenTools`, фикс `call_tool.ReadOnlyHint`) и `internal/mcphost`
  - [TASK-046](./_requirements/docs/TASK-046.md) `[P1]` — Security/Adversarial тесты (`hidden_tools` & `tools.denied_tools`), MCP E2E, `configs/policy.example.yaml`, `README.md` и Quality Gate
- **[REQ-015](./_requirements/docs/REQ-015.md)** `[P1]` — Декларативный HITL-гейт в `policy.yaml` (`tools.approval_scopes` и `tools.approval_tools` поверх Async HITL `ApprovalHandler`)
  - [TASK-047](./_requirements/docs/TASK-047.md) `[P1]` — `pkg/policy`: схема `approval_scopes` / `approval_tools`, наследование, `Clone`, `RequiresApproval` и юнит-тесты
  - [TASK-048](./_requirements/docs/TASK-048.md) `[P1]` — `internal/middleware` + `pkg/engine`: встроенный `policy_hitl_gate`, проброс для `.mcpw` и `HostModule`, security/E2E тесты и документация
- **[REQ-016](./_requirements/docs/REQ-016.md)** `[P1]` — Потоковое чтение HTTP-ответов в Tool ABI v1 (`http_open` / `http_read` / `http_close`, мягкий `read_timeout` и автоматический стриминг в `wasmhttp`)
  - [TASK-049](./_requirements/docs/TASK-049.md) `[P1]` — `pkg/abi`, `internal/wasmlint`, `internal/httpbridge` и `internal/runtime`: ABI, валидатор, 64 KiB backpressure pump, 3 таймаута и per-call таблица потоков
  - [TASK-050](./_requirements/docs/TASK-050.md) `[P1]` — `sdk/guest` и `sdk/guest/wasmhttp`: `OpenHTTP`/`HTTPStream`, `ErrReadTimeout`, автоматический стриминг в `wasmhttp` с fallback и тесты
  - [TASK-051](./_requirements/docs/TASK-051.md) `[P1]` — `pkg/engine` / `internal/updater`, `evil-module`, E2E-матрица (`tests/e2e/http_streaming_test.go`), `README.md` и Quality Gate
- **[REQ-017](./_requirements/docs/REQ-017.md)** `[P1]` — Модернизация `examples/jira-mcp`: Jira REST API v3, `ADF → Markdown`, комментарии (`get_comments`), связи (`issuelinks` / `subtasks`), `bulkfetch`, заменяющий `fields` и `dev-status`
