---
type: Summary
title: "mcp-wasi Project Context Summary"
status: active
created_at: 2026-12-14
updated_at: 2026-12-16
tags: [summary, mcp-wasi, architecture, security]
---

# `mcp-wasi`

Security-first Go-рантайм (на базе `wazero` + `mark3labs/mcp-go`) для запуска MCP-серверов в виде изолированных подписанных Wasm/WASI бандлов (`.mcpw`) с безопасным in-place обновлением без разрыва клиентской сессии.

## Статус проекта

- **Текущая фаза:** MVP [REQ-001](./_requirements/docs/REQ-001.md) (`TASK-007` M0 и `TASK-001`..`TASK-006` M1..M6), эталонный сервер `examples/snowflake-mcp` [REQ-003](./_requirements/docs/REQ-003.md) (`TASK-008`..`TASK-010`), порт `examples/gitlab-mcp` [REQ-004](./_requirements/docs/REQ-004.md) (`TASK-011`..`TASK-013` + self-hosted `capabilities.http.domain_from_config`), поддержка OCI-реестров для `.mcpw` ([ADR-005](./_topics/adr-005-oci-bundle-distribution.md), [REQ-005](./_requirements/docs/REQ-005.md), `TASK-014`..`TASK-016` + CI/CD публикация в `ghcr.io/ikozinov/mcp-wasi/*`), контроль доступа к тулам (`Tool Scopes`, `ro`/`rw`/`full`, адаптивные Guards с `OptionalScopes`, MCP `ToolAnnotations` и CLI `--read-only`: [ADR-006](./_topics/adr-006-tool-scopes-and-access-control.md), [REQ-006](./_requirements/docs/REQ-006.md), `TASK-017`..`TASK-019`) и ядро подсистемы мидлварей (`.mcpwm` + Go Built-ins, Middleware ABI v1, `Warm Instance Pool`, Onion Pipeline, `Namespaced State Store`: [ADR-007](./_topics/adr-007-middleware-subsystem.md), [REQ-007](./_requirements/docs/REQ-007.md), `TASK-020`..`TASK-023`) **реализованы и верифицированы** (`task build`, `task verify-all`, `lint-go`, `lint-arch`, `lint-wasm`, `govulncheck`, `go test -race ./...`). Подготовлена спецификация диалектных мидлварей `mw-sqlguard` (`mw-sqlguard-snowflake`, `mw-sqlguard-pg`, `mw-sqlguard-mongo` на базе `bytebase/omni` + миграция `snowflake-mcp`): [ADR-008](./_topics/adr-008-mw-sqlguard.md), [REQ-008](./_requirements/docs/REQ-008.md) (`TASK-024`..`TASK-027`), а также спецификация минималистичного модуля `examples/slack-publisher-mcp`: [REQ-010](./_requirements/docs/REQ-010.md) (`TASK-031`..`TASK-032`). В roadmap — Фаза 2 ([REQ-002](./_requirements/docs/REQ-002.md)).
- **Целевой стек:** Go `1.27+` (без CGo и без TinyGo), `wazero`, `mark3labs/mcp-go` (только на хосте), `GOOS=wasip1 GOARCH=wasm -buildmode=c-shared` (для гостевых модулей).
- **Примеры серверов:** `confl-mcp`, `jira-mcp`, `snowflake-mcp` (PAT Auth поверх Snowflake SQL REST API v2), `gitlab-mcp` (`client-go` поверх `wasmhttp` с `PRIVATE-TOKEN`/`bearer` и `domain_from_config`) и `hello` как zero-capability фикстура.

## Ключевые архитектурные инварианты

1. **Единый бинарник, два режима:** `mcp-wasi run` (single-module stdio) и `mcp-wasi serve` (multi-module Gateway: Streamable HTTP и aggregated stdio с настраиваемым `tool_prefix` и запретом коллизий). См. [Architecture Overview](./_topics/architecture-overview.md).
2. **Собственный Tool-level ABI (`wasip1` Reactor):** весь MCP-протокол живёт только на хосте; Wasm-модуль экспортирует `mcp_alloc`, `mcp_dealloc`, `mcp_abi_version`, `mcp_describe`, `mcp_init`, `mcp_call_tool`, `mcp_read_resource` и вызывает `mcpwasi` host-функции (`http_request`, `config_get`, `read_host_buf`, `log`). См. [ADR-001](./_topics/adr-001-guest-host-abi.md).
3. **Zero-Exposure секреты + `ChainProvider`:** секреты по умолчанию не передаются в память Wasm — хост подставляет аутентификацию в исходящие HTTP-запросы для allowlist-доменов (с очисткой `Authorization` при редиректах). При явном `expose_to_guest: true` ответы и логи проходят через DLP-скраббер. Провайдеры работают каскадно (`ChainProvider`, в MVP `StaticConfigProvider` + `EnvProvider`) с per-module изоляцией ключей. См. [ADR-002](./_topics/adr-002-security-secrets-providers.md).
4. **Подписанный бандл `.mcpw` + безопасный In-Place Update:** бандл `tar.gz` (`module.wasm` + `manifest.yaml` + Ed25519 `manifest.sig`) верифицируется до исполнения Wasm (подпись, SHA-256, `wasmlint`, Capability Diff против `policy.yaml`). В MVP обновление проверяется через быстрый `stat` перед каждым вызовом тула / `tools/list`; при ошибке обновления срабатывает `keep-previous` откат на валидную `v1` с кэшированием отклонённого SHA-256 (на холодном старте — `fail-closed`). См. [ADR-003](./_topics/adr-003-bundle-and-inplace-update.md).
5. **Инженерные стандарты и Quality Gate:** чёрно-ящичные компонентные тесты с рукописными фейками внешних границ (`-race`) + сквозные хостовые E2E happy paths (`tests/e2e`), `golangci-lint v2` (modern security-first профиль + `.golangci-wasm.yml` под `GOOS=wasip1`), `go-arch-lint` + `depguard`, встроенный бинарный `internal/wasmlint` (+ опциональный `wasm-tools validate`) и `govulncheck`. См. [ADR-004](./_topics/adr-004-quality-testing-linting.md).

## Доступная база знаний

- [index.md](./index.md) — корневой индекс графа знаний.
- [log.md](./log.md) — журнал архитектурных решений и изменений.
- `_topics/` — [Architecture Overview](./_topics/architecture-overview.md), [ADR-001](./_topics/adr-001-guest-host-abi.md), [ADR-002](./_topics/adr-002-security-secrets-providers.md), [ADR-003](./_topics/adr-003-bundle-and-inplace-update.md), [ADR-004](./_topics/adr-004-quality-testing-linting.md), [ADR-005](./_topics/adr-005-oci-bundle-distribution.md), [ADR-006](./_topics/adr-006-tool-scopes-and-access-control.md), [ADR-007](./_topics/adr-007-middleware-subsystem.md), [ADR-008](./_topics/adr-008-mw-sqlguard.md), [Анализ `mcp-servers-go`](./_topics/reference-mcp-servers-analysis.md).
- `_requirements/` — [REQ-001](./_requirements/docs/REQ-001.md) (`TASK-007` [M0], `TASK-001`..`TASK-006` [M1..M6]), [REQ-002](./_requirements/docs/REQ-002.md), [REQ-003](./_requirements/docs/REQ-003.md) (`TASK-008`..`TASK-010`, `examples/snowflake-mcp`), [REQ-004](./_requirements/docs/REQ-004.md) (`TASK-011`..`TASK-013`, `examples/gitlab-mcp`), [REQ-005](./_requirements/docs/REQ-005.md) (`TASK-014`..`TASK-016`, OCI-дистрибуция `.mcpw`), [REQ-006](./_requirements/docs/REQ-006.md) (`TASK-017`..`TASK-019`, `Tool Scopes` & RO/RW/Full Access Control), [REQ-007](./_requirements/docs/REQ-007.md) (`TASK-020`..`TASK-023`, Middleware Subsystem Core `.mcpwm`) [REQ-008](./_requirements/docs/REQ-008.md) (`TASK-024`..`TASK-027`, диалектные `mw-sqlguard-*` на `bytebase/omni`) и [REQ-010](./_requirements/docs/REQ-010.md) (`TASK-031`..`TASK-032`, минималистичный `examples/slack-publisher-mcp`).
