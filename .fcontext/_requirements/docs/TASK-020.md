---
id: TASK-020
type: Task
title: "Middleware 1/4: Middleware ABI v1, sdk/middleware, .mcpwm Signed Bundle, wasmlint, OCI vnd.mcpwm & CLI"
status: todo
priority: P1
parent_id: REQ-007
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [middleware, abi, sdk, mcpwm, bundle, wasmlint, oci, cli, security, tests]
---

# TASK-020: Фундамент мидлварей — ABI v1, `sdk/middleware`, `.mcpwm`, `wasmlint`, OCI и CLI

Parent: [REQ-007](./REQ-007.md) | ADR: [ADR-007](../../_topics/adr-007-middleware-subsystem.md), [ADR-001](../../_topics/adr-001-guest-host-abi.md), [ADR-003](../../_topics/adr-003-bundle-and-inplace-update.md), [ADR-005](../../_topics/adr-005-oci-bundle-distribution.md)

## Описание

Реализовать обратно совместимые контракты Middleware ABI v1, zero-dep Go SDK для авторов Wasm-мидлварей (`sdk/middleware`), отдельный подписанный формат артефакта `.mcpwm` (с опциональным подписанным `config.json`), строгую Zero-I/O проверку в `wasmlint`, поддержку OCI media types `application/vnd.mcpwm.*` и расширение CLI-команд `pack`/`verify`/`push`/`pull`/`inspect`.

## Объём работ

1. **Пакет `internal/abi` (`abi.go`, `middleware.go`, `middleware_test.go`):**
   - Добавить опциональное поле `Tags []string` (`json:"tags,omitempty"`) в `ToolSpec` (обратная совместимость ABI v1).
   - Создать `middleware.go`: константы `MiddlewareABIVersion = 1`, имена экспортов (`mw_abi_version`, `mw_describe`, `mw_init`, `mw_filter_tools`, `mw_pre_call`, `mw_post_call`), вердикты (`MWActionContinue`, `MWActionDeny`, `MWActionRequireApproval`, `MWActionRespond`), `call_origin` (`MWOriginTool`, `MWOriginRespond`, `MWOriginDeny`, `MWOriginApprovalRequired`, `MWOriginApprovalRejected`, `MWOriginMWError`) и структуры `MWDescribeResponse`, `MWInitRequest/Response`, `MWCallMeta`, `MWExposedTool`, `MWFilterToolsRequest/Response`, `MWToolPatch`, `MWCallEnvelope`, `MWApprovalContext`, `MWVerdict`, `MWEffects`, `MWHints`.
   - Покрыть JSON round-trip и `omitempty` тестами.
2. **Пакет `sdk/middleware` (`doc.go`, `middleware.go`, `exports_wasm.go`, `exports_stub.go`, `middleware_test.go`):**
   - Реэкспортировать типы `abi` для авторов мидлварей (без прямого импорта `internal/abi` в `examples/mw-*`).
   - Реализовать `Middleware` (`New`, `OnInit`, `OnFilterTools`, `OnPreCall`, `OnPostCall`, `SetDefault`), хелперы вердиктов (`Continue`, `Deny`, `RequireApproval`, `RespondText`, `RespondBlocks`, `MutateArgs`, `MutateText`) и `Log`.
   - Реализовать `exports_wasm.go` (GC pinning буферов, `//go:wasmexport mw_*`, `mcp_alloc`, `mcp_dealloc`, `//go:wasmimport mcpwasi log` — без `http_request`/`config_get`!).
   - Покрыть табличными офлайн unit-тестами (`go test -race ./sdk/middleware/...`).
3. **Пакет `internal/bundle` (`manifest.go`, `bundle.go`, `middleware.go`, `bundle_test.go`) + синхронная миграция `kind: "tool"`:**
   - Добавить константы `KindTool = "tool"`, `KindMiddleware = "middleware"` и расширить `Manifest` полями `Kind string`, `ConfigSHA256 string`, `Middleware *MiddlewareSpec` (`Hooks []string`, `DefaultFailurePolicy string`).
   - **Breaking change без legacy:** сделать `manifest.Kind` строго обязательным (`"tool"` | `"middleware"`). В `Pack` / `OpenAndVerify` / `InspectUnverified` (для `.mcpw`) строго требовать `Kind == "tool"` и отклонять пустой `kind`, `Kind == "middleware"`, `config.json`, `config_sha256` и секцию `middleware:`.
   - Синхронно добавить `kind: "tool"` во все 5 эталонных манифестов (`examples/hello`, `examples/confl-mcp`, `examples/jira-mcp`, `examples/snowflake-mcp`, `examples/gitlab-mcp`) и во все inline-манифесты существующих тестов (`bundle_test.go`, `oci_test.go`, `slot_test.go`, `host_test.go`, `cli_test.go`, `tests/e2e/*`).
   - Реализовать `PackMiddleware`, `OpenAndVerifyMiddleware`, `InspectUnverifiedMiddleware` для `.mcpwm`: строго требовать `Kind == "middleware"`, опциональный подписанный `config.json` (проверка валидного JSON-объекта, лимит 1 MiB, constant-time проверка `config_sha256`), валидация `Hooks` и строгого Zero I/O (`http`/`fs`/`secrets`/`tools` должны быть пустыми).
   - Покрыть тестами в `bundle_test.go` (с/без `config.json`, подмена `config.json`, пустой `kind` -> ошибка, смешение `.mcpw`/`.mcpwm`, попытка добавить HTTP/FS/secrets/tools capability в `.mcpwm`).
4. **Пакет `internal/wasmlint` (`wasmlint.go`, `wasmlint_test.go`):**
   - Реализовать `CheckMiddleware(ctx, wasmBytes) (*MiddlewareLintResult, error)`: проверка обязательных экспортов, минимум 1 хук (`mw_filter_tools` / `mw_pre_call` / `mw_post_call`), запрет `_start`, запрет `sock_*` и всех `mcpwasi.*` импортов кроме `mcpwasi.log`.
   - Покрыть тестами в `wasmlint_test.go`.
5. **Пакет `internal/oci` (`types.go`, `client.go`, `oci_test.go`) и CLI (`cmd/mcp-wasi/main.go`, `oci.go`, `cli_test.go`):**
   - Добавить `MediaTypeMiddlewareConfig = "application/vnd.mcpwm.config.v1+json"` и `MediaTypeMiddlewareLayer = "application/vnd.mcpwm.bundle.v1+tar+gzip"`.
   - Расширить `ArtifactConfig` обязательным полем `Kind` (`"tool"` | `"middleware"`) и опциональными `ConfigSHA256`, `Middleware`; в `verifyConfigConsistency` проверять совпадение `Kind` с OCI media type и внутренним `manifest.yaml`, `ConfigSHA256`, отсортированных `Hooks` (запрет пустого `kind` и смешения `vnd.mcpw.*` с `vnd.mcpwm.*`).
   - Расширить CLI: `pack --kind middleware [--config rules.json]`, авто-детект `.mcpwm` в `verify`/`push`/`pull`/`inspect` + вывод `Kind`/`ConfigSHA256`/`Middleware.Hooks` в `inspect`.
   - Обновить `.go-arch-lint.yml` и `.golangci-wasm.yml` для нового пакета `sdk/middleware`.
   - Покрыть тестами в `oci_test.go` и `cli_test.go`.

## Критерии приёмки

- `go test -race ./internal/abi/... ./sdk/middleware/... ./internal/bundle/... ./internal/wasmlint/... ./internal/oci/... ./cmd/mcp-wasi/...` полностью зелёные.
- `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) полностью зелёный.
- Невозможно загрузить `.mcpwm` как тул-модуль или `.mcpw` как мидлварь; `wasmlint.CheckMiddleware` гарантированно отклоняет любой I/O-импорт кроме `mcpwasi.log`.

## Changelog

- **updated**: `2026-12-15` — Поле `manifest.kind` сделано строго обязательным (`"tool"` | `"middleware"`, breaking change без legacy) с синхронной миграцией всех существующих `.mcpw` манифестов и тестов.
- **created**: `2026-12-15` — Создана по спецификации [REQ-007](./REQ-007.md).
