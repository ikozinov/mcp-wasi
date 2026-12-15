---
type: Log
title: "mcp-wasi Architecture & Specification Changelog"
status: active
created_at: 2026-12-14
updated_at: 2026-12-15
tags: [changelog, decisions, history]
---

# Changelog — `mcp-wasi`

## 2026-12-15 (Доработка #11) — Спецификация подсистемы мидлварей (`ADR-007`, `REQ-007`: `TASK-020`..`TASK-023`)

- По результатам дизайн-интервью (`/grill-me`) подготовлены [ADR-007](./_topics/adr-007-middleware-subsystem.md), спецификация [REQ-007](./_requirements/docs/REQ-007.md) и декомпозиция `TASK-020`..`TASK-023` для ядра подсистемы мидлварей (готового к подключению диалектного `mw-sqlguard` в следующей спецификации):
  - **Гибридная модель, формат `.mcpwm` и строго обязательный `kind`:** отдельный подписанный (Ed25519) артефакт `.mcpwm` (`manifest.yaml` с `kind: "middleware"`, `manifest.sig`, `module.wasm` и опциональный подписанный `config.json`) + встроенные Go-мидлвари (`builtin:`) за общим интерфейсом хоста; осознанный breaking change — `kind` (`"tool"` для `.mcpw`, `"middleware"` для `.mcpwm`) строго обязателен во всех манифестах и OCI `ArtifactConfig` без legacy-фоллбэка; отдельные OCI media types (`application/vnd.mcpwm.*`) и расширение CLI `pack`/`verify`/`push`/`pull`/`inspect`.
  - **Zero I/O, ленивый `Warm Instance Pool`, `--eager-init` и горячее обновление:** строгий Zero I/O & Zero Secrets в Core (`wasmlint.CheckMiddleware` разрешает только `mcpwasi.log`); пул `wazero` Reactor-инстансов ленив по умолчанию (`init_mode: "lazy"`, `min_warm: 0`, вытеснение по `idle_timeout: "5m"`, масштабирование до `pool_size`, `recycle_memory_mb`, poisoning, graceful drain); static pre-flight на холодном старте всегда `fail-closed`, а для CI / humanless agent loops добавлен переключатель `init_mode: "eager"` / CLI `--eager-init` (плюс `verify --probe`), принудительно проверяющий `mw_describe` + `mw_init` на старте; in-place обновление `.mcpwm` через `OnCallStatTrigger` с `keep-previous`.
  - **Uniform Onion Pipeline, `REQ-006` и отсутствие `override_tool`:** инварианты `REQ-006` (скоупы и clamping `ToolAnnotations`) строго приоритетны над `filter_tools`; `override_tool` сознательно исключено из v1; единообразная раскрутка внешних `post_call` (`k-1..1`) при всех терминальных исходах `pre_call` (`respond`, `deny`, `approval_required`/`approval_rejected`, `mw_error`); `require_approval` разрешён только в `pre_call` (в Core дефолтный `FailClosedApprovalHandler` возвращает `APPROVAL_REQUIRED`).
  - **Конфигурация, `State Store` и `taints`:** секции `context:` (статические дефолты + opt-in `trusted_headers`), `middlewares:` и упорядоченный `pipeline:` с динамическим `match.args`; `Namespaced State Store` по `(session_id, instance_id)` (в stateless HTTP — эфемерный на 1 вызов), квоты через `failure_policy`, строго монотонные `taints`; pluggable интерфейсы `ApprovalHandler`, `AuditSink` (`SlogAuditSink`), `ResponseCache` (с ключом по `Fingerprint()` мидлварей), `WorkspaceSpillStore`.
  - **Референсы Core:** `builtin: kill_switch`, `examples/mw-dry-run` (`.mcpwm`) и фикстура `evil-mw`.

## 2026-12-15 (Доработка #10) — Реализация контроля доступа к тулам (`ADR-006`, `REQ-006`: `TASK-017`..`TASK-019`)

- Выполнены и верифицированы все задачи `TASK-017`..`TASK-019` по [REQ-006](./_requirements/docs/REQ-006.md):
  - **TASK-017:** добавлены `ToolAnnotations`, `Scopes`, `OptionalScopes`, `GrantedScopes` и `ValidateScope`/`IsReadScope`/`IsWriteScope`/`IsDeleteScope` в `internal/abi` (`abi.go`, `scopes.go`), `GrantedScopes()`/`HasScope()` в `sdk/guest/server.go`, `capabilities.tools.scopes` в `internal/bundle`, `ArtifactToolsCapability` и сверка консистентности `tools.scopes` в `internal/oci`, движок `ToolsPolicy` (`ro` по умолчанию, `rw`, `full`, AND-семантика, `EvaluateTool`, `ValidateDescribeScopes`, `ApplyReadOnlyOverride`) в `internal/policy` + юнит-тесты.
  - **TASK-018:** сохранение `GrantedScopes` при taint recovery в `internal/runtime`, строгая fail-closed проверка `validate_scopes`, фильтрация `EffectiveDescribe`, блокировка запрещённых тулов до Wasm и инъекция `EffectiveScopes` в `internal/updater`, фильтрация `tools/list` и авто-вывод/clamping MCP `ToolAnnotation` в `internal/mcphost`, флаг `--read-only` для `run`/`serve` и вывод `tools.scopes` в `inspect` (`cmd/mcp-wasi`) + компонентные тесты.
  - **TASK-019:** мигрированы все 5 эталонных модулей (`hello`, `confl-mcp`, `jira-mcp`, `snowflake-mcp` с заменой `SNOWFLAKE_READ_ONLY` на `req.HasScope("query:write")`, `gitlab-mcp`), фикстуры (`hello-v2`, `evil-module`), `configs/policy.example.yaml`, `configs/policy.ghcr.yaml`, `README.md`, добавлены E2E-тесты (`tests/e2e/scopes_test.go`, расширены `snowflake_test.go`, `pilots_test.go`, `oci_test.go`, `e2e_test.go`) и пройдены `task build`, `task verify-all`, `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) и `go test -race ./...`.

## 2026-12-15 (Доработка #9) — Спецификация контроля доступа к тулам (`ADR-006`, `REQ-006`: `TASK-017`..`TASK-019`)

- По результатам дизайн-интервью (`/grill-me`) подготовлены архитектурное решение [ADR-006](./_topics/adr-006-tool-scopes-and-access-control.md), спецификация [REQ-006](./_requirements/docs/REQ-006.md) и декомпозиция `TASK-017`..`TASK-019` для модели доступа к инструментам:
  - **Модель `Tool Scopes`:** OAuth/RBAC-скоупы (`read`, `write`, `delete`, `admin`, `<resource>:<action>`) с AND-семантикой требуемых прав, glob-паттернами и приоритетом `deny > allow`.
  - **Конфигурация (`policy.yaml` + CLI):** секция `tools:` в `defaults` и `modules.<id>` с шорткатами `mode: ro | rw | full` (`ro` = `["read", "*:read"]` по умолчанию, `rw` = `["read", "*:read", "write", "*:write"]` без `delete`/`admin`, `full` = `["*"]`), взаимоисключающим `allowed_scopes`, `denied_scopes`, `allowed_tools`/`denied_tools` по raw-имени и монотонно сужающим CLI-флагом `--read-only` для `run`/`serve`.
  - **Строгий Fail-Closed и OCI Audit:** `Scopes` строго обязательны для всех тулов; модуль декларирует список скоупов в подписанном `manifest.yaml` (`capabilities.tools.scopes`), который пробрасывается в OCI `ArtifactConfig` / `mcp-wasi inspect` (с проверкой консистентности на `pull`) и сверяется хостом с `mcp_describe`.
  - **Адаптивные (Guarded) тулы:** `OptionalScopes` + передача `granted_scopes` в `InitRequest` (с сохранением при taint recovery в `internal/runtime`) и `CallToolRequest` (`req.HasScope(...)`), перевод `examples/snowflake-mcp` (`sqlguard.go`) на единый механизм политики с удалением `SNOWFLAKE_READ_ONLY`.
  - **MCP `ToolAnnotations`:** обратно совместимое расширение ABI v1 полем `Annotations` и проброс `mcp.ToolAnnotation` в `mcphost` с авто-выводом и принудительным safety clamping `readOnlyHint`/`destructiveHint` по эффективным скоупам.

## 2026-12-15 (Доработка #8) — Реализация OCI-дистрибуции (`REQ-005`: `TASK-014`..`TASK-016`) и GitHub Actions CI/CD для `ghcr.io`

- Выполнены все задачи по [REQ-005](./_requirements/docs/REQ-005.md):
  - **TASK-014:** добавлены `InspectUnverified` и `WriteAtomic` в `internal/bundle`, подключена `oras.land/oras-go/v2`, обновлены `.go-arch-lint.yml` и `.golangci.yml` (`depguard` `oras-isolated`), добавлен `internal/testutil/ocifake.go` (Fake OCI Registry с Nexus-strict режимом) и реализован пакет `internal/oci` с тестами.
  - **TASK-015:** добавлены CLI-команды `push`, `pull`, `inspect` (`cmd/mcp-wasi/oci.go`), поддержка `oci://` в `verify --bundle` и CLI-тесты (`cmd/mcp-wasi/cli_test.go`).
  - **TASK-016 & CI/CD:** добавлен E2E-тест `tests/e2e/oci_test.go` (включая живое in-place обновление `v1 -> v2` через `pull`), обновлены `README.md` и `Taskfile.yml`, настроен CI-ключ `ci-release` (`configs/ci-release.pub`, `configs/policy.ghcr.yaml`, GitHub secret `MCP_WASI_SIGNING_PRIVATE_KEY`) и workflow `.github/workflows/ci.yml` для сборки, проверки и публикации всех 5 модулей в `ghcr.io/ikozinov/mcp-wasi/*`.

## 2026-12-14 (Доработка #7) — Спецификация хранения и дистрибуции `.mcpw` в OCI-реестрах (`ADR-005`, `REQ-005`)

- По результатам дизайн-интервью (`/grill-me`) подготовлены архитектурное решение [ADR-005](./_topics/adr-005-oci-bundle-distribution.md), спецификация [REQ-005](./_requirements/docs/REQ-005.md) и декомпозиция `TASK-014`..`TASK-016` для дистрибуции `.mcpw` через стандартные OCI-реестры (GHCR, Docker Hub, Sonatype Nexus 3, Harbor, Artifactory):
  - **Формат артефакта (`mcpw` OCI Profile v1):** однослойный OCI 1.0-совместимый Image Manifest (`application/vnd.oci.image.manifest.v1+json`, без `artifactType` и `empty.v1+json` для совместимости с Nexus 3) с информационным JSON-конфигом (`application/vnd.mcpw.config.v1+json`) и одним слоем `application/vnd.mcpw.bundle.v1+tar+gzip` = точный `.mcpw` байт-в-байт (`layers[0].digest == sha256:<bundle_sha256>`).
  - **Архитектура Decoupled / Pull-Only:** рантайм (`run`/`serve`, `policy.yaml`, `internal/updater`, `internal/runtime`, `internal/mcphost`) остаётся полностью изолированным от OCI-сети (подкрепляется `.go-arch-lint.yml` и `depguard`), а `mcp-wasi pull` атомарно обновляет локальный `.mcpw` (`0600` + `fsync` + `os.Rename`), бесшовно запуская `OnCallStatTrigger`.
  - **Клиент и CLI ([TASK-014](./_requirements/docs/TASK-014.md), [TASK-015](./_requirements/docs/TASK-015.md)):** новый пакет `internal/oci` на `oras.land/oras-go/v2` с цепочкой авторизации (`--username`/`--password-stdin` -> `MCP_WASI_REGISTRY_USERNAME`/`PASSWORD` -> `~/.docker/config.json` + OS keychain -> anonymous), корпоративным `--ca-file` и opt-in `--plain-http`; CLI-команды `push`, `pull`, `inspect` и расширение `verify --bundle oci://...`.
  - **Модель доверия:** реестр — недоверенное хранилище; `pull` всегда проверяет media types/лимиты до скачивания слоя, OCI digest, `bundle.InspectUnverified` и консистентность `ArtifactConfig`, а при `--policy`/`--key` выполняет полную проверку Ed25519 + `wasmlint` + Capability Diff до записи на диск.
  - **E2E и живое демо ([TASK-016](./_requirements/docs/TASK-016.md)):** E2E-тесты с Fake OCI Registry (включая Nexus-strict режим и live in-place update `v1 -> v2`) и план живой демонстрации реальных модулей из `dist/` (`hello.mcpw` и `gitlab-mcp.mcpw`) на `ghcr.io/ikozinov`.

## 2026-12-14 (Доработка #6) — Реализация `examples/gitlab-mcp` и `domain_from_config` (`REQ-004`: `TASK-011`..`TASK-013`)

- Выполнены и верифицированы все задачи по `REQ-004`:
  - **TASK-011:** добавлено поле `capabilities.http.domain_from_config` в `internal/bundle/manifest.go`, функции `ValidateConfigURL`, `checkHTTPDomainFromConfig` и `CheckResolvedCapabilities` в `internal/policy/capdiff.go`, рантайм fail-closed проверка в `ModuleSlot.loadRevision` (`internal/updater/slot.go`) и тесты (`internal/policy/policy_test.go`, `internal/updater/slot_test.go`).
  - **TASK-012:** реализован `examples/gitlab-mcp` (`manifest.yaml`, `client.go`, `main.go`, `client_test.go`, `main_test.go`) на `gitlab.com/gitlab-org/api/client-go v1.46.0` поверх `sdk/guest/wasmhttp` со `stripAuthTransport`, 4 read-only инструментами (`get_merge_request`, `get_merge_request_diffs`, `get_file_contents`, `list_merge_request_discussions`), `PaginatedResult`, защитой от двойного URL-кодирования `project_id` и проверкой бинарных/крупных файлов; обновлены `go.mod` и `.go-arch-lint.yml`.
  - **TASK-013:** интегрирован модуль `gitlab` в `configs/policy.example.yaml`, `Taskfile.yml`, `README.md`, добавлены E2E-тесты `tests/e2e/gitlab_test.go` на production-манифесте (проверка `header` `PRIVATE-TOKEN`, `bearer` на том же `.mcpw`, `domain_from_config` fail-closed и Gateway с `gitlab_`).

## 2026-12-14 (Доработка #5) — Спецификация портирования `gitlab-mcp-go` -> `examples/gitlab-mcp` (`REQ-004`)

- По результатам дизайн-интервью (`/grill-me`) подготовлена спецификация [REQ-004](./_requirements/docs/REQ-004.md) и декомпозиция `TASK-011`..`TASK-013` для портирования `/Users/ivk/work/mcp-servers-go/servers/gitlab-mcp-go` в `examples/gitlab-mcp`:
  - **Self-Hosted Capability Diff ([TASK-011](./_requirements/docs/TASK-011.md)):** обратно совместимое расширение `manifest.yaml` (`schema_version: "1"`) полем `capabilities.http.domain_from_config` (`["GITLAB_API_URL"]`) со статической проверкой в `policy.CheckCapabilities` и рантайм fail-closed проверкой резолвленного URL в `ModuleSlot.loadRevision` до исполнения Wasm.
  - **SDK и Zero-Exposure Auth ([TASK-012](./_requirements/docs/TASK-012.md)):** сохранение `gitlab.com/gitlab-org/api/client-go` поверх `sdk/guest/wasmhttp` с обёрткой `stripAuthTransport` (удаляет пустой `PRIVATE-TOKEN` от `client-go`); дефолтный `auth_profile` в `policy.example.yaml` — `type: "header"` (`header_name: "PRIVATE-TOKEN"`), при этом один и тот же `.mcpw` совместим и с `type: "bearer"`.
  - **Инструменты (4 read-only, `tool_prefix: "gitlab_"` в Gateway):** `get_merge_request`, `get_merge_request_diffs`, `get_file_contents`, `list_merge_request_discussions` (унифицировано из `mr_discussions`); явная пагинация (`page`, `per_page`, `unidiff`) со структурированным `PaginatedResult` (`items`, `page`, `per_page`, `next_page`, `total_pages`, `total_items`), нормализация `project_id`/`file_path` и защита от бинарных/слишком больших файлов (`GITLAB_MAX_FILE_KB`).
  - **Интеграция и E2E ([TASK-013](./_requirements/docs/TASK-013.md)):** интеграция в `configs/policy.example.yaml`, `Taskfile.yml`, `README.md` и сквозные E2E-тесты (`tests/e2e/gitlab_test.go`) с использованием production-манифеста.

## 2026-12-14 (Доработка #4) — Реализация `examples/snowflake-mcp` (`REQ-003`: `TASK-008`..`TASK-010`)

- Выполнены и верифицированы все задачи по `REQ-003`:
  - **TASK-008:** добавлен context-aware `WithNanosleep` в `internal/runtime/engine.go`, инструмент `sleep` в `evil-module` и тесты прерывания сна по `call_timeout` с восстановлением инстанса (`internal/runtime/engine_test.go`).
  - **TASK-009:** реализован `examples/snowflake-mcp` без внешних Go-зависимостей (`manifest.yaml`, `client.go`, `sqlguard.go`, `format.go`, `main.go` + unit-тесты `sqlguard_test.go`, `format_test.go`, `client_test.go`).
  - **TASK-010:** интегрирован модуль `snowflake` в `configs/policy.example.yaml`, `Taskfile.yml`, `README.md`, добавлены сквозные E2E-тесты в `tests/e2e/snowflake_test.go`.

## 2026-12-14 (Доработка #3) — Спецификация примера `examples/snowflake-mcp` (`REQ-003`)

- По результатам дизайн-интервью (`/grill-me`) подготовлена спецификация [REQ-003](./_requirements/docs/REQ-003.md) и декомпозиция `TASK-008`..`TASK-010` для добавления нового примера MCP-сервера `examples/snowflake-mcp`:
  - **Протокол и Auth:** Snowflake SQL REST API v2 (`/api/v2/statements`) без внешних Go-зависимостей с Zero-Exposure `bearer` `auth_profile` для PAT + заголовок `X-Snowflake-Authorization-Token-Type: PROGRAMMATIC_ACCESS_TOKEN`.
  - **Инструменты (5 шт., без префикса + `tool_prefix: "snowflake_"` в Gateway):** `execute_query`, `list_databases`, `list_schemas`, `list_tables`, `describe_table`.
  - **Безопасность SQL:** Read-only по умолчанию (`SELECT`, `WITH`, `SHOW`, `DESCRIBE`/`DESC`, `EXPLAIN`, `VALUES`, строго 1 statement + `MULTI_STATEMENT_COUNT=1`), опциональное отключение через `SNOWFLAKE_READ_ONLY=false`; `warehouse` и `role` фиксируются только в `policy.yaml`.
  - **Асинхронность и большие выборки:** context-aware `WithNanosleep` в `internal/runtime` ([TASK-008](./_requirements/docs/TASK-008.md)), polling `HTTP 202` с backoff и best-effort `POST /cancel` при таймауте, дочитывание партиций (`?partition=1..N` + `gzip`) до `max_rows` (дефолт 100, макс 1000).
  - **Форматирование:** декодирование `jsonv2` (`DATE`/`TIME`/`TIMESTAMP_*`) в ISO-8601, вывод по умолчанию в Markdown-таблицу с опциональным `format: "json"`.

## 2026-12-14 (Доработка #2) — Реализация MVP `REQ-001` (M0–M6)

- Выполнены и верифицированы все задачи `TASK-007` (M0) и `TASK-001`..`TASK-006` (M1–M6):
  - **M0 (`TASK-007`):** настроены `.golangci.yml` (v2), `.golangci-wasm.yml`, `.go-arch-lint.yml`, `Taskfile.yml`, локальные `.bin/golangci-lint` v2.16.0, `go-arch-lint` v1.19.3, `govulncheck` v1.11.0.
  - **M1 (`TASK-001`):** реализованы `internal/abi`, `sdk/guest` (+ `sdk/guest/wasmhttp`), `internal/runtime` (`wazero` Reactor с `WithCompilationCache`, памятью/таймаутом и авто-восстановлением), `examples/hello` и `internal/testutil/testdata/evil-module`.
  - **M2 (`TASK-002`):** реализованы `internal/wasmlint`, `internal/bundle` (Ed25519 + SHA-256 + защита от tar-bomb/traversal/симлинков) и CLI `keygen`/`pack`/`verify`.
  - **M3 (`TASK-003`):** реализованы `internal/policy` (Capability Diff + wildcard matcher), `internal/provider` (`ChainProvider`, `EnvProvider`, `StaticConfigProvider`, `ScopedResolver`), `internal/dlp`, `internal/httpbridge` (Zero-Exposure Auth + очистка `Authorization` на 303 редиректах) и WASI FS mounts.
  - **M4 (`TASK-004`):** реализован `internal/updater` (`OnCallStatTrigger`, `ModuleSlot`, fail-closed cold start, shadow warm-up, async drain, `keep-previous` откат, кэш `lastRejectedSHA256`).
  - **M5 (`TASK-005`):** реализован `internal/mcphost` поверх `mark3labs/mcp-go v0.50.0` (`run` stdio и `serve` Gateway HTTP/stdio, `tool_prefix`, контроль коллизий, Resource Templates, `notifications/tools/list_changed`).
  - **M6 (`TASK-006`):** портированы `examples/confl-mcp` (17 инструментов) и `examples/jira-mcp` (7 инструментов + `attachment://{token}`), подготовлены `configs/policy.example.yaml`, `README.md`, полный `Taskfile.yml` и сквозные E2E-тесты в `tests/e2e`.

## 2026-12-14 (Доработка #1) — Стандарты тестирования, статический анализ Go/WASI и архитектурные линтеры

- Добавлен [ADR-004](./_topics/adr-004-quality-testing-linting.md) и обновлена спецификация [REQ-001](./_requirements/docs/REQ-001.md) + `TASK-001`..`TASK-006`:
  - **Тестирование:** чёрно-ящичные компонентные тесты с рукописными фейками внешних границ (`httptest` Fake Confluence/Jira/CDN, `MapProvider`, `t.TempDir()`, `evil-module`) + обязательный `-race`; сквозные хостовые E2E-тесты (`tests/e2e`) для большинства happy paths; точечные юнит-тесты только для security-критичных алгоритмов (wildcard matcher, tar-bomb/path traversal, DLP).
  - **Статический анализ Go:** современный Security-First профиль `golangci-lint v2` (`gofumpt`, `goimports`, `modernize`, `gosec`, `sloglint`, `errorlint`, `bodyclose`, `noctx`, `contextcheck`, `exhaustive`, `forbidigo`, `gocognit <= 20`) + `govulncheck`.
  - **Архитектурные линтеры:** комбо `go-arch-lint` (`.go-arch-lint.yml`) + `depguard` (изоляция `wazero`, `mark3labs/mcp-go`, `unsafe`, глобальный запрет `os/exec` и `godotenv`).
  - **Двухуровневый анализ WASI-модулей:** отдельный прогон `GOOS=wasip1 GOARCH=wasm golangci-lint` (`.golangci-wasm.yml`) + встроенный pure-Go бинарный анализатор `internal/wasmlint` в `pack`/`verify` (ABI v1 сигнатуры, запрет `_start`, allowlist импортов, бюджет размера) + опциональный `wasm-tools validate`.
- Создана стартовая задача [TASK-007](./_requirements/docs/TASK-007.md) (M0: Quality Gate & Tooling Bootstrap) для выполнения перед M1.

## 2026-12-14 — Инициализация проекта, архитектурное проектирование и спецификация MVP

- Инициализирован `.fcontext/` (OKF + SDD) и активирован агент `antigravity`.
- Проведён анализ эталонного репозитория `/Users/ivk/work/mcp-servers-go` и локального тулчейна Go `1.27.3` (`wasip1/wasm`, `//go:wasmexport`, `//go:wasmimport`).
- Зафиксированы ключевые архитектурные решения по результатам дизайн-интервью:
  - **Топология хоста:** единый бинарник с режимами `run` (single-module stdio) и `serve` (multi-module Gateway: Streamable HTTP / stdio) на базе `github.com/mark3labs/mcp-go` и `wazero`.
  - **Пилотные серверы MVP:** `confl-mcp` и `jira-mcp` (+ `hello` как тестовая zero-capability фикстура).
  - **Guest-Host ABI ([ADR-001](./_topics/adr-001-guest-host-abi.md)):** собственный Tool-level ABI (`wasip1` Reactor `-buildmode=c-shared`), весь MCP-протокол только на хосте, поддержка Tools + Resource Templates (`attachment://{token}`), двухшаговый pull `read_host_buf` без реентерабельности.
  - **Безопасность и провайдеры ([ADR-002](./_topics/adr-002-security-secrets-providers.md)):** гибридная модель секретов с Zero-Exposure по умолчанию (Host-side HTTP Auth Injection + opt-in `expose_to_guest` с DLP-скрабингом), каскадный `ChainProvider` (MVP: `EnvProvider` + `StaticConfigProvider`), базовый MVP security-минимум (HTTP domain allowlist, WASI FS off/ro/rw, memory & timeout limits), корпоративный харденинг (SSRF, tool RBAC, SIEM JSONL) выделен в [REQ-002](./_requirements/docs/REQ-002.md).
  - **Бандлы и In-Place Update ([ADR-003](./_topics/adr-003-bundle-and-inplace-update.md)):** подписанный `.mcpw` (`tar.gz` с `module.wasm` + `manifest.yaml` + Ed25519 `manifest.sig`) + `policy.yaml`; проверка изменения файла перед каждым вызовом тула / `tools/list`; shadow warm-up, graceful drain, `notifications/tools/list_changed`, `keep-previous` при ошибке обновления.
  - **Неймспейсинг в Gateway:** настраиваемый `tool_prefix` (по умолчанию `<module_id>_` в Gateway, `""` в `run`) + жёсткий запрет коллизий.
- Созданы спецификация [REQ-001](./_requirements/docs/REQ-001.md), декомпозиция `TASK-001`..`TASK-006` и roadmap [REQ-002](./_requirements/docs/REQ-002.md).
