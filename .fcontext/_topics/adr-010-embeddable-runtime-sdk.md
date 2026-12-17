---
type: ADR
title: "ADR-010: Встраиваемый Go Runtime SDK (pkg/engine), транспорт-независимый хост, ленивые .mcpw с idle_timeout, нативные Go-тулы и рестарт-устойчивый Async HITL"
status: accepted
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [adr, sdk, embed, engine, wazero, lazy-init, hitl, capdiff, hot-register, architecture]
---

# ADR-010: Встраиваемый Go Runtime SDK (`pkg/engine`), транспорт-независимый хост, ленивые `.mcpw`, нативные Go-тулы и рестарт-устойчивый Async HITL

## Контекст

На текущий момент ([REQ-001](../_requirements/docs/REQ-001.md) — [REQ-010](../_requirements/docs/REQ-010.md)) `mcp-wasi` представляет собой самодостаточный CLI-бинарник (`mcp-wasi run` / `serve`), где:
1. Весь код рантайма, безопасности, бандлов, политик, провайдеров и мидлварей скрыт под `internal/` (`internal/abi`, `internal/bundle`, `internal/policy`, `internal/provider`, `internal/dlp`, `internal/httpbridge`, `internal/runtime`, `internal/updater`, `internal/middleware`, `internal/mcphost`), что делает невозможным прямое in-process переиспользование из других Go-приложений.
2. Оркестратор модулей и мидлварей (`internal/mcphost.Host`) жёстко связан с `github.com/mark3labs/mcp-go` (`server.MCPServer`, `mcp.Tool`, `mcp.CallToolRequest`), хотя реальная бизнес-логика маршрутизации, проверки скоупов (`REQ-006`) и исполнения Onion Pipeline (`REQ-007`) от MCP JSON-RPC транспорта не зависит.
3. Возник класс сценариев встраивания `mcp-wasi` напрямую в сторонние Go-приложения (автономные агентные циклы, чат-боты, IDE/CLI-оркестраторы, многопользовательские воркеры), которым требуются:
   - in-process исполнение подписанных `.mcpw`/`.mcpwm` и нативных Go-тулов хоста через единую security-модель (`Tool Scopes`, `Onion Pipeline`, `Zero-Exposure HTTP Auth`, `DLP`, `Ed25519` + `Capability Diff`);
   - per-workspace / per-session изоляция (отдельная рабочая директория `/work/<session>` и независимый профиль `policy.yaml` на каждую сессию или тенанта) при жёстком бюджете оперативной памяти (десятки мегабайт RAM);
   - рестарт-устойчивый асинхронный HITL (`require_approval` с паузой выполнения, сериализуемым чекпоинтом на стороне хоста и режимами возобновления `approve` / `dry_run` / `reject`);
   - программный структурированный `Capability Diff` и динамическая регистрация/обновление `.mcpw`/`.mcpwm` без перезапуска хост-процесса.

Связано с [Architecture Overview](./architecture-overview.md), [ADR-001](./adr-001-guest-host-abi.md), [ADR-002](./adr-002-security-secrets-providers.md), [ADR-003](./adr-003-bundle-and-inplace-update.md), [ADR-004](./adr-004-quality-testing-linting.md), [ADR-006](./adr-006-tool-scopes-and-access-control.md), [ADR-007](./adr-007-middleware-subsystem.md) и спецификацией [REQ-011](../_requirements/docs/REQ-011.md).

*(Примечание по нумерации: `ADR-009` и `REQ-009` зарезервированы за вынесенным модулем `quickjs-mcpw`, поэтому данному решению присвоен номер `ADR-010` и спецификации `REQ-011`.)*

---

## 1. Архитектурные решения

### 1.1. Чистый публичный фасад `pkg/*` без протечки `mcp-go` и `oras`

Вместо массового переноса всех пакетов из `internal/*` в `pkg/*` (что размыло бы границу стабильного API и вынесло бы наружу внутренние детали `wazero`, `hostBufStore`, `wasmlint`) вводится **минимальный, семантически чистый публичный SDK** в директории `pkg/`:

```text
pkg/
├── abi/          # Zero-dep публичные типы Tool ABI v1 & Middleware ABI v1 (переиспользуются и sdk/*, и хостом)
├── bundle/       # Подпись/верификация .mcpw и .mcpwm, Manifest, InspectUnverified, Ed25519 key helpers
├── policy/       # Парсинг policy.yaml (Load / ParseBytes), CloneWithOverrides, DiffCapabilities (структурированный diff)
├── provider/     # Интерфейс Provider, ChainProvider, StaticConfigProvider, EnvProvider, MapProvider
├── middleware/   # Публичные контракты pluggable-хуков (ApprovalHandler, AuditSink, ResponseCache, WorkspaceSpillStore, CallMeta)
└── engine/       # Главная точка входа: транспорт-независимый Engine, CompilationCache, HostModule (нативные Go-тулы)
```

**Критические инварианты изоляции зависимостей (проверяются `.go-arch-lint.yml` и `depguard`):**
1. **`pkg/engine` и все пакеты `pkg/*` НЕ импортируют `github.com/mark3labs/mcp-go`** — встроенный агентный хост не тащит в бинарник MCP JSON-RPC сервер.
2. **`pkg/engine` НЕ импортирует `oras.land/oras-go/v2`** — сохраняется архитектурный инвариант Decoupled / Pull-Only из [ADR-005](./adr-005-oci-bundle-distribution.md). При необходимости OCI pull остаётся отдельной CLI-командой или опциональным пакетом `pkg/oci` в будущем.
3. **`internal/runtime`, `internal/httpbridge`, `internal/dlp`, `internal/wasmlint`, `internal/updater`, `internal/middleware` (пул/слот/движок)** остаются в `internal/` и скрыты за фасадом `pkg/engine`, что позволяет эволюционировать внутреннюю реализацию без ломки публичных контрактов.
4. **`internal/mcphost.Host` переводится в тонкий транспортный адаптер поверх `pkg/engine.Engine`**: вся логика слотов, проверки коллизий имён тулов, вычисления `EffectiveScopes`, clamping `ToolAnnotations`, `EnsureAllLatest` и запуска `middleware.Engine` живёт в **одном месте** (`pkg/engine`), а `internal/mcphost` отвечает исключительно за проецирование `engine.ToolDescriptor` -> `mcp.Tool`, `ServeStdio` и `ServeHTTP`.

### 1.2. Общий `CompilationCache` и Per-Workspace легковесные `Engine` с WASI-изоляцией `/work`

В `wazero` предмонтированные директории WASI (`wazero.FSConfig`) фиксируются в момент `InstantiateModule` и не могут подменяться на лету у живого инстанса. Чтобы дать каждой изолированной сессии / рабочему пространству **настоящую kernel-level WASI изоляцию** собственной папки `/work/<session>` и независимый профиль `policy.yaml` (например, строгий RO-профиль с PII-маскированием vs RW-профиль с HITL), при этом удерживая RAM в десятках мегабайт:

1. **Явный разделяемый `engine.CompilationCache`:**
   - Вместо одного скрытого package-level синглтона `defaultCompilationCache` в `internal/runtime/engine.go` вводится управляемый `engine.CompilationCache` (тонкая обёртка над `wazero.CompilationCache`, с `Close(ctx)` и опциональным disk-cache path `wazero.NewCompilationCacheWithDir`).
   - Все per-workspace экземпляры `engine.Engine` в одном процессе передают общий `CompilationCache`: машинный код `module.wasm` компилируется **один раз** на процесс.
2. **Per-Workspace `Engine` поверх `policy.Clone()` и `BindPathVars`:**
   - Хост-приложение загружает базовые профили `policy.yaml` и при активации сессии клонирует профиль через `pol.Clone()` + `pol.BindPathVars(map[string]string{"WORK_DIR": sessionWorkDir})` (подставляя путь к `/work/<session>` в декларативные mount-шаблоны вроде `${WORK_DIR}`), после чего создаёт легковесный `engine.Engine` с общим `CompilationCache`.
3. **Ленивая инициализация `.mcpw` (`init_mode: "lazy"`) и вытеснение по `idle_timeout`:**
   - В `policy.yaml` для модулей (`defaults` и `modules.<id>.limits`) добавляются поля `init_mode: "eager" | "lazy"` (дефолт `"eager"` для обратной совместимости `mcp-wasi run`/`serve`, `"lazy"` для multi-workspace профилей) и `idle_timeout` (например `"5m"`, `"0s"` — не вытеснять).
   - При холодном старте (`LoadInitial`) **static pre-flight всегда `fail-closed`**: проверяются Ed25519 подпись, SHA-256, `wasmlint`, `Capability Diff` и резолвинг конфигов/секретов.
   - Для получения каталога тулов (`Describe`) в режиме `lazy`:
     - если каталог уже закеширован в процессе по ключу `bundle_sha256` в общем `CompilationCache` / `DescribeCache`, `ModuleSlot` вообще **не инстанцирует Wasm** на старте сессии (`0 MiB` линейной памяти!);
     - при первом холодном прогоне данного `bundle_sha256` выполняется однократный probe (`_initialize` -> `mcp_describe` -> `mcp_init` -> немедленный `Close`), метаданные тулов и проверка `ValidateDescribeScopes` кешируются, а рабочий Wasm-инстанс поднимается только при первом реальном `CallTool` / `ReadResource` и вытесняется фоновым таймером по `idle_timeout`.
   - Это закрывает пункт roadmap из [ADR-007](./adr-007-middleware-subsystem.md) (ленивый старт `.mcpw`) без изменения формата `manifest.yaml` и без нарушения `fail-closed` проверки скоупов на старте!

### 1.3. Единый конвейер для `.mcpw` и нативных Go-тулов (`HostModule`)

Встроенные хостовые инструменты приложения (например, локальный доступ к базе знаний, поиск, внутренние системные команды) не должны работать в обход единой системы безопасности.
- В `pkg/engine` добавляется интерфейс `HostModule` (декларирует `ID`, `ToolPrefix`, `Tags`, `[]abi.ToolSpec` с обязательными `Scopes`/`OptionalScopes`/`Annotations` и обработчик `CallTool(ctx, req)`).
- При регистрации через `Engine.RegisterHostModule(mod, toolsPolicy)` нативные Go-тулы проходят **ровно через те же механизмы**, что и `.mcpw` бандлы:
  1. Проверка отсутствия коллизий имён с WASI-модулями;
  2. Фильтрация и safety clamping по `REQ-006` (`ro`/`rw`/`full`, `allowed_scopes`, `denied_tools`, `--read-only`);
  3. Полное прохождение через `middleware.Engine` Onion Pipeline (`filter_tools`, `pre_call`, `post_call`, HITL `require_approval`, `mw-dry-run`, `kill_switch`, `ResponseCache`, `WorkspaceSpillStore`, `AuditSink`, `taints`, `hints.escalate_model`).

### 1.4. Рестарт-устойчивый асинхронный HITL (`PendingApproval`, `PreApproved`, `DryRun`)

В [ADR-007](./adr-007-middleware-subsystem.md) `ApprovalHandler.RequestApproval` проектировался как синхронный вызов, возвращающий `ApprovalDecision{Approved bool}`. Для асинхронных хост-приложений с персистентными чекпоинтами (переживающими перезапуск процесса и поддерживающими отложенное подтверждение или Dry-Run через интерактивный UI / webhook) в `REQ-011` (M2) контракт расширяется обратно совместимо:

1. **Три режима `ApprovalDecision`:**
   - `ApprovalModeApprove` (эквивалентно `Approved: true` — выполнить шаг);
   - `ApprovalModeReject` (отказать с `APPROVAL_REJECTED` или `APPROVAL_REQUIRED`);
   - `ApprovalModeDefer` — **асинхронная пауза**: `ExecuteCall` немедленно останавливает `pre_call` на шаге `k`, раскручивает внешние `post_call` (`k-1..1`) с `call_origin: "approval_pending"` и возвращает в `CallResult` структурированный `PendingApproval`:
     - `CallID`, `SessionID`, `ModuleID`, `Tool`, `RawTool`
     - `StepInstanceID` (какая мидлварь поставила гейт), `StepFingerprint`
     - `EffectiveArgs` (канонический JSON аргументов после мутаций шагов `1..k-1`, + `PendingMutatedArgs` от шага `k`, если были)
     - `ArgsSHA256` (криптографический отпечаток канонических аргументов)
     - `ApprovalContext` (`RiskLevel`, `Summary`, `Details`) и `Reason`
   - `ApprovalModeDryRun` (опционально для синхронного и возобновлённого вызовов) — выставляет в `CallRequest` / `MWCallMeta` признак `DryRun: true`, позволяя либо перенаправить вызов на Dry-Run мидлварь (`mw-dry-run`), либо вернуть безопасный план действий без вызова целевого `ToolInvoker`.
2. **Безопасное возобновление без обхода нижестоящих мидлварей (`PreApproved`):**
   - Когда оператор подтверждает операцию (в том числе после перезапуска хост-процесса), хост-приложение поднимает чекпоинт из своего хранилища и вызывает `Engine.CallTool` с `CallRequest.ApprovalGrant = &ApprovalGrant{...}`:
     - `StepInstanceID`, `StepFingerprint`, `Tool`, `ArgsSHA256`, `ApprovedBy`, `Mode` (`approve` | `dry_run`).
   - **Инвариант безопасности (Anti-Bypass & Anti-Tamper):**
     - `Engine` сверяет `Tool`, `SHA256(canonical(currentArgs)) == grant.ArgsSHA256` и `step.Fingerprint() == grant.StepFingerprint` на шаге `k` (если правила мидлвари обновились или аргументы изменились — **fail-closed отказ** `APPROVAL_GRANT_MISMATCH`!).
     - Все шаги `1..k-1` выполняются заново штатно (если за время паузы включился `kill_switch` — он немедленно заблокирует вызов!).
     - На шаге `k`, вернувшем `require_approval`, вместо повторного вызова `ApprovalHandler` засчитывается валидный `ApprovalGrant` (с записью `approved_by` в `AuditEvent`).
     - Все нижестоящие шаги `k+1..N` выполняются **полностью** — если шаг `k+2` тоже требует аппрува (например, второй независимый гейт), цикл снова встанет на паузу.

### 1.5. Структурированный `Capability Diff` и динамический Hot-Install

Для сценариев интерактивной установки и обновления `.mcpw`/`.mcpwm` без перезапуска хоста (через UI, CLI или Admin API):
- `policy.DiffCapabilities(manifest, currentModPolicy)` возвращает машиночитаемую структуру `CapabilityDiff` (`HasEscalations bool`, `AddedHTTPDomains`, `AddedDomainFromConfig`, `AddedAuthProfiles`, `AddedFSMounts`, `AddedRequiredConfig`, `AddedExposedSecrets`, `AddedToolScopes`, `RemovedCapabilities`) — существующая `policy.CheckCapabilities` становится тонкой обёрткой над `DiffCapabilities`.
- В `pkg/engine` (M2) добавляются потокобезопасные методы `RegisterModule(ctx, id, modPol)` / `HotSwapBundleBytes(ctx, id, bundleBytes)` / `RemoveModule(ctx, id)` с проверкой Ed25519 + `wasmlint` + `CapabilityDiff` + коллизий имён до атомарного переключения (на ошибке — `keep-previous`).

---

## 2. Рассмотренные альтернативы

1. **Запускать `mcp-wasi serve` как отдельный sidecar-процесс и подключаться по локальному MCP HTTP:**
   - *Отклонено:* добавляет второй процесс, сетевую/JSON-RPC сериализацию, теряет прямые Go-хуки (`ApprovalHandler`, `AuditSink`, `WorkspaceSpillStore`), усложняет динамическое монтирование per-workspace директорий и эксплуатацию однобинарных приложений.
2. **Просто переименовать `internal/*` в `pkg/*` без выделения фасада `pkg/engine`:**
   - *Отклонено:* замораживает все внутренние типы (`wazero`, `hostBufStore`, `ModuleSlot`, `mcp-go`), провоцирует протечку `mcp-go` в потребителя и затрудняет рефакторинг ядра.
3. **Менять WASI FS mount динамически внутри одного `ModuleSlot` вместо per-workspace `Engine`:**
   - *Отклонено:* противоречит модели `wazero` (preopened dirs фиксируются при `InstantiateModule`) и смешивает политики/сессии разных рабочих пространств в одном объекте. Per-workspace `Engine` поверх общего `CompilationCache` + lazy `.mcpw` + `idle_timeout` даёт и настоящую WASI-изоляцию, и минимальную память.
4. **Возобновлять HITL пропуском всех `pre_call` мидлварей (`skip_pre_call: true`):**
   - *Отклонено:* критическая уязвимость обхода безопасности (`kill_switch` или нижестоящих гейтов `k+1..N` после паузы). Вместо этого выбран точечный `ApprovalGrant` с проверкой `ArgsSHA256` и `StepFingerprint` при полном прогоне цепочки.

---

## 3. Последствия

### Плюсы
- Единый источник истины для `mcp-wasi` CLI (`run`/`serve`) и встраиваемых Go-приложений без дублирования кода.
- Нулевая зависимость внешних потребителей `pkg/engine` от `mark3labs/mcp-go` и `oras-go`.
- Безопасная per-workspace изоляция и минимальный расход RAM благодаря общему `CompilationCache`, ленивому старту `.mcpw` и `idle_timeout` вытеснению.
- Полноценный рестарт-устойчивый HITL без компромиссов по безопасности.

### Компромиссы
- Вынос публичных контрактов в `pkg/*` требует дисциплины обратной совместимости внутри `pkg/abi`, `pkg/bundle`, `pkg/policy`, `pkg/middleware`, `pkg/engine` и обновления `.go-arch-lint.yml`.
- Разделение реализации `REQ-011` на **M1** (`TASK-033`..`TASK-035`: базовый встраиваемый SDK, lazy `.mcpw`, `HostModule`, рефакторинг `mcphost`) и **M2** (`TASK-036`..`TASK-037`: Async HITL `PendingApproval`/`PreApproved` + структурированный `CapabilityDiff` и hot-register) позволяет инкрементально поставлять и стабилизировать API.
