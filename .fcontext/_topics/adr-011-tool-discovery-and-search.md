---
type: ADR
title: "ADR-011: Отложенный каталог инструментов и лексический поиск (search_tools + call_tool, Zero-Embedding BM25, Keywords и Prompt-Cache Stability)"
status: accepted
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [adr, discovery, search-tools, proxy, bm25, keywords, prompt-cache, security, engine]
---

# ADR-011: Отложенный каталог инструментов и лексический поиск (`search_tools` + `call_tool`, Zero-Embedding BM25 и Prompt-Cache Stability)

## Контекст

При подключении в `mcp-wasi` (как в режиме Gateway `mcp-wasi serve`, так и через встраиваемый `pkg/engine`) 5–10+ модулей (`.mcpw` и нативных `HostModule`) число экспортируемых инструментов быстро достигает 40–100+. Передача всех JSON Schema инструментов в системный контекст LLM на каждом шаге создаёт три системные проблемы:
1. **Раздувание входных токенов:** десятки килобайт JSON Schema оплачиваются на каждом ходе диалога, даже если 90% инструментов не используются в текущей задаче.
2. **Деградация точности выбора тула:** при большом каталоге модели чаще путают похожие инструменты и галлюцинируют параметры.
3. **Несовместимость динамической мутации каталога с Prompt Caching:** если раскрывать тулы на лету изменением массива `tools[]` в запросах к LLM (режим `expand` / `tools/list_changed`), при каждом новом поиске инвалидируется префикс Prompt Cache (KV-cache) у провайдера LLM, а также часть встроенных агентных раннеров и MCP-клиентов не поддерживает динамическую перезагрузку `tools/list` посреди диалога.

При этом векторные эмбеддинги для каталога из десятков/сотен инструментов избыточны: они тянут внешние API-вызовы или локальные модели, ломают оффлайн/Zero-Deps инварианты и хуже справляются с точными именами (`gitlab_get_merge_request`), префиксами модулей и доменными ключевыми словами.

Связано с [ADR-006](./adr-006-tool-scopes-and-access-control.md), [ADR-007](./adr-007-middleware-subsystem.md), [ADR-010](./adr-010-embeddable-runtime-sdk.md), [REQ-012](../_requirements/docs/REQ-012.md) и [REQ-014](../_requirements/docs/REQ-014.md).

---

## 1. Архитектурные решения

### 1.1. Чистый режим `proxy` (`pinned` + `search_tools` + `call_tool`)

В `pkg/engine` вводится опциональная подсистема **Catalog Discovery** (`discovery.enabled: true`, по умолчанию `false` для 100% обратной совместимости):
1. Начальный и постоянный список инструментов из `Engine.ListTools` (и MCP `tools/list`) содержит **только**:
   - инструменты, совпавшие с glob-паттернами `discovery.pinned_tools` (горячие/часто используемые тулы остаются доступны нативно по своим схемам);
   - два системных мета-тула с фиксированными зарезервированными именами: **`search_tools`** и **`call_tool`**.
2. **`search_tools`** ищет по **всем** доступным в данной сессии инструментам (как скрытым `deferred`, так и `pinned` с пометкой `"pinned": true`) и **сразу возвращает полную `input_schema`** найденных инструментов (дефолт `limit=5`, максимум `20`). Вызов любого скрытого инструмента занимает ровно **2 шага LLM**: `search_tools` -> `call_tool`.
3. В `description` самого мета-тула `search_tools` динамически дописывается **компактная однострочная сводка разрешённых данной сессии скрытых модулей** (~30 токенов, например `34 deferred tools across modules: confl (17), jira (7), gitlab (4), snowflake (5), slack (1)`), чтобы LLM знала, какие домены доступны за поиском, без выгрузки схем.
4. **`call_tool({ name, arguments })`** проксирует вызов в реальный инструмент через полный `Engine.CallTool`.
5. Массив `tools[]` в запросах к LLM **никогда не мутирует** при поиске (максимальная стабильность Prompt Cache и 100% одинаковая работа в любых MCP-клиентах и встроенных Go-раннерах).

### 1.2. Zero-Embedding лексический поиск + `Keywords` без пересборки `.mcpw`

Индекс строится исключительно средствами Go stdlib (**0 внешних зависимостей, 0 сетевых вызовов, микросекундный поиск**):
- **Индексируемые поля тула:**
  1. `Name` (exposed), `RawName`, `ModuleID`;
  2. `Keywords` (новое обратно совместимое опциональное поле `abi.ToolSpec.Keywords` + переопределения/дополнения из `policy.yaml`: `modules.<id>.keywords` и `modules.<id>.tool_keywords`, позволяющие добавлять доменные и мультиязычные синонимы к любым готовым `.mcpw` без их пересборки и переподписи!);
  3. `Tags` (объединение `modules.<id>.tags` и `ToolSpec.Tags`);
  4. `Annotations.Title` и `Description`;
  5. Имена и описания полей верхнего уровня `InputSchema` (`properties`).
- **Токенизация и ранжирование:**
  - Unicode-безопасный токенайзер (латиница + кириллица + цифры) с разбиением `snake_case`, `kebab-case`, `dot.case` и `camelCase` (`getMergeRequest` -> `get`, `merge`, `request`).
  - Детерминированный многоуровневый скоринг:
    1. Точное совпадение `Name` или `RawName` (наивысший приоритет);
    2. Glob-матч по имени (`gitlab_*`, `*_query`), если запрос содержит `*`/`?`;
    3. Префиксное/подстрочное совпадение по имени и точное совпадение по `Keywords` / `Tags` / `ModuleID`;
    4. Взвешенный **BM25** по всем полям с весами (`Name`/`RawName` > `Keywords`/`Tags` > `ModuleID`/`Title` > `Description` > `InputSchema` properties) + префиксный матчинг токенов (важно для морфологии, например «задач» -> «задача»/«задачи», «creat» -> «create»/«creating»).
  - Явные фильтры `module` и `tags` (поддерживается обзорный запрос с пустым `query` при заданном `module` или `tags`).

### 1.3. Инварианты безопасности (Zero Information Leak & Zero Bypass)

1. **Поиск строго поверх авторизованного каталога (`REQ-006` + `REQ-007`):**
   - Как сама выдача `search_tools`, так и однострочная сводка модулей в его `description` строятся **исключительно поверх отфильтрованного для данной `(sessionID, meta)` каталога** (после `Tool Scopes` `ro`/`rw`/`full` и после всех `filter_tools` мидлварей!).
   - Запрещённые политикой или скрытые `filter_tools` инструменты никогда не попадают в индекс выдачи и не учитываются в счётчике модулей; пропатченные `filter_tools` описания/схемы отдаются именно в пропатченном виде.
2. **Нулевой обход пайплайна в `call_tool`:**
   - `call_tool` строго проверяет:
     - запрет рекурсии (попытка вызвать `call_tool` или `search_tools` через `call_tool` немедленно отклоняется);
     - наличие целевого `name` в отфильтрованном каталоге данной сессии (`REQ-006` + `filter_tools`);
   - делегирует вызов напрямую в `Engine.CallTool` с реальным `Tool: name`, `Arguments: arguments`, пробрасывая `SessionID`, `Meta`, `ApprovalGrant` и `DryRun`.
   - Тем самым через `call_tool` работают **все** мидлвари (`mw-sqlguard`, `builtin: kill_switch`, `mw-dry-run`, `ResponseCache`, `WorkspaceSpillStore`, `AuditSink`) и рестарт-устойчивый Async HITL (`PendingApproval.Tool` и `ArgsSHA256` формируются по **реальному** целевому инструменту, а не по `call_tool`!).
3. **Fail-Closed защита от коллизий мета-тулов:**
   - При `discovery.enabled: true` имена `search_tools` и `call_tool` резервируются хостом. Любой `.mcpw` или `HostModule` (как на холодном старте, так и при `RegisterModule` / in-place обновлении), пытающийся экспортировать инструмент с именем `search_tools` или `call_tool`, отклоняется на этапе `validateNoCollisions` (fail-closed / `keep-previous`).
4. **Прямой вызов deferred-тулов остаётся разрешённым:**
   - `discovery` — механизм оптимизации контекста, а не контроля доступа (доступ контролирует `REQ-006`). Прямой вызов `Engine.CallTool(ctx, CallRequest{Tool: "<deferred_tool>"})` (включая возобновление Async HITL по `ApprovalGrant`) работает штатно.

### 1.4. Размещение в `pkg/engine`, а не в мидлвари

Подсистема Discovery встраивается непосредственно в `pkg/engine` (с чистым внутренним поисковым движком и программным методом `Engine.SearchTools`), а не в `builtin:` мидлварь, потому что:
- мидлвари `REQ-007` намеренно не поддерживают `override_tool` ([ADR-007](./adr-007-middleware-subsystem.md)) и не могут инжектировать синтетические инструменты в каталог;
- размещение в `pkg/engine` автоматически обеспечивает единое поведение и для `internal/mcphost` (`mcp-wasi serve` / `run`), и для любых встроенных Go-приложений.

---

## 2. Рассмотренные альтернативы

1. **Поддержка режима `expand` (`notifications/tools/list_changed` + сессионное раскрытие `tools/list`):**
   - *Отклонено:* усложняет сессионное состояние, ломает Prompt Cache на каждом новом поиске и неравномерно поддерживается MCP-клиентами и агентными раннерами. Чистый `proxy` проще, надёжнее и универсальнее.
2. **Три мета-тула (`search_tools` + `describe_tool` + `call_tool`):**
   - *Отклонено:* добавляет лишний roundtrip LLM перед каждым вызовом; при `default_limit: 5` возврат полной `input_schema` прямо в `search_tools` компактен и решает задачу за 2 шага.
3. **Эмбеддинги / векторный поиск по описаниям тулов:**
   - *Отклонено:* нарушает zero-dep / offline / low-RAM инварианты `mcp-wasi` и избыточен для каталогов в десятки-сотни инструментов; взвешенный BM25 + exact/prefix/glob + `keywords` в `policy.yaml` быстрее, предсказуемее и полностью детерминирован.
4. **Авто-порог `mode: "auto"` + множественные списки (`pinned_modules`, `pinned_tags`, per-module `visibility`):**
   - *Отклонено в пользу минимального конфига:* булев флаг `discovery.enabled` + один список glob-паттернов `discovery.pinned_tools` (где `"quickjs_*"` уже пинит целый модуль) проще читать, аудировать и сопровождать.

---

## 3. Последствия

### Плюсы
- Кратное сокращение расхода контекста при подключении десятков инструментов (вместо 40–100 схем в промпте — только `pinned_tools` + 2 мета-тула).
- 100% сохранение Prompt Cache между ходами.
- Полная сохранность всех security-инвариантов (`REQ-006`, `REQ-007`, `REQ-011` Async HITL) и zero external dependencies.
- Возможность обогащать чужие подписанные `.mcpw` ключевыми словами/синонимами прямо в `policy.yaml` без пересборки Wasm.

### Компромиссы
- Для `deferred`-тулов вызов идёт через `call_tool({ name, arguments })`, где `arguments` — произвольный JSON-объект (нативная валидация аргументов на уровне LLM API применяется только к `pinned_tools`, а для `deferred` модель опирается на точную `input_schema`, возвращённую из `search_tools`, плюс валидацию на стороне хоста/модуля).
- Добавление опционального `Keywords []string` в `pkg/abi.ToolSpec` обратно совместимо (старые `.mcpw` продолжают работать без пересборки).

---

## 4. Дополнение (`REQ-014`): Скрытие инструментов (`discovery.hidden_tools`) и граница с `REQ-006` `tools.denied_tools`

При практической эксплуатации `Discovery` выявлена потребность мягко убирать часть инструментов из каталога и поисковой выдачи (оставляя их вызываемыми по точному имени), а также явно зафиксировать границу с жёстким запретом из [ADR-006](./adr-006-tool-scopes-and-access-control.md) / [REQ-006](../_requirements/docs/REQ-006.md) и исправить safety clamping мета-тула `call_tool`.

### 4.1. Разделение ролей: `REQ-006 tools.denied_tools` vs `discovery.hidden_tools`

1. **Жёсткий запрет (`REQ-006` `defaults.tools.denied_tools` / `modules.<id>.tools.denied_tools`):**
   - Сохраняет исходную raw-name семантику [REQ-006](../_requirements/docs/REQ-006.md): сопоставляет raw-имя инструмента внутри модуля (до `tool_prefix`) и вырезает запрещённые инструменты ещё при построении `EffectiveDescribe` (`.mcpw`) и `managedHostModule` (`HostModule`), до `validateNoCollisions` и `BaseTools()`.
   - Гарантируется (и покрывается сквозными/security тестами в [REQ-014](../_requirements/docs/REQ-014.md)), что отклонённые `tools.denied_tools` инструменты никогда не попадают в `ListTools`, `SearchTools`, `search_tools`, `formatDeferredSummary`, расчёт `call_tool.ReadOnlyHint` и не могут быть вызваны ни через `call_tool`, ни напрямую.
2. **Мягкое скрытие (`discovery.hidden_tools`):**
   - Глобальный список glob-паттернов по **exposed-именам** (на одном уровне с `discovery.pinned_tools`), валидируемый через `ValidateToolPattern`.
   - Исключает совпавшие реальные инструменты из `ListTools` / MCP `tools/list`, `Engine.SearchTools`, `search_tools` (`Matches`, `TotalMatched`, `TotalCatalog`) и однострочной сводки `formatDeferredSummary`, **независимо от значения `discovery.enabled`** (`true` или `false`).
   - Цепочка приоритетов: `REQ-006 (tools.denied_tools / scopes)` > `REQ-007 (filter_tools)` > `discovery.hidden_tools` > `discovery.pinned_tools` > `deferred`.
   - Скрытые через `discovery.hidden_tools` инструменты **остаются вызываемыми** по точному exposed-имени (через `call_tool` и прямой `Engine.CallTool` / MCP `tools/call`) с прохождением полного пайплайна безопасности (`REQ-006`, `REQ-007`, Onion Pipeline, Async HITL, Spill, `AuditSink`). Поскольку они остаются в `BaseTools()`, `hidden_tools` не снимает коллизии имён и не обходит `validateNoCollisions`.
   - Паттерны `discovery.hidden_tools` применяются только к реальным инструментам (даже `"*"` не скрывает `search_tools` и `call_tool`); при `len(deferred) == 0` оба мета-тула сохраняются в каталоге ради стабильности Prompt Cache и возможности вызова скрытых тулов через `call_tool`.

### 4.2. Исправление safety clamping `call_tool.Annotations.ReadOnlyHint`

В исходной реализации `REQ-012` функция `areCatalogToolsReadOnly` проверяла только видимые `deferred`-инструменты (когда `len(deferred) > 0`). Поскольку `call_tool` проксирует вызов к **любому** разрешённому реальному инструменту сессии (включая `hidden_tools` и `pinned_tools`), по [REQ-014](../_requirements/docs/REQ-014.md) `call_tool.Annotations.ReadOnlyHint` рассчитывается строго по всему множеству вызываемых реальных инструментов `filteredReal`. Если среди `hidden_tools` или `pinned_tools` есть хотя бы один write/delete инструмент, `call_tool` обязан иметь `ReadOnlyHint: false`.

### 4.3. Отклонённые альтернативы для `REQ-014`

1. **Отдельное поле `discovery.denied_tools` или смена `tools.denied_tools` на exposed-имена:**
   - *Отклонено:* дублирует или ломает уже существующий и документированный контракт `REQ-006` `tools.denied_tools`.
2. **Per-module `modules.<id>.hidden_tools`:**
   - *Отклонено:* глобального списка `discovery.hidden_tools` по exposed-именам достаточно и он симметричен `discovery.pinned_tools`.
3. **Новая мидлварь `builtin: deny_tool` или динамический runtime Go API на `Engine`:**
   - *Отклонено:* на данном этапе достаточно декларативной конфигурации в `policy.yaml`; контекстная фильтрация по ролям/тегам уже решается через `filter_tools` мидлвари (`REQ-007`).
