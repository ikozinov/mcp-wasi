---
type: ADR
title: "ADR-007: Подсистема мидлварей (Гибридная модель .mcpwm + Go Built-ins, Onion Pipeline, Warm Instance Pool, Zero I/O и Namespaced State Store)"
status: proposed
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [adr, middleware, security, wasm, wasi, mcpwm, onion, warm-pool, state-store, taints, hitl, policy, oci]
---

# ADR-007: Подсистема мидлварей (`.mcpwm` + Go Built-ins, Onion Pipeline, `Warm Instance Pool`, Zero I/O и `Namespaced State Store`)

## Контекст

После реализации изоляции модулей ([REQ-001](../_requirements/docs/REQ-001.md)), OCI-дистрибуции ([REQ-005](../_requirements/docs/REQ-005.md)) и скоуп-модели доступа к инструментам ([ADR-006](./adr-006-tool-scopes-and-access-control.md), [REQ-006](../_requirements/docs/REQ-006.md)) в `mcp-wasi` остаётся класс сквозных (cross-cutting) задач безопасности, приватности, экономики контекста и эксплуатации, которые **нельзя** дублировать в каждом MCP-модуле и нежелательно жёстко вшивать в ядро хоста:

1. **Zero-Trust анализ аргументов и комплаенс до входа в инструмент:** диалектный SQL-классификатор (`sqlguard` для Snowflake, PostgreSQL, ClickHouse), анализ MongoDB aggregation pipelines, инъекция защитных `LIMIT`/таймаутов, бизнес-гейты «четырёх глаз», аварийный Kill-Switch, Anti-SSRF на уровне аргументов, квоты вызовов.
2. **Приватность, DLP и контроль потоков данных:** обратимое PII-маскирование через сессионный словарь, дифференцированный DLP по `model_tier` (внутренняя/облачная модель), скраббер секретов/canary-токенов, барьер перетока данных (`taints`), санитайзер против непрямых Prompt Injection, egress-фильтры.
3. **Экономика контекста и адаптация к моделям:** response shaping (удаление шума API), автоматический сброс больших ответов в Workspace (`spill_to_work`), нормализация аргументов, санитизация сырых ошибок, детектор зацикливания с сигналом эскалации модели, динамическая фильтрация/патчинг каталога инструментов (`filter_tools`), AST-анализ скриптов.
4. **Тестирование, кеширование и аудит:** dry-run с записью плана действий, детерминированный mock/replay, подсказки кеширования с автоматической инвалидацией по версиям мидлварей и доменная телеметрия (`effects.audit`).

Ближайшая практическая цель — построить полноценное ядро подсистемы мидлварей с чистыми контрактами и `Warm Instance Pool`, готовое к подключению продвинутого диалектного `mw-sqlguard` в следующей спецификации (`REQ-008`), без переделки ABI и хостовых интерфейсов при дальнейшем расширении.

Связано с [Architecture Overview](./architecture-overview.md), [ADR-001](./adr-001-guest-host-abi.md), [ADR-002](./adr-002-security-secrets-providers.md), [ADR-003](./adr-003-bundle-and-inplace-update.md), [ADR-004](./adr-004-quality-testing-linting.md), [ADR-005](./adr-005-oci-bundle-distribution.md), [ADR-006](./adr-006-tool-scopes-and-access-control.md), [REQ-002](../_requirements/docs/REQ-002.md) и [REQ-007](../_requirements/docs/REQ-007.md).

---

## 1. Архитектурные решения

### 1.1. Гибридная модель исполнения: отдельный формат `.mcpwm` + встроенные Go-мидлвари

В хосте вводится единый внутренний интерфейс `middleware.Middleware`, за которым прозрачно работают **два класса реализаций**:
1. **Внешние Wasm-мидлвари (артефакт `.mcpwm`):** изолированные, криптографически подписанные (Ed25519) WASI Reactor модули, исполняемые через `wazero` в `Warm Instance Pool` с независимым горячим обновлением.
2. **Встроенные Go-мидлвари (`builtin:`):** легковесные системные перехватчики внутри бинарника хоста (например, `kill_switch` в Core), подключаемые в ту же цепочку `pipeline:` на общих правилах Matcher, Failure Policy и State Store.

**Почему отдельный формат артефакта `.mcpwm` + строго обязательное поле `kind` (`"tool"` | `"middleware"`):**
- Физическое разделение расширений (`.mcpw` для MCP-инструментов vs `.mcpwm` для мидлварей), **строго обязательное** поле `kind` (`"tool"` для `.mcpw` и `"middleware"` для `.mcpwm`, без legacy-допущения пустого значения — синхронный breaking change по аналогии с `Scopes` в [ADR-006](./adr-006-tool-scopes-and-access-control.md)) и отдельные OCI media types (`application/vnd.mcpwm.config.v1+json`, `application/vnd.mcpwm.bundle.v1+tar+gzip`) полностью исключают операционные ошибки и технический долг (подсунуть бандл мидлвари в `modules:` или инструмент в `middlewares:`).
- Структура архива `.mcpwm` (`tar.gz`) повторяет security-инварианты `.mcpw` ([ADR-003](./adr-003-bundle-and-inplace-update.md)), но добавляет **опциональный подписанный файл правил `config.json`**:
  ```text
  mw-sqlguard-1.0.0.mcpwm (tar.gz)
  ├── manifest.yaml    # kind: "middleware", abi_version: 1, wasm_sha256, config_sha256?, hooks[], capabilities
  ├── manifest.sig     # Подпись Ed25519 по байтам manifest.yaml
  ├── module.wasm      # Скомпилированный wasip1/wasm reactor
  └── config.json      # (Опционально) Подписанные правила/пороги/регулярки; обновляется перепаковкой без пересборки .wasm
  ```

### 1.2. Подписанные правила внутри `.mcpwm` и горячее обновление (Supply-Chain Integrity)

Горячее обновление **как кода, так и правил** мидлвари выполняется **исключительно через атомарную замену подписанного `.mcpwm` бандла** (`OnCallStatTrigger` -> pre-flight verify Ed25519 + SHA-256 + `wasmlint` -> shadow warm-up нового `Warm Instance Pool` -> atomic swap -> graceful drain старого пула -> `keep-previous` при любой ошибке):
- Неподписанные локальные файлы правил на диске намеренно **не** читаются в рантайме: злоумышленник с доступом к локальному файлу правил не сможет молча отключить `sqlguard` или `kill_switch` без доверенного приватного ключа Ed25519.
- Для обновления правил без перекомпиляции Wasm оператор/CI выполняет `mcp-wasi pack --kind middleware --wasm module.wasm --manifest manifest.yaml --config rules.json --key ... --out mw.mcpwm` (и при необходимости `push` / `pull` через OCI).
- При инициализации (`mw_init`) хост объединяет подписанный `config.json` из `.mcpwm` со статическими переопределениями из `policy.yaml` в порядке приоритета:
  ```text
  bundle config.json  <  policy.middlewares.<id>.config  <  policy.pipeline[i].config
  ```
- Итоговый отпечаток активной мидлвари `fingerprint = sha256(bundle_sha256 || effective_config_json)` автоматически входит в ключ кеша ответов инструментов (`ResponseCache`), гарантируя мгновенную инвалидацию при смене кода или правил.

### 1.3. Чистота по умолчанию (Strict Zero I/O & Zero Secrets в Core)

В Core-реализации любая `.mcpwm` мидлварь проектируется как **чистая детерминированная функция преобразования структурированных данных**:
- `wasmlint` в режиме проверки мидлвари разрешает **единственный** хостовый импорт — `mcpwasi.log` (помимо базовых `wasi_snapshot_preview1` без сокетов).
- Запрещены: `mcpwasi.http_request`, `mcpwasi.config_get`, любые WASI FS mounts, любые секреты (`secrets`).
- Отклонение в сторону opt-in I/O capabilities (если в будущем понадобится мидлварь с обращением к внешнему PDP/OPA) осознанно вынесено в roadmap ([REQ-002](../_requirements/docs/REQ-002.md)) и потребует явного разрешения в `manifest.yaml` и `policy.yaml`.

### 1.4. Взаимодействие с `Tool Scopes` ([REQ-006](../_requirements/docs/REQ-006.md)) и сознательный отказ от `override_tool`

1. **Ненарушаемый инвариант `REQ-006` сверху:**
   - Авторизация по скоупам (`tools.mode: ro | rw | full`, `allowed_scopes`, `denied_scopes`, `allowed_tools`, `denied_tools`, CLI `--read-only`) выполняется **до** конвейера мидлварей.
   - `filter_tools` получает только тулы, уже разрешённые `REQ-006`. Мидлварь может дополнительно скрывать тулы, уточнять `description` и `input_schema` (например, добавлять примеры под конкретную модель), но **никогда** не может вернуть скрытый политикой тул и **никогда** не может ослабить хостовый safety clamping `readOnlyHint` / `destructiveHint` (после `filter_tools` хост повторно применяет clamping из [REQ-006](../_requirements/docs/REQ-006.md)).
2. **Отказ от `override_tool` в v1:**
   - Перенаправление вызова на другой инструмент (`override_tool`) сознательно исключено из v1 ради простоты, предсказуемости и исключения класса ошибок эскалации прав/циклов пере-матчинга между модулями Gateway.
   - Сценарий RO/RW SQL-классификатора (`sqlguard`) чисто решается без `override_tool`: через адаптивные `OptionalScopes` (`REQ-006`), `mutated_args` (инъекция `LIMIT`/параметров) и вердикты `continue` / `deny` / `require_approval`.

### 1.5. Единообразная модель «луковицы» (Uniform Onion Pipeline)

```mermaid
flowchart LR
    Req["tools/call (after REQ-006)"] --> MW1Pre["MW1 pre_call"]
    MW1Pre -->|"continue"| MW2Pre["MW2 pre_call"]
    MW2Pre -->|"continue"| MW3Pre["MW3 pre_call"]
    MW3Pre -->|"continue"| Tool["Target Wasm Tool (.mcpw)"]
    Tool --> MW3Post["MW3 post_call (origin=tool)"]
    MW3Post --> MW2Post["MW2 post_call"]
    MW2Post --> MW1Post["MW1 post_call"]
    MW1Post --> Resp["MCP CallToolResult"]

    MW2Pre -.->|"respond / deny / approval_required / fail_closed"| MW1Post
```

1. **Вход (`pre_call`, порядок `1..N`):**
   - Для каждого шага `k` проверяется Matcher (включая `match.args` по **актуальным** аргументам — с учётом `mutated_args` предыдущих шагов `1..k-1`).
   - В список `entered` записываются только шаги, реально вошедшие в `pre_call`.
   - Допустимые вердикты `pre_call`:
     - `continue` (опционально с `mutated_args` и `effects`);
     - `deny` (жёсткий отказ с `reason`, `is_error: true`, `call_origin: "deny"`);
     - `require_approval` (передаёт структурированный контекст риска в `ApprovalHandler`; при approve — продолжаем `k+1..N`; при reject / `FailClosedApprovalHandler` — завершаем `pre_call` с `is_error: true`, `call_origin: "approval_required"` или `"approval_rejected"`);
     - `respond` (короткое замыкание с готовым `mutated_content` / `mutated_is_error`, `call_origin: "respond"`).
2. **Единообразная раскрутка выхода (`post_call`, обратный порядок `entered`):**
   - При **любом** терминальном выходе `pre_call` на шаге `k` (`respond`, `deny`, отказ/недоступность `require_approval`, ошибка `fail_closed` / `require_approval`) хост **всегда** раскручивает `post_call` строго для **внешних вошедших** мидлварей (`entered` до `k`, в обратном порядке `k-1..1`), передавая `call_origin` (`"tool" | "respond" | "deny" | "approval_required" | "approval_rejected" | "mw_error"`).
   - Это гарантирует, что внешние мидлвари аудита, DLP и детектора зацикливания видят все исходы вызовов — включая закешированные/замоканные ответы и отказы внутренних гейтов.
   - Допустимые вердикты `post_call`: `continue` (опционально с `mutated_content` / `mutated_is_error` / `mutated_error`), `deny` (замена результата ошибкой `is_error: true`) и `respond` (полная замена результата). `require_approval` в `post_call` запрещён (трактуется как нарушение контракта мидлвари -> `failure_policy`).

### 1.6. Политика отказов: Cold Start vs Runtime vs In-Place Update

| Фаза жизненного цикла | Поведение хоста | Обоснование |
|---|---|---|
| **Холодный старт (`LoadInitial`) — static pre-flight** | **Всегда `fail-closed`** (независимо от `failure_policy` и `init_mode`) | Проверка Ed25519-подписи, SHA-256 (`module.wasm` и `config.json`), `wasmlint.CheckMiddleware` и слияния конфига выполняется сразу на старте без аллокации памяти Wasm |
| **Холодный старт (`LoadInitial`) — Wasm `mw_init`** | По умолчанию **`init_mode: "lazy"`** (`min_warm: 0`): инстанс Wasm создаётся лениво при первом срабатывании Matcher; при **`init_mode: "eager"`**, `min_warm > 0` или CLI-флаге **`--eager-init`** — `mw_describe` + `mw_init` проверяются на старте строго **`fail-closed`** | В средах с десятками тулов и мидлварей не тратим RAM/время старта на неиспользуемые мидлвари, но в CI / humanless agent loops (`--eager-init`) гарантируем мгновенное обнаружение битого кода/регулярок на запуске |
| **In-place обновление `.mcpwm`** | **Всегда `keep-previous`** (с кэшированием `lastRejectedSHA256`) | Как и для `.mcpw` ([ADR-003](./adr-003-bundle-and-inplace-update.md)): ошибка новой версии не роняет активную сессию |
| **Рантайм-сбой на вызове** (включая первый ленивый `mw_init`, таймаут, OOM, trap, битый JSON, переполнение квоты `state_patch`, невалидный вердикт) | Согласно `failure_policy` шага: `fail_closed` (дефолт), `require_approval` или `fail_open` + структурированный алерт в лог/аудит | Политика отказа задаётся оператором в `policy.yaml`, а не кодом самой мидлвари |

- На этапе `filter_tools` (`tools/list`) при сбое мидлвари с `failure_policy: fail_closed` или `require_approval` соответствующие тулы **скрываются** (fail-closed — запрещено отдавать неотфильтрованный каталог), а при `fail_open` — пропускаются без модификации с записью алерта.
- При любом сбое мидлвари её частичные эффекты (`state_patch`, `add_taints`, `mutated_*`) **не применяются**.

### 1.7. `Warm Instance Pool` (`wazero` Reactor) с ленивой инициализацией по умолчанию

В отличие от `.mcpw` модулей инструментов (1 последовательный инстанс на слот), одна мидлварь (например, `sqlguard` или `dlp`) перехватывает параллельные вызовы со всех модулей Gateway. При этом при большом количестве тулов и мидлварей многие из них вызываются редко, поэтому пул проектируется **ленивым по умолчанию** с гибкой настройкой:
- **Ленивая инициализация по умолчанию (`init_mode: "lazy"`, `min_warm: 0`):** на старте выполняется только быстрый static pre-flight (Ed25519, SHA-256, `wasmlint`, мерж конфига) с **нулевым** потреблением линейной памяти Wasm. Первый инстанс (`_initialize` + `mw_abi_version` + `mw_describe` + `mw_init`) поднимается только при первом реальном вызове, совпавшем с Matcher, после чего пул масштабируется лениво до `pool_size` (по умолчанию `4`) под конкурентной нагрузкой.
- **Свитчик для CI / humanless agent loops (`--eager-init` / `init_mode: "eager"` / `min_warm > 0`):** при включении `init_mode: "eager"` в `policy.yaml` или глобального CLI-флага `--eager-init` на `mcp-wasi run` / `serve` хост принудительно прогоняет `mw_describe` + `mw_init` (fail-closed!) для **всех** мидлварей прямо на старте процесса. Если при этом `min_warm == 0`, проверочный инстанс закрывается сразу после верификации (или оставляется `min_warm` прогретых инстансов для минимальной латентности горячих мидлварей).
- **Вытеснение простаивающих инстансов (`idle_timeout`):** простаивающие инстансы сверх `min_warm` автоматически закрываются после `idle_timeout` (по умолчанию `5m`, `"0s"` отключает вытеснение), освобождая RAM.
- **Backpressure:** если все `pool_size` инстансов заняты, вызов ждёт освобождения из канала в рамках `call_timeout` (с учётом отмены `ctx`); при истечении `call_timeout` срабатывает `failure_policy`.
- **Порог выросшей памяти (`recycle_memory_mb`):** после возврата инстанса хост проверяет `inst.Memory().Size()`. Если линейная память выросла выше `recycle_memory_mb` (мягкий порог, напр. `32 MiB` при жёстком лимите `max_memory_mb: 64 MiB`), инстанс немедленно закрывается и освобождает слот (следующий вызов поднимет свежий экземпляр).
- **Poisoning:** при любом trap, таймауте или OOM инстанс немедленно закрывается (`poisoned`) и никогда не возвращается в пул.
- **Graceful Drain:** при обновлении `.mcpwm` новая ревизия проверяется и активируется атомарно, а старый пул плавно закрывает инстансы по мере завершения in-flight вызовов (с `drain_timeout`).

> **Примечание на будущее:** аналогичная ленивая инициализация для `.mcpw` тул-модулей (через кэширование схемы тулов в `manifest.yaml`, чтобы `tools/list` не инстанцировал неиспользуемые `.mcpw`) зафиксирована как отдельная оптимизация в [REQ-002](../_requirements/docs/REQ-002.md).

### 1.8. Идентичность (`meta`), сессии, `Namespaced State Store` и монотонные `taints`

1. **Метаконтекст `meta` (`tenant_id`, `subject`, `roles`, `model_tier`, `taints`):**
   - Базовые значения задаются статически в `policy.yaml` (`context.defaults`) — работают из коробки для локального `mcp-wasi run` / `serve --transport stdio`.
   - В режиме `serve --transport http` допускается **явный opt-in** маппинг доверенных HTTP-заголовков (`context.trusted_headers`, когда Gateway стоит за корпоративным reverse-proxy / OIDC gateway). По умолчанию заголовки **игнорируются**, исключая спуфинг `roles`/`model_tier`.
2. **`Namespaced State Store`:**
   - Живёт на стороне хоста в памяти, проиндексирован парой `(session_id, instance_id)`.
   - `session_id`: в `stdio` — фиксированная сессия процесса; в `Streamable HTTP` — `ClientSession.SessionID()` (с очисткой в `Hooks.OnUnregisterSession` и TTL неактивности); в stateless HTTP без `session_id` — **эфемерное хранилище на 1 вызов** (запрещён общий бакет между несвязанными клиентами!).
   - Ключ изоляции — **`instance_id`** шага в `pipeline:` (две привязки одного `.mcpwm` с разными конфигами не пересекаются по состоянию).
   - Квоты по умолчанию на `(session_id, instance_id)`: `max_state_bytes: 64 KiB`, `max_state_keys: 256` (настраивается). Выход за квоту при применении `state_patch` трактуется как ошибка мидлвари -> `failure_policy`.
3. **Метки загрязнения `taints`:**
   - Хранятся на уровне сессии, строго **монотонны (append-only)** в течение сессии (мидлварь может добавить метку через `effects.add_taints`, но не может снять ранее установленную метку `confidential` или `untrusted`).

### 1.9. Ядро Core (`REQ-007`) vs Roadmap и Pluggable-интерфейсы

Чтобы быстро и чисто подготовить фундамент для `mw-sqlguard` (следующая спека `REQ-008`), в `REQ-007` жёстко разделены:
- **Реализуется полностью в Core (`REQ-007`):**
  - Middleware ABI v1 (`internal/abi/middleware.go`) + Go SDK (`sdk/middleware`), обратно совместимое поле `ToolSpec.Tags`;
  - Подписанный формат `.mcpwm` (с опциональным `config.json`), `wasmlint` pure-mode, OCI media types `vnd.mcpwm.*`, CLI `pack --kind middleware --config ...` / `verify` / `push` / `pull` / `inspect`;
  - `Warm Instance Pool`, `MiddlewareSlot` с `OnCallStatTrigger` + `keep-previous`, конфиг `policy.yaml` (`context`, `middlewares`, `pipeline`, Matchers с динамическим `match.args`);
  - `Onion Pipeline` (`filter_tools`, `pre_call`, `post_call`), `Namespaced State Store` + монотонные `taints`, `Failure Policy`;
  - Расширяемые интерфейсы хоста с базовыми реализациями:
    - `ApprovalHandler` -> дефолт `FailClosedApprovalHandler` (возвращает структурированный отказ с кодом `APPROVAL_REQUIRED` и контекстом риска без MCP Elicitation);
    - `AuditSink` -> дефолт `SlogAuditSink` (пишет структурированные события и `effects.audit` в `slog`);
    - `ResponseCache` -> интерфейс + вычисление детерминированного ключа кеша с отпечатками всех активных мидлварей (в Core подключён `NoopCache`, готовый к замене на in-memory/Redis без смены контрактов);
    - `WorkspaceSpillStore` -> интерфейс для обработки `hints.spill_to_work` (в Core `NoopSpillStore` с предупреждением в лог при получении хинта);
    - `hints.escalate_model` -> пробрасывается в структурированный аудит и `_meta` ответа MCP для внешнего агентного раннера.
  - Референсные модули для верификации ядра: встроенная Go-мидлварь `builtin: kill_switch`, эталонная Wasm-мидлварь `examples/mw-dry-run` (`.mcpwm` с `config.json`) и тестовая фикстура `internal/testutil/testdata/evil-mw` (OOM, timeout, trap, memory bloat, state quota overflow, invalid verdict).
- **Выносится в последующие спецификации (без изменения ABI v1):**
  - `REQ-008`: диалектный `examples/mw-sqlguard` (PostgreSQL / Snowflake / ClickHouse + BI-шаблоны) поверх ядра `REQ-007`.
  - Отдельные follow-up спеки ([REQ-002](../_requirements/docs/REQ-002.md)): реальный HITL (`MCP Elicitation` / Webhook / Slack `ApprovalHandler`), in-memory/Redis `ResponseCache`, сессионный `WorkspaceSpillStore` (`spill_to_work` -> MCP Resource), SIEM JSONL `AuditSink`, opt-in I/O capabilities для `.mcpwm`.

---

## 2. Матрица покрытия 24 типовых сценариев

Проверка достаточности абстракций `REQ-007` по всем 24 сценариям из исходных требований:

| Группа | Сценарии | Задействованные примитивы ABI/хоста | Статус поддержки |
|---|---|---|---|
| **А. Гейты доступа и комплаенс** | 1. SQL RO/RW + аппрув<br>2. MongoDB pipeline guard<br>3. Инъектор `LIMIT`/анти-fullscan<br>4. Бизнес-гейты «4 глаз»<br>5. Kill-Switch RO<br>6. Anti-SSRF / пути в аргументах<br>7. Обязательный `change_ticket_id`<br>8. Квоты/стоимость в сессии | `pre_call`: `continue`, `deny`, `require_approval`, `mutated_args`, `state_patch`, `audit`; Matcher по `tools`, `scopes`, `tags`, `roles`, `args` (без `override_tool` — для #1 достаточно `OptionalScopes` + `mutated_args` + `require_approval`) | Полная поддержка контрактов в Core (`kill_switch` — built-in в Core; `mw-sqlguard` — в `REQ-008`; реальный HITL — pluggable `ApprovalHandler`) |
| **Б. Приватность, DLP и потоки данных** | 9. Обратимое PII-маскирование<br>10. DLP по `model_tier`<br>11. Скраббер секретов / canary<br>12. Барьер перетока (`taints`)<br>13. Санитайзер Prompt Injection<br>14. Egress-фильтр утечек | `pre_call` + `post_call`: `mutated_args`, `mutated_content`, `state_patch`, `add_taints`, `meta.model_tier`, `meta.taints`, `deny`, `require_approval` | Полная поддержка в Core (`State Store` + монотонные `taints` + `meta.model_tier`) |
| **В. Экономика контекста и адаптация** | 15. Response Shaper<br>16. Spill в Workspace<br>17. Лекарь аргументов<br>18. Очиститель ошибок (`is_error`)<br>19. Детектор зацикливания + эскалация<br>20. `filter_tools` патчинг схем<br>21. AST-анализатор скриптов | `filter_tools`, `pre_call`, `post_call` (включая `is_error: true`), `mutated_args`, `mutated_content`, `mutated_is_error`, `state_patch`, `hints.spill_to_work`, `hints.escalate_model` | Ядро и контракты в Core (`spill_to_work` — pluggable `WorkspaceSpillStore`; `escalate_model` — в `_meta`/audit) |
| **Г. Тестирование, кеш и аудит** | 22. Dry-Run с планом<br>23. Mock / Replay для CI<br>24. Советник кеша + телеметрия | `pre_call` (`respond` + раскрутка внешних `post_call`), `state_patch`, `audit`, `hints.cacheable`, `hints.ttl`, авто-инвалидация ключа кеша по `fingerprint` | `mw-dry-run` и `SlogAuditSink` + ключ кеша в Core; `ResponseCache` backend и SIEM sink — pluggable |

---

## 3. Рассмотренные альтернативы

1. **Переиспользовать расширение `.mcpw` с полем `kind: middleware` или допускать пустой `kind: ""` как legacy для `.mcpw`:** отклонено в пользу отдельного формата `.mcpwm`, отдельных OCI media types (`vnd.mcpwm.*`) и **строго обязательного `kind`** (`"tool"` для `.mcpw`, `"middleware"` для `.mcpwm`). Пока проект на активной стадии развития, чистый breaking change с синхронной миграцией 5 эталонных манифестов избавляет от legacy-веток в парсере, OCI и валидаторе навсегда.
2. **Поддержка `override_tool` в v1:** отклонено для упрощения модели безопасности и конвейера (нет проблем кросс-модульной эскалации прав, циклов редиректов и неоднозначного пере-матчинга цепочки).
3. **Независимый неподписанный `config_file` рядом с `.mcpwm` для горячего обновления правил:** отклонено из соображений supply-chain безопасности — локальная подмена неподписанного файла правил могла бы незаметно отключить охранную мидлварь. Вместо этого правила упаковываются в подписанный `config.json` внутри `.mcpwm` (обновляется перепаковкой без перекомпиляции `.wasm`).
4. **Обязательный eager-прогрев всех мидлварей на старте vs деградированный старт при битой подписи:**
   - Деградированный старт с битой Ed25519-подписью или невалидным `wasmlint` отвергнут — static pre-flight на холодном старте всегда `fail-closed`.
   - При этом обязательный eager-прогрев всех Wasm-инстансов на старте отвергнут как дефолт из-за расхода RAM и времени запуска при большом числе редко используемых мидлварей: дефолтом выбран `init_mode: "lazy"` (`min_warm: 0`, `idle_timeout: "5m"`), а для humanless agent loops, CI и строгой проверки при запуске введены явные переключатели `init_mode: "eager"`, `min_warm` и CLI-флаг `--eager-init`.
5. **Сразу вшивать MCP Elicitation для `require_approval` в Core:** отложено в пользу чистого интерфейса `ApprovalHandler` с безопасным fail-closed дефолтом (`APPROVAL_REQUIRED`), чтобы не блокировать ядро и подключение `sqlguard` на неравномерную поддержку Elicitation в AI-клиентах.

---

## Последствия

### Плюсы
- **Единый безопасный конвейер для Wasm и Go:** `.mcpwm` мидлвари получают ту же криптографическую проверку Ed25519, OCI-дистрибуцию и горячее обновление с `keep-previous`, что и `.mcpw` инструменты, плюс `Warm Instance Pool` для низкой латентности и конкурентности.
- **Строгие гарантии безопасности:** Zero I/O по умолчанию, ненарушаемость `REQ-006 Tool Scopes`, единообразная раскрутка `post_call` для аудита/DLP, монотонные `taints`, строгая сессионная изоляция `State Store` (включая stateless HTTP) и fail-closed холодный старт.
- **Готовность к `mw-sqlguard` и будущему росту без ломки ABI:** все контракты (`require_approval`, `ResponseCache`, `WorkspaceSpillStore`, `AuditSink`, `hints`, `meta`) заложены в v1.

### Компромиссы
- Введение строго обязательного поля `kind: "tool"` в `manifest.yaml` является осознанным breaking change и требует синхронного обновления манифестов и пересборки существующих `.mcpw` бандлов (всех 5 эталонных серверов и тестовых манифестов).
- Для горячего обновления только правил мидлвари требуется переподписать `.mcpwm` (быстрая операция `mcp-wasi pack --kind middleware` без перекомпиляции Wasm).
- Пул инстансов `Warm Instance Pool` в активном режиме потребляет пропорционально конкурентности (`активные инстансы * baseline_go_wasm_mem`); за счёт ленивого старта по умолчанию (`min_warm: 0`) и `idle_timeout` неиспользуемые мидлвари не удерживают RAM, а при первом вызове единовременно платят короткую цену холодной инстанциации `wazero` (компенсируется `min_warm >= 1` для критичных по латентности мидлварей).
