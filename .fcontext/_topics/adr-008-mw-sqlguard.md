---
type: ADR
title: "ADR-008: Диалектные SQL/MongoDB мидлвари mw-sqlguard на базе bytebase/omni (Per-Dialect .mcpwm, двухконтурная классификация и миграция snowflake-mcp)"
status: proposed
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [adr, middleware, sqlguard, security, wasm, mcpwm, omni, postgres, snowflake, mongodb, ast]
---

# ADR-008: Диалектные SQL/MongoDB мидлвари `mw-sqlguard` на базе `bytebase/omni`

## Контекст

После реализации ядра подсистемы мидлварей ([ADR-007](./adr-007-middleware-subsystem.md), [REQ-007](../_requirements/docs/REQ-007.md)) в `mcp-wasi` появилась инфраструктура для подключения изолированных подписанных Zero-I/O Wasm-мидлварей (`.mcpwm`) в `Onion Pipeline` с `Warm Instance Pool`, вердиктами `continue` / `deny` / `require_approval` и структурированным аудитом (`effects.audit`).

На текущий момент единственная SQL-защита в репозитории — встроенный лексический сканер `validateSQL` внутри гостевого модуля `examples/snowflake-mcp`. У этого подхода есть три фундаментальных ограничения:
1. **Недостаточная глубина анализа:** простой сканер первого ключевого слова не способен надёжно распознавать побочные вызовы функций (например, `SYSTEM$*`, `pg_terminate_backend`, `nextval`, `pg_read_file`), `SELECT ... INTO` в ветках `UNION`, блокирующие клаузы (`FOR UPDATE`/`FOR SHARE`), `EXPLAIN ANALYZE` с пишущими подзапросами, вложенный SQL в функциях и перекрёстные различия лексеров (вложенные `/* /* */`, `//`, `/*! */`, двойная интерпретация `\'`, не-ASCII пробелы).
2. **Дублирование и связность:** размещение тяжёлого SQL-парсера в каждом гостевом `.mcpw` инструменте раздувает гостевые бандлы, мешает независимому обновлению правил/сигнатур и нарушает принцип единой политики на уровне Gateway (`policy.yaml`).
3. **Разнородность движков БД:** аналитические и транзакционные инструменты работают с разными диалектами (Snowflake SQL с `QUALIFY`/`EXCLUDE`/`LATERAL FLATTEN`/`:`/`::`, PostgreSQL с `E'...'`/dollar-quoting/`SECURITY LABEL`, MongoDB с JSON-командами и aggregation pipelines), и попытка разобрать один диалект парсером другого приводит к хрупким эвристикам и ложным срабатываниям.

Цель данного решения — спроектировать архитектуру семейства мидлварей `mw-sqlguard` (`REQ-008`) поверх Middleware ABI v1 без утечки зависимостей парсера в хост или `.mcpw` модули, с минимальным обратно совместимым расширением ABI v1 (`CallToolRequest.PreCallMiddlewares`) для нефальсифицируемого fail-closed подтверждения наличия SQL-мидлвари в самом гостевом модуле `snowflake-mcp`.

Связано с [ADR-004](./adr-004-quality-testing-linting.md), [ADR-006](./adr-006-tool-scopes-and-access-control.md), [ADR-007](./adr-007-middleware-subsystem.md), [REQ-003](../_requirements/docs/REQ-003.md), [REQ-007](../_requirements/docs/REQ-007.md) и [REQ-008](../_requirements/docs/REQ-008.md).

---

## 1. Архитектурные решения

### 1.1. Выбор библиотеки парсеров: `github.com/bytebase/omni`

Для AST-разбора SQL-диалектов выбирается **[`github.com/bytebase/omni`](https://github.com/bytebase/omni)** (MIT-лицензия):
- **Pure Go без CGo и без кодогенерации в рантайме:** рукописные рекурсивные парсеры компилируются напрямую в `GOOS=wasip1 GOARCH=wasm -buildmode=c-shared` без C-зависимостей (в отличие от `pg_query_go` на базе `libpg_query`/CGo).
- **Изолированные пакеты по диалектам:** `omni/snowflake/parser` + `omni/snowflake/ast` и `omni/pg/parser` + `omni/pg/ast` не имеют внешних рантайм-зависимостей (только стандартная библиотека Go) и не тянут соседние диалекты при линковке.
- **Нативный AST для диалектных конструкций:** Snowflake-конструкции (`QUALIFY`, `SELECT * EXCLUDE (...)`, `GROUP BY ALL`, `LATERAL FLATTEN(input => ...)`, операторы `:` и `::`) разбираются штатным парсером в полноценное дерево без ненадёжных текстовых фоллбэков.
- **Строгая изоляция зависимостей:** `github.com/bytebase/omni` подключается исключительно в выделенном Go-модуле `examples/mw-sqlguard/go.mod` и никогда не попадает в корневой `go.mod` хоста или в гостевые `.mcpw` модули.

### 1.2. Модель упаковки: один Go-модуль, отдельные `.mcpwm` бандлы на диалект

Вместо одного «толстого» универсального Wasm-бинарника со всеми парсерами сразу собираются **отдельные подписанные `.mcpwm` бандлы на каждый диалект** из единого Go-модуля `examples/mw-sqlguard`:

```text
examples/mw-sqlguard/
├── go.mod                          # единственное место, где подключён github.com/bytebase/omni
├── internal/
│   ├── guard/                      # чистый бесрежимный классификатор: типы Decision, Pre-Parse Lexical Gate,
│   │                               # двойная интерпретация кавычек, сплиттер, валидатор бюджетов и общие инварианты
│   ├── shell/                      # оболочка sdk/middleware: извлечение arg_paths, маппинг Class -> MWVerdict,
│   │                               # EffectiveScopes, MWApprovalContext, effects.audit, парсинг config.json
│   ├── dialect/
│   │   ├── snowflake/              # адаптер bytebase/omni/snowflake + таблицы функций/ключевых слов Snowflake
│   │   ├── postgres/               # адаптер bytebase/omni/pg + таблицы функций/ключевых слов PostgreSQL
│   │   └── mongo/                  # pure encoding/json классификатор RunCommand + structured pipeline/filter
│   └── corpus/                     # обфусцированные, доменно-разнообразные, рандомизированные наборы тестов
└── cmd/
    ├── mw-sqlguard-snowflake/      # -> dist/mw-sqlguard-snowflake.mcpwm (+ manifest.yaml, config.json)
    ├── mw-sqlguard-pg/             # -> dist/mw-sqlguard-pg.mcpwm (+ manifest.yaml, config.json)
    └── mw-sqlguard-mongo/          # -> dist/mw-sqlguard-mongo.mcpwm (+ manifest.yaml, config.json)
```

**Почему отдельные бандлы на диалект лучше одного универсального:**
- **Размер `.wasm` и память в `wazero`:** каждый `.wasm` содержит только один парсер (а `mw-sqlguard-mongo` вообще не содержит SQL-парсера и работает на чистом `encoding/json`), что радикально ускоряет ленивую инстанциацию, уменьшает baseline RAM и гарантированно держит бандл далеко ниже `bundle.MaxUncompressedBytes` (64 MiB).
- **Принцип наименьших привилегий:** шаг `pipeline:` для Snowflake физически не содержит парсеров других СУБД и не может по ошибке переключиться на неверный диалект.
- **Масштабируемость:** добавление новых диалектов (`clickhouse`, `mysql`, `trino`, `bigquery`) в будущем сводится к реализации одного пакета в `internal/dialect/<name>` и тонкой точки входа `cmd/mw-sqlguard-<name>`.

### 1.3. Двухслойное разделение: бесрежимный классификатор + конфигурируемая оболочка мидлвари

Архитектура жёстко разделяет **анализ безопасности** и **политику реакции**:

1. **Слой 1 — Чистый классификатор (`internal/guard` + `internal/dialect/*`):**
   - Не имеет режимов (RO/RW), не знает про роли, скоупы и MCP-аргументы.
   - Детерминированная чистая функция `Classify(input) -> Decision` без I/O, без сетевых/FS обращений и без паник (фаззится напрямую).
   - Возвращает один из шести исчерпывающих классов (`read`, `write`, `server_function`, `ambiguous_text`, `unclassified`, `empty`), стабильный машиночитаемый `reason_code` (`read`, `write_statement`, `write_token`, `server_function`, `ambiguous_text`, `unclassified`, `empty`, `multi_statement`), позицию в байтах (`byte_offset`) для лексических отказов, `statement_count`/`multi_statement` и безопасную диагностическую подсказку без утечки внутренних маркеров.
2. **Слой 2 — Оболочка мидлвари (`internal/shell` поверх `sdk/middleware`):**
   - Извлекает **все** присутствующие аргументы по `arg_paths` (строго полные запросы в v1 — без `expression_paths` и без `mutated_args`, гарантируя, что СУБД получит ровно тот текст, который прошёл классификацию; fail-closed `deny`, если ни один путь не найден или имеет некорректный тип).
   - Преобразует `Decision` в `MWVerdict` с учётом подписанного `config.json` / `policy.yaml` и `env.EffectiveScopes`:
     - по умолчанию (strict RO): только `read` (и строго 1 statement) -> `continue`, всё остальное -> `deny`;
     - `on_write: "require_approval"` -> `write` переводится в `require_approval` с заполненным `MWApprovalContext` (`risk_level`, `summary`, `details`);
     - `on_write: "allow_if_scope"` -> `write` пропускается только при наличии скоупа из `write_scopes` в `env.EffectiveScopes` (при этом `multi_statement`, `server_function`, `ambiguous_text`, `unclassified`, `empty` **всегда** остаются `deny`!).
   - Соблюдает строгую гигиену сообщений: совет про выдачу прав записи (`query:write`) допустим **только** при доказанной записи (`write_statement` / `write_token`), но никогда при `unclassified`, `ambiguous_text`, `server_function`, `empty` или `multi_statement`.
   - На каждом вызове выставляет структурированные теги в `effects.audit` (`sqlguard_dialect`, `sqlguard_class`, `sqlguard_reason`, `sqlguard_action`, `sqlguard_stmt_count`).

### 1.4. Двухконтурная (Defense-in-Depth) классификация SQL

Опора исключительно на AST-парсер недостаточна против атак расхождения лексеров (parser differentials) между драйверами, прокси и СУБД. Поэтому для SQL-диалектов (`postgres`, `snowflake`) применяется строгий 4-стадийный конвейер:

```mermaid
flowchart LR
    In["Raw SQL Input"] --> S0["Stage 0: Budget & Framing\n(<=256 KiB, UTF-8, no NUL)"]
    S0 --> S1["Stage 1: Pre-Parse Lexical Gate\n(no nested /*, /*! */, //, exotic EOL,\n{{ }}, unclosed literals, dual '\\'' & NBSP)"]
    S1 --> S2["Stage 2: Lexical Split & Leading KW\n(single-stmt default, NFR consistency)"]
    S2 --> S3["Stage 3: bytebase/omni AST Allowlist\n(depth<=128, nodes<=50k, strict read-only AST)"]
    S3 --> S4["Stage 4: AST FuncCall & Nested SQL\n(write/server funcs, bounded recursive SQL)"]
    S4 --> Out["Decision (read | write | server_function |\nambiguous_text | unclassified)"]
```

- **Единый строгий Pre-Parse Lexical Gate:** для всех SQL-диалектов одинаково отклоняются как `ambiguous_text` (либо `write`, если двойная интерпретация / нормализация невидимых и не-ASCII пробелов вскрывает ведущее слово записи): NUL-байт, вложенные `/* /* */`, исполняемые комментарии `/*! ... */` и `/*M! ... */`, C-комментарии `//`, `;` внутри `--`-комментария без пробела после маркера, одиночный `\r` / `\f` / `\v` / `U+2028` / `U+2029` с последующим кодом внутри `--`, Unicode-escape кавычки `U&"..."` / `U&'...'`, незакрытые литералы/комментарии, нерендеренные шаблоны `{{` / `{%` / `{#`, не-ASCII пробелы и невидимые символы `unicode.Cf` (`U+200B` и др.) вне литералов/комментариев, вложенность скобок `> 500` и конфликтующие `\'`-экранирования.
- **Строгий AST-allowlist в `bytebase/omni` без лексического allow-фоллбэка:** при ошибке разбора `omni` запрос **всегда** отклоняется fail-closed (`write` по ведущему слову или `unclassified`), без хрупких эвристических разрешений. Полнота классификации всех AST-типов операторов выбранной версии `bytebase/omni` контролируется автоматическим тестом (обновление парсера с новым типом оператора ломает тесты, а не допускает тихого дрейфа). `EXPLAIN ANALYZE` над доказанным чистым `read`-запросом разрешён по умолчанию (с ручкой отключения `allow_explain_analyze: false`).
- **Инспекция функций только по AST `FuncCall` + трёхзонная модель `SYSTEM$*`:** полностью исключает ложные срабатывания на именах колонок/таблиц/алиасов и покрывает полные семейства мутирующих и серверных функций PG, трёхзонную модель Snowflake `SYSTEM$*` (неизменяемые мутирующие -> `write`/`server_function`, узкий встроенный белый список безопасной интроспекции -> `read`, прочие неизвестные -> `unclassified` с возможностью `allow_functions`), а также запрет вычисляемых имён вызовов `IDENTIFIER(...)(...)` (`unclassified`).
- **Ограниченный рекурсивный разбор вложенного SQL:** для функций-обёрток (`query_to_xml*`, `ts_stat`, `ts_rewrite`, `crosstab*`, `query`, `dblink`) позиционный или именованный (`=>`, `:=`) строковый литерал-аргумент прогоняется через тот же 4-стадийный классификатор с лимитом глубины (`max_nested_sql_depth: 3`); при наличии `\` во всём внешнем запросе или при нелитеральном аргументе вызов отклоняется fail-closed (`server_function`).
- **Щедрые аналитические бюджеты по умолчанию:** `max_query_bytes = 262144` (256 KiB), `max_paren_depth = 500`, `max_ast_depth = 128`, `max_ast_nodes = 50000`, `max_nested_sql_depth = 3` — покрывают крупные сгенерированные BI/dbt запросы без ложных отказов при сохранении защиты от CPU/RAM DoS.

### 1.5. Классификация MongoDB без JS-парсера (`mw-sqlguard-mongo`)

`mw-sqlguard-mongo` работает целиком на стандартном `encoding/json` с защитой от дубликатов ключей, хвостовых данных, NUL-байтов, шаблонов `{{`/`{%`/`{#` и глубокого вложения (`max_json_depth = 64`), используя **строгий fail-closed allowlist** (вместо хрупкого denylist) и поддерживая три легитимные формы запросов:
1. **Wire RunCommand JSON** (строкой или JSON-объектом): строгий allowlist read-команд (`find`, `aggregate`, `count`, `distinct`, `listCollections`, `listDatabases`, `listIndexes`, `collStats`, `dbStats`, `ping`, `hello`, `isMaster`, `buildInfo`, `getParameter`, рекурсивный `explain`) + явный write-список wire- и driver-методов (`insert*`, `update*`, `replaceOne`, `delete*`, `remove`, `createCollection`/`View`/`Index*`, `drop*`, `emptycapped`, `mapReduce`, `eval`, `applyOps`, `killOp` и др.).
2. **BI/driver JSON-документ с ключом `"collection"`:** корневой `"collection"` (строка) в сочетании только с белым списком read-ключей (`query`/`filter`, `aggregate`, `fields`/`projection`, `sort`, `limit`, `skip`, `count`, `distinct`, `allowDiskUse`, `hint`, `collation`, `maxTimeMS`, `batchSize`) и рекурсивной проверкой `query`/`filter` и `aggregate`-пайплайна.
3. **Структурированные аргументы MCP-тулов:** явная инспекция `pipeline` (массив стадий) и `filter` (объект предиката) с рекурсивным обходом подпайплайнов (`$lookup.pipeline`, `$unionWith.pipeline`, `$facet.*`, `$graphLookup`) и жёстким запретом `$out`, `$merge` (`write`) и `$where`, `$function`, `$accumulator` (`server_function`).

### 1.6. Расширяемость списков функций, хостовая аттестация мидлварей и миграция `examples/snowflake-mcp`

1. **Конфигурируемость функций:** встроенные критичные правила зашиты в код; через подписанный `config.json` / `policy.yaml` поддерживаются аддитивные списки запретов (`extra_write_functions`, `extra_server_functions`, `extra_nested_sql_functions`, `extra_denied_mongo_stages`) и опциональный явный `allow_functions` (например, для разблокировки конкретных read-only диагностических функций `SYSTEM$*` в Snowflake при общем запрете семейства `SYSTEM$*`). Базовые критичные write-функции и классы `ambiguous_text` / `unclassified` через `allow_functions` не ослабляются.
2. **Нефальсифицируемая хостовая аттестация (`CallToolRequest.PreCallMiddlewares`, обратно совместимо с ABI v1):**
   - После удаления встроенного `validateSQL` из `examples/snowflake-mcp` возникает критичный риск ошибочной конфигурации: запуск `snowflake-mcp` в режиме `ro` (дефолт или `--read-only`) **без** подключённой мидлвари `mw-sqlguard-snowflake` (либо с `failure_policy: fail_open` / неверным `match:`) привёл бы к выполнению произвольных пишущих запросов через `execute_query` (fail-open).
   - Чтобы **сам модуль `snowflake-mcp`** гарантированно отказывал (fail-closed) при такой misconfiguration — в том числе при запуске на старом/стоковом хосте без поддержки мидлварей — в `abi.CallToolRequest` добавляется обратно совместимое опциональное поле `PreCallMiddlewares []AppliedMiddleware` (`json:"pre_call_middlewares,omitempty"`), где `AppliedMiddleware = { Name, InstanceID, FailurePolicy }`:
     - поле заполняется **исключительно хостом** (`internal/middleware/pipeline.go` -> `internal/mcphost/host.go` -> `internal/updater/slot.go`) только для тех шагов `pipeline`, которые реально выполнили `pre_call` без ошибки и пропустили вызов (`continue` или одобренный `require_approval`);
     - `Name` берётся из криптографически подписанного Ed25519 `manifest.yaml` бандла `.mcpwm` (например, `"mw-sqlguard-snowflake"`), поэтому его невозможно подделать ни через аргументы MCP-клиента, ни через алиас в `policy.yaml`;
     - шаги, завершившиеся ошибкой и проскочившие по `fail_open`, в список не попадают, а для сработавших `fail_open`-шагов передаётся `FailurePolicy: "fail_open"`.
3. **Миграция `examples/snowflake-mcp`:**
   - Из `examples/snowflake-mcp` удаляется устаревший лексический `validateSQL` (в госте остаются только безопасные утилиты экранирования идентификаторов `quoteIdentifier` / `quoteFQN` / `quoteLikeLiteral` для `SHOW`/`DESCRIBE`).
   - На инструмент `execute_query` добавляются теги `Tags: ["sql", "sql:snowflake"]`.
   - В `handleExecuteQuery` добавляется строгая fail-closed проверка через `sdk/guest`: если `!req.HasScope("query:write")` (режим `ro` / `--read-only`) и `!req.HasFailClosedPreCallMiddleware("mw-sqlguard-snowflake")`, вызов немедленно завершается ошибкой (даже для `SELECT 1` — оператор обязан исправить `policy.yaml` и подключить `mw-sqlguard-snowflake` с `fail_closed`/`require_approval`, либо явно выдать скоуп `query:write`). Чисто читающие discovery-тулы (`list_databases`, `list_schemas`, `list_tables`, `describe_table`, имеющие только `metadata:read`) продолжают работать без мидлвари.
   - В `configs/policy.example.yaml`, `configs/policy.ghcr.yaml` и `tests/e2e/snowflake_test.go` в `pipeline:` подключается `mw-sqlguard-snowflake.mcpwm` (матчинг по `tags: ["sql:snowflake"]`, `failure_policy: "fail_closed"`, `on_write: "allow_if_scope"`, `write_scopes: ["query:write"]`).
   - Тот же механизм `req.HasFailClosedPreCallMiddleware(...)` автоматически доступен любым будущим дуальным RO/RW модулям БД (`postgres-mcp`, `mongo-mcp`).

---

## 2. Рассмотренные альтернативы

1. **Один универсальный `.mcpwm` бандл со всеми диалектами (`pg` + `snowflake` + `mysql` + `clickhouse` + `mongo`):** отклонено из-за кратного роста размера `.wasm`, большего расхода линейной памяти в `Warm Instance Pool` и смешения поверхностей атаки разных диалектов. Раздельные бандлы из одного Go-модуля сохраняют единую кодовую базу без раздувания артефактов.
2. **Встроенная Go-мидлварь (`builtin: sqlguard`) внутри бинарника хоста:** отклонено — нарушает инвариант изоляции зависимостей (тянет `bytebase/omni` в стоковый хост `go.mod`), лишает возможности независимо обновлять правила и парсер через подписанный `.mcpwm` / OCI и убирает Wasm-песочницу для парсинга недоверенного пользовательского SQL.
3. **Оставить `validateSQL` в `examples/snowflake-mcp` параллельно с `mw-sqlguard-snowflake`:** отклонено в пользу чистого разделения ответственности — дублирование лексического сканера в госте расходится с AST-правилами мидлвари (в частности, старый сканер допускал `//`, вложенные `/* /* */` и `\'`), а `policy.yaml` уже является единой точкой управления безопасностью модуля.
4. **Инъекция защитного `LIMIT` прямо в `mw-sqlguard` v1:** отклонено — переписывание SQL (deparse/mutate) вносит риск семантического расхождения и усложняет аудит; при необходимости инъектор `LIMIT` добавляется отдельным шагом в `Onion Pipeline`.
5. **Поддержка `mongosh` JS-синтаксиса через `omni/mongo` и `expression_paths` в v1:** отложено — MCP-инструменты передают полные SQL-запросы либо JSON-команды / BI-документы / `pipeline`/`filter` MongoDB; отказ от эвристического лексического allow-фоллбэка и от `expression_paths` в v1 сохраняет кодовую базу компактной и предсказуемой.
6. **Лексический allow-фоллбэк при ошибке парсинга SQL:** отклонено — в отличие от одно-парсерных систем, нативные диалектные парсеры `bytebase/omni/pg` и `bytebase/omni/snowflake` разбирают диалектный синтаксис в AST напрямую, а fail-closed на ошибке парсера устраняет целый класс атак обхода эвристик.
7. **Denylist-модель для MongoDB:** отклонено в пользу строгого fail-closed allowlist (wire RunCommand + BI/driver `"collection"` + structured `pipeline`/`filter`), исключающего пропуск неизвестных административных команд.

---

## Последствия

### Плюсы
- **Полноценный AST-анализ в песочнице Wasm без CGo:** защита от обходов уровня лексера, AST, побочных функций, вложенного SQL и MongoDB-пайплайнов при строгой Zero-I/O изоляции.
- **Строгий fail-closed даже при ошибочном `policy.yaml`:** благодаря `CallToolRequest.PreCallMiddlewares` сам модуль `snowflake-mcp` гарантированно отклоняет любые вызовы RW-тула `execute_query` в режиме `ro`, если fail-closed `mw-sqlguard-snowflake` не отработал (или хост не поддерживает мидлвари), при полной обратной совместимости ABI v1 для остальных `.mcpw` модулей.
- **Нулевая утечка зависимостей парсера:** `bytebase/omni` локализован исключительно в `examples/mw-sqlguard/go.mod`.
- **Гибкое управление в `policy.yaml`:** один и тот же `.mcpwm` бандл работает как строгий RO-гейт, как гейт `require_approval` (HITL) и как scope-aware гейт поверх `REQ-006` (`allow_if_scope`), с горячим обновлением правил через перепаковку `config.json`.

### Компромиссы
- При запуске `snowflake-mcp` в режиме `ro` без подключённого `mw-sqlguard-snowflake` вызовы `execute_query` будут намеренно завершаться ошибкой до исправления `policy.yaml` оператором (сознательная плата за невозможность тихого fail-open).
- Требуется точечное обратно совместимое расширение контракта вызова тула (`CallToolRequest.PreCallMiddlewares`) в `internal/abi`, `internal/middleware`, `internal/mcphost`, `internal/updater` и `sdk/guest` (без ломки существующих `.mcpw` и Middleware ABI v1).
- Аналитические бюджеты (`256 KiB` SQL, `50k` AST-узлов) требуют настройки `max_memory_mb: 128` и `recycle_memory_mb: 64` для SQL-мидлварей в `policy.yaml` (вместо дефолтных `64/32 MiB`, достаточных для `mw-sqlguard-mongo`).
- Пользовательские функции (UDF) и хранимые процедуры с неизвестной семантикой по-прежнему требуют ограничения прав учётной записи на стороне БД как второй линии обороны.
