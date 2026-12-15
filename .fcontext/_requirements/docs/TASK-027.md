---
id: TASK-027
type: Task
title: "SQLGuard 4/4: Host PreCallMiddlewares Attestation, snowflake-mcp Fail-Closed Migration, Policy/Taskfile Wiring, E2E Suite & Quality Gate"
status: todo
priority: P1
parent_id: REQ-008
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [middleware, sqlguard, snowflake, e2e, policy, taskfile, quality-gate, security]
---

# TASK-027: Хостовая аттестация `PreCallMiddlewares`, миграция `examples/snowflake-mcp`, интеграция, E2E-тесты и Quality Gate

Parent: [REQ-008](./REQ-008.md) | ADR: [ADR-008](../../_topics/adr-008-mw-sqlguard.md) | Depends on: [TASK-025](./TASK-025.md), [TASK-026](./TASK-026.md)

## Описание

Добавить обратно совместимую хостовую аттестацию отработавших `pre_call` мидлварей (`abi.CallToolRequest.PreCallMiddlewares`), перевести `examples/snowflake-mcp` на внешний AST-контроль через `mw-sqlguard-snowflake.mcpwm` с гарантированным fail-closed отказом RW-тула `execute_query` при старте в режиме `ro` без fail-closed SQL-мидлвари, подключить все три `.mcpwm` бандла в сборку/конфиги/линтеры, написать сквозные E2E-тесты в `wazero` `Warm Instance Pool` и пройти полный Quality Gate.

## Объём работ

1. **Обратно совместимая хостовая аттестация `PreCallMiddlewares` (ABI v1 + `sdk/guest`):**
   - `internal/abi/abi.go`: добавить структуру `AppliedMiddleware{Name, InstanceID, FailurePolicy}` и опциональное поле `PreCallMiddlewares []AppliedMiddleware` (`json:"pre_call_middlewares,omitempty"`) в `CallToolRequest`.
   - `internal/middleware/hooks.go`, `slot.go`, `builtin.go`, `pipeline.go`: добавить `Name() string` в интерфейс `Middleware` (`MiddlewareSlot.Name()` возвращает подписанный Ed25519 `manifest.Name`, `builtin` — `"builtin:<name>"`); в `Engine.ExecuteCall` накапливать список успешно отработавших `pre_call` шагов (`continue` или одобренный `require_approval`, без упавших `fail_open` шагов) и передавать его через контекст (`PreCallMiddlewaresFromContext(callCtx)`).
   - `internal/mcphost/host.go` и `internal/updater/slot.go`: пробросить `PreCallMiddlewares` в `abi.CallToolRequest` (авторитетное хостовое поле, независимое от клиентских `Arguments`).
   - `sdk/guest/server.go`: реэкспортировать `AppliedMiddleware`, заполнять `CallRequest.PreCallMiddlewares` и добавить хелпер `(*CallRequest).HasFailClosedPreCallMiddleware(name string) bool` (`FailurePolicy != "fail_open"` и совпадение `Name`, либо любое имя при `name == ""`).
   - Покрыть юнит-тестами в `internal/middleware/pipeline_test.go` и `sdk/guest/server_test.go` (проброс подписанного имени, исключение упавших `fail_open` шагов, `HasFailClosedPreCallMiddleware`).
2. **Миграция `examples/snowflake-mcp` (fail-closed в `ro` без мидлвари):**
   - Удалить `validateSQL`, `sqlScanner`, `scanSQL`, `allowedReadOnlyKeywords`, `forbiddenWithDMLKeywords` из `examples/snowflake-mcp/sqlguard.go` и переименовать файл в `quoting.go` (сохранив `quoteIdentifier`, `quoteFQN`, `quoteLikeLiteral`, `checkNoControlChars`).
   - В `examples/snowflake-mcp/main.go`: убрать вызов `validateSQL` в `handleExecuteQuery`; добавить `Tags: []string{"sql", "sql:snowflake"}` на `execute_query`; добавить в начало `handleExecuteQuery` строгую fail-closed проверку: если `!req.HasScope("query:write") && !req.HasFailClosedPreCallMiddleware("mw-sqlguard-snowflake")`, немедленно возвращать `guest.ErrorResult(...)` без отправки HTTP-запроса в Snowflake; обновить `Description`.
   - Переименовать `examples/snowflake-mcp/sqlguard_test.go` -> `quoting_test.go`, оставив тесты `quoteIdentifier`/`quoteFQN`/`quoteLikeLiteral`, и добавить юнит-тесты `handleExecuteQuery` на отказ в режиме `ro` без мидлвари, с `fail_open` и с чужой мидлварью (и на пропуск с fail-closed `mw-sqlguard-snowflake` или при наличии `query:write`).
3. **Конфиги, `Taskfile.yml`, CI и документация:**
   - `configs/policy.example.yaml` и `configs/policy.ghcr.yaml`:
     - подключить `middlewares.sqlguard_snowflake` (`bundle: "../dist/mw-sqlguard-snowflake.mcpwm"`, `failure_policy: "fail_closed"`, `limits: { max_memory_mb: 128, recycle_memory_mb: 64, call_timeout: "500ms" }`) и шаг в `pipeline:` с `match: { tags: ["sql:snowflake"] }` и `config: { arg_paths: ["sql"], on_write: "allow_if_scope", write_scopes: ["query:write"] }`;
     - добавить закомментированные шаблоны подключения `mw-sqlguard-pg.mcpwm` и `mw-sqlguard-mongo.mcpwm` (включая пример `on_write: "require_approval"`).
   - `Taskfile.yml`:
     - добавить таски `build-mw-sqlguard-snowflake`, `build-mw-sqlguard-pg`, `build-mw-sqlguard-mongo` (`-ldflags="-s -w"`);
     - добавить упаковку всех трёх `.mcpwm` с `--kind middleware --config ...` в `pack-all`;
     - добавить `verify --bundle ... --probe` для всех трёх `.mcpwm` в `verify-all`;
     - подключить `examples/mw-sqlguard` в `lint-wasm`, `vulncheck` и `test`;
     - добавить публикацию `.mcpwm` в `push-all` (при наличии соответствующего паттерна).
   - `README.md`: задокументировать семейство `mw-sqlguard-*`, рекомендованные лимиты пула (`128/64 MiB`), режимы `on_write`, хостовую аттестацию `PreCallMiddlewares` и поведение fail-closed при запуске `snowflake-mcp` в `ro` без мидлвари.
4. **Обновление `tests/e2e/snowflake_test.go` и новый `tests/e2e/sqlguard_test.go`:**
   - В `tests/e2e/snowflake_test.go`: подключить `mw-sqlguard-snowflake.mcpwm` в `writeSnowflakePolicy` (матчинг по `tags: ["sql:snowflake"]`, `failure_policy: "fail_closed"`, `on_write: "allow_if_scope"`, `write_scopes: ["query:write"]`) и добавить отдельный подтест **старта `snowflake-mcp` в режиме `ro` без какой-либо мидвари (и с `failure_policy: fail_open`)**:
     - `snowflake_execute_query` (RW-тул) **всегда** возвращает ошибку (как на `SELECT 1`, так и на `DROP TABLE orders`), 0 HTTP-запросов до Fake Snowflake;
     - чистые RO-тулы (`snowflake_list_databases`, `snowflake_list_schemas`, `snowflake_list_tables`, `snowflake_describe_table`) продолжают работать;
     - попытка подделать `pre_call_middlewares` через аргументы клиента не обходит защиту;
     - с подключённой fail-closed `mw-sqlguard-snowflake`: в RO легитимные `SELECT`/`QUALIFY`/`EXCLUDE`/`LATERAL FLATTEN` проходят, а `DROP TABLE`, `SYSTEM$CANCEL_ALL_QUERIES()`, `SELECT 1; DROP ...`, `SELECT 1 // ; DROP ...` и `COPY INTO @stage` блокируются до HTTP; в RW (`snowflake_rw`) одиночный `INSERT` разрешён, а multi-statement `INSERT ...; DROP ...` и `ambiguous_text` всё равно блокируются; при CLI `--read-only` запись снова блокируется.
   - Создать `tests/e2e/sqlguard_test.go` (полные сквозные тесты в `wazero` `Warm Instance Pool` поверх реальных подписанных `.mcpwm`):
     - `mw-sqlguard-pg.mcpwm`: проверка репрезентативных read и adversarial кейсов (`EXPLAIN ANALYZE SELECT ...`, `SELECT ... INTO` в `UNION`, `FOR UPDATE`, `query_to_xml(query => 'DELETE ...')`, `pg_read_file`, `pg_sleep`, `nextval`, `SECURITY LABEL`, `U&"..."`, `--nospace;`, двойная `\'`, NBSP/`U+200B`, вложенный `/* /* */`, `/*M! */`, `{{ }}`/`{#`, `lo_ratio`), проверка гигиены сообщений (отсутствие упоминания прав записи для `server_function`/`ambiguous_text`/`unclassified`/`empty`), проверка режима `on_write: "require_approval"` (возврат `APPROVAL_REQUIRED` с `RiskLevel` и аудит-тегами);
     - `mw-sqlguard-mongo.mcpwm`: Wire RunCommand JSON (`find`, `aggregate`, `insert`, `$out`, `$merge` во вложенном `$lookup`, `$where`, дубликаты ключей), BI/driver JSON (`{"collection": ..., "query": ...}`, `insertOne`) и структурированные аргументы (`pipeline`, `filter`);
     - `mw-sqlguard-snowflake.mcpwm`: проверка Зоны 2 (`SYSTEM$TYPEOF` разрешён из коробки), Зоны 3 (`SYSTEM$ESTIMATE_SEARCH_OPTIMIZATION_COSTS` -> `unclassified`), горячего обновления подписанного `config.json` (перепаковка `.mcpwm` с `allow_functions: ["system$estimate_search_optimization_costs"]` без пересборки `.wasm` -> разблокировка в живой сессии с сохранением блокировки `SYSTEM$CANCEL_ALL_QUERIES()` и `IDENTIFIER(...)()`);
     - проверка производительности в `wazero` (типовой запрос <= 10 KiB укладывается в единицы миллисекунд на прогретом пуле, аналитический ~150 KiB укладывается в `500ms`);
     - проверка изоляции `NFR-6`: `go.mod` хоста и `examples/*-mcp/go.mod` не содержат `github.com/bytebase/omni`.
5. **Полный Quality Gate:**
   - Запустить и убедиться в зелёном статусе: `task build`, `task verify-all`, `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`), `task test` (`go test -race ./...`).

## Критерии приёмки

- Все E2E-тесты (`tests/e2e/snowflake_test.go`, `tests/e2e/sqlguard_test.go`, `tests/e2e/middleware_test.go` и остальные) полностью зелёные с `-race`.
- При запуске `snowflake-mcp` в режиме `ro` без мидлвари (или с `fail_open` / чужой мидлварью) **любой** вызов `execute_query` гарантированно завершается ошибкой до отправки HTTP-запроса, при этом чистые RO discovery-тулы работают.
- `task build`, `task verify-all` и `task check` завершаются без ошибок и предупреждений.
- Middleware ABI v1 остаётся неизменным; все остальные `.mcpw` модули работают без каких-либо правок (полная обратная совместимость ABI v1).

## Changelog

- **updated**: `2026-12-15` — Расширены E2E-сценарии `sqlguard_test.go` под трёхзонную модель `SYSTEM$*`, `IDENTIFIER(...)()`, `EXPLAIN ANALYZE`, `U&"..."`, BI/driver Mongo JSON и проверку гигиены сообщений.
- **updated**: `2026-12-15` — Добавлены хостовая аттестация `abi.CallToolRequest.PreCallMiddlewares` и обязательная fail-closed проверка в `examples/snowflake-mcp` (`handleExecuteQuery`) + E2E-тесты старта в режиме `ro` без мидлвари.
- **created**: `2026-12-15` — Создана по спецификации [REQ-008](./REQ-008.md).
