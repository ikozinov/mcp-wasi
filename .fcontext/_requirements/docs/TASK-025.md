---
id: TASK-025
type: Task
title: "SQLGuard 2/4: PostgreSQL & Snowflake Dialects on bytebase/omni, Per-Dialect .mcpwm Entrypoints, Corpora, Consistency & Fuzzing"
status: todo
priority: P1
parent_id: REQ-008
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [middleware, sqlguard, omni, postgres, snowflake, wasm, mcpwm, fuzz, benchmark, security]
---

# TASK-025: Диалекты PostgreSQL и Snowflake (`bytebase/omni`), точки входа `.mcpwm`, корпуса, консистентность и фаззинг

Parent: [REQ-008](./REQ-008.md) | ADR: [ADR-008](../../_topics/adr-008-mw-sqlguard.md) | Depends on: [TASK-024](./TASK-024.md)

## Описание

Реализовать нативные AST-диалекты `internal/dialect/postgres` (на базе `github.com/bytebase/omni/pg`) и `internal/dialect/snowflake` (на базе `github.com/bytebase/omni/snowflake`), тонкие WASI Reactor точки входа `cmd/mw-sqlguard-pg` и `cmd/mw-sqlguard-snowflake` (с `manifest.yaml` и подписанным `config.json`), а также полный набор тестов: обфусцированные рандомизированные корпуса чтения и обходов, проверку согласованности лексической и AST-веток (`NFR-3`), Go-фаззинг (`NFR-4`) и бенчмарки (`NFR-5`).

## Объём работ

1. **Диалект PostgreSQL (`internal/dialect/postgres`):**
   - Подключить `github.com/bytebase/omni/pg/parser` и `github.com/bytebase/omni/pg/ast`.
   - Реализовать ограниченный обход AST (`max_ast_depth`, `max_ast_nodes`, без лексического allow-фоллбэка на ошибках парсинга) со строгим allowlist узлов верхнего уровня (`REQ-008 §4.4`):
     - `*ast.SelectStmt` (включая `VALUES` и `UNION`/`INTERSECT`/`EXCEPT`): запрет `IntoClause` (в т.ч. в любой ветке `UNION`), запрет `LockingClause` (`FOR UPDATE` / `NO KEY UPDATE` / `SHARE` / `KEY SHARE`), рекурсивная проверка `WithClause` (CTE с `INSERT`/`UPDATE`/`DELETE`/`MERGE` -> `write`), всех подзапросов и выражений;
     - `*ast.ExplainStmt`: рекурсивная проверка вложенного оператора (любой non-read -> отказ даже без `ANALYZE`); для доказанного чистого `read` разрешать `EXPLAIN ANALYZE` по умолчанию (`allow_explain_analyze: true`, отключаемо флагом `false`);
     - `*ast.VariableShowStmt` (`SHOW ...`) -> `read`;
     - явное отображение известных DDL/DML/DCL/TCL/сессионных узлов (`InsertStmt`, `UpdateStmt`, `DeleteStmt`, `MergeStmt`, `Create*`, `Alter*`, `Drop*`, `TruncateStmt`, `Grant*`, `CopyStmt`, `CallStmt`, `DoStmt`, `ExecuteStmt`, `TransactionStmt`, `LockStmt`, `VacuumStmt`, `VariableSetStmt`, `CommentStmt`, `ReassignOwnedStmt` и др.) -> `write` (`ReasonWriteStatement`, с именем AST-типа);
     - все остальные узлы (включая `SecLabelStmt` — `SECURITY LABEL ON ...`) -> `unclassified`.
   - Обход AST `FuncCall`: подключение полных встроенных таблиц и префиксных семейств PG (`REQ-008 §4.5`): неизменяемые write-функции (`nextval`, `setval`, `set_config`, `txid_current`, `pg_current_xact_id`, `pg_promote`, `pg_backup_*`, `pg_start/stop_backup`, `schedule`/`unschedule`/`alter_job`, `invoke`, `dblink_exec`, `lo_import`/`export`/`unlink`/`put`/`lowrite`, семейства `pg_advisory_*`, `pg_try_advisory_*`, `pg_terminate_*`, `pg_cancel_*`, `pg_create_*`, `pg_drop_*`, `pg_write_*`, `pg_logical_*`, `pg_replication_origin_*`, `pg_copy_*`, `pg_wal_replay_*`, `pg_stat_reset*`, `brin_(de)summarize_*`, `pg_background_*`, `binary_upgrade_*`), `server_function` (`pg_read_*`, `pg_ls_*`, `pg_stat_file`, `pg_sleep*`, read-side `lo_*`/`dblink*`, `cursor_to_xml*`, `connectby`, `xpath_table`, `openquery`, `openrowset`, `opendatasource`) и `nested_sql_functions` (`query_to_xml*`, `ts_stat`, `ts_rewrite`, `crosstab*`, `query` — с поддержкой позиционных и именованных аргументов `=>`/`:=` и запретом `\` в внешнем SQL).
   - Экспортировать таблицу ведущих слов записи PG для Stage 2 и теста согласованности (`NFR-3`).
2. **Диалект Snowflake (`internal/dialect/snowflake`):**
   - Подключить `github.com/bytebase/omni/snowflake/parser` и `github.com/bytebase/omni/snowflake/ast`.
   - Реализовать ограниченный обход AST (`max_ast_depth`, `max_ast_nodes`, строго fail-closed без лексического allow-фоллбэка) со строгим allowlist (`REQ-008 §4.4`):
     - `*ast.SelectStmt` и `*ast.SetOperationStmt`: нативная поддержка `QUALIFY`, `EXCLUDE`/`RENAME`/`ILIKE`, `GROUP BY ALL`, `ORDER BY ALL`, `GROUPING SETS`/`ROLLUP`/`CUBE`, `LATERAL FLATTEN(input => ...)`, `TABLE(FLATTEN(...))`, `TABLE(RESULT_SCAN(...))`, полуструктурированных путей `:` и приведения `::`, `PIVOT`/`UNPIVOT`, `MATCH_RECOGNIZE`, `IGNORE NULLS`, `TRY_CAST`, `NUMBER(38,2)`, `TOP n`, `MINUS`, `ASOF JOIN`, `VALUES`, голых имён колонок (`SELECT lock FROM ... QUALIFY 1 = 1`); запрет блокирующих клауз (`FOR UPDATE` / `FOR SHARE`) и пишущих CTE;
     - `*ast.ShowStmt` (только безопасный allowlist read-вариантов), `*ast.DescribeStmt`, `*ast.ExplainStmt` (с рекурсивной проверкой вложенного оператора);
     - явное отображение DDL/DML/DCL/TCL/Stage/Session узлов -> `write` (`ReasonWriteStatement`);
     - все остальные узлы -> `unclassified`.
   - Обход AST `FuncCall`:
     - запрет вычисляемых имён функций `IDENTIFIER(...)(...)` -> `unclassified`;
     - трёхзонная модель `system$*` (`REQ-008 §4.5`): Зона 1 (неизменяемые мутирующие -> `write`, `system$wait` -> `server_function`), Зона 2 (узкий встроенный белый список безопасной интроспекции `system$typeof`, `system$clustering_*`, `system$explain_plan_json`, `system$get_tag*`, `system$pipe_status`, `system$stream_has_data`, `system$whitelist*`, `system$allowlist*` -> `read`), Зона 3 (все прочие неизвестные `system$*` -> `unclassified`, разблокируемо через `allow_functions`) + `get_presigned_url` (`server_function`).
   - Экспортировать таблицу ведущих слов записи Snowflake для Stage 2 и `NFR-3`.
3. **Точки входа `.mcpwm`:**
   - `cmd/mw-sqlguard-pg/{main.go, manifest.yaml, config.json}` (`hooks: ["pre_call"]`, `recommended_memory_mb: 128`, импортирует **только** `dialect/postgres`).
   - `cmd/mw-sqlguard-snowflake/{main.go, manifest.yaml, config.json}` (`hooks: ["pre_call"]`, `recommended_memory_mb: 128`, импортирует **только** `dialect/snowflake`).
   - Проверить компиляцию обоих `.wasm` под `GOOS=wasip1 GOARCH=wasm -buildmode=c-shared -ldflags="-s -w"`, размер << `64 MiB` и прохождение `wasmlint.CheckMiddleware`.
4. **Тесты, обфусцированные корпуса, полнота AST, консистентность, фаззинг и бенчмарки:**
   - Обфусцированные, доменно-разнообразные корпуса в **рандомизированном порядке** (`NFR-1`, `NFR-2`): все кейсы из `REQ-008 §8.2` (R1..R20, включая полный перечень Snowflake-конструкций!) и `§8.3` (B1..B40) + граничные случаи (подзапросы, `''`, `$tag$...$tag$`, `query_to_xml` с именованными аргументами `=>`, с `\` во внешнем SQL и с динамическим аргументом, `IDENTIFIER(...)()`, все 3 зоны `SYSTEM$*`, `EXPLAIN ANALYZE` read vs write, `max_paren_depth > 500`, `max_ast_depth`, `max_ast_nodes`, `max_query_bytes`).
   - Тест `TestASTStatementExhaustiveness` (`NFR-3`): интроспекция пакетов `omni/pg/ast` и `omni/snowflake/ast`, проверяющая, что каждый конкретный statement-тип явно отнесён ровно к одному классу (`read` / `write` / `unclassified`) и ни один DDL/DCL/TCL-тип не попал в `read`.
   - Тест `TestLexicalASTConsistency` (`NFR-3`): для каждого слова из таблицы ведущих слов записи PG и Snowflake проверяет, что соответствующий валидный SQL-оператор отклоняется и AST-веткой.
   - Нативные Go fuzz-тесты `FuzzClassifyPG` и `FuzzClassifySnowflake` (`NFR-4`): сидирование легитимными и adversarial запросами, проверка отсутствия паник и детерминизма `Classify(s) == Classify(s)`.
   - Бенчмарки `BenchmarkClassifyPG_10KB`, `BenchmarkClassifySnowflake_10KB`, `BenchmarkClassify_200KB` (`NFR-5`).

## Критерии приёмки

- `go test -race ./...` в `examples/mw-sqlguard` (включая короткий прогон `go test -fuzz=FuzzClassifyPG -fuzztime=5s` и `FuzzClassifySnowflake -fuzztime=5s`) полностью зелёный.
- Оба `.wasm` собираются под `wasip1/wasm`, проходят `wasmlint.CheckMiddleware` и `GOOS=wasip1 GOARCH=wasm golangci-lint --config .golangci-wasm.yml`.
- Ни один из двух бинарников не импортирует пакет парсера другого диалекта.
- Типовые запросы <= 10 KiB классифицируются за единицы миллисекунд.

## Changelog

- **updated**: `2026-12-15` — Добавлены тест полноты AST-типов `TestASTStatementExhaustiveness`, полные семейства функций PG, трёхзонная модель Snowflake `SYSTEM$*`, запрет `IDENTIFIER(...)(...)`, `allow_explain_analyze: true` по умолчанию и расширенный Snowflake read-корпус (R1..R20 / B1..B40).
- **created**: `2026-12-15` — Создана по спецификации [REQ-008](./REQ-008.md).
