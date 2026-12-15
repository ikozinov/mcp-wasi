---
id: TASK-026
type: Task
title: "SQLGuard 3/4: MongoDB JSON Command & Pipeline Guard (internal/dialect/mongo & cmd/mw-sqlguard-mongo)"
status: todo
priority: P1
parent_id: REQ-008
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [middleware, sqlguard, mongodb, json, wasm, mcpwm, fuzz, security]
---

# TASK-026: Диалект MongoDB (`internal/dialect/mongo` и `cmd/mw-sqlguard-mongo`)

Parent: [REQ-008](./REQ-008.md) | ADR: [ADR-008](../../_topics/adr-008-mw-sqlguard.md) | Depends on: [TASK-024](./TASK-024.md)

## Описание

Реализовать компактный zero-dependency классификатор MongoDB (`internal/dialect/mongo`) на базе стандартного `encoding/json` и точку входа `cmd/mw-sqlguard-mongo` для сборки отдельного `.mcpwm` бандла (`dist/mw-sqlguard-mongo.mcpwm`) без подключения SQL-парсеров `bytebase/omni`.

## Объём работ

1. **Потоковый строгий JSON-парсер и фрейминг (`internal/dialect/mongo/jsonparse.go`):**
   - Stage 0/1 проверки: `max_query_bytes` (дефолт `256 KiB`), валидный UTF-8, запрет `\x00` (с `ByteOffset`), пустой ввод -> `ClassEmpty`, невалидный JSON -> `ClassUnclassified`, проверка `template_guard` (`{{`, `{%`, `{#`).
   - Кастомный декодер поверх `json.NewDecoder`:
     - сохраняет порядок ключей объекта (критично для определения ведущей команды MongoDB RunCommand);
     - **отклоняет дубликаты ключей** на любом уровне вложенности -> `ClassAmbiguousText` (`duplicate_json_key`);
     - **отклоняет хвостовые токены** после первого JSON-значения -> `ClassAmbiguousText` (`trailing_json_data`);
     - контролирует лимиты `max_json_depth` (дефолт `64`) и `max_json_nodes` (дефолт `50000`) -> `ClassUnclassified` / `ClassAmbiguousText` (`json_budget_exceeded`).
2. **Классификация Wire RunCommand, BI/Driver (`"collection"`) и структурированных аргументов (`internal/dialect/mongo/classifier.go`):**
   - **Явный write-список ключей верхнего уровня (`ClassWrite`, `ReasonWriteStatement`):** wire и driver-методы (`insert`, `update`, `delete`, `remove`, `findAndModify`, `bulkWrite`, `insertOne`/`Many`, `updateOne`/`Many`, `replaceOne`, `deleteOne`/`Many`, `drop`, `dropDatabase`, `create`, `createCollection`, `createView`, `createIndex`/`es`, `dropIndex`/`es`, `renameCollection`, `collMod`, `convertToCapped`, `cloneCollectionAsCapped`, `emptycapped`, `compact`, `reIndex`, `shardCollection`, `moveChunk`, `mapReduce`, `eval`, `applyOps`, `killOp`, `createUser`, `grantRolesToUser`, `setParameter`, `shutdown`, `fsync` + `extra_denied_commands`).
   - **Режим 1A (Wire RunCommand — строгий fail-closed allowlist):**
     - `find`, `aggregate`, `count`, `distinct`, `listCollections`, `listDatabases`, `listIndexes`, `collStats`, `dbStats`, `ping`, `hello`, `isMaster`/`ismaster`, `buildInfo`, `getParameter`, рекурсивный `explain` (`max_nested_sql_depth: 3`);
     - неизвестные команды -> `ClassUnclassified` (fail-closed).
   - **Режим 1B (BI / Driver JSON с корневым `"collection"` — строгий allowlist ключей):**
     - `"collection"` (непустая строка) + только разрешённые read-ключи (`query`, `filter`, `aggregate`, `pipeline`, `fields`, `projection`, `sort`, `limit`, `skip`, `count`, `distinct`, `allowDiskUse`, `hint`, `collation`, `maxTimeMS`, `batchSize`, `readPreference`), с рекурсивной проверкой `query`/`filter` и `aggregate`/`pipeline`; любой неизвестный ключ -> `ClassUnclassified`.
   - **Режим 2 (структурированные аргументы MCP-тулов `pipeline` и `filter`):**
     - Проверка массива стадий `pipeline` (лимит `max_pipeline_stages = 128`, каждая стадия — JSON-объект ровно с 1 ключом `$...`):
       - `$out`, `$merge` (+ `extra_denied_stages`) -> `ClassWrite` (`ReasonWriteStatement`);
       - рекурсивный обход вложенных пайплайнов в `$lookup.pipeline`, `$unionWith.pipeline`, `$facet.<branch>`, `$graphLookup`;
       - рекурсивный обход выражений и фильтров на любом уровне с блокировкой `$where`, `$function`, `$accumulator` -> `ClassServerFunction`.
     - Проверка `filter` / предикатов (как JSON-объекта, так и JSON-строки) на `$where`, `$function`, `$accumulator` -> `ClassServerFunction`.
3. **Точка входа `.mcpwm` (`cmd/mw-sqlguard-mongo`):**
   - `main.go` (регистрирует `dialect/mongo` в `internal/shell`, без импорта `omni`).
   - `manifest.yaml` (`kind: "middleware"`, `hooks: ["pre_call"]`, `recommended_memory_mb: 64`).
   - `config.json` (дефолты для MongoDB: `command_paths`, `pipeline_paths`, `filter_paths`, `on_write: "deny"`).
   - Проверить компиляцию под `wasip1/wasm`, компактный размер `.wasm` и прохождение `wasmlint.CheckMiddleware`.
4. **Тесты, фаззинг и бенчмарки:**
   - Обфусцированный рандомизированный корпус легитимных и adversarial запросов (Wire RunCommand + BI/driver `"collection"` + structured `pipeline`/`filter`, driver-методы `insertOne`/`updateMany`/`remove`/`emptycapped`, вложенные `$lookup`/`$unionWith`/`$facet` с `$out`/`$merge`, `$where`/`$function`/`$accumulator`, `explain` над write, пустой ввод -> `empty`, невалидный JSON -> `unclassified`, дубликаты ключей, хвостовые данные, NUL, шаблоны `{{`/`{%`/`{#`, превышение `max_json_depth` / `max_pipeline_stages`, контрабанда во втором аргументе).
   - `FuzzClassifyMongo` (`NFR-4`: без паник, детерминизм `Classify(x) == Classify(x)`).
   - `BenchmarkClassifyMongo` (`NFR-5`).

## Критерии приёмки

- `go test -race ./internal/dialect/mongo/... ./cmd/mw-sqlguard-mongo/...` и короткий прогон `FuzzClassifyMongo` полностью зелёные.
- `mw-sqlguard-mongo.wasm` компилируется под `wasip1/wasm`, не содержит кода `bytebase/omni` и проходит `wasmlint.CheckMiddleware` + `lint-wasm`.

## Changelog

- **updated**: `2026-12-15` — В строгий allowlist добавлена поддержка BI/driver JSON-формата (`"collection"`) и полный список driver write-ключей (`insertOne`/`updateMany`/`remove`/`emptycapped` и др.), а также класс `empty` и `{#`.
- **created**: `2026-12-15` — Создана по спецификации [REQ-008](./REQ-008.md).
