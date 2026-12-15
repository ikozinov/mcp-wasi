---
id: TASK-009
type: Task
title: "Snowflake 2/3: Implement examples/snowflake-mcp (SQL API v2, PAT, Polling, Partitions, SQL Guard & Formatters)"
status: done
priority: P1
parent_id: REQ-003
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [snowflake, examples, wasm, sql-api, pat, read-only, unit-tests]
---

# TASK-009: Реализация `examples/snowflake-mcp` (SQL REST API v2 + Zero-Exposure PAT)

Parent: [REQ-003](./REQ-003.md) | Depends on: [TASK-008](./TASK-008.md)

## Описание

Реализовать WASI Reactor MCP-сервер `examples/snowflake-mcp` без внешних Go-зависимостей (только Go stdlib + `sdk/guest` + `sdk/guest/wasmhttp`), работающий со Snowflake SQL REST API v2 (`/api/v2/statements`) поверх Zero-Exposure `bearer` `auth_profile`.

## Объём работ

1. **Манифест `examples/snowflake-mcp/manifest.yaml`:**
   - `name: "snowflake-mcp"`, `version: "1.0.0"`, `abi_version: 1`.
   - `http.domains: ["*.snowflakecomputing.com"]`, `http.auth_profiles: ["snowflake"]`.
   - `config.required: ["SNOWFLAKE_ACCOUNT"]`, `config.optional: ["SNOWFLAKE_WAREHOUSE", "SNOWFLAKE_DATABASE", "SNOWFLAKE_SCHEMA", "SNOWFLAKE_ROLE", "SNOWFLAKE_READ_ONLY", "SNOWFLAKE_TIMEOUT_SEC", "SNOWFLAKE_MAX_ROWS"]`.
   - `secrets.expose_to_guest: []`, `resources.recommended_memory_mb: 128`.
2. **Snowflake SQL REST API v2 клиент (`examples/snowflake-mcp/client.go`):**
   - Нормализация `SNOWFLAKE_ACCOUNT` (account ID с заменой `_` -> `-`, полный host `.snowflakecomputing.*`, полный URL `https://`/`http://` для PrivateLink/тестов).
   - `wasmhttp.NewClient(wasmhttp.WithAuthProfile("snowflake"), ...)` с заголовками `X-Snowflake-Authorization-Token-Type: PROGRAMMATIC_ACCESS_TOKEN`, `Accept: application/json`, `Content-Type: application/json`, `User-Agent: mcp-wasi-snowflake/1.0.0`.
   - `POST /api/v2/statements` с `parameters: {"MULTI_STATEMENT_COUNT": "1"}` и опциональными `database`, `schema`, `warehouse`, `role`, `timeout`.
   - Поллинг `HTTP 202` через `GET /api/v2/statements/{handle}` с backoff (`250ms -> 500ms -> 1s -> 2s`, ограниченным `deadline`).
   - Best-effort автоотмена `POST /api/v2/statements/{handle}/cancel` (таймаут `5s`) при истечении `SNOWFLAKE_TIMEOUT_SEC` с информативным текстом ошибки (включая `statementHandle`).
   - Дочитывание партиций `GET /api/v2/statements/{handle}?partition=1..N` при `len(rows) < max_rows`: прозрачная поддержка `gzip` (с `io.LimitReader` от gzip-bomb) и обоих JSON-форматов (`{"data": [[...]]}` и `[[...]]`).
   - Разбор ошибок `422`/`4xx`/`5xx` Snowflake (`code`, `sqlState`, `message`, `statementHandle`).
3. **Read-Only SQL Guard и экранирование (`examples/snowflake-mcp/sqlguard.go`):**
   - Лексический сканер (комментарии `--`, `//`, `/* ... */`, строки `'...'`, `"..."`, `$$...$$`) для запрета multi-statement и извлечения ведущего keyword.
   - Allowlist в режиме `read_only=true`: `SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `DESC`, `EXPLAIN`, `VALUES`.
   - Безопасное экранирование идентификаторов (1..3 сегмента, поддержка `"quoted"` и валидация unquoted) и `LIKE`-паттернов.
4. **Декодер `jsonv2` и форматтеры (`examples/snowflake-mcp/format.go`):**
   - Преобразование `DATE`, `TIME`, `TIMESTAMP_NTZ`, `TIMESTAMP_LTZ`, `TIMESTAMP_TZ` в ISO-8601 по `rowType`, безопасный fallback на сырую строку.
   - Форматы `markdown` (дефолт: заголовок метаданных + GFM-таблица с экранированием `|`/`\n` и усечением ячеек >4096 рун) и `json` (структурированный JSON с дедупликацией повторяющихся имён колонок).
   - Компактная проекция ключевых колонок для `SHOW DATABASES` / `SHOW SCHEMAS` / `SHOW OBJECTS` / `SHOW TABLES` / `DESCRIBE TABLE`.
5. **Точка входа и 5 инструментов (`examples/snowflake-mcp/main.go`):**
   - Регистрация без префикса: `execute_query`, `list_databases`, `list_schemas`, `list_tables`, `describe_table`.
   - Фиксация `warehouse` и `role` только из `OnInit` конфига; переопределение `database` и `schema` в аргументах.
6. **Unit-тесты (`sqlguard_test.go`, `format_test.go`, `client_test.go`):**
   - Полное покрытие guard, экранирования, `jsonv2` декодера, форматтеров, парсинга `SNOWFLAKE_ACCOUNT`, 202 polling, cancel-on-timeout, multi-partition + gzip, ошибок Snowflake.

## Критерии приёмки

- `GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o dist/snowflake-mcp.wasm ./examples/snowflake-mcp` компилируется чисто.
- `GOOS=wasip1 GOARCH=wasm .bin/golangci-lint run --config .golangci-wasm.yml ./examples/snowflake-mcp/...` и `.bin/go-arch-lint check` проходят без замечаний.
- `go test -race ./examples/snowflake-mcp/...` полностью зелёный.

## Changelog

- **created**: `2026-12-14 21:40`
- **done**: `2026-12-14` — Реализован `examples/snowflake-mcp` (клиент SQL REST API v2, 202 polling + cancel, партиции + gzip, Read-Only SQL guard, `jsonv2` декодер, Markdown/JSON форматтеры, 5 инструментов, `manifest.yaml`, unit-тесты).
