---
id: TASK-010
type: Task
title: "Snowflake 3/3: Policy/Taskfile/README Integration & E2E Tests with Fake Snowflake SQL API v2"
status: done
priority: P1
parent_id: REQ-003
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [snowflake, e2e, policy, taskfile, readme, verification]
---

# TASK-010: Интеграция `snowflake-mcp` в `policy.example.yaml`, `Taskfile.yml`, `README.md` и E2E-тесты

Parent: [REQ-003](./REQ-003.md) | Depends on: [TASK-008](./TASK-008.md), [TASK-009](./TASK-009.md)

## Описание

Интегрировать `examples/snowflake-mcp` в конвейер сборки, подписи и верификации (`Taskfile.yml`, `configs/policy.example.yaml`), обновить `README.md` с примером подключения и добавить сквозные хостовые E2E-тесты (`tests/e2e/snowflake_test.go`) на Fake Snowflake SQL REST API v2.

## Объём работ

1. **Конфигурация `configs/policy.example.yaml`:**
   - Добавить модуль `snowflake` (`bundle: "../dist/snowflake-mcp.mcpw"`, `enabled: true`, `tool_prefix: "snowflake_"`), Zero-Exposure `auth_profile: snowflake` (`type: "bearer"`, `token_secret: "snowflake_pat"`), конфиги (`SNOWFLAKE_ACCOUNT`, опциональные `SNOWFLAKE_WAREHOUSE`/`DATABASE`/`SCHEMA`/`ROLE`/`READ_ONLY`/`TIMEOUT_SEC`/`MAX_ROWS`) и лимиты (`max_memory_mb: 128`, `call_timeout: "90s"`, `max_http_response_mb: 32`).
2. **Автоматизация `Taskfile.yml`:**
   - Добавить `build-snowflake` (`dist/snowflake-mcp.wasm`).
   - Включить `snowflake-mcp` в `pack-all` (`dist/snowflake-mcp.mcpw`), `verify-all` (`mcp-wasi verify --bundle dist/snowflake-mcp.mcpw --policy configs/policy.example.yaml --module snowflake`) и `test`.
   - Добавить `run-snowflake` (`mcp-wasi run --policy configs/policy.example.yaml --module snowflake`).
3. **Документация `README.md`:**
   - Добавить пример конфигурации `snowflake` для `mcp-wasi run` и упоминание env-переменных (`SNOWFLAKE_ACCOUNT`, `SNOWFLAKE_PAT`, `SNOWFLAKE_WAREHOUSE`).
4. **Сквозные хостовые E2E-тесты (`tests/e2e/snowflake_test.go`):**
   - Fake Snowflake SQL REST API v2 на `httptest.NewServer` с проверкой заголовков `Authorization: Bearer <PAT>` и `X-Snowflake-Authorization-Token-Type: PROGRAMMATIC_ACCESS_TOKEN`.
   - Тест `mcp-wasi run` (stdio) и `mcp-wasi serve` (Streamable HTTP с префиксом `snowflake_`):
     - `execute_query` sync (`200 OK`, декодирование `DATE`/`TIMESTAMP_TZ`, Markdown и JSON форматы).
     - `execute_query` async (`202 Accepted` -> polling -> `200 OK`).
     - `execute_query` timeout (`202 Accepted` сверх `SNOWFLAKE_TIMEOUT_SEC` -> проверка вызова `POST /cancel` и возврата ошибки со `statementHandle`).
     - `execute_query` multi-partition (`partition=0` + `partition=1` в `gzip`, остановка на `max_rows`, проверка `truncated=true`).
     - Read-only guard по умолчанию блокирует `DROP TABLE` (без исходящего HTTP-запроса на Fake Snowflake), а при `SNOWFLAKE_READ_ONLY=false` пропускает `INSERT`.
     - Проверка фиксации `warehouse`/`role` из `policy.yaml` и переопределения `database`/`schema` из аргументов.
     - Discovery-тулы: `list_databases`, `list_schemas`, `list_tables` (`include_views=true/false`), `describe_table`.
     - Проверка, что PAT-секрет отсутствует в тексте ответов и stderr-логах.

## Критерии приёмки

- `task build` собирает и подписывает `dist/snowflake-mcp.mcpw`.
- `task verify-all` успешно верифицирует `dist/snowflake-mcp.mcpw` (Ed25519, SHA-256, `wasmlint`, Capability Diff против `configs/policy.example.yaml`).
- `task check` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`, `go test -race ./...` включая `tests/e2e/snowflake_test.go`) полностью зелёный.

## Changelog

- **created**: `2026-12-14 21:40`
- **done**: `2026-12-14` — Выполнена интеграция в `configs/policy.example.yaml`, `Taskfile.yml`, `README.md` и добавлены сквозные E2E-тесты в `tests/e2e/snowflake_test.go`.
