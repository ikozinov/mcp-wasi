---
id: TASK-019
type: Task
title: "Tool Scopes 3/3: Migrate 5 Example Servers & Fixtures, Remove SNOWFLAKE_READ_ONLY, Policy Examples, E2E & Docs"
status: done
priority: P1
parent_id: REQ-006
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [scopes, rbac, examples, snowflake, confluence, jira, gitlab, e2e, docs, verification]
---

# TASK-019: Миграция 5 эталонных серверов, фикстур, конфигов, E2E-тестов и документации

Parent: [REQ-006](./REQ-006.md) | Depends on: [TASK-017](./TASK-017.md), [TASK-018](./TASK-018.md) | ADR: [ADR-006](../../_topics/adr-006-tool-scopes-and-access-control.md), [ADR-004](../../_topics/adr-004-quality-testing-linting.md)

## Описание

Перевести все 5 эталонных MCP-серверов (`hello`, `confl-mcp`, `jira-mcp`, `snowflake-mcp`, `gitlab-mcp`) и тестовые фикстуры (`hello-v2`, `evil-module`) на строгую модель `Tool Scopes` + MCP `ToolAnnotations`, перевести `snowflake-mcp/sqlguard.go` на адаптивные `OptionalScopes` / `req.HasScope("query:write")` с удалением `SNOWFLAKE_READ_ONLY`, обновить примеры политик и `README.md`, добавить сквозные E2E-тесты и прогнать полный Quality Gate.

## Объём работ

1. **Миграция тестовых фикстур (`internal/testutil/testdata/`):**
   - `hello-v2/main.go`: `Scopes: ["read"]` на `hello_world` и `hello_farewell`.
   - `evil-module/main.go`: валидные `Scopes` (`["read"]`, `["fs:read"]`, `["fs:write"]`, `["http:read"]`) на всех 9 тулах; обновить хелперы сборки тестовых манифестов в `internal/testutil` и существующих тестах.
2. **Миграция 5 эталонных серверов (`examples/`):**
   - `examples/hello`: `manifest.yaml` (`capabilities.tools.scopes: ["read"]`) и `main.go` (`Scopes: ["read"]`, `Annotations: {IdempotentHint: true, OpenWorldHint: false}`).
   - `examples/gitlab-mcp`: `manifest.yaml` (`["merge_requests:read", "repository:read"]`) и `main.go` (скоупы на 4 read-тулах).
   - `examples/jira-mcp`: `manifest.yaml` (`["attachments:read", "fields:read", "issues:read", "issues:write", "users:read"]`) и `main.go` (6 read-тулов + `create_issue` с `["issues:write"]` и `IdempotentHint: false`).
   - `examples/confl-mcp`: `manifest.yaml` (`["attachments:delete", "attachments:read", "attachments:write", "comments:read", "comments:write", "pages:read", "users:read"]`) и `main.go` (11 read + 5 write + `confluence_delete_attachment` с `["attachments:delete"]`).
   - `examples/snowflake-mcp`:
     - `manifest.yaml`: добавить `capabilities.tools.scopes: ["metadata:read", "query:read", "query:write"]`, удалить `SNOWFLAKE_READ_ONLY` из `capabilities.config.optional`.
     - `main.go` / `client.go` / `sqlguard.go`: удалить `Config.ReadOnly` и разбор `SNOWFLAKE_READ_ONLY`; пометить 4 тула метаданных как `Scopes: ["metadata:read"]`; пометить `execute_query` как `Scopes: ["query:read"]`, `OptionalScopes: ["query:write"]`, `Annotations: &guest.ToolAnnotations{DestructiveHint: new(true)}`; в `handleExecuteQuery` использовать `readOnly := !req.HasScope("query:write")`; обновить текст ошибки `sqlguard.go` (указать `tools.mode: rw` / `query:write` в `policy.yaml`).
     - Обновить unit-тесты `examples/snowflake-mcp/sqlguard_test.go` и добавить тесты `handleExecuteQuery` с `GrantedScopes` (`query:read` vs `query:read + query:write`).
3. **Обновление конфигураций и документации:**
   - `configs/policy.example.yaml` и `configs/policy.ghcr.yaml`: добавить `defaults.tools.mode: "ro"`, удалить `SNOWFLAKE_READ_ONLY`, добавить документированные примеры `mode: "rw"`, `allowed_scopes` и `denied_scopes` для `confluence`, `jira`, `snowflake`.
   - `README.md`: документировать концепцию Tool Scopes, режимы `ro`/`rw`/`full`, адаптивные тулы, `--read-only` флаг, конвенции для авторов модулей и обновлённый конфиг `snowflake-mcp`.
4. **Сквозные E2E-тесты (`tests/e2e/`):**
   - `pilots_test.go` (или новый `scopes_test.go`):
     - `confl-mcp` на одном `.mcpw` в 4 режимах: `mode: ro` (11 тулов, `readOnlyHint: true`, прямой вызов `confluence_add_comment` отклонён), `mode: rw` (16 тулов, `confluence_delete_attachment` скрыт и отклонён), `mode: full` (17 тулов, `confluence_delete_attachment` имеет `destructiveHint: true`), гранулярный `allowed_scopes: ["*:read", "comments:write"]` (14 тулов).
     - `jira-mcp`: `mode: ro` скрывает `create_issue`, `mode: rw` разрешает `create_issue`.
   - `snowflake_test.go`:
     - `mode: ro` (дефолт): `execute_query` имеет `readOnlyHint: true, destructiveHint: false`, `SELECT` проходит, `INSERT`/`DROP` режется `sqlguard`;
     - `mode: rw`: `execute_query` имеет `readOnlyHint: false, destructiveHint: true`, `INSERT` проходит;
     - `mode: rw` + CLI `--read-only`: `execute_query` снова `readOnlyHint: true, destructiveHint: false`, `INSERT` снова режется `sqlguard`.
   - `oci_test.go`: проверка `tools.scopes` в `mcp-wasi inspect`.
   - Негативный E2E: бандл с необъявленным скоупом отклоняется fail-closed на холодном старте и вызывает `keep-previous` откат при in-place update.
5. **Пересборка бандлов и полный Quality Gate:**
   - Выполнить `task build`, `task verify-all`, `task check` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`, `go test -race ./...`).

## Критерии приёмки

- Все 5 бандлов в `dist/*.mcpw` пересобраны, подписаны и проходят `task verify-all`.
- `task check` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`, `go test -race ./...`) полностью зелёный.
- Все существующие и новые E2E-тесты зелёные без доступа к внешнему интернету.

## Changelog

- **done**: `2026-12-15` — Реализовано и верифицировано (`task build`, `task verify-all`, `task check`).
- **created**: `2026-12-15` — Создана по спецификации [REQ-006](./REQ-006.md).
