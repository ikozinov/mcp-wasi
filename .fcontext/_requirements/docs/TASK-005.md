---
id: TASK-005
type: Task
title: "M5: MCP Host (mark3labs/mcp-go) — Single-module stdio (run) & Gateway (serve: Streamable HTTP/stdio)"
status: done
priority: P0
parent_id: REQ-001
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [m5, mcphost, mcp-go, gateway, stdio, streamable-http]
---

# TASK-005: M5 — MCP Host (`mark3labs/mcp-go`): режимы `run` и `serve`

Parent: [REQ-001](./REQ-001.md) | Architecture: [Architecture Overview](../../_topics/architecture-overview.md)

## Описание

Связать `internal/updater` и `internal/runtime` с MCP-сервером на базе `github.com/mark3labs/mcp-go`, реализовать оба режима работы единого бинарника (`mcp-wasi run` и `mcp-wasi serve`), неймспейсинг инструментов (`tool_prefix`), проксирование Resource Templates и динамическое обновление списка инструментов (`notifications/tools/list_changed`).

## Объём работ

1. **Пакет `internal/mcphost`:**
   - Конвертация `abi.ToolSpec` -> `mcp.Tool` (с `RawInputSchema`) и `abi.CallToolResponse` -> `*mcp.CallToolResult` (поддержка `text` и `image` блоков + проход через `dlp.Scrubber`).
   - Конвертация `abi.ResourceTemplateSpec` -> `mcp.ResourceTemplate` и маршрутизация `resources/read` -> `slot.ReadResource(ctx, uri)` -> `mcp.BlobResourceContents` / `mcp.TextResourceContents`.
   - **Неймспейсинг (`tool_prefix`):**
     - в режиме `run` (single-module): по умолчанию `""` (если не задано явно);
     - в режиме `serve` (Gateway): по умолчанию `<module_id>_`, но переопределяется в `policy.yaml` (в том числе `tool_prefix: ""`);
     - строгая проверка отсутствия коллизий финальных имён инструментов и URI-шаблонов ресурсов как при старте, так и во время in-place обновления (через `ValidateTools` callback!).
   - **Интеграция с `EnsureLatest`:**
     - каждый вызов `tools/call` и `resources/read` вызывает `slot.EnsureLatest(ctx)` до выполнения;
     - перехват `tools/list` (через `server.Hooks` `AddBeforeListTools` в `mark3labs/mcp-go`) вызывает `EnsureLatest(ctx)` для всех активных слотов, чтобы `tools/list` всегда видел обновлённый бандл;
     - при изменении набора инструментов в `OnToolsChanged` хост обновляет зарегистрированные тулы в `mark3labs/mcp-go` (`DeleteTools` + `AddTool`) и отправляет клиенту `notifications/tools/list_changed`.
2. **Транспорты и подкоманды CLI (`cmd/mcp-wasi`):**
   - `mcp-wasi run --policy ... --module <id>` — `server.ServeStdio`, graceful shutdown по `SIGINT`/`SIGTERM`, все логи строго в `stderr`.
   - `mcp-wasi serve --policy ... --transport http|stdio --addr 127.0.0.1:8080 --endpoint /mcp` — Streamable HTTP (`server.NewStreamableHTTPServer`) или aggregated stdio.

## Критерии приёмки

- Компонентный + хостовый E2E-тест (`tests/e2e`, `go test -race`) в режиме `run` (stdio JSON-RPC pipe): `initialize` -> `tools/list` -> `tools/call` -> замена `.mcpw` на `v2` -> `tools/call` отрабатывает на `v2` -> клиент получает `notifications/tools/list_changed` и новый список тулов.
- Компонентный + хостовый E2E-тест в режиме `serve` (Streamable HTTP на `127.0.0.1:0` с двумя модулями): проверка `tool_prefix`, отклонение коллизии имён инструментов, независимое in-place обновление одного модуля без прерывания второго и `keep-previous` откат при подмене невалидного бандла.
- Проверка чистоты stdio: в режиме `run` и `serve --transport stdio` в `stdout` попадает только валидный JSON-RPC (ни одной строки логов).
- `task check` полностью зелёный (включая `go-arch-lint` и `depguard`, подтверждающие, что `mark3labs/mcp-go` изолирован в `internal/mcphost`).

## Changelog

- **created**: `2026-12-14 17:41`
