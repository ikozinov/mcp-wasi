---
id: TASK-039
type: Task
title: "Tool Discovery (2/3): Engine.SearchTools, Meta-Tools (search_tools & call_tool), Collision Guard & mcphost Projection"
status: done
priority: P1
parent_id: REQ-012
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [discovery, search-tools, call-tool, engine, mcphost, security]
---

# TASK-039: Интеграция `search_tools` и `call_tool` в `pkg/engine` и `internal/mcphost`

Parent: [REQ-012](./REQ-012.md) | Depends on: [TASK-038](./TASK-038.md) | ADR: [ADR-011](../../_topics/adr-011-tool-discovery-and-search.md)

## Описание

Интегрировать подсистему отложенного каталога в `pkg/engine` (`Engine.SearchTools`, проекция `ListTools`/`FilterTools` в режиме `proxy`, мета-тулы `search_tools` и `call_tool`, fail-closed резервирование имён, прокси-делегация через полный пайплайн безопасности) и обновить тонкий транспортный адаптер `internal/mcphost`.

## Объём работ

1. **Проброс `Keywords` и резервирование мета-тулов в `pkg/engine` (`engine.go`, `host_module.go`, `dynamic.go`):**
   - Добавить `Keywords []string` в `ToolDescriptor` и `HostModuleBinding` (объединение `ToolSpec.Keywords` + `ModulePolicy.Keywords` + `ModulePolicy.ToolKeywords[rawName]`).
   - Определить константы `MetaToolSearch = "search_tools"` и `MetaToolCall = "call_tool"`.
   - В `validateNoCollisions` при `policy.Discovery.Enabled == true` fail-closed запрещать любому `.mcpw` или `HostModule` экспортировать имена `search_tools` или `call_tool` (на старте, при `EnsureAllLatest` и при `RegisterModule` / `HotSwapModuleBytes`).
2. **Публичные методы и проекция каталога (`pkg/engine/discovery.go`, `engine.go`):**
   - `Engine.HasDiscovery() bool` и `Engine.MetaTools() []ToolDescriptor`.
   - `Engine.SearchTools(ctx, sessionID, meta, query SearchQuery) SearchResult` — вызывает `EnsureAllLatest`, получает реальный каталог после `REQ-006` + `REQ-007` `filter_tools`, запускает лексический поиск с простановкой `Pinned`.
   - Обновить `Engine.ListTools` и `Engine.FilterTools`:
     - сначала прогоняются `REQ-007` `filter_tools` мидлвари по реальным тулам (мета-тулы не передаются в `filter_tools`);
     - при `discovery.enabled == true` возвращаются только совпавшие с `pinned_tools` реальные тулы + динамически собранный `search_tools` (с 1-строчной сводкой **только авторизованных скрытых** модулей в `Description`) + `call_tool` (с `ReadOnlyHint: true`, если все доступные скрытые тулы `ReadOnlyHint: true`).
3. **Исполнение `search_tools` и `call_tool` в `Engine.CallTool`:**
   - При `req.Tool == MetaToolSearch` (когда `discovery.enabled == true`): распарсить `SearchQuery`, провалидировать `additionalProperties: false`, вызвать `SearchTools`, вернуть JSON в `CallToolResponse` (`CallOrigin: "meta"`).
   - При `req.Tool == MetaToolCall` (когда `discovery.enabled == true`):
     - распарсить `{ name, arguments }` (валидация, что `name != ""` и `arguments` — JSON-объект или пусто -> `{}`);
     - **запрет рекурсии:** отклонить вызов `search_tools` или `call_tool`;
     - если активны `filter_tools` мидлвари — проверить, что `name` присутствует в отфильтрованном каталоге `(sessionID, meta)`;
     - делегировать напрямую в `e.callRealTool` с реальным `Tool: name`, `Arguments: arguments`, сохраняя `SessionID`, `Meta`, `ApprovalGrant`, `DryRun` и возвращая без потерь `CallOrigin`, `EscalateModel`, `AuditTags`, `DurationMS`, `PendingApproval`.
4. **Обновление `internal/mcphost/host.go`:**
   - В `syncServerRegistry` при `h.eng.HasDiscovery()` регистрировать обработчики `h.eng.MetaTools()` вместе с `h.eng.BaseTools()`.
   - В `h.filterTools` снять ранний выход при `!h.eng.HasFilterTools()` — запускать фильтрацию/проекцию, когда `h.eng.HasFilterTools() || h.eng.HasDiscovery()`.

## Критерии приёмки

- `go test -race ./pkg/engine/... ./internal/mcphost/...` полностью зелёные.
- При `discovery.enabled: true` `Engine.ListTools` и MCP `tools/list` возвращают строго `pinned_tools` + `search_tools` + `call_tool`.
- `call_tool` прозрачно возвращает `PendingApproval` (с реальным именем тула) и `EscalateModel` (включая `_meta.escalate_model` в `mcphost`).

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-012](./REQ-012.md).
