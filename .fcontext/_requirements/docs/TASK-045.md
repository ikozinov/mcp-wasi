---
id: TASK-045
type: Task
title: "Discovery Hidden Tools (1/2): Policy Schema (discovery.hidden_tools), Engine Projection & ReadOnlyHint Clamping, mcphost Integration"
status: todo
priority: P1
parent_id: REQ-014
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [discovery, hidden-tools, policy, engine, mcphost, security]
---

# TASK-045: Схема `discovery.hidden_tools`, фильтрация в `pkg/engine`, фикс `ReadOnlyHint` и интеграция в `internal/mcphost`

Parent: [REQ-014](./REQ-014.md) | ADR: [ADR-011](../../_topics/adr-011-tool-discovery-and-search.md)

## Описание

Реализовать поддержку глобального списка скрытых инструментов `discovery.hidden_tools` в `pkg/policy`, `pkg/engine` и `internal/mcphost`, обеспечить её работу независимо от `discovery.enabled` и исправить safety clamping аннотации `call_tool.Annotations.ReadOnlyHint` по всему множеству вызываемых реальных инструментов сессии.

## Объём работ

1. **Пакет `pkg/policy` (`discovery.go`, `clone.go`, `policy_test.go`):**
   - Добавить `HiddenTools []string` (`yaml:"hidden_tools,omitempty"`) в `DiscoveryPolicy`.
   - В `resolveDiscoveryPolicy` валидировать каждый паттерн `HiddenTools` через `ValidateToolPattern` (`discovery.hidden_tools[i]: ...`).
   - Добавить публичный хелпер `MatchHiddenTool(patterns []string, exposedName string) bool` (с общим внутренним `matchExposedToolPatterns` для `MatchPinnedTool` и `MatchHiddenTool`).
   - В `cloneDiscoveryPolicy` (`clone.go`) глубоко копировать `d.HiddenTools = slices.Clone(d.HiddenTools)`.
   - Добавить юнит-тесты в `policy_test.go` (`TC-POL-01`, `TC-POL-02`).

2. **Пакет `pkg/engine` (`discovery.go`, `engine.go`):**
   - Добавить `Engine.HasHiddenTools() bool` (под `e.mu.RLock()`).
   - Добавить внутренний хелпер `filterHiddenTools(tools []ToolDescriptor, disc policy.DiscoveryPolicy) []ToolDescriptor`.
   - Обновить `Engine.SearchTools`: применять `filterHiddenTools` после `e.filterRealTools` (до `searchToolCatalog`), чтобы скрытые тулы не попадали в `Matches`, `TotalMatched` и `TotalCatalog` как при `discovery.enabled: true`, так и при `false`.
   - Обновить `Engine.FilterTools`: при `!disc.Enabled` возвращать `filterHiddenTools(realFiltered, disc)`; при `disc.Enabled` передавать `realFiltered` в `projectDiscoveryCatalog`.
   - Обновить `projectDiscoveryCatalog`:
     - исключать тулы, совпавшие с `policy.MatchHiddenTool(disc.HiddenTools, td.Name)`, до проверки `MatchPinnedTool` (`hidden_tools > pinned_tools`, скрытые тулы не попадают в `pinned`, `deferred` и `formatDeferredSummary`);
     - при `len(deferred) == 0` по-прежнему возвращать `search_tools` и `call_tool` в каталоге (защита от `"*"` и стабильность Prompt Cache);
     - исправить `areCatalogToolsReadOnly`: проверять `filteredReal` (все доступные сессии реальные тулы, включая `hidden_tools` и `pinned_tools`), чтобы `call_tool` не получал ложный `ReadOnlyHint: true`, если среди скрытых или запиненных тулов есть write/delete.
   - Сохранить текущую логику `handleMetaCallTool` поверх `e.filterRealTools` (без `filterHiddenTools`), чтобы скрытые через `discovery.hidden_tools` тулы оставались вызываемыми через `call_tool`, а `REQ-007` `filter_tools` и `REQ-006` `tools.denied_tools` по-прежнему блокировались.

3. **Пакет `internal/mcphost` (`host.go`, `host_test.go`):**
   - Обновить условие раннего выхода в `Host.filterTools`:
     `if (!h.eng.HasFilterTools() && !h.eng.HasDiscovery() && !h.eng.HasHiddenTools()) || len(tools) == 0`.
   - Убедиться, что при `discovery.enabled: false` и непустом `discovery.hidden_tools` MCP `tools/list` скрывает соответствующие тулы, а прямой `tools/call` продолжает их вызывать (`TC-MCP-01`).

## Критерии приёмки

- `go test -race ./pkg/policy/... ./pkg/engine/... ./internal/mcphost/...` полностью зелёные.
- `discovery.hidden_tools` работает идентично как при `discovery.enabled: false`, так и при `discovery.enabled: true`.
- `call_tool.Annotations.ReadOnlyHint` выставляется в `true` только тогда, когда **все** вызываемые сессией реальные тулы (`filteredReal`) имеют `ReadOnlyHint: true`.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-014](./REQ-014.md).
