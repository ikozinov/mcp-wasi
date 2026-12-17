---
id: TASK-040
type: Task
title: "Tool Discovery (3/3): Security/Adversarial Tests, MCP & Embedded E2E (tests/e2e/discovery_test.go), Config & Docs"
status: done
priority: P1
parent_id: REQ-012
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [discovery, search-tools, security, e2e, tests, docs]
---

# TASK-040: Security-тесты, сквозные E2E-тесты, примеры конфига и документация

Parent: [REQ-012](./REQ-012.md) | Depends on: [TASK-039](./TASK-039.md) | ADR: [ADR-011](../../_topics/adr-011-tool-discovery-and-search.md)

## Описание

Закрыть подсистему отложенного каталога и поиска (`REQ-012`) полным набором компонентных security/adversarial тестов и сквозных E2E-тестов (как для embedded `pkg/engine`, так и для MCP Streamable HTTP / stdio Gateway), а также задокументировать конфигурацию.

## Объём работ

1. **Компонентные и security/adversarial тесты (`pkg/engine/discovery_test.go`):**
   - **Zero Information Leak (`REQ-006`):** в `ro`-режиме `search_tools` по имени/ключевым словам write/delete тула НЕ возвращает запрещённый тул и НЕ включает его модуль/количество в сводку `description` `search_tools`.
   - **Zero Information Leak (`REQ-007` `filter_tools`):** тул, скрытый `filter_tools` мидлварью для данной роли/сессии, не находится через `search_tools`, не попадает в сводку и не вызывается через `call_tool`; пропатченное `description`/`input_schema` возвращается из `search_tools` в пропатченном виде.
   - **Zero Bypass через `call_tool`:**
     - `builtin: kill_switch` блокирует write-тул, вызванный через `call_tool`;
     - `mw-dry-run.mcpwm` перехватывает вызов через `call_tool` и возвращает dry-run ответ;
     - `mw-sqlguard` (или тестовая `require_approval` мидлварь) при вызове через `call_tool` возвращает `PendingApproval` с **реальным** `Tool` и `ArgsSHA256`, а последующее возобновление с `ApprovalGrant` (как напрямую, так и через `call_tool`) проходит успешно, при этом подмена аргументов отклоняется (`APPROVAL_GRANT_MISMATCH`).
   - **Anti-Recursion & Anti-Collision:**
     - `call_tool({ name: "call_tool", ... })` и `call_tool({ name: "search_tools", ... })` немедленно отклоняются с `is_error: true`;
     - модуль/HostModule, объявляющий тул `search_tools` или `call_tool`, отклоняется fail-closed при `discovery.enabled: true` (и при `RegisterModule`), но допускается при `discovery.enabled: false`.
   - **Dynamic Catalog Sync:** после `RegisterModule` / `RemoveModule` / `HotSwapModuleBytes` новый тул немедленно находится через `search_tools` и отражается в сводке `description`, а удалённый исчезает.
2. **Сквозной E2E-тест (`tests/e2e/discovery_test.go`):**
   - Запуск MCP Gateway (`ServeHTTP` / `ServeStdio`) с несколькими подписанными бандлами (`hello.mcpw`, `gitlab-mcp.mcpw`, `snowflake-mcp.mcpw`, `slack-publisher-mcp.mcpw`) и `discovery.enabled: true`, `pinned_tools: ["hello_*"]`, `modules.gitlab.keywords: ["мердж", "дифф"]`:
     - `tools/list` возвращает ровно `hello_*` + `search_tools` + `call_tool` (а не все 10+ тулов);
     - `tools/call` `search_tools` с `query: "мердж"` находит `gitlab_*` с полной `input_schema`;
     - `tools/call` `call_tool` успешно вызывает `gitlab_get_merge_request` против Fake GitLab HTTP-сервера с Zero-Exposure `PRIVATE-TOKEN`.
3. **Документация и конфиги:**
   - Добавить закомментированную секцию `discovery:` и пример `keywords`/`tool_keywords` в `configs/policy.example.yaml`.
   - Добавить раздел «Deferred Tool Discovery (`search_tools` + `call_tool`)» в `README.md`.

## Критерии приёмки

- `task build`, `task verify-all`, `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) и `go test -race ./...` полностью зелёные.
- Все adversarial-тесты на утечку скрытых тулов, обход мидлварей и рекурсию проходят с `-race`.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-012](./REQ-012.md).
