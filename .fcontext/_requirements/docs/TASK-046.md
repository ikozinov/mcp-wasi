---
id: TASK-046
type: Task
title: "Discovery Hidden Tools (2/2): Security/Adversarial Tests (hidden_tools & tools.denied_tools), MCP E2E, Config & Docs"
status: todo
priority: P1
parent_id: REQ-014
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [discovery, hidden-tools, denied-tools, security, e2e, tests, docs]
---

# TASK-046: Тесты безопасности (`hidden_tools` и `tools.denied_tools`), MCP E2E, конфиги и документация

Parent: [REQ-014](./REQ-014.md) | Depends on: [TASK-045](./TASK-045.md) | ADR: [ADR-011](../../_topics/adr-011-tool-discovery-and-search.md)

## Описание

Покрыть все инварианты [REQ-014](./REQ-014.md) компонентными, security/adversarial и сквозными E2E-тестами (для `discovery.hidden_tools` и гарантированного исключения `REQ-006` `tools.denied_tools` на всех поверхностях Discovery), а также обновить примеры конфигурации и документацию.

## Объём работ

1. **Компонентные и security/adversarial тесты (`pkg/engine/discovery_test.go`):**
   - `TC-ENG-01`: `discovery.enabled: false` + `hidden_tools` -> скрытые тулы отсутствуют в `ListTools` и `SearchTools` (`TotalCatalog`, `TotalMatched`, `Matches`), но вызываются через `Engine.CallTool`.
   - `TC-ENG-02`: `discovery.enabled: true` + `hidden_tools` -> скрытые тулы отсутствуют в `ListTools`, `search_tools` (включая точный запрос и `*`) и сводке `formatDeferredSummary`, но вызываются через `call_tool` и прямой `CallTool` с полной отработкой мидлварей (`kill_switch`, `mw-dry-run`, Async HITL `PendingApproval`/`ApprovalGrant`, `AuditSink`).
   - `TC-ENG-03`: пересечение `hidden_tools` и `pinned_tools` -> `hidden_tools` побеждает.
   - `TC-ENG-04`: `hidden_tools: ["*"]` скрывает все реальные тулы, мета-тулы `search_tools` и `call_tool` остаются в `ListTools` без `Hidden catalog:` в `description`, `search_tools` даёт `TotalCatalog: 0`, а `call_tool` продолжает вызывать реальные тулы.
   - `TC-SEC-01`: `call_tool.Annotations.ReadOnlyHint` равен `false`, если среди `hidden_tools` или `pinned_tools` есть write-тул (даже когда все видимые `deferred`-тулы read-only).
   - `TC-SEC-02`: `REQ-006` `defaults.tools.denied_tools` и `modules.<id>.tools.denied_tools` (как для `.mcpw`, так и для `HostModule`) полностью исключают тул из `ListTools`, `SearchTools`, `search_tools`, `formatDeferredSummary`, расчёта `call_tool.ReadOnlyHint`, `call_tool` и прямого `CallTool`.
   - `TC-SEC-03`: совместная проверка `tools.denied_tools` + `filter_tools` + `discovery.hidden_tools`.
   - `TC-SEC-04`: `hidden_tools` НЕ снимает коллизии имён между модулями и с зарезервированными именами `search_tools`/`call_tool` (в отличие от `tools.denied_tools`).
   - `TC-ENG-05`: динамическое обновление при `RegisterModule` и `HotSwapModuleBytes` с `updatedPolicy` (добавление/снятие `denied_tools` обновляет `ListTools`, `SearchTools` и сводку `search_tools`).

2. **Сквозные E2E-тесты (`tests/e2e/discovery_test.go`):**
   - `TC-E2E-01`: Gateway (`ServeHTTP` / `ServeStdio`) с подписанными `.mcpw`:
     - при `discovery.enabled: true`: `tools.denied_tools` полностью отсутствует в `tools/list`, `search_tools` (и в сводке) и отклоняется в `call_tool`/`tools/call`; `discovery.hidden_tools` скрыт из `tools/list` и `search_tools`, но успешно вызывается через `call_tool`;
     - при `discovery.enabled: false`: `discovery.hidden_tools` скрыт из `tools/list`, но успешно вызывается через прямой `tools/call`.

3. **Конфигурация и документация:**
   - Добавить закомментированный пример `hidden_tools:` в блок `# discovery:` файла `configs/policy.example.yaml`.
   - Дополнить раздел «Deferred Tool Discovery (`search_tools` + `call_tool`)» в `README.md` описанием `discovery.hidden_tools` (включая работу при `discovery.enabled: false` и отличие от `tools.denied_tools`).

4. **Полный Quality Gate:**
   - Прогнать `task build`, `task verify-all`, `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) и `go test -race ./...`.

## Критерии приёмки

- Все тесты матрицы `TC-POL-*`, `TC-ENG-*`, `TC-SEC-*`, `TC-MCP-01`, `TC-E2E-01` добавлены и проходят с `-race`.
- Весь Quality Gate репозитория зелёный без предупреждений и пропусков.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-014](./REQ-014.md).
