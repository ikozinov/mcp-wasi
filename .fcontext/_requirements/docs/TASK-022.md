---
id: TASK-022
type: Task
title: "Middleware 3/4: Onion Pipeline, Namespaced State Store, Taints, Pluggable Host Hooks, Built-in kill_switch & mcphost Integration"
status: todo
priority: P1
parent_id: REQ-007
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [middleware, onion, state-store, taints, failure-policy, hitl, mcphost, security, tests]
---

# TASK-022: Onion Pipeline, `Namespaced State Store`, Pluggable Hooks, `kill_switch` и интеграция в `mcphost`

Parent: [REQ-007](./REQ-007.md) | Depends on: [TASK-021](./TASK-021.md) | ADR: [ADR-007](../../_topics/adr-007-middleware-subsystem.md), [ADR-006](../../_topics/adr-006-tool-scopes-and-access-control.md)

## Описание

Реализовать ядро конвейера `Onion Pipeline` с единым Go-интерфейсом `Middleware` (для `.mcpwm` и встроенных Go-мидлварей), изолированное сессионное хранилище `Namespaced State Store` с монотонными `taints`, централизованную `Failure Policy`, pluggable хостовые хуки (`ApprovalHandler`, `AuditSink`, `ResponseCache`, `WorkspaceSpillStore`), встроенную Go-мидлварь `builtin: kill_switch` и интеграцию в `internal/mcphost`.

## Объём работ

1. **Единый интерфейс, Pluggable Hooks и `builtin: kill_switch` (`internal/middleware/hooks.go`, `builtin.go`):**
   - Определить интерфейс `Middleware` (`Hooks()`, `Fingerprint()`, `FilterTools(...)`, `PreCall(...)`, `PostCall(...)`, `EnsureLatest(...)`, `Close(...)`), реализуемый как `MiddlewareSlot` (`.mcpwm`), так и встроенными Go-мидлварями.
   - Определить pluggable-интерфейсы и базовые Core-реализации:
     - `ApprovalHandler` + `FailClosedApprovalHandler` (возвращает структурированный отказ с кодом `APPROVAL_REQUIRED` и описанием риска);
     - `AuditSink` + `SlogAuditSink` (логирует вызовы, алерты `failure_policy` и объединённые `effects.audit` / `hints.escalate_model`);
     - `ResponseCache` + `NoopCache` + детерминированный `BuildCacheKey(...)` (включает `fingerprint` всех активных мидлварей);
     - `WorkspaceSpillStore` + `NoopSpillStore`.
   - Реализовать `builtin: kill_switch` (конфиг `{"read_only": true, "message": "..."}`: блокирует любые вызовы, где есть non-read скоуп).
2. **`Namespaced State Store` и монотонные `taints` (`internal/middleware/state.go`, `state_test.go`):**
   - Потокобезопасное хранилище в памяти по ключу `(session_id, instance_id)` с транзакционным `ApplyPatch` (поддержка удаления через JSON `null`), проверкой квот `max_state_bytes` и `max_state_keys` (`ErrStateQuotaExceeded`), монотонным добавлением `AddTaints` (`max_taints`), удалением сессии `DeleteSession` и ленивой/фоновой очисткой по `session_idle_ttl`.
   - Для пустого `session_id` (stateless HTTP) — эфемерный per-call state без разделения между клиентами.
   - Покрыть тестами в `state_test.go` (изоляция между сессиями и `instance_id`, транзакционный откат при превышении квоты, монотонность `taints`, TTL/delete).
3. **Движок `Onion Pipeline` (`internal/middleware/pipeline.go`, `pipeline_test.go`):**
   - `FilterTools(ctx, sessionID, meta, baseTools)`: выполняет `filter_tools` по порядку `pipeline` (пропуская шаги с `match.args`), применяет патчи `Hide`/`Description`/`InputSchema`/`Annotations`, при ошибке `fail_closed`/`require_approval` скрывает `matched` тулы, при `fail_open` пропускает без изменений + алерт.
   - `ExecuteCall(ctx, callReq, invoker)`:
     - `pre_call` снаружи внутрь (`1..N`) с динамическим `match.args` по актуальным аргументам;
     - при `respond`, `deny`, отказе `require_approval`, или `fail_closed`/`require_approval` ошибке на шаге `k` — единообразная раскрутка `post_call` для внешних вошедших шагов `k-1..1` с точным `call_origin`;
     - запрет `require_approval` в `post_call` (-> `failure_policy`);
     - проверка `ResponseCache` (если подключён) с ключом, содержащим `Fingerprint()` всех активных мидлварей, и обработка `hints` (`cacheable`, `spill_to_work`, `escalate_model`);
     - применение `effects` только для успешных шагов (при сбое `fail_open` эффекты шага отбрасываются).
   - Покрыть табличными тестами все ветки и корнер-кейсы в `pipeline_test.go`.
4. **Интеграция в `internal/mcphost` (`host.go`, `context.go`, `host_test.go`):**
   - Инициализировать `middleware.Engine` в `mcphost.NewHost` (fail-closed холодный старт!) и корректно закрывать в `Host.Close`.
   - В `NewMCPServer`: подключить `server.WithToolFilter(...)` поверх отфильтрованного `REQ-006` каталога с **обязательным повторным safety clamping** `readOnlyHint`/`destructiveHint` после `FilterTools` (мидлварь не может ослабить инварианты `REQ-006`!).
   - В `makeToolHandler`: формировать `MWCallMeta` (из `policy.Context.Defaults` + opt-in `trusted_headers` через `server.WithHTTPContextFunc` в `HTTPHandler`/`ServeListener`), получать `sessionID` из `server.ClientSessionFromContext(ctx)`, оборачивать `slot.CallTool` через `mwEngine.ExecuteCall`.
   - В `hooks.AddOnUnregisterSession`: вызывать `mwEngine.CleanupSession(session.SessionID())`.
   - Добавить `mwEngine.EnsureAllLatest(ctx)` в `ensureAllLatest` (при обновлении `.mcpwm` с `filter_tools` — обновлять каталог и слать `notifications/tools/list_changed`).
   - Покрыть компонентными тестами в `internal/mcphost/host_test.go` (инвариант `REQ-006` поверх `filter_tools`, `trusted_headers` выкл/вкл, `kill_switch`, сессионный стейт и очистка).
5. **CLI (`cmd/mcp-wasi/main.go`, `cli_test.go`):**
   - Добавить флаг **`--eager-init`** (default `false`) в подкоманды `run` и `serve`, вызывающий `pol.ApplyEagerInitOverride()` перед `mcphost.NewHost` (для humanless agent loops и CI).
   - Добавить опциональный флаг `--probe` в `verify` для тестового прогона `mw_describe` + `mw_init` `.mcpwm` в `wazero`.
   - Покрыть тестами в `cli_test.go`.

## Критерии приёмки

- `go test -race ./internal/middleware/... ./internal/mcphost/...` полностью зелёные.
- `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) полностью зелёный.
- Гарантированы: ненарушаемость `REQ-006`, единообразная раскрутка `post_call` на всех исходах `pre_call`, изоляция `State Store` и fail-closed `APPROVAL_REQUIRED` на `require_approval`.

## Changelog

- **updated**: `2026-12-15` — Добавлены CLI-флаги `--eager-init` (для `run`/`serve`) и `--probe` (для `verify`).
- **created**: `2026-12-15` — Создана по спецификации [REQ-007](./REQ-007.md).
