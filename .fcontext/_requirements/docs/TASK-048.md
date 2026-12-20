---
id: TASK-048
type: Task
title: "Declarative HITL Gate (2/2): Built-in policy_hitl_gate in internal/middleware & pkg/engine, Security/E2E Tests & Docs"
status: todo
priority: P1
parent_id: REQ-015
author: ivk
created_at: 2026-12-20
updated_at: 2026-12-20
tags: [hitl, middleware, engine, approval, security, e2e, docs]
---

# TASK-048: Встроенный `policy_hitl_gate` в `internal/middleware` и `pkg/engine`, тесты и документация

Parent: [REQ-015](./REQ-015.md) | ADR: [ADR-013](../../_topics/adr-013-declarative-policy-hitl-gate.md) | Depends on: [TASK-047](./TASK-047.md)

## Описание

Подключить декларативный HITL-гейт из `EffectiveToolsPolicy.RequiresApproval` в конвейер `internal/middleware` и фасад `pkg/engine` (единообразно для `.mcpw` и нативных `HostModule`), обеспечив криптографически привязанный `Defer -> ApprovalGrant` цикл, fail-closed защиту и сквозное покрытие тестами.

## Объём работ

1. **`internal/middleware/pipeline.go`:**
   - Добавить поле `PolicyApprovalRule string` в структуру запроса пайплайна (`CallRequest` / внутренний `ExecuteRequest`).
   - После выполнения всех `pre_call` шагов пользовательского `pipeline:` и до вызова `invoker`, при непустом `PolicyApprovalRule` выполнить встроенный шаг `policy_hitl_gate`:
     - `stepID = "policy:hitl"`;
     - `stepFP = sha256("policy:hitl:v1:" + moduleID + ":" + rawTool + ":" + rule)`;
     - проверка `ApprovalGrant` (`StepInstanceID`, `StepFingerprint`, `Tool`, `ArgsSHA256(finalArgs)`) с fail-closed отказом при несовпадении;
     - при отсутствии grant — вызов `e.approval.RequestApproval` с поддержкой `Approve`, `Defer` (возврат `PendingApproval`), `Reject`, `DryRun` и `FailClosedApprovalHandler`;
     - единообразная раскрутка внешних `post_call` мидлварей и запись `AuditEvent`.
2. **`pkg/engine/engine.go` (и `pkg/engine/host_module.go`):**
   - Для каждого зарегистрированного `.mcpw` и `HostModule` вычислять `effectivePolicy.RequiresApproval(rawName, effectiveScopes)` (учитывая `modules.<host_id>.tools`, если задан в политике, иначе `defaults.tools`) и передавать `PolicyApprovalRule` в `mwEngine`.
   - Убедиться, что вызов через `call_tool` (Discovery `REQ-012`) и прямой `Engine.CallTool` одинаково проходят через `policy_hitl_gate`.
3. **Тесты (`internal/middleware/pipeline_test.go`, `pkg/engine/engine_test.go`, `tests/e2e/`):**
   - Реализовать `TC-HITL-ENG-01`, `TC-HITL-ENG-02` (включая многошаговый сбор 3 `PendingApproval` и выборочный replay 2 из 3 для `.mcpw` и `HostModule`), `TC-HITL-SEC-01..04`.
4. **Конфиги и документация:**
   - Добавить закомментированный пример `approval_scopes` / `approval_tools` в `configs/policy.example.yaml`.
   - Документировать секцию в `README.md`.

## Критерии приёмки

- `go test -race ./...` и `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `govulncheck`) полностью зелёные.
- `policy_hitl_gate` работает идентично для `.mcpw` и `HostModule`, при `discovery.enabled: true` и `false`.
- Подмена аргументов, подмена имени тула или изменение правила в `policy.yaml` между `Defer` и `ApprovalGrant` гарантированно отклоняются fail-closed.

## Changelog
- **created**: `2026-12-20` — Создана по спецификации [REQ-015](./REQ-015.md).
