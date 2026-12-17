---
id: TASK-036
type: Task
title: "Embeddable SDK M2 (1/2): Restart-Safe Async HITL (PendingApproval, ApprovalGrant with ArgsSHA256 & DryRun Mode)"
status: todo
priority: P1
parent_id: REQ-011
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [sdk, embed, hitl, middleware, security, dry-run, m2]
---

# TASK-036: Рестарт-устойчивый Async HITL (`PendingApproval`, `ApprovalGrant` и `DryRun`)

Parent: [REQ-011](./REQ-011.md) | Depends on: [TASK-035](./TASK-035.md) | ADR: [ADR-010](../../_topics/adr-010-embeddable-runtime-sdk.md)

## Описание

Реализовать в `pkg/abi`, `pkg/middleware`, `internal/middleware` и `pkg/engine` асинхронную паузу и безопасное возобновление HITL (`require_approval`), позволяющее встраиваемому хост-приложению персистентно сохранять чекпоинт, переживать перезапуск процесса и возобновлять шаг в режимах `approve`, `dry_run` или `reject` без ослабления гарантий безопасности.

## Объём работ

1. **Контракты (`pkg/abi/middleware.go`, `pkg/middleware/hooks.go`):**
   - Добавить `abi.MWOriginApprovalPending = "approval_pending"`.
   - Добавить `ApprovalMode` (`approve`, `reject`, `defer`, `dry_run`), `PendingApproval`, `ApprovalGrant` и расширить `ApprovalDecision` обратно совместимыми полями `Mode` и `ApprovedBy`.
   - Расширить `engine.CallRequest` полями `ApprovalGrant *middleware.ApprovalGrant` и `DryRun bool`, а `engine.CallResult` полем `PendingApproval *middleware.PendingApproval`.
2. **Реализация в `internal/middleware/pipeline.go`:**
   - При возврате `ApprovalModeDefer` из `ApprovalHandler` на шаге `k`:
     - сформировать `PendingApproval` с `CanonicalArgs`, `PendingMutatedArgs`, `ArgsSHA256 = sha256(CanonicalArgs)`, `StepInstanceID`, `StepFingerprint`, `Approval`, `Reason`, `Meta`;
     - раскрутить внешние `post_call` (`k-1..1`) с `call_origin = "approval_pending"`;
     - записать `AuditEvent` (`event_type: "approval_pending"`).
   - При вызове с `ApprovalGrant != nil`:
     - шаги `1..k-1` исполняются полностью (не пропускаются!);
     - на шаге `k` (по совпадению `EffectiveInstanceID == grant.StepInstanceID`), если шаг вернул `require_approval` (или сработал `failure_policy: require_approval`):
       - строго проверить `req.Tool == grant.Tool`, `sha256(canonical(currentArgs)) == grant.ArgsSHA256` и `step.mw.Fingerprint() == grant.StepFingerprint`;
       - при любом несовпадении вернуть fail-closed ошибку `APPROVAL_GRANT_MISMATCH` + аудит-алерт;
       - при `grant.Mode == ApprovalModeApprove` применить `MutatedArgs` шага `k`, записать `approved_by` в аудит-теги и **продолжить выполнение всех шагов `k+1..N`**;
       - при `grant.Mode == ApprovalModeDryRun` (или `req.DryRun == true`) выполнить шаги `k+1..N`, но вместо реального `ToolInvoker` вернуть структурированный Dry-Run план (`call_origin: "respond"`, `audit_tags["dry_run"] = "true"`).
3. **Security-тесты (`internal/middleware/pipeline_test.go`, `pkg/engine/engine_test.go`):**
   - Happy path: `defer` -> сериализация `PendingApproval` в JSON -> новый экземпляр `Engine` (имитация рестарта процесса!) -> `CallTool` с `ApprovalGrant(approve)` -> тул выполняется, `AuditSink` получает `approved_by`.
   - `DryRun` path: `ApprovalGrant(dry_run)` не вызывает `ToolInvoker`, но раскручивает `post_call` и возвращает план действий.
   - **Adversarial / Anti-Tamper / Anti-Bypass тесты:**
     - подмена хотя бы 1 поля в `Arguments` -> `APPROVAL_GRANT_MISMATCH` (тул не вызван);
     - подмена `Tool` -> `APPROVAL_GRANT_MISMATCH`;
     - смена конфига/версии мидлвари (новый `StepFingerprint`) между паузой и возобновлением -> `APPROVAL_GRANT_MISMATCH`;
     - включение `builtin: kill_switch` на шаге `1` (до `k`) во время паузы -> возобновление с валидным грантом всё равно заблокировано `kill_switch`!;
     - второй независимый гейт `require_approval` на шаге `k+1` -> после одобрения шага `k` вызов корректно встаёт на паузу на шаге `k+1`.

## Критерии приёмки

- Все unit/component/adversarial тесты проходят с `-race`.
- Существующее синхронное поведение `FailClosedApprovalHandler` и `ApprovalDecision{Approved: true}` не нарушено.
- `task lint` полностью зелёный.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-011](./REQ-011.md) (M2).
