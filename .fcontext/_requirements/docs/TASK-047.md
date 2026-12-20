---
id: TASK-047
type: Task
title: "Declarative HITL Gate (1/2): pkg/policy Schema (approval_scopes, approval_tools), Inheritance, Clone, RequiresApproval & Unit Tests"
status: todo
priority: P1
parent_id: REQ-015
author: ivk
created_at: 2026-12-20
updated_at: 2026-12-20
tags: [hitl, policy, scopes, validation, clone, unit-tests]
---

# TASK-047: Схема `approval_scopes` и `approval_tools` в `pkg/policy`

Parent: [REQ-015](./REQ-015.md) | ADR: [ADR-013](../../_topics/adr-013-declarative-policy-hitl-gate.md)

## Описание

Расширить `ToolsPolicy` и `EffectiveToolsPolicy` в `pkg/policy` поддержкой декларативных правил HITL (`approval_scopes` и `approval_tools`), включая валидацию glob-паттернов, семантику наследования `defaults -> modules.<id>` с возможностью явного сброса `[]`, глубокое клонирование и метод `RequiresApproval`.

## Объём работ

1. **`pkg/policy/policy.go` и `pkg/policy/scopes.go`:**
   - Добавить `ApprovalScopes []string` (`yaml:"approval_scopes,omitempty"`) и `ApprovalTools []string` (`yaml:"approval_tools,omitempty"`) в `ToolsPolicy`.
   - Добавить `ApprovalScopes []string` и `ApprovalTools []string` в `EffectiveToolsPolicy`.
   - В `validateToolsPolicy` валидировать каждый элемент `ApprovalScopes` через `ValidateScopePattern` и каждый элемент `ApprovalTools` через `ValidateToolPattern`.
   - Обновить `ResolveModuleToolsPolicy` / `ResolveDefaultsToolsPolicy`:
     - `mod.ApprovalScopes != nil` переопределяет `defaults.ApprovalScopes` (включая явный пустой срез `[]string{}`); при `nil` — наследуется от `defaults`;
     - аналогично для `ApprovalTools`.
   - Реализовать `(p EffectiveToolsPolicy) RequiresApproval(rawTool string, effectiveScopes []string) (bool, string)`:
     - проверка `ApprovalTools` (по `rawTool`, возвращает `"tool:" + pattern`);
     - проверка `ApprovalScopes` (по каждому скоупу из `effectiveScopes`, возвращает `"scope:" + pattern`).
   - Убедиться, что `ApplyReadOnlyOverride` сохраняет `ApprovalScopes` и `ApprovalTools`.
2. **`pkg/policy/clone.go`:**
   - Глубоко копировать `ApprovalScopes` и `ApprovalTools` (сохраняя различие между `nil` и non-nil empty `[]string{}`!).
3. **`pkg/policy/policy_test.go`:**
   - Покрыть тест-кейсы `TC-HITL-POL-01`, `TC-HITL-POL-02`, `TC-HITL-POL-03` (валидация паттернов, наследование, явный сброс `[]` на модуле, `Clone()`, `RequiresApproval`, `ApplyReadOnlyOverride`).

## Критерии приёмки

- `go test -race ./pkg/policy/...` полностью зелёные.
- Различие между неуказанным (`nil` → наследуется) и явно пустым (`[]` → сбрасывается на модуле) корректно сохраняется при парсинге YAML и `Policy.Clone()`.
- Существующие `policy.yaml` без `approval_*` полностью обратно совместимы (`RequiresApproval` возвращает `false, ""`).

## Changelog
- **created**: `2026-12-20` — Создана по спецификации [REQ-015](./REQ-015.md).
