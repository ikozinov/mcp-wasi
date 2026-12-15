---
id: TASK-017
type: Task
title: "Tool Scopes 1/3: ABI v1, Guest SDK, Bundle/OCI Manifest & Policy Engine (ro/rw/full, AND-Scopes, EvaluateTool)"
status: done
priority: P1
parent_id: REQ-006
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [scopes, rbac, abi, guest, bundle, oci, policy, security, tests]
---

# TASK-017: Фундамент `Tool Scopes` — `internal/abi`, `sdk/guest`, `internal/bundle`, `internal/oci`, `internal/policy`

Parent: [REQ-006](./REQ-006.md) | ADR: [ADR-006](../../_topics/adr-006-tool-scopes-and-access-control.md), [ADR-001](../../_topics/adr-001-guest-host-abi.md), [ADR-004](../../_topics/adr-004-quality-testing-linting.md)

## Описание

Реализовать обратно совместимые расширения ABI v1, Guest SDK, формата подписанного `manifest.yaml`, OCI `ArtifactConfig` и движка политик `internal/policy` для OAuth/RBAC-скоупов тулов, шорткатов `mode: ro | rw | full`, адаптивных `OptionalScopes`, `denied_scopes` / `allowed_tools` / `denied_tools` и строгого fail-closed валидатора `ValidateDescribeScopes`.

## Объём работ

1. **Пакет `internal/abi` (`abi.go`, `scopes.go`, `scopes_test.go`):**
   - Добавить `ToolAnnotations` (`Title`, `ReadOnlyHint`, `DestructiveHint`, `IdempotentHint`, `OpenWorldHint` с `omitempty`).
   - Расширить `ToolSpec` полями `Scopes []string`, `OptionalScopes []string`, `Annotations *ToolAnnotations` (без смены `abi.Version = 1`).
   - Расширить `InitRequest` и `CallToolRequest` полем `GrantedScopes []string` (`json:"granted_scopes,omitempty"`).
   - Реализовать `ValidateScope`, `IsReadScope`, `IsWriteScope`, `IsDeleteScope` (грамматика `^[a-z][a-z0-9_-]*(:[a-z][a-z0-9_-]*)?$`, макс. 128 байт) + тесты.
2. **Пакет `sdk/guest` (`server.go`, `server_test.go`):**
   - Реэкспортировать `ToolAnnotations = abi.ToolAnnotations`.
   - В `Server.Init` сохранять копию `req.GrantedScopes` до вызова `s.initHandler`, добавить методы `Server.GrantedScopes() []string` и `Server.HasScope(scope string) bool`.
   - В `CallRequest` добавить `GrantedScopes []string` и `HasScope(scope string) bool`; в `Server.CallTool` заполнять из `req.GrantedScopes` с fallback на `s.GrantedScopes()`.
   - Покрыть юнит-тестами (`Init` + `HasScope`, `CallTool` с явными и fallback скоупами).
3. **Пакет `internal/bundle` (`manifest.go`, `bundle.go`, `bundle_test.go`):**
   - Добавить `ToolsCapability{Scopes []string}` в `Capabilities` (`yaml:"tools,omitempty"`).
   - В `validateManifestFields` валидировать все записи `Capabilities.Tools.Scopes` через `abi.ValidateScope` и запрещать дубликаты.
   - Покрыть тестами в `bundle_test.go` (валидные скоупы, wildcard в манифесте -> ошибка, дубликат -> ошибка, верхний регистр/пробелы -> ошибка).
4. **Пакет `internal/oci` (`types.go`, `client.go`, `oci_test.go`):**
   - Добавить `ArtifactToolsCapability{Scopes []string}` в `ArtifactCapabilities` и заполнять его в `artifactConfigFromBundle`.
   - В `verifyConfigConsistency` проверять совпадение отсортированных `cfg.Capabilities.Tools.Scopes` и `b.Manifest.Capabilities.Tools.Scopes`.
   - Добавить тесты в `oci_test.go`: `Inspect` возвращает `tools.scopes` без скачивания слоя; `Pull` отклоняет подменённые `tools.scopes` в OCI `config`.
5. **Пакет `internal/policy` (`policy.go`, `scopes.go`, `capdiff.go`, `policy_test.go`):**
   - Добавить `ToolsPolicy` (`mode`, `allowed_scopes`, `denied_scopes`, `allowed_tools`, `denied_tools`) и `EffectiveToolsPolicy` (включая `ReadOnlyOverride`) в `Defaults` и `ModulePolicy`.
   - Реализовать валидацию (взаимоисключительность `mode` и `allowed_scopes`, проверка `ValidateScopePattern` и `ValidateToolPattern`), раскрытие `ro` (`["read", "*:read"]`), `rw` (`["read", "*:read", "write", "*:write"]`), `full` (`["*"]`), дефолт `ro` и наследование `defaults.tools` -> `modules.<id>.tools`.
   - Реализовать `(*Policy).ApplyReadOnlyOverride()` (строго монотонное сужение).
   - Реализовать `(EffectiveToolsPolicy).ScopeAllowed`, `GrantedManifestScopes`, `EvaluateTool` (AND-семантика, `deny > allow`, `OptionalScopes`), `ValidateDescribeScopes` (строгий fail-closed: пустые `Scopes`, необъявленные скоупы, дубликаты, пересечение `Scopes` и `OptionalScopes`).
   - В `CheckCapabilities` дополнительно валидировать `manifest.Capabilities.Tools.Scopes` без отказа при частичном гранте скоупов.
   - Покрыть табличными тестами все ветки и граничные случаи в `policy_test.go`.

## Критерии приёмки

- `go test -race ./internal/abi/... ./sdk/guest/... ./internal/bundle/... ./internal/oci/... ./internal/policy/...` полностью зелёные.
- `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) полностью зелёный.
- Все новые типы в `internal/abi` обратно совместимы с ABI v1 (`omitempty`).

## Changelog

- **done**: `2026-12-15` — Реализовано и верифицировано (`go test -race`, `task lint`, `task verify-all`).
- **created**: `2026-12-15` — Создана по спецификации [REQ-006](./REQ-006.md).
