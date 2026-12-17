---
id: TASK-033
type: Task
title: "Embeddable SDK M1 (1/3): Public Contract Packages (pkg/abi, pkg/bundle, pkg/policy, pkg/provider, pkg/middleware)"
status: todo
priority: P1
parent_id: REQ-011
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [sdk, embed, abi, bundle, policy, provider, middleware, m1]
---

# TASK-033: Публичные контракты (`pkg/abi`, `pkg/bundle`, `pkg/policy`, `pkg/provider`, `pkg/middleware`)

Parent: [REQ-011](./REQ-011.md) | ADR: [ADR-010](../../_topics/adr-010-embeddable-runtime-sdk.md)

## Описание

Выделить стабильные, чистые от `mcp-go` и `oras` публичные пакеты контрактов в `pkg/` без дублирования кода, а также добавить программные методы загрузки/клонирования политик и конфигурации ленивого старта `.mcpw`.

## Объём работ

1. **`pkg/abi` (перенос из `internal/abi`):**
   - Перенести `abi.go`, `scopes.go`, `middleware.go` и их тесты в `pkg/abi` (0 внешних зависимостей).
   - Обновить импорты в `sdk/guest`, `sdk/middleware` и внутренних пакетах `internal/*`.
2. **`pkg/bundle` (перенос из `internal/bundle`):**
   - Перенести `manifest.go`, `bundle.go`, `middleware.go`, `keys.go` и тесты в `pkg/bundle`.
   - Убедиться, что единственная внешняя зависимость — `gopkg.in/yaml.v3`.
3. **`pkg/policy` (перенос из `internal/policy` + расширения):**
   - Перенести парсер, валидатор, `scopes.go`, `domain.go`, `keys.go`, `capdiff.go`, `middleware.go` в `pkg/policy`.
   - Добавить `ParseBytes(raw []byte, baseDir string, opts LoadOptions) (*Policy, error)` и перевести `LoadWithOptions` поверх него.
   - Добавить `(*Policy).Clone() *Policy` (глубокое копирование).
   - Добавить `(*Policy).BindPathVars(vars map[string]string) (*Policy, error)` со строгой подстановкой `${VAR}` исключительно в `fs.mounts[].host_path` (fail-closed при нераскрытых плейсхолдерах и path traversal).
   - Добавить поля `init_mode` (`"eager"` | `"lazy"`, дефолт `"eager"`) и `idle_timeout` (`"0s"` по умолчанию) в `Defaults` и `ModuleLimits` -> `EffectiveLimits`; обновить `ApplyEagerInitOverride()`.
   - Добавить unit-тесты на `ParseBytes`, `Clone`, `BindPathVars` (валидные, нераскрытые `${...}`, попытка инъекции в `bundle`/`secrets`/`domains`) и `init_mode`/`idle_timeout`.
4. **`pkg/provider` (перенос из `internal/provider` + `MapProvider`):**
   - Перенести `Provider`, `ChainProvider`, `EnvProvider`, `StaticConfigProvider`, `ScopedResolver`, `BuildFromPolicy` в `pkg/provider`.
   - Добавить публичный потокобезопасный `MapProvider` (удобно для передачи секретов из хост-приложений без `os.Setenv`) и `BuildWithExtras(specs, extras, logger)`.
5. **`pkg/middleware` (выделение публичных хуков из `internal/middleware/hooks.go`):**
   - Вынести публичные pluggable-интерфейсы и базовые реализации (`ApprovalHandler`, `ApprovalRequest`, `ApprovalDecision`, `FailClosedApprovalHandler`, `AuditSink`, `AuditEvent`, `SlogAuditSink`, `ResponseCache`, `NoopCache`, `CacheKeyInput`, `StepFingerprint`, `BuildCacheKey`, `WorkspaceSpillStore`, `SpillRequest`, `NoopSpillStore`) в `pkg/middleware` (0 внешних зависимостей).
   - `internal/middleware` (пул, слот, Onion Pipeline `Engine`, `StateStore`, `builtin`) использует типы из `pkg/middleware`.

## Критерии приёмки

- Все существующие и новые тесты проходят: `go test -race ./pkg/... ./internal/... ./sdk/...`.
- Ни один из новых пакетов `pkg/*` не импортирует `wazero`, `mcp-go` или `oras`.
- Полная обратная совместимость существующих `policy.yaml` и CLI-команд `mcp-wasi`.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-011](./REQ-011.md) (M1).
