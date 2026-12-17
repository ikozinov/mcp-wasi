---
id: TASK-035
type: Task
title: "Embeddable SDK M1 (3/3): Thin internal/mcphost Adapter, Arch Lint / Depguard Enforcement & Embedded Integration E2E"
status: done
priority: P1
parent_id: REQ-011
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [sdk, embed, mcphost, lint, arch-lint, e2e, m1]
---

# TASK-035: Рефакторинг `internal/mcphost` поверх `pkg/engine`, архитектурные линтеры и E2E

Parent: [REQ-011](./REQ-011.md) | Depends on: [TASK-034](./TASK-034.md) | ADR: [ADR-010](../../_topics/adr-010-embeddable-runtime-sdk.md)

## Описание

Перевести `internal/mcphost.Host` на использование `*engine.Engine` (устранить дублирование логики между CLI и SDK), обновить архитектурные и security-линтеры и верифицировать встраиваемость `pkg/engine` сквозным E2E-тестом.

## Объём работ

1. **Рефакторинг `internal/mcphost/host.go`:**
   - Заменить внутреннее управление `slots`, `mwEngine`, `exposedMeta`, `validateNoCollisions`, `filterTools` делегированием в `*engine.Engine`.
   - Сохранить 100% обратную совместимость `mcphost.Config`, `ServeStdio`, `HTTPHandler`, `ServeHTTP`, `ServeListener`, `OnUnregisterSession` -> `engine.CleanupSession`, `notifications/tools/list_changed` через `engine.OnCatalogChanged`, и `_meta.escalate_model`.
   - Обновить `cmd/mcp-wasi/main.go` и `cmd/mcp-wasi/oci.go` на публичные `pkg/bundle`, `pkg/policy`.
2. **Архитектурные линтеры и `depguard`:**
   - Обновить `.go-arch-lint.yml`: зарегистрировать все `pkg/*` компоненты (`pkg_abi`, `pkg_bundle`, `pkg_policy`, `pkg_provider`, `pkg_middleware`, `pkg_engine`) со строгими `mayDependOn`/`canUse` (запрет `mcp-go` и `oras` для всех `pkg/*`, запрет `wazero` везде кроме `runtime`, `middleware`, `wasmlint`, `pkg_engine`).
   - Обновить `.golangci.yml` (`depguard`): добавить правило, запрещающее импорт `github.com/mark3labs/mcp-go` и `oras.land/oras-go/v2` внутри `pkg/**`.
   - Проверить `.golangci-wasm.yml` для `sdk/guest` и `sdk/middleware` после переезда `abi` в `pkg/abi`.
3. **E2E и документация:**
   - Добавить `tests/e2e/embed_test.go`, проверяющий сценарий хост-агента: `CompilationCache` -> два изолированных per-workspace `Engine` (RO-профиль и RW-профиль) -> `HostModule` + подписанный `.mcpw` + `mw-dry-run.mcpwm` -> проверка `idle_timeout` eviction и `AuditSink`.
   - Проверить, что все существующие E2E-тесты (`e2e_test.go`, `middleware_test.go`, `scopes_test.go`, `sqlguard_test.go`, `oci_test.go`, `pilots_test.go`, `slack_test.go`, `snowflake_test.go`, `gitlab_test.go`) проходят без изменений поведения.
   - Обновить `README.md` секцией «Embedding as a Go Library (`pkg/engine`)».

## Критерии приёмки

- `task build`, `task verify-all`, `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) и `go test -race ./...` полностью зелёные.
- `internal/mcphost/host.go` не дублирует маршрутизацию/скоупы/мидлвари и сокращён до транспортного адаптера.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-011](./REQ-011.md) (M1).
