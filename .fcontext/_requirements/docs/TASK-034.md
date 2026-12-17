---
id: TASK-034
type: Task
title: "Embeddable SDK M1 (2/3): Transport-Agnostic pkg/engine, Shared CompilationCache, Lazy .mcpw + Idle Eviction & HostModule Native Tools"
status: done
priority: P1
parent_id: REQ-011
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [sdk, embed, engine, wazero, lazy-init, idle-evict, host-tools, m1]
---

# TASK-034: Транспорт-независимый `pkg/engine`, общий `CompilationCache`, ленивый `.mcpw` и `HostModule`

Parent: [REQ-011](./REQ-011.md) | Depends on: [TASK-033](./TASK-033.md) | ADR: [ADR-010](../../_topics/adr-010-embeddable-runtime-sdk.md)

## Описание

Реализовать главный встраиваемый фасад `pkg/engine` без зависимости от `mark3labs/mcp-go`: общий управляемый `CompilationCache` + `DescribeCache`, ленивую инстанциацию `.mcpw` с вытеснением по `idle_timeout`, поддержку нативных Go-тулов (`HostModule`) в едином Onion Pipeline и полный цикл маршрутизации/скоупов/мидлварей.

## Объём работ

1. **Управляемый `CompilationCache` (`pkg/engine/cache.go`, `internal/runtime`, `internal/middleware`):**
   - Добавить `engine.CompilationCache` (`NewCompilationCache()`, `NewCompilationCacheWithDir(dir)`, `Close(ctx)`) и внутренний потокобезопасный `DescribeCache` (ключ `bundleSHA256` -> `abi.DescribeResponse`).
   - Пробросить опциональный `wazero.CompilationCache` в `internal/runtime.Config` и `internal/middleware.PoolConfig` (при `nil` сохраняется прежний дефолт).
2. **Ленивый `.mcpw` и вытеснение по `idle_timeout` (`internal/updater/slot.go`):**
   - Добавить поддержку `EffectiveLimits.InitMode == "lazy"` в `ModuleSlot.LoadInitial`:
     - полный fail-closed static pre-flight (Ed25519, SHA-256, `wasmlint`, `CheckCapabilities`, `CheckResolvedCapabilities`);
     - при попадании `bundleSHA256` в `DescribeCache` Wasm-инстанс на старте не создаётся; при промахе выполняется одноразовый probe (`Describe` + `Init` + `Close`) с записью в кеш;
     - проверка `ValidateDescribeScopes` и `ValidateTools` выполняется всегда fail-closed на старте.
   - При первом `CallTool` / `ReadResource` лениво создавать `runtime.Module` + `mcp_init` под синхронизацией ревизии.
   - При `IdleTimeout > 0` закрывать `runtime.Module` после периода простоя (если `inFlight == 0`), безопасно пересоздавая его при следующем обращении.
   - Покрыть компонентным тестом в `internal/updater/slot_test.go` (с `-race`): ленивый старт -> вызов -> idle eviction -> повторный вызов -> конкурентные вызовы в момент вытеснения -> in-place update.
3. **Транспорт-независимый `pkg/engine` (`engine.go`, `host_module.go`, `engine_test.go`):**
   - Реализовать `Engine`, `Config`, `ToolDescriptor`, `ResourceTemplateDescriptor`, `CallRequest`, `CallResult`, `HostModule`, `HostModuleBinding`.
   - Перенести из `internal/mcphost` в `pkg/engine` всю транспорт-независимую оркестрацию:
     - выбор модулей (`ModeGateway` / `ModeSingle`), `tool_prefix`, валидация отсутствия коллизий (включая `HostModules` <-> `.mcpw`!);
     - вычисление `EffectiveScopes` и safety clamping `abi.ToolAnnotations` (вынести чистую функцию `DeriveAnnotations` без `mcp-go`);
     - `ListTools(ctx, sessionID, meta)` с `EnsureAllLatest`, `middleware.Engine.FilterTools` и повторным clamping;
     - `CallTool(ctx, req)` с прогоном через `middleware.Engine.ExecuteCall` как для `.mcpw`, так и для `HostModule`, возвратом `CallOrigin`, `EscalateModel`, `AuditTags`, `DurationMS`;
     - `ListResourceTemplates`, `ReadResource`, `CleanupSession`, `OnCatalogChanged`, `Close`.
   - Написать компонентные тесты (`pkg/engine/engine_test.go` с `-race`):
     - запуск `.mcpw` (`hello` + `evil-module`) + `HostModule` + `.mcpwm` (`mw-dry-run`, `builtin: kill_switch`) в одном `Engine`;
     - два per-workspace `Engine` с общим `CompilationCache` и разными `/work` директориями (проверка строгой WASI FS-изоляции и попадания в `DescribeCache`);
     - проверка, что `HostModule` подчиняется `ro`/`rw` скоупам, `kill_switch` и `filter_tools`.

## Критерии приёмки

- `go test -race ./pkg/engine/... ./internal/updater/... ./internal/runtime/...` зелёные.
- `go list -deps ./pkg/engine` не содержит `github.com/mark3labs/mcp-go` и `oras.land/oras-go/v2`.
- В режиме `lazy` + общий `CompilationCache` второе рабочее пространство (workspace) поднимается без повторной компиляции Wasm и без удержания линейной памяти до первого `CallTool`.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-011](./REQ-011.md) (M1).
