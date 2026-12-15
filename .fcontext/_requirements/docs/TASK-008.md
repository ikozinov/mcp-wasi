---
id: TASK-008
type: Task
title: "Snowflake 1/3: Context-aware WASI WithNanosleep in internal/runtime + Sleep Timeout Tests"
status: done
priority: P1
parent_id: REQ-003
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [snowflake, runtime, wazero, wasi, nanosleep, security]
---

# TASK-008: Context-aware WASI `WithNanosleep` в `internal/runtime`

Parent: [REQ-003](./REQ-003.md) | ADR: [ADR-001](../../_topics/adr-001-guest-host-abi.md)

## Описание

Включить безопасную поддержку WASI `nanosleep` / `poll_oneoff` в `internal/runtime/engine.go`, чтобы Wasm-модули (в частности, `examples/snowflake-mcp` при поллинге `HTTP 202`) могли выполнять реальные паузы `time.Sleep(...)` без busy-spin, но при этом не могли обойти или затянуть хостовый `call_timeout`.

## Объём работ

1. **Context-aware `WithNanosleep` в `internal/runtime/engine.go`:**
   - Добавить в `runtime.Module` атомарное поле `activeDone atomic.Pointer[<-chan struct{}]` (или обёртку поверх `callCtx.Done()`), которое устанавливается на время выполнения каждого Wasm-вызова (`_initialize`, `mcp_init`, `mcp_call_tool`, `mcp_read_resource`) и сбрасывается в `defer`.
   - Реализовать метод `(m *Module) nanosleep(ns int64)` с `time.NewTimer(time.Duration(ns))` и `select` по `timer.C` и `*donePtr`, обрабатывая `ns <= 0` немедленным возвратом.
   - Передать `.WithNanosleep(m.nanosleep)` в `buildModuleConfig()`.
2. **Расширение тестовой фикстуры `internal/testutil/testdata/evil-module`:**
   - Добавить инструмент `sleep` (принимающий `ms` — миллисекунды сна через `time.Sleep`).
3. **Компонентные тесты (`internal/runtime/engine_test.go`):**
   - Тест реального сна: вызов `sleep` на `80ms` занимает не менее `60ms` (подтверждает, что `nanosleep` не является no-op).
   - Тест прерывания по `call_timeout`: вызов `sleep` на `5000ms` при `CallTimeout: 150ms` прерывается за `<= 1s` ошибкой таймаута, а следующий нормальный вызов успешно отрабатывает на пересозданном инстансе.

## Критерии приёмки

- `task build-fixtures` и `go test -race ./internal/runtime/...` зелёные.
- `task check` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`, `test -race`) полностью зелёный.
- ABI v1 и `internal/wasmlint` не нарушаются.

## Changelog

- **created**: `2026-12-14 21:40`
- **done**: `2026-12-14` — Реализован context-aware `WithNanosleep` в `internal/runtime/engine.go`, добавлен инструмент `sleep` в `evil-module` и тесты `TestModuleNanosleepAndTimeoutRecovery` в `internal/runtime/engine_test.go`.
