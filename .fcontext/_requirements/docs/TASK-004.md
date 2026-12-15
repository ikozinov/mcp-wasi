---
id: TASK-004
type: Task
title: "M4: Safe In-Place Update Engine (OnCall Stat Trigger, Shadow Warm-up, Drain & Keep-Previous)"
status: done
priority: P0
parent_id: REQ-001
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [m4, updater, hotswap, rollback]
---

# TASK-004: M4 — Движок безопасного In-Place обновления

Parent: [REQ-001](./REQ-001.md) | ADR: [ADR-003](../../_topics/adr-003-bundle-and-inplace-update.md)

## Описание

Реализовать `internal/updater` — центральную фичу проекта: управление жизненным циклом модулей (`ModuleSlot`), быструю проверку изменения файла `.mcpw` при каждом вызове (`OnCallStatTrigger`), безопасный shadow warm-up, атомарное переключение, graceful drain старого инстанса и автоматический откат `keep-previous` при любых сбоях обновления.

## Объём работ

1. **Интерфейс `UpdateTrigger` и `ModuleSlot` (`internal/updater`):**
   - Холодный старт (`LoadInitial(ctx)`): строгий **fail-closed** — ошибка подписи, SHA-256, Capability Diff или `init`/`describe` прерывает загрузку модуля.
   - `EnsureLatest(ctx)` (вызывается перед `CallTool`, `ListTools`, `ReadResource`):
     - быстрый путь: `os.Stat` совпадает с `(lastModTime, lastSize)` -> возврат без блокировки на запись;
     - singleflight обновление под `updateMu`: чтение файла, вычисление `bundle_sha256`, сравнение с `active.BundleSHA256` и `lastRejectedSHA256`;
     - пайплайн: `bundle.OpenAndVerify` -> `policy.CheckCapabilities` -> shadow `runtime.Instantiate` (`_initialize` + `mcp_abi_version` + `mcp_init` + `mcp_describe`) -> callback `ValidateTools(newDescribe)` (для проверки коллизий в Gateway);
     - атомарная подмена `active = v2`;
     - фоновый Graceful Drain для `v1` (ожидание завершения in-flight запросов через refcount/`WaitGroup` с `drain_timeout`, затем `v1.Close()`);
     - если хэш `tools`/`resource_templates` изменился -> вызов callback `OnToolsChanged(moduleID, newDescribe)`.
   - Обработка ошибок обновления (**всегда `keep-previous`**):
     - при любой ошибке верификации, политики, старта или коллизии имён `v1` остаётся активной;
     - ошибка логируется через `slog` с деталями (`module`, `bundle_sha256`, `stage`, `error`);
     - `lastRejectedSHA256` сохраняется, чтобы повторные вызовы не тратили CPU на тот же невалидный файл.
2. **In-flight учёт и корректное закрытие:**
   - `Acquire()` / `Release()` на активной ревизии инстанса гарантируют, что `v1` не будет закрыта, пока выполняется текущий `CallTool`.
   - `Close(ctx)` при остановке хоста корректно дренирует и закрывает все активные и draining ревизии.

## Критерии приёмки

- Компонентный тест (`go test -race`) live-обновления `hello v1.0.0 -> v2.0.0` в `t.TempDir()`: во время работы без перезапуска хоста атомарно заменяем `.mcpw`, следующий вызов `CallTool` выполняется уже на `v2.0.0`, а callback `OnToolsChanged` срабатывает при добавлении нового инструмента в `v2`.
- Компонентный тест параллельного in-flight drain (`-race`): медленный вызов на `v1` успешно завершается, пока новый вызов уже переключился и отработал на `v2`, после чего `v1` корректно закрывается.
- Компонентный тест `keep-previous` на 4 типа сбоев: (1) битый tar.gz, (2) неверная подпись Ed25519, (3) эскалация прав в `manifest.yaml` (новый домен), (4) ошибка в `mcp_init` в `v2` — во всех 4 случаях `v1` продолжает работать, ошибка залогирована, повторный вызов не перекомпилирует отклонённый SHA-256.
- Компонентный тест холодного старта с невалидным бандлом: возвращается ошибка (fail-closed).
- `task check` полностью зелёный.

## Changelog

- **created**: `2026-12-14 17:41`
