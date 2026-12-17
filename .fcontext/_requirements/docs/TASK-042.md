---
id: TASK-042
type: Task
title: "Artifact Spill (2/4): FileSpillStore & MCPResourceSpillStore, Pipeline/Engine/MCPHost Integration & Security Adversarial Tests"
status: todo
priority: P1
parent_id: REQ-013
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [artifacts, spill, filesystem, mcp-resource, middleware, engine, mcphost, security, tests]
---

# TASK-042: Встроенные сторы `FileSpillStore` / `MCPResourceSpillStore`, интеграция в `middleware`, `pkg/engine` и `internal/mcphost`

Parent: [REQ-013](./REQ-013.md) | Depends on: [TASK-041](./TASK-041.md) | ADR: [ADR-012](../../_topics/adr-012-artifact-spill-and-file-offload.md)

## Описание

Реализовать два готовых zero-vendor стора артефактов в `pkg/middleware` (`FileSpillStore` и `MCPResourceSpillStore`) с политикой `Degrade-to-truncated` / `MustPersist` и автоочисткой сессий, интегрировать их в `internal/middleware`, `pkg/engine` и `internal/mcphost`, а также закрыть все security/adversarial кейсы `TC-SEC-01..11`.

## Объём работ

1. **Контракты и форматер в `pkg/middleware` (`spill.go`, `spill_format.go`):**
   - Добавить `SpillRule`, `PersistedArtifact`, `SpillResult`, интерфейсы `ArtifactSpillStore`, `SessionCleanupSpillStore`, `ResourceReadableSpillStore`; обратно совместимо расширить `SpillRequest` (`RawTool`, `Meta`, `Rule`).
   - Реализовать единую логику выбора кандидатов (`Artifacts` vs прозрачный авто-спилл `Content`, авто-определение `.json`/`.txt` и картинок `image/*`), UTF-8-безопасное усечение превью и форматирование структурированного блока `[Saved artifacts]` (строго без `HostPath`!).
2. **`FileSpillStore` (`pkg/middleware/spill_fs.go`):**
   - `NewFileSpillStore(FileSpillConfig)` с `os.OpenRoot(HostDir)`, безопасной санитизацией `<session_slug>/<module_slug>/<call_slug>-<sanitized_name>`, атомарной записью (`temp + rename`, `0600`, `0700`), маппингом `HostDir -> GuestPrefix`.
   - Потокобезопасный учёт квот (`MaxFileBytes`, `MaxSessionBytes`), откат частичных файлов при ошибке, `Degrade-to-truncated` (при `MustPersist == false`) vs `IsError: true` (при `MustPersist == true`).
   - `CleanupSession(sessionID)` — удаление строго `<session_slug>` внутри `os.Root` и сброс счётчика квоты.
3. **`MCPResourceSpillStore` (`pkg/middleware/spill_resource.go`):**
   - Ограниченный по байтам и `TTL` in-memory стор с криптостойкими ID (`crypto/rand`, 128 bit hex), URI `mcpwasi://artifacts/<id>`, шаблоном `mcpwasi://artifacts/{artifact_id}`.
   - Жёсткая проверка владельца `sessionID` в `ReadResource(ctx, sessionID, uri)` (fail-closed на чужую сессию), `Degrade-to-truncated` vs `MustPersist`, `CleanupSession(sessionID)`.
4. **Интеграция в `internal/middleware/pipeline.go`:**
   - Формирование лёгких `[]abi.MWArtifactMeta` в `MWCallEnvelope.Artifacts` перед `post_call` (без копирования бинарных тел).
   - Пропуск спилла при `IsError: true` (в т.ч. `post_call deny`) с очисткой `Artifacts`.
   - Сохранение pre-spill ответа в `ResponseCache.Set` до вызова `SpillStore` (чтобы cache hit в новой сессии спиллился в её собственный workspace).
   - Поддержка как нового `ArtifactSpillStore`, так и legacy `WorkspaceSpillStore`; запись `spill_count`/`spill_bytes`/`spill_degraded` в `AuditEvent.Tags`; проброс `Artifacts` и `SpillWarning` в `ExecuteResult`.
5. **Интеграция в `pkg/engine` и `internal/mcphost`:**
   - В `pkg/engine`: автосборка `FileSpillStore`/`MCPResourceSpillStore` из `policy.yaml` (если `cfg.WorkspaceSpillStore == nil`) + защитный `fallbackResourceStore` для `MustPersist` при `backend: none`.
   - Проброс `HostCapabilities` в `ModuleSlot` (`mcp_init` и `CallTool`) и в `HostModule.CallTool`.
   - Расширение `engine.CallResult` полями `Artifacts []pkgmw.PersistedArtifact` и `SpillWarning string` (включая сохранение при вызове через Discovery `call_tool`).
   - Добавление `Engine.ReadResourceForSession(ctx, sessionID, uri)`, публикация `ResourceTemplate()` от `MCPResourceSpillStore` в `ListResourceTemplates`, вызов `CleanupSession` на сторе из `Engine.CleanupSession` и закрытие в `Engine.Close`.
   - В `internal/mcphost/host.go`: перевод `makeResourceHandler()` на `h.eng.ReadResourceForSession(ctx, resolveSessionID(ctx), req.Params.URI)`.
6. **Компонентные и Security/Adversarial тесты (`pkg/middleware/spill_test.go`, `pkg/engine/spill_test.go`, `internal/mcphost/host_test.go`):**
   - Покрыть эталонные кейсы `TC-SEC-01`..`TC-SEC-11` (DLP zero-leak, `post_call deny`, `MWArtifactMeta` на 8 MiB артефакте, path traversal / NUL / symlink escape, zero host-path leak, quota `Degrade-to-truncated` vs `MustPersist`, кросс-сессионная изоляция `mcp_resource`, `ResponseCache` per-session spill, `CleanupSession` без удаления пользовательских файлов, RO-режим, `call_tool` Discovery).

## Критерии приёмки

- `pkg/engine` и `pkg/middleware` сохраняют 0 зависимостей от `mark3labs/mcp-go` и `oras-go` (`.go-arch-lint.yml` зелёный).
- Все новые и существующие тесты проходят с `-race`, `task lint` зелёный.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-013](./REQ-013.md).
