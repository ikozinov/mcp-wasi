---
id: TASK-041
type: Task
title: "Artifact Spill (1/4): Tool & Middleware ABI v1, sdk/guest Helpers, DLP Scrubbing, Runtime Taint Recovery & Policy spill: Schema"
status: todo
priority: P1
parent_id: REQ-013
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [artifacts, spill, abi, guest, dlp, runtime, policy, pathvars, unit-tests]
---

# TASK-041: Фундамент ABI v1, `sdk/guest`, DLP-скраббинг артефактов, Runtime и политика `spill:`

Parent: [REQ-013](./REQ-013.md) | ADR: [ADR-012](../../_topics/adr-012-artifact-spill-and-file-offload.md)

## Описание

Заложить обратно совместимые контракты Tool ABI v1 / Middleware ABI v1, гостевые хелперы в `sdk/guest`, DLP-очистку артефактов и восстановление `HostCapabilities` при taint recovery в `internal/runtime`, а также декларативную секцию `spill:` с поддержкой `BindPathVars` в `pkg/policy`.

## Объём работ

1. **`pkg/abi` (`abi.go`, `middleware.go` + тесты):**
   - Добавить константы `ArtifactKindData`, `ArtifactKindText`, `ArtifactKindBinary`.
   - Добавить `HostCapabilities` (`ArtifactSink bool`, `MaxInlineBytes int`) и опциональное поле `HostCapabilities *HostCapabilities` в `InitRequest` и `CallToolRequest`.
   - Добавить `Artifact` (`Name`, `MIMEType`, `Kind`, `Text`, `DataBase64`, `MustPersist`, `Metadata`) и поле `Artifacts []Artifact` в `CallToolResponse`.
   - Добавить `MWArtifactMeta` и `Artifacts []MWArtifactMeta` в `MWCallEnvelope` (`pkg/abi/middleware.go`).
   - Юнит-тесты обратной совместимости JSON (старые запросы/ответы без новых полей декодируются без ошибок; `omitempty` не засоряет wire-формат при пустых значениях).
2. **`sdk/guest` (`server.go` + `server_test.go`):**
   - Реэкспортировать `HostCapabilities`, `Artifact` и константы `ArtifactKind*`.
   - Сохранять `HostCapabilities` из `InitRequest` в `Server` (под `s.mu`), пробрасывать эффективный `HostCapabilities` в `CallRequest` (с переопределением из `CallToolRequest.HostCapabilities`).
   - Добавить методы `CallRequest.SupportsArtifactSink()`, `CallRequest.MaxInlineBytes()`, `Server.HostCapabilities()` и конструкторы `DataArtifact`, `TextArtifact`, `BinaryArtifact`, `TextResultWithArtifacts`.
   - Покрыть юнит-тестами (в т.ч. `GOOS=wasip1 GOARCH=wasm` линтинг).
3. **`internal/dlp` и `internal/runtime`:**
   - Расширить `dlp.Scrubber.ScrubResponse` и `runtime.Module.scrubToolResponse`: очищать `Artifacts[i].Name`, `Artifacts[i].Text`, все значения `Artifacts[i].Metadata` и текстовые/JSON/XML `DataBase64` (при валидном UTF-8 — декодировать, очистить и перекодировать).
   - В `runtime.Module.Init` клонировать `req.HostCapabilities` в `m.savedReq`, чтобы после OOM/trap/timeout taint recovery модуль получал те же `HostCapabilities`.
   - Компонентные тесты DLP (включая `TC-SEC-01` на уровне `dlp` и `runtime`) и тест taint recovery `HostCapabilities`.
4. **`pkg/policy` (`spill.go`, `policy.go`, `pathvars.go`, `clone.go` + `policy_test.go`):**
   - Добавить `SpillBackend` (`none` | `mcp_resource` | `filesystem`), `SpillMode` (`auto` | `always` | `never`), `SpillPolicy`, `ToolSpillOverride`, `EffectiveSpillPolicy`.
   - Поддержать `defaults.spill` и `modules.<id>.spill` с наследованием и строгой валидацией диапазонов (`max_inline_bytes`, `preview_bytes`, `max_file_bytes`, `max_session_bytes`, `resource_ttl`, `guest_prefix`, `host_dir`).
   - Расширить `Policy.BindPathVars(vars)` на `defaults.spill.host_dir` и `modules.<id>.spill.host_dir` (с проверкой `..`, запретом побега из `firstRoot`, проверкой существования корневой директории `${WORK_DIR}` при допустимости отсутствующего листового `.artifacts`).
   - Обновить `Policy.Clone()` для глубокого копирования `Spill` (включая `Tools` map).
   - Табличные тесты валидации, наследования, `Clone` и `BindPathVars` (включая adversarial traversal `${WORK_DIR}/../escape`).

## Критерии приёмки

- Все существующие тесты зелёные (0 регрессий при `spill` не указан).
- `go test -race ./pkg/abi/... ./sdk/guest/... ./internal/dlp/... ./internal/runtime/... ./pkg/policy/...` и `task lint` (`lint-go`, `lint-arch`, `lint-wasm`) проходят без ошибок.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-013](./REQ-013.md).
