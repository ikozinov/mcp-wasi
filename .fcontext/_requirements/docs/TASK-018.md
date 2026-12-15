---
id: TASK-018
type: Task
title: "Tool Scopes 2/3: Runtime Taint Recovery, Updater Strict Enforcement, MCP Host Annotations & CLI --read-only"
status: done
priority: P1
parent_id: REQ-006
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [scopes, rbac, runtime, updater, mcphost, annotations, cli, security, tests]
---

# TASK-018: Исполнение `Tool Scopes` в `runtime`, `updater`, `mcphost` и CLI (`--read-only`, `inspect`)

Parent: [REQ-006](./REQ-006.md) | Depends on: [TASK-017](./TASK-017.md) | ADR: [ADR-006](../../_topics/adr-006-tool-scopes-and-access-control.md), [ADR-003](../../_topics/adr-003-bundle-and-inplace-update.md)

## Описание

Интегрировать строгую fail-closed проверку скоупов, фильтрацию тулов, передачу `GrantedScopes`, авто-вывод и safety clamping MCP `ToolAnnotations`, а также CLI-флаг `--read-only` и вывод `tools.scopes` в `inspect` по всей цепочке исполнения: `internal/runtime` -> `internal/updater` -> `internal/mcphost` -> `cmd/mcp-wasi`.

## Объём работ

1. **Пакет `internal/runtime` (`engine.go`, `engine_test.go`):**
   - В `Module.Init`: клонировать `req.GrantedScopes` в `m.savedReq.GrantedScopes`, чтобы при автоматическом taint-восстановлении (после `call_timeout`/trap) пересозданный Wasm-инстанс получал исходные `GrantedScopes`.
   - Покрыть тестом в `engine_test.go` (taint recovery сохраняет `GrantedScopes`).
2. **Пакет `internal/updater` (`slot.go`, `slot_test.go`):**
   - В `loadRevision`:
     - Вычислить `grantedScopes := s.cfg.Policy.EffectiveTools.GrantedManifestScopes(b.Manifest.Capabilities.Tools.Scopes)` и передать в `mod.Init(ctx, abi.InitRequest{Config: initCfg, GrantedScopes: grantedScopes})`.
     - После `mod.Describe`: вызвать `policy.ValidateDescribeScopes(b.Manifest, desc)` — при ошибке возвращать stage `"validate_scopes"` (fail-closed на холодном старте, `keep-previous` откат при in-place обновлении).
     - Вычислить `ToolDecisions` для всех тулов и сформировать `EffectiveDescribe` (только разрешённые тулы); при `len(desc.Tools) > 0 && len(effectiveDesc.Tools) == 0` писать `WARN`-лог без падения.
     - Передавать `EffectiveDescribe` в `ValidateTools` и учитывать `EffectiveDescribe` + `EffectiveScopes` в `hashDescribe` (чтобы скрытые write-тулы v2 не вызывали лишний `tools/list_changed`, а смена эффективных скоупов адаптивного тула — вызывала).
   - В `ModuleSlot.CallTool`:
     - До вызова `rev.Module.CallTool` проверять `rev.ToolDecisions[req.Name]`; при отказе логировать `slog.WarnContext(..., "tool_call denied by policy", ...)` и возвращать ошибку/запрет до входа в Wasm.
     - При разрешении записывать `req.GrantedScopes = slices.Clone(decision.EffectiveScopes)`.
   - Обновить `CurrentDescribe()` / добавить `CurrentEffectiveTools()` (или возвращать эффективные `Describe` + карту `EffectiveScopes` в `Revision` и колбэк `OnToolsChanged`).
   - Покрыть тестами в `slot_test.go`: fail-closed при пустом/необъявленном скоупе; `keep-previous` при v2 с необъявленным скоупом; прямой `CallTool` запрещённого тула блокируется до Wasm; передача `EffectiveScopes`; модуль с 0 разрешённых тулов логирует `WARN` и стартует.
3. **Пакет `internal/mcphost` (`host.go`, `host_test.go`):**
   - В `syncServerRegistry`: публиковать только разрешённые тулы и вычислять `mcp.ToolAnnotation` через `deriveMCPAnnotations(tool, effectiveScopes)`:
     - `ReadOnlyHint`: `true` только если все `effectiveScopes` являются read-скоупами (clamp `false`, если гость попытался вернуть `readOnlyHint: true` при наличии non-read скоупа);
     - `DestructiveHint`: `false` для read-only; принудительно `true` для `*:delete`/`delete`; иначе явное значение автора или `false`;
     - `Title`, `IdempotentHint`, `OpenWorldHint`: проброс из `tool.Annotations`.
   - `validateNoCollisions` работает по отфильтрованному набору тулов.
   - Покрыть тестами в `host_test.go`: фильтрация `tools/list` (`ro`, `rw`, `full`, гранулярные скоупы, `allowed_tools`/`denied_tools` по raw-имени при активном `tool_prefix`), проверка `mcp.Tool.Annotations` (включая safety clamping), разрешение коллизии через `denied_tools`.
4. **CLI `cmd/mcp-wasi` (`main.go`, `oci.go`, `cli_test.go`):**
   - Добавить флаг `--read-only` (default `false`) в `runSingle` (`mcp-wasi run`) и `runServe` (`mcp-wasi serve`), вызывающий `pol.ApplyReadOnlyOverride()`.
   - В `printInspectHuman` (`cmd/mcp-wasi/oci.go`) добавить вывод `tools.scopes: %v`.
   - Покрыть тестами в `cli_test.go`: `--read-only` на `run` и `serve`, вывод `tools.scopes` в `inspect` (text и `--json`).

## Критерии приёмки

- `go test -race ./internal/runtime/... ./internal/updater/... ./internal/mcphost/... ./cmd/mcp-wasi/...` полностью зелёные (с обновлёнными тестовыми фикстурами из `TASK-019` или временными валидными манифестами в тестах).
- `task lint` полностью зелёный.
- Запрещённый политикой тул гарантированно не появляется в `tools/list` и не попадает в Wasm при прямом `tools/call`.

## Changelog

- **done**: `2026-12-15` — Реализовано и верифицировано (`go test -race`, `task lint`, `task verify-all`).
- **created**: `2026-12-15` — Создана по спецификации [REQ-006](./REQ-006.md).
