---
id: TASK-023
type: Task
title: "Middleware 4/4: Example examples/mw-dry-run (.mcpwm), evil-mw Fixture, Policy/Taskfile/README, E2E Tests & Quality Gate"
status: todo
priority: P1
parent_id: REQ-007
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [middleware, examples, mcpwm, fixtures, e2e, docs, taskfile, verification]
---

# TASK-023: Эталонная Wasm-мидлварь `examples/mw-dry-run`, фикстура `evil-mw`, конфиги, E2E и Quality Gate

Parent: [REQ-007](./REQ-007.md) | Depends on: [TASK-020](./TASK-020.md), [TASK-021](./TASK-021.md), [TASK-022](./TASK-022.md) | ADR: [ADR-007](../../_topics/adr-007-middleware-subsystem.md), [ADR-004](../../_topics/adr-004-quality-testing-linting.md)

## Описание

Создать эталонную Wasm-мидлварь `examples/mw-dry-run` (`.mcpwm` с подписанным `config.json`), полноценную тестовую фикстуру `internal/testutil/testdata/evil-mw` для проверки всех режимов отказа и пула, обновить `Taskfile.yml`, `configs/policy.example.yaml`, `configs/policy.ghcr.yaml`, `README.md`, добавить сквозные E2E-тесты в `tests/e2e/middleware_test.go` и пройти полный Quality Gate.

## Объём работ

1. **Тестовая фикстура `internal/testutil/testdata/evil-mw` (`main.go`):**
   - Реализует все 3 хука (`filter_tools`, `pre_call`, `post_call`) поверх `sdk/middleware` с управляемыми сценариями через конфиг/аргументы:
     - `filter_tools`: скрытие тула, изменение описания, попытка подделать `readOnlyHint: true` (для проверки clamping в хосте);
     - `pre_call`: `continue` + `mutated_args`, `deny`, `require_approval` (с `ApprovalContext`), `respond`, `state_patch`, `add_taints`, `audit`, `hints`, переполнение квоты стейта, бесконечный цикл (`call_timeout` + poisoning), OOM (`max_memory_mb` + poisoning), рост памяти выше `recycle_memory_mb` (проверка recycling);
     - `post_call`: `mutated_content`, `deny`, невалидный `require_approval` в `post_call` (проверка контракта), запись вызовов/исходов (`call_origin`) в `mw_state`.
2. **Эталонная Wasm-мидлварь `examples/mw-dry-run` (`go.mod`, `manifest.yaml`, `config.json`, `main.go`, `main_test.go`):**
   - Подключается в `go.work`; собирается `GOOS=wasip1 GOARCH=wasm -buildmode=c-shared`, пакуется с подписанным `config.json` через `mcp-wasi pack --kind middleware`.
   - В `pre_call` при `enabled: true` перехватывает вызовы, формирует структурированный план действия с `prefix` из конфига, возвращает `respond` + `effects.audit` (без запуска реального инструмента).
   - Покрыта табличными офлайн unit-тестами (`main_test.go`).
3. **Интеграция в `Taskfile.yml`, `configs/`, `README.md` и линтеры:**
   - `Taskfile.yml`: добавить сборку `evil-mw.wasm` в `build-fixtures`, сборку и подпись `dist/mw-dry-run.mcpwm` в `build`/`pack-all`, проверку `verify-all`, `lint-wasm` и `vulncheck` для `sdk/middleware` и `examples/mw-dry-run`, `test` для `./examples/mw-dry-run/...`.
   - `configs/policy.example.yaml` и `configs/policy.ghcr.yaml`: добавить закомментированные примеры секций `context:`, `middlewares:` (`kill_switch`, `mw-dry-run.mcpwm`) и `pipeline:`.
   - `README.md`: документировать подсистему мидлварей (`.mcpwm`, `builtin:`, `pipeline:`, `failure_policy`, Zero I/O, `Warm Instance Pool`, CLI `pack --kind middleware` / OCI).
4. **Сквозные E2E-тесты (`tests/e2e/middleware_test.go`):**
   - `mcp-wasi serve` (Streamable HTTP) с `builtin: kill_switch` + `mw-dry-run.mcpwm` + `evil-mw.mcpwm` + `confl-mcp.mcpw` / `hello.mcpw`:
     - проверка `filter_tools` на `tools/list` и сохранность clamping `readOnlyHint`/`destructiveHint` из `REQ-006`;
     - `dry-run` short-circuit (`respond`) на `confluence_add_comment` без HTTP-запроса к Fake Confluence + отработка внешнего `post_call` аудита с `call_origin: "respond"`;
     - `require_approval` возвращает структурированный `APPROVAL_REQUIRED` без запуска инструмента;
     - горячее обновление `mw-dry-run.mcpwm` с переподписанным `config.json` (изменение `prefix` или `enabled: false`) без разрыва MCP-сессии + `keep-previous` откат при подсовывании битого `.mcpwm`;
     - проверка `trusted_headers`: при `enabled: false` заголовки `X-MCP-Roles`/`X-MCP-Model-Tier` игнорируются; при `enabled: true` маршрутизируют мидлварь;
     - проверка ленивого старта по умолчанию vs `--eager-init`: бандл `evil-mw` с падающим `mw_init` (но валидной подписью) стартует в `lazy`-режиме, если не вызывается, и падает на старте fail-closed при `--eager-init`;
     - OCI цикл `push` -> `inspect` (проверка `Kind: middleware`, `ConfigSHA256`, `Hooks`) -> `verify` -> `pull` для `.mcpwm`.
5. **Полный Quality Gate:**
   - Прогнать `task build-fixtures`, `task build`, `task verify-all`, `task check` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`, `go test -race ./...`).

## Критерии приёмки

- `dist/mw-dry-run.mcpwm` собирается, подписывается и проходит `task verify-all`.
- `task check` полностью зелёный (0 lint/arch/wasm/vuln ошибок, все unit, компонентные и E2E тесты зелёные под `-race`).
- Ядро готово к подключению диалектного `mw-sqlguard` в следующей спецификации (`REQ-008`) без изменения ABI и хоста.

## Changelog

- **created**: `2026-12-15` — Создана по спецификации [REQ-007](./REQ-007.md).
