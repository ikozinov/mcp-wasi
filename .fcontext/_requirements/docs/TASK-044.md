---
id: TASK-044
type: Task
title: "Artifact Spill (4/4): Tier-2/3 Reference E2E Conformance Matrix across All 6 Signed .mcpw & 3 Transports, Configs, Docs & Quality Gate"
status: todo
priority: P1
parent_id: REQ-013
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [artifacts, spill, e2e, conformance-tests, fakes, stdio, http-streaming, engine, security, docs, verification]
---

# TASK-044: Сквозная эталонная E2E конформанс-матрица (`tests/e2e/artifacts_test.go`), конфиги, документация и Quality Gate

Parent: [REQ-013](./REQ-013.md) | Depends on: [TASK-042](./TASK-042.md), [TASK-043](./TASK-043.md) | ADR: [ADR-012](../../_topics/adr-012-artifact-spill-and-file-offload.md)

## Описание

Закрыть `REQ-013` сквозной эталонной конформанс-матрицей E2E-тестов на реальных подписанных `.mcpw` бандлах всех 6 примеров (`hello`, `confl-mcp`, `jira-mcp`, `snowflake-mcp`, `gitlab-mcp`, `slack-publisher-mcp`) против локальных фейковых HTTP-серверов во всех трёх режимах запуска (`stdio`, `http-streaming` default + `mcp_resource`, встроенный `pkg/engine` + `FileSpillStore` + чтение файлов из `/work` WASI-песочницей), обновить примеры конфигураций и `README.md`, и пройти полный Quality Gate.

## Объём работ

1. **Единая сквозная эталонная E2E конформанс-матрица (`tests/e2e/artifacts_test.go`):**
   - Поднять локальные `httptest`-фейки для всех 5 сетевых сервисов (Fake Snowflake SQL API v2 с multi-partition gzip + long >4096 cell, Fake Confluence API с бинарным PDF/PNG и большой страницей, Fake Jira API с бинарным вложением и поиском, Fake GitLab API с `.go` + бинарным `.png` + unidiff, Fake Slack API) и упаковать реальные подписанные `.mcpw` всех 6 модулей из `dist/`.
   - **TC-E2E-01 (`stdio` default `backend: none`):** `mcp-wasi run` для каждого примера — 100% стандартный MCP инлайн / `attachment://`, `0` файлов на диске.
   - **TC-E2E-02 (`http-streaming` default `backend: none`):** `mcp-wasi serve --transport http` Gateway со всеми 6 модулями — идентичные схемы, стандартные ответы, `0` файлов на диске.
   - **TC-E2E-03 (`http-streaming` + `backend: mcp_resource`):** `mcp-wasi serve --transport http` с `defaults.spill.backend: "mcp_resource"` — вызовы `snowflake`, `confluence`, `jira`, `gitlab`, `hello` отдают `mcpwasi://artifacts/<id>`, клиент по стандартному MCP `ReadResource` получает байт-в-байт идентичные `.jsonl`/PDF/PNG/исходники (сверка SHA-256), а вторая HTTP-сессия при попытке прочитать чужой URI получает отказ fail-closed (`TC-SEC-08`).
   - **TC-E2E-04 (Embedded Agent Loop `pkg/engine` + `FileSpillStore` + `BindPathVars({"WORK_DIR": ...})` + WASI `/work` reader):**
     - те же самые 6 подписанных `.mcpw` + `mw-sqlguard-snowflake.mcpwm` + WASI FS-читатель (`evil-module.mcpw`, смонтированный на `${WORK_DIR}` как `/work` RO);
     - проверка `snowflake_execute_query` в `ro`-режиме: `.jsonl` записан на диск, в тексте ответа LLM только `/work/.artifacts/...` (нет пути хоста!), WASI-песочница читает файл по `GuestPath` и валидирует каждую JSONL-строку и неусечённую ячейку >4096 рун;
     - проверка `confl-mcp` / `jira-mcp` нативных PDF/PNG (сверка SHA-256, нет `content_base64`);
     - проверка `gitlab-mcp` (`.go`, бинарный `.png`, `.diff`);
     - проверка прозрачного авто-спилла `hello` (по `max_inline_bytes`) и `slack` (по `mode: "always"`);
     - проверка мелкого `SELECT 1` (`mode: "auto"` -> инлайн без файла vs `tools.execute_query.mode: "always"` -> файл);
     - проверка `Engine.CleanupSession` (`TC-SEC-10`: артефакты сессии удалены, пользовательский `/work/notes.txt` и чужая сессия целы).
   - **TC-E2E-05 (`pkg/engine` + Discovery `REQ-012`):** вызов `snowflake_execute_query` через `call_tool` корректно спиллит `.jsonl` и возвращает `CallResult.Artifacts`.
   - **E2E Security Checks:** `TC-SEC-01` (DLP в файле на диске), `TC-SEC-02` (`post_call deny` -> 0 файлов), `TC-SEC-06` / `TC-SEC-07` (`Degrade-to-truncated` vs `MustPersist` `IsError`), `TC-SEC-11` (`--read-only`), `TC-SEC-12` (Zero-FS манифесты).
2. **Обновление конфигураций и документации:**
   - Добавить закомментированный блок `defaults.spill:` и пример `modules.snowflake.spill:` в `configs/policy.example.yaml`.
   - Обновить `README.md`: добавить раздел «Artifact Spill & File Offload (`filesystem` & `mcp_resource`)» с примерами для встроенного агентлупа (`pkg/engine` + `${WORK_DIR}` + `quickjs-mcpw`) и стандартного MCP `Streamable HTTP`.
3. **Полный Quality Gate:**
   - `task build`
   - `task verify-all`
   - `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`)
   - `task test` (`go test -race ./... ./examples/...`)

## Критерии приёмки

- Все 11 эталонных кейсов `TC-EX-01..11`, все 5 сквозных E2E-матриц `TC-E2E-01..05` и все 12 security-кейсов `TC-SEC-01..12` зелёные под `-race`.
- Полный `task build && task verify-all && task check` завершается с кодом `0`.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-013](./REQ-013.md).
