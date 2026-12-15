---
id: TASK-016
type: Task
title: "OCI 3/3: E2E Tests (Fake OCI + Live In-Place Update), Taskfile/README & Live GHCR Demo (ikozinov)"
status: done
priority: P1
parent_id: REQ-005
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-15
tags: [oci, e2e, ghcr, demo, inplace-update, taskfile, readme, verification]
---

# TASK-016: Сквозные E2E-тесты OCI, документация и живая демонстрация на `ghcr.io/ikozinov`

Parent: [REQ-005](./REQ-005.md) | Depends on: [TASK-014](./TASK-014.md), [TASK-015](./TASK-015.md) | ADR: [ADR-005](../../_topics/adr-005-oci-bundle-distribution.md)

## Описание

Закрыть сквозное E2E-покрытие жизненного цикла `.mcpw` через OCI-реестр (включая живое безопасное in-place обновление `v1 -> v2` через `mcp-wasi pull` поверх работающего `mcp-wasi serve`), обновить `README.md` и `Taskfile.yml`, пройти полный Quality Gate (`task check`) и провести живую демонстрацию на GitHub Container Registry (`ghcr.io/ikozinov/mcp-wasi/...`) с реальными модулями из `dist/` (`hello.mcpw` и `gitlab-mcp.mcpw`).

## Объём работ

1. **Сквозные хостовые E2E-тесты (`tests/e2e/oci_test.go`):**
   - Поднять локальный Fake OCI Distribution v2 Registry (в `tests/e2e`, с Nexus-strict валидацией).
   - Прогнать полный бинарный цикл `bin/mcp-wasi`:
     1. `pack` для `hello` (`v1.0.0`) и `hello-v2` (`v2.0.0`).
     2. `push` обеих версий в Fake Registry (`--policy`).
     3. `inspect --json` (проверка полей `name`, `version`, `key_id`, `wasm_sha256`, `manifest`/`layer` digest).
     4. `verify --bundle oci://... --policy ... --module hello`.
     5. `pull --policy` версии `v1.0.0` в локальный путь и проверка байтового совпадения с исходным `.mcpw`.
     6. Запуск `bin/mcp-wasi serve` (Streamable HTTP) на скачанном файле и MCP-вызов инструмента `v1`.
     7. `pull --policy` версии `v2.0.0` поверх того же файла -> вызов MCP без рестарта подтверждает бесшовный in-place своп `v1 -> v2` через `OnCallStatTrigger`.
     8. Негативный сценарий: `push` бандла, подписанного недоверенным ключом -> `pull --policy` отклоняет обновление, локальный файл `v2` не повреждён, работающий `serve` продолжает обслуживать `v2`.
2. **Документация и автоматизация (`README.md`, `Taskfile.yml`):**
   - Добавить в `README.md` секцию **Distributing `.mcpw` via OCI Registries (GHCR / Docker Hub / Nexus / Harbor)** с примерами `push`, `inspect`, `verify --bundle oci://...`, `pull`, авторизацией через `docker login` / `--password-stdin` / `MCP_WASI_REGISTRY_*` и примечанием о корпоративном `--ca-file`.
   - При необходимости добавить вспомогательные задачи в `Taskfile.yml` (не ломая существующие `build`, `verify-all`, `check`).
3. **Full Quality Gate:**
   - Выполнить `task build`, `task verify-all`, `task check` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`, `go test -race ./...`) — все проверки зелёные.
4. **Живая демонстрация на GitHub Container Registry (`ghcr.io/ikozinov`):**
   - Использовать активную учётную запись `gh` (`ikozinov`, скоуп `write:packages`) с передачей токена исключительно через `stdin` (`--password-stdin`).
   - Опубликовать реальные бандлы из `dist/`:
     - `dist/hello.mcpw` -> `oci://ghcr.io/ikozinov/mcp-wasi/hello:1.0.0`
     - `dist/gitlab-mcp.mcpw` -> `oci://ghcr.io/ikozinov/mcp-wasi/gitlab-mcp:1.0.0`
   - Выполнить `mcp-wasi inspect` на обеих ссылках (демонстрация чтения capabilities и `key_id` без загрузки Wasm).
   - Выполнить `mcp-wasi verify --bundle oci://ghcr.io/ikozinov/mcp-wasi/... --policy configs/policy.example.yaml --module ...` для обоих модулей.
   - Выполнить `mcp-wasi pull` (по тегу для `hello:1.0.0` и по immutable `@sha256:...` digest для `gitlab-mcp`) в `/tmp/mcp-wasi-demo/`, сверить `shasum -a 256` с `dist/*.mcpw` и выполнить живой вызов MCP-тула на скачанном `hello.mcpw`.
   - Зафиксировать результаты и digests в финальном отчёте пользователю (пакеты остаются приватными в `ghcr.io/ikozinov`).

## Критерии приёмки

- `tests/e2e/oci_test.go` и весь `task check` полностью зелёные.
- Реальные бандлы `hello` и `gitlab-mcp` успешно опубликованы, проинспектированы, удалённо верифицированы и скачаны (байт-в-байт) из `ghcr.io/ikozinov/mcp-wasi/...`, а скачанный `hello.mcpw` успешно отработал живой MCP-запрос.

## Changelog

- **created**: `2026-12-14 22:30`
- **done**: `2026-12-15`
