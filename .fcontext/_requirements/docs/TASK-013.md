---
id: TASK-013
type: Task
title: "GitLab 3/3: Policy/Taskfile/README Integration & E2E Tests with Fake GitLab API v4"
status: done
priority: P1
parent_id: REQ-004
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [gitlab, e2e, policy, taskfile, readme, header-auth, verification]
---

# TASK-013: Интеграция `gitlab-mcp` в `policy.example.yaml`, `Taskfile.yml`, `README.md` и E2E-тесты

Parent: [REQ-004](./REQ-004.md) | Depends on: [TASK-011](./TASK-011.md), [TASK-012](./TASK-012.md)

## Описание

Интегрировать `examples/gitlab-mcp` в конвейер сборки, подписи и верификации (`Taskfile.yml`, `configs/policy.example.yaml`), обновить `README.md` с примером подключения (включая заметку про self-hosted GitLab и `header`/`bearer` профили) и добавить сквозные хостовые E2E-тесты (`tests/e2e/gitlab_test.go`) на Fake GitLab API v4.

## Объём работ

1. **Конфигурация `configs/policy.example.yaml`:**
   - Добавить модуль `gitlab` (`bundle: "../dist/gitlab-mcp.mcpw"`, `enabled: true`, `tool_prefix: "gitlab_"`), Zero-Exposure `auth_profile: gitlab` (`type: "header"`, `header_name: "PRIVATE-TOKEN"`, `token_secret: "gitlab_pat"`), конфиги (`GITLAB_API_URL` с `from_provider: "GITLAB_API_URL"` и fallback `value: "https://gitlab.com"`, опциональные `GITLAB_DEFAULT_PER_PAGE: "50"` и `GITLAB_MAX_FILE_KB: "1024"`) и лимиты (`max_memory_mb: 128`, `call_timeout: "60s"`, `max_http_response_mb: 32`).
2. **Автоматизация `Taskfile.yml`:**
   - Добавить `build-gitlab` (`dist/gitlab-mcp.wasm` с `-ldflags="-s -w"`).
   - Включить `gitlab-mcp` в `pack-all` (`dist/gitlab-mcp.mcpw`), `verify-all` (`mcp-wasi verify --bundle dist/gitlab-mcp.mcpw --policy configs/policy.example.yaml --module gitlab`) и `test`.
   - Добавить `run-gitlab` (`mcp-wasi run --policy configs/policy.example.yaml --module gitlab`).
3. **Документация `README.md`:**
   - Добавить пример конфигурации `gitlab` для `mcp-wasi run` (`GITLAB_PERSONAL_ACCESS_TOKEN`, `GITLAB_API_URL`) и краткую инструкцию по переключению на self-hosted GitLab (и `bearer` при необходимости) через `configs/policy.yaml` без пересборки `.mcpw`.
4. **Сквозные хостовые E2E-тесты (`tests/e2e/gitlab_test.go`):**
   - Использовать **production-манифест `examples/gitlab-mcp/manifest.yaml`** напрямую (упаковывая `dist/gitlab-mcp.wasm` с реальным манифестом — подтверждает работу `domain_from_config` без подмены манифеста в тестах).
   - Fake GitLab REST API v4 на `httptest.NewServer`.
   - Проверка в обоих режимах (`mcp-wasi run` stdio и `mcp-wasi serve` Streamable HTTP с префиксом `gitlab_`):
     - Zero-Exposure `type: "header"`: на Fake GitLab приходит `PRIVATE-TOKEN: <PAT>`, при этом значение PAT отсутствует в ответах тулов и stderr-логах.
     - Zero-Exposure `type: "bearer"` на том же `.mcpw` бандле: на Fake GitLab приходит `Authorization: Bearer <PAT>` и отсутствует заголовок `PRIVATE-TOKEN`.
     - `get_merge_request`: числовой ID (`"42"`), путь с подгруппами (`"group/subgroup/project"`) и URL-кодированный путь (`"group%2Fsubgroup%2Fproject"`).
     - `get_merge_request_diffs`: пагинация (`page=1`, `per_page=2`, `unidiff=true`), проверка `items`, `next_page`, `total_pages`, `total_items`.
     - `get_file_contents`: текстовый файл с `ref` (base64 -> plain text), `404 Not Found`, отклонение бинарного файла и файла сверх `GITLAB_MAX_FILE_KB`.
     - `list_merge_request_discussions`: пагинация и структура `items`.
     - Self-hosted fail-closed проверка `domain_from_config`: запуск с `GITLAB_API_URL`, указывающим на домен вне `http.allowed_domains`, завершается ошибкой `capability_diff` до запуска Wasm.

## Критерии приёмки

- `task build` собирает и подписывает `dist/gitlab-mcp.mcpw`.
- `task verify-all` успешно верифицирует `dist/gitlab-mcp.mcpw` (Ed25519, SHA-256, `wasmlint`, Capability Diff с `domain_from_config` против `configs/policy.example.yaml`).
- `task check` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`, `go test -race ./...` включая `tests/e2e/gitlab_test.go`) полностью зелёный.

## Changelog

- **created**: `2026-12-14 22:05`
- **done**: `2026-12-14 22:26` — Интегрирован модуль `gitlab` в `configs/policy.example.yaml`, `Taskfile.yml`, `README.md`, добавлены сквозные E2E-тесты `tests/e2e/gitlab_test.go` (на production `manifest.yaml`), пройдены `task build`, `task verify-all` и полный Quality Gate.
