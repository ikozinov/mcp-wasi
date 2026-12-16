---
id: TASK-032
type: Task
title: "Slack 2/2: Policy/Taskfile/CI/README Integration & E2E Tests with Fake Slack Web API"
status: todo
priority: P1
parent_id: REQ-010
author: ivk
created_at: 2026-12-16
updated_at: 2026-12-16
tags: [slack, e2e, policy, taskfile, ci, ghcr, readme, bearer-auth, verification]
---

# TASK-032: Интеграция `slack-publisher-mcp` в `policy`, `Taskfile.yml`, CI, `README.md` и E2E-тесты

Parent: [REQ-010](./REQ-010.md) | Depends on: [TASK-031](./TASK-031.md)

## Описание

Интегрировать `examples/slack-publisher-mcp` в конвейер сборки, подписи, верификации и GHCR-публикации (`configs/policy.example.yaml`, `configs/policy.ghcr.yaml`, `Taskfile.yml`, `.github/workflows/ci.yml`), обновить `README.md` и добавить сквозные хостовые E2E-тесты (`tests/e2e/slack_test.go`) на Fake Slack Web API с использованием production-манифеста.

## Объём работ

1. **Конфигурация политик (`configs/policy.example.yaml`, `configs/policy.ghcr.yaml`):**
   - Добавить модуль `slack` (`bundle: "../dist/slack-publisher-mcp.mcpw"`, `enabled: false`, `tool_prefix: "slack_"`, `tags: ["messaging", "messaging:slack"]`, `tools.allowed_scopes: ["messages:write"]`).
   - Настроить `config`: `SLACK_API_URL` (`from_provider: "SLACK_API_URL"`, `value: "https://slack.com/api"`), опциональные `SLACK_DEFAULT_CHANNEL`, `SLACK_ALLOWED_CHANNELS`, `SLACK_MAX_TEXT_LEN` (`from_provider: "SLACK_MAX_TEXT_LEN"`, `value: "4000"`).
   - Настроить Zero-Exposure `secrets.slack_bot_token` (`from_provider: "SLACK_BOT_TOKEN"`, `expose_to_guest: false`) и `http.auth_profiles.slack` (`type: "bearer"`, `token_secret: "slack_bot_token"`, `allowed_domains: ["slack.com"]`).
   - Задать `limits`: `max_memory_mb: 64`, `call_timeout: "45s"`, `max_http_response_mb: 4`.
2. **Автоматизация (`Taskfile.yml`):**
   - Добавить `build-slack` (`dist/slack-publisher-mcp.wasm` с `-ldflags="-s -w"`).
   - Включить `slack-publisher-mcp` в `pack-all` (`dist/slack-publisher-mcp.mcpw`), `verify-all` (`--module slack`), `lint-wasm`, `vulncheck`, `test` и `push-all`.
   - Добавить `run-slack` (`mcp-wasi run --policy {{.POLICY_FILE}} --module slack`).
3. **CI/CD (`.github/workflows/ci.yml`):**
   - Добавить `build-slack` в шаг сборки job `publish-ghcr` и запись `slack-publisher-mcp|slack-publisher-mcp.wasm|examples/slack-publisher-mcp|slack|Minimalist Slack channel message publisher MCP server (WASI)` в массив `BUNDLES`.
4. **Документация (`README.md`):**
   - Добавить пример подключения `slack` в `mcp-wasi run` (env-переменные `SLACK_BOT_TOKEN`, `SLACK_DEFAULT_CHANNEL`, `SLACK_ALLOWED_CHANNELS`, опциональные `SLACK_API_URL` и `SLACK_MAX_TEXT_LEN`).
   - Описать настройку Slack Bot (`chat:write`), необходимость `tools.allowed_scopes: ["messages:write"]` поверх дефолтного `ro` и работу `--read-only`.
   - Добавить `oci://ghcr.io/ikozinov/mcp-wasi/slack-publisher-mcp:1.0.0` в список опубликованных бандлов.
5. **Сквозные хостовые E2E-тесты (`tests/e2e/slack_test.go`):**
   - Использовать **production-манифест `examples/slack-publisher-mcp/manifest.yaml`** напрямую.
   - Fake Slack Web API на `httptest.NewServer` (`POST /api/chat.postMessage`).
   - Проверить в обоих режимах (`mcp-wasi run` stdio и `mcp-wasi serve` Streamable HTTP с префиксом `slack_`):
     - Zero-Exposure Bearer Auth: на Fake Slack приходит `Authorization: Bearer <SLACK_BOT_TOKEN>`, токен отсутствует в ответах тула и stderr-логах.
     - Канал по умолчанию (`SLACK_DEFAULT_CHANNEL`) и явный `channel` из `SLACK_ALLOWED_CHANNELS`; блокировка неразрешённого канала без исходящего HTTP-запроса; режим без `SLACK_ALLOWED_CHANNELS`.
     - Авторазбиение длинного сообщения (в т.ч. кириллица) с `SLACK_MAX_TEXT_LEN` на последовательные `chat.postMessage` по границе слов: 1-й чанк без `thread_ts`, чанки `2..N` с `thread_ts == first.ts`, и возврат `thread_ts` и всех `ts`.
     - Обработка `429 Too Many Requests` с `Retry-After: 1` -> успешная доставка со второй попытки.
     - Контроль скоупов (`REQ-006`): при `defaults.tools.mode: "ro"` (или с флагом `--read-only`) `post_message` скрыт и заблокирован; при `allowed_scopes: ["messages:write"]` доступен с ожидаемыми `ToolAnnotations`.
     - Fail-closed проверка `domain_from_config`: запуск с `SLACK_API_URL` вне `http.allowed_domains` завершается ошибкой `capability_diff` до запуска Wasm.

## Критерии приёмки

- `task build` собирает и подписывает `dist/slack-publisher-mcp.mcpw`.
- `task verify-all` успешно верифицирует `dist/slack-publisher-mcp.mcpw` (Ed25519, SHA-256, `wasmlint`, Capability Diff с `domain_from_config` против `configs/policy.example.yaml`).
- `task check` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`, `go test -race ./...` включая `tests/e2e/slack_test.go`) полностью зелёный.

## Changelog

- **created**: `2026-12-16`
- **updated**: `2026-12-16` — Добавлена E2E-проверка `thread_ts == first.ts` для чанков `2..N`.
