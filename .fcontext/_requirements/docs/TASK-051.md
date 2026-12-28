---
id: TASK-051
type: Task
title: "Streaming HTTP Responses (3/3): pkg/engine & updater Wiring, evil-module Tools, E2E Suite, Docs & Quality Gate"
status: done
priority: P1
parent_id: REQ-016
author: ivk
created_at: 2026-12-24
updated_at: 2026-12-25
tags: [engine, updater, evil-module, e2e, streaming, docs, quality-gate]
---

# TASK-051: Интеграция в `pkg/engine` / `internal/updater`, E2E-матрица и Quality Gate

Parent: [REQ-016](./REQ-016.md) | ADR: [ADR-014](../../_topics/adr-014-streaming-http-response-abi.md)

## Описание

Включить объявление `HostCapabilities.HTTPStreaming = true` в `pkg/engine` и `internal/updater`, добавить тестовые streaming-тулы в `evil-module`, написать сквозные E2E-тесты (`tests/e2e/http_streaming_test.go`) со сценариями SSE, мягкого таймаута, обрыва соединения и утечки потоков, обновить `README.md` и пройти полный Quality Gate.

## Объём работ

1. **`pkg/engine/engine.go` и `internal/updater/slot.go`:**
   - Выставить `HTTPStreaming: true` в формируемом `abi.HostCapabilities` для `.mcpw` модулей (и убедиться, что `cloneHostCapabilities` копирует новое поле).
2. **`internal/testutil/testdata/evil-module/main.go`:**
   - Добавить инструменты для проверки:
     - потокового чтения SSE/chunked с ранним `Close`;
     - чтения через `ReadWithTimeout` с возвратом частичного результата при `ErrReadTimeout` или продолжением ожидания;
     - намеренного «забывания» `http_close` (проверка хостового `defer` auto-close);
     - попытки открыть 9 потоков подряд (проверка `max_open_http_streams = 8`).
   - Расширить существующий тест `HostCapabilities` для проверки `HTTPStreaming` до и после taint recovery.
3. **`tests/e2e/http_streaming_test.go`:**
   - Покрыть `TC-STREAM-E2E-01..04` на собранном подписанном `.mcpw` и локальном `httptest` сервере с `Flusher`, контролируемыми паузами, принудительным закрытием соединения (hijack/drop), ответами `4xx`/`5xx`, gzip и cross-host редиректом.
4. **`README.md`:**
   - Кратко задокументировать поддержку потоковых HTTP-ответов, трёхуровневую модель таймаутов и нюанс совместимости пересобранных с новым `wasmhttp` `.mcpw` бандлов (требуют обновлённый хост; старые бандлы остаются совместимы с новым хостом).
5. **Quality Gate:**
   - Прогнать `task build`, `task verify-all`, `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) и `go test -race ./...`.

## Критерии приёмки

- Все тест-кейсы `TC-STREAM-E2E-01..04` и полный `go test -race ./...` зелёные.
- `task lint` и `task verify-all` проходят без ошибок.
- Документация отражает поведение `HTTPStreaming`, таймауты и совместимость `.mcpw`.

## Changelog
- **done**: `2026-12-25` — Реализовано и проверено (`task build`, `task verify-all`, `task lint`, `TestE2EHTTPStreaming -race`, `go test ./tests/e2e/...`).
- **created**: `2026-12-24` — Создана по спецификации [REQ-016](./REQ-016.md).
