---
id: TASK-049
type: Task
title: "Streaming HTTP Responses (1/3): pkg/abi, internal/wasmlint, internal/httpbridge & internal/runtime Stream Pump"
status: done
priority: P1
parent_id: REQ-016
author: ivk
created_at: 2026-12-24
updated_at: 2026-12-25
tags: [abi, http, streaming, wasmlint, httpbridge, runtime, timeouts, security, tests]
---

# TASK-049: ABI, `wasmlint`, потоковый `httpbridge` и таблица потоков в `internal/runtime`

Parent: [REQ-016](./REQ-016.md) | ADR: [ADR-014](../../_topics/adr-014-streaming-http-response-abi.md)

## Описание

Реализовать хостовую часть потокового чтения HTTP-ответов внутри Tool ABI v1: константы и структуры `pkg/abi`, allowlist в `internal/wasmlint` (только для `.mcpw`), потоковый `Bridge.OpenStream` с ограниченным 64 KiB насосом и тремя независимыми таймаутами в `internal/httpbridge`, а также per-call таблицу потоков с авто-очисткой в `internal/runtime`.

## Объём работ

1. **`pkg/abi/abi.go` и `pkg/abi/abi_test.go`:**
   - Добавить `ImportHTTPOpen = "http_open"`, `ImportHTTPRead = "http_read"`, `ImportHTTPClose = "http_close"`.
   - Добавить `HTTPReadOK = 0`, `HTTPReadEOF = 1`, `HTTPReadTimeout = 2`, `HTTPReadLimitExceeded = 3`, `HTTPReadError = 4`.
   - Добавить `HostCapabilities.HTTPStreaming bool` (`json:"http_streaming,omitempty"`).
   - Добавить `HeadersTimeoutMS`, `TotalTimeoutMS` в `HTTPRequest`.
   - Добавить `HTTPOpenResponse` (`ContentLength int64` **без `omitempty`**).
   - Покрыть `TC-STREAM-ABI-01`.
2. **`internal/wasmlint/wasmlint.go` и тесты:**
   - Добавить `http_open`, `http_read`, `http_close` с точными сигнатурами в `allowedHostImports` (`Check`).
   - Убедиться, что `allowedMiddlewareHostImports` (`CheckMiddleware`) **не изменён** (только `mcpwasi.log`).
   - Покрыть `TC-STREAM-ABI-02`, `TC-STREAM-ABI-03`.
3. **`internal/httpbridge/stream.go` (и рефакторинг общих хелперов из `bridge.go`) + тесты:**
   - Вынести общие шаги валидации URL, auth profile и `checkRedirect` из `Bridge.do`, чтобы избежать дублирования.
   - Реализовать `Bridge.OpenStream(ctx context.Context, req abi.HTTPRequest) (*Stream, abi.HTTPOpenResponse)`:
     - `headers_timeout_ms` (фоллбэк на `timeout_ms`) через `time.AfterFunc`, останавливается сразу после получения заголовков;
     - `total_timeout_ms`, ограниченный родительским `ctx`;
     - возврат `stream_id > 0` и `status_code` для HTTP `4xx`/`5xx`;
     - DLP-скраббинг ошибок открытия;
     - 1 фоновая reader-горутина с единственным 64 KiB буфером (строгий backpressure);
     - `Read(dst []byte, timeout time.Duration) (n int, status uint32, errMsg string)` с мягким неразрушающим `HTTPReadTimeout`, точным префиксом до `max_http_response_mb` перед `HTTPReadLimitExceeded`, UTF-8-безопасным усечением скраббленных ошибок и gzip zip-bomb лимитом;
     - идемпотентный `Close()` с корректной остановкой и join reader-горутины.
   - Покрыть `TC-STREAM-BRIDGE-01..08` и `TC-STREAM-SEC-01..03`, `TC-STREAM-SEC-06`.
4. **`internal/runtime/engine.go`, `internal/runtime/streams.go` и тесты:**
   - Зарегистрировать хост-функции `http_open`, `http_read`, `http_close` в `instantiateHostModule`.
   - Реализовать `httpStreamStore` с встроенным лимитом `max_open_http_streams = 8`, `Put`/`Get`/`Close`/`CloseAll`.
   - Вызывать `streams.CloseAll()` в `defer` при выходе из `callJSONExportLocked` (покрывает `mcp_call_tool`, `mcp_read_resource`, `mcp_init`), а также в `taintLocked` и `Close`.
   - Убедиться, что `HostCapabilities.HTTPStreaming` сохраняется в `savedReq` при taint recovery.
   - Покрыть `TC-STREAM-SEC-04`, `TC-STREAM-SEC-05`.

## Критерии приёмки

- `go test -race ./pkg/abi/... ./internal/wasmlint/... ./internal/httpbridge/... ./internal/runtime/...` зелёные.
- Нет гонок данных и утечек горутин после закрытия или таймаута потоков.
- Существующий `http_request` и `.mcpwm` Zero I/O контракт полностью сохранены.

## Changelog
- **done**: `2026-12-25` — Реализовано и проверено (`go test -race ./pkg/abi/... ./internal/wasmlint/... ./internal/httpbridge/... ./internal/runtime/...`).
- **created**: `2026-12-24` — Создана по спецификации [REQ-016](./REQ-016.md).
