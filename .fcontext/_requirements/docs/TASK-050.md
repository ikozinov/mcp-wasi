---
id: TASK-050
type: Task
title: "Streaming HTTP Responses (2/3): sdk/guest OpenHTTP/HTTPStream & Automatic wasmhttp Streaming with Fallback"
status: done
priority: P1
parent_id: REQ-016
author: ivk
created_at: 2026-12-24
updated_at: 2026-12-25
tags: [guest-sdk, wasmhttp, http, streaming, timeouts, fallback, unit-tests]
---

# TASK-050: Гостевой SDK (`sdk/guest` и `sdk/guest/wasmhttp`)

Parent: [REQ-016](./REQ-016.md) | ADR: [ADR-014](../../_topics/adr-014-streaming-http-response-abi.md)

## Описание

Реализовать гостевые привязки для `http_open`, `http_read`, `http_close`, высокоуровневую обёртку `guest.HTTPStream` с поддержкой мягкого `ErrReadTimeout`, а также автоматическое переключение `sdk/guest/wasmhttp` на потоковое чтение при `HostCapabilities.HTTPStreaming == true` (с прозрачным fallback на `http_request`).

## Объём работ

1. **`sdk/guest/exports_wasm.go` и `sdk/guest/exports_stub.go`:**
   - Добавить `//go:wasmimport mcpwasi http_open`, `http_read`, `http_close` (и соответствующие stub-функции для не-wasm сборок / юнит-тестов).
   - Проверить корректный pinning буфера `dst` во время `http_read` (чтобы Go GC не переместил/не собрал слайс).
2. **`sdk/guest/http_stream.go` и `sdk/guest/server.go` (+ тесты):**
   - Добавить `SupportsHTTPStreaming() bool` (отражает текущие `HostCapabilities.HTTPStreaming`).
   - Определить `ErrReadTimeout` (реализует `net.Error`: `Timeout() == true`, `Temporary() == true`) и `ErrResponseLimitExceeded`.
   - Реализовать `OpenHTTP(req abi.HTTPRequest) (*HTTPStream, error)` и `HTTPStream`:
     - поля `StatusCode`, `Headers`, `ContentLength`;
     - `Read(p []byte) (int, error)` (учитывает `SetReadDeadline` или дефолт без idle-таймаута);
     - `ReadWithTimeout(p []byte, d time.Duration) (int, error)`;
     - `SetReadDeadline(t time.Time) error`;
     - идемпотентный `Close() error`.
   - Покрыть `TC-STREAM-SDK-01`, `TC-STREAM-SDK-02`.
3. **`sdk/guest/wasmhttp/client.go` (+ тесты):**
   - Добавить опции `WithHeadersTimeout(time.Duration)`, `WithReadTimeout(time.Duration)`, `WithTotalTimeout(time.Duration)` (сохранив `WithTimeout` для обратной совместимости).
   - В `Transport.RoundTrip` автоматически вызывать `guest.OpenHTTP` при `guest.SupportsHTTPStreaming() == true` и возвращать реальный потоковый `resp.Body` (`io.ReadCloser`, также реализующий `ReadWithTimeout` и `SetReadDeadline`), с прозрачным fallback на `guest.DoHTTP` (`http_request`) при `false`.
   - Исправить настройку `http.Client.Timeout` в `wasmhttp.NewClient`, чтобы он не обрывал долгие потоки чтения тела преждевременно при заданных потоковых опциях (применять `http.Client.Timeout` только когда задана обратная совместимость без потоковых таймаутов или как `TotalTimeout`).
   - Корректно прокидывать `ContentLength` (`-1` для chunked/SSE, `0` для пустого ответа).
   - Покрыть `TC-STREAM-SDK-03`, `TC-STREAM-SDK-04`, `TC-STREAM-SDK-05`.

## Критерии приёмки

- `go test -race ./sdk/guest/...` зелёные.
- `GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared` успешно собирается для гостевых модулей.
- `wasmhttp.NewClient()` автоматически стримит при `HTTPStreaming: true` и корректно откатывается на `http_request` при `false`.

## Changelog
- **done**: `2026-12-25` — Реализовано и проверено (`go test -race ./sdk/guest/...` и сборка `wasip1/wasm`).
- **created**: `2026-12-24` — Создана по спецификации [REQ-016](./REQ-016.md).
