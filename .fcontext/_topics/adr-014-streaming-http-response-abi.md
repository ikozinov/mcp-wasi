---
type: ADR
title: "ADR-014: Потоковое чтение HTTP-ответов в Tool ABI v1 (http_open / http_read / http_close)"
status: accepted
created_at: 2026-12-24
updated_at: 2026-12-24
tags: [adr, abi, http, streaming, sse, wasm, wasip1, wazero, guest-sdk, timeouts]
---

# ADR-014: Потоковое чтение HTTP-ответов в Tool ABI v1 (`http_open` / `http_read` / `http_close`)

## Контекст

В текущем Tool ABI v1 ([ADR-001](./adr-001-guest-host-abi.md)) хостовый мост `internal/httpbridge` выполняет исходящие запросы через единственный импорт `mcpwasi.http_request`, буферизуя тело ответа целиком до EOF (`io.ReadAll(io.LimitReader(resp.Body, b.maxResponseBytes+1))`) и возвращая его гостю в виде JSON с `body_base64` через `hostBufStore` + `read_host_buf`.

Такая модель не справляется со сценариями долгих или частично доставленных HTTP-ответов («что-то пришло, но не до конца»):

1. **Полная потеря уже полученных байт при обрыве или таймауте.** Если upstream передал часть ответа (например, первые строки NDJSON/SSE или половину отчёта), а затем подвис или закрыл соединение, `io.ReadAll` возвращает ошибку и хост отбрасывает весь префикс.
2. **Невозможность работы с SSE / chunked stream и ранней остановки.** Гость не может читать ответ по мере поступления и не может закрыть поток до EOF (например, после получения нужного события или строки).
3. **Оверхед по памяти и CPU.** Весь ответ целиком буферизуется на хосте, кодируется в base64 (+33%), оборачивается в JSON и полностью копируется в линейную память Wasm до начала разбора.

При этом сам вызов инструмента MCP (`mcp_call_tool`) остаётся синхронным request/response; задача ограничивается направлением **Upstream → Host → Guest** (стриминг HTTP-ответов внутрь Wasm).

Связано с [ADR-001](./adr-001-guest-host-abi.md), [ADR-002](./adr-002-security-secrets-providers.md), [ADR-007](./adr-007-middleware-subsystem.md), [ADR-012](./adr-012-artifact-spill-and-file-offload.md) и спецификацией [REQ-016](../_requirements/docs/REQ-016.md).

---

## 1. Архитектурные решения

### 1.1. Аддитивное расширение Tool ABI v1 (без перехода на ABI v2)

- Версия `mcp_abi_version()` остаётся равной `1`.
- Существующий импорт `mcpwasi.http_request` сохраняется без изменений для полной обратной совместимости с ранее собранными `.mcpw` бандлами.
- В `pkg/abi.HostCapabilities` добавляется флаг `HTTPStreaming bool` (`json:"http_streaming,omitempty"`), который хост объявляет в `InitRequest` и `CallToolRequest` (и сохраняет при taint recovery в `internal/runtime`, аналогично `ArtifactSink` из `ADR-012`).
- В модуль хост-импортов `mcpwasi` добавляются 3 новых функции (разрешаются в `internal/wasmlint.Check` для tool-модулей; для `.mcpwm` мидлварей инвариант Zero I/O остаётся неизменным — разрешён **только** `mcpwasi.log`):

| Импорт (модуль `mcpwasi`) | Сигнатура Wasm | Назначение |
|---|---|---|
| `http_open` | `(reqPtr, reqLen uint32) -> (packed uint64)` | Читает `HTTPRequest` JSON (аддитивно расширен опциональными `headers_timeout_ms` и `total_timeout_ms`; `timeout_ms` служит фоллбэком для `headers_timeout_ms`), выполняет проверки политики, подстановку Zero-Exposure Auth и редиректы, дожидается **только** заголовков ответа. Кладёт `HTTPOpenResponse` JSON во временный `hostBufStore` и возвращает `(uint64(bufHandle) << 32) \| uint64(respLen)` для чтения через существующий `read_host_buf`. |
| `http_read` | `(streamID, dstPtr, dstLen, timeoutMS uint32) -> (packed uint64)` | Читает сырые байты тела прямо в линейную память гостя `[dstPtr:dstPtr+n]` (**без JSON и base64 на каждый чанк**). Возвращает `packed = (uint64(status) << 32) \| uint64(n)` через `abi.PackPtrLen(status, n)`. |
| `http_close` | `(streamID uint32) -> ()` | Идемпотентное закрытие потока: отменяет контекст потока, закрывает `resp.Body`, останавливает и дожидается фоновую reader-горутину, освобождает слот. |

**Контракт `HTTPOpenResponse`:**
```json
{
  "stream_id": 1,
  "status_code": 200,
  "headers": { "Content-Type": ["text/event-stream"] },
  "content_length": -1,
  "error": ""
}
```
- Поле `content_length` намеренно **без `omitempty`**, чтобы отличать неизвестную длину (`-1`, chunked/SSE) от пустого ответа (`0`).
- HTTP `4xx` / `5xx` считаются успешным открытием потока: хост возвращает `stream_id > 0`, `status_code` и `headers`, чтобы гость мог потоково прочитать тело ошибки.
- Ошибки политики, транспорта, авторизации или `headers_timeout_ms` возвращают `stream_id: 0` и скраббленный `error`.

### 1.2. Кодирование статусов `http_read`

Возвращаемое значение `packed = (uint64(status) << 32) | uint64(n)`:

| Код | Константа | Значение `n` и содержимое `dstPtr[:n]` | Состояние потока |
|---:|---|---|---|
| `0` | `HTTPReadOK` | `n > 0` байт тела ответа | Открыт |
| `1` | `HTTPReadEOF` | `n >= 0` финальных байт хвоста (может быть `0` или `> 0`) | Достигнут чистый EOF |
| `2` | `HTTPReadTimeout` | `n == 0`; истёк per-call `timeoutMS` | **Открыт и пригоден для повторного `http_read`!** |
| `3` | `HTTPReadLimitExceeded` | Скраббленный UTF-8 текст ошибки (безопасно усечённый по границе руны к `dstLen`) | Лимит `max_http_response_mb` превышен |
| `4` | `HTTPReadError` | Скраббленный UTF-8 текст ошибки (сетевой обрыв, неверный handle, отмена контекста; усечение по границе руны) | Ошибка; ранее прочитанные байты сохранены у гостя |

> При `timeoutMS == 0` per-read idle-таймаут не устанавливается: `http_read` ждёт данных, EOF, ошибки либо истечения `total_timeout_ms` / `call_timeout`.

### 1.3. Поток выполнения (Sequence Diagram)

```mermaid
sequenceDiagram
    participant Guest as Wasm Guest (sdk/guest / wasmhttp)
    participant Runtime as wazero Runtime (Stream Table)
    participant Bridge as httpbridge.Bridge
    participant Up as Upstream HTTP/SSE

    Guest->>Runtime: http_open(reqPtr, reqLen)
    Runtime->>Bridge: OpenStream(ctx, req)
    Bridge->>Bridge: validateTargetURL + applyAuthProfile + checkRedirect
    Bridge->>Up: HTTP Request (headers_timeout_ms via time.AfterFunc)
    Up-->>Bridge: 200 OK + Headers (chunked/SSE)
    Bridge-->>Runtime: streamID=1 + bounded 64 KiB pump
    Runtime-->>Guest: (bufHandle, respLen)
    Guest->>Runtime: read_host_buf(bufHandle, dst, len)
    Runtime-->>Guest: HTTPOpenResponse JSON

    loop Инкрементальное чтение
        Guest->>Runtime: http_read(1, dstPtr, dstLen, timeoutMS)
        alt Данные пришли вовремя
            Up-->>Bridge: chunk (<= 64 KiB backpressure)
            Runtime-->>Guest: (HTTPReadOK, n) + raw bytes in dstPtr[:n]
        else Подвисание на idle timeoutMS
            Runtime-->>Guest: (HTTPReadTimeout, 0) — поток остаётся ЖИВЫМ!
            Note over Guest: Гость решает: ждать ещё или закрыть и вернуть partial result
        else Чистый EOF
            Runtime-->>Guest: (HTTPReadEOF, n)
        else Обрыв сети / лимит
            Runtime-->>Guest: (HTTPReadError / HTTPReadLimitExceeded, n) + scrubbed error
        end
    end

    Guest->>Runtime: http_close(1)
    Note over Runtime: defer auto-close всех открытых потоков при выходе из mcp_call_tool / taint
```

### 1.4. Три независимых таймаута и мягкий (неразрушающий) `read_timeout`

1. **`headers_timeout_ms`** (TTFB) — контролирует ожидание только заголовков ответа. Реализуется через `time.AfterFunc` и останавливается **сразу после получения заголовков**, поэтому никогда не обрывает чтение тела и корректно работает с любыми кастомными и тестовыми `http.RoundTripper`.
2. **`total_timeout_ms`** — предельное время жизни всего потока; сверху зажимается родительским `callCtx` / `Module.CallTimeout`.
3. **Per-call `timeoutMS` в `http_read`** — мягкий **неразрушающий** idle-таймаут на одну операцию чтения.

**Ограниченный насос (bounded backpressure pump):** на каждый открытый поток хост запускает ровно одну фоновую reader-горутину с **единственным буфером чанка 64 KiB**. Насос не читает следующий чанк из `resp.Body`, пока гость не заберёт предыдущий; если `dstLen < len(chunk)`, хост отдаёт срез из pending-буфера без дальнейшего чтения из upstream. Поскольку `http_read` делает `select` между каналом чанка, таймером `timeoutMS` и `fnCtx.Done()`, срабатывание `HTTPReadTimeout` оставляет TCP/HTTP-соединение и насос полностью живыми.

### 1.5. Жизненный цикл, лимиты ресурсов и гарантии безопасности

- **Строгая привязка к одному вызову (per-call scoping):** `internal/runtime.Module` закрывает и отменяет все открытые HTTP-потоки в `defer` при завершении каждого экспортированного вызова (`mcp_call_tool`, `mcp_read_resource`, `mcp_init`), а также в `taintLocked` и `Close`. Потоки не переживают границу вызова.
- **Жёсткий лимит одновременных потоков:** встроенный `max_open_http_streams = 8` на инстанс модуля (верхняя граница буферов на хосте: `8 × 64 KiB = 512 KiB` на модуль).
- **Повторное использование `max_http_response_mb`:** существующий лимит `policy.yaml` (по умолчанию `32` MiB) без новых обязательных полей конфигурации ограничивает накопленное число **распакованных** байт на поток (прозрачная gzip-декомпрессия `http.Transport` защищена от zip-bomb). При превышении лимита хост обязан **сначала доставить точный префикс** до лимита через `HTTPReadOK`, и вернуть `HTTPReadLimitExceeded` только при попытке чтения первого байта сверх лимита.
- **Паритет безопасности с `http_request`:** `http_open` переиспользует существующие методы `httpbridge.Bridge` (`validateTargetURL`, `applyAuthProfile`, `checkRedirect` с очисткой `Authorization` и injected-заголовка при cross-host редиректе). Тексты ошибок в `HTTPOpenResponse.Error` и `http_read` проходят через `dlp.Scrubber`, а финальный `CallToolResponse` — через `dlp.ScrubCallToolResponse`.
- **Zero I/O для мидлварей:** `internal/wasmlint.CheckMiddleware` не меняется и по-прежнему запрещает любые импорты кроме `mcpwasi.log`.

### 1.6. Гостевой SDK (`sdk/guest` и `sdk/guest/wasmhttp`)

- **Низкоуровневый API в `sdk/guest`:**
  - `OpenHTTP(req abi.HTTPRequest) (*HTTPStream, error)` и `SupportsHTTPStreaming() bool` (читает флаг `HostCapabilities.HTTPStreaming`).
  - `HTTPStream`: поля `StatusCode`, `Headers`, `ContentLength`, методы `Read(p []byte) (int, error)`, `ReadWithTimeout(p []byte, d time.Duration) (int, error)`, `SetReadDeadline(t time.Time) error`, `Close() error`.
  - Типизированные ошибки `ErrReadTimeout` (реализует `net.Error`: `Timeout() == true`, `Temporary() == true`) и `ErrResponseLimitExceeded`.
- **Автоматическое переключение в `sdk/guest/wasmhttp`:**
  - `wasmhttp.Transport.RoundTrip` автоматически использует `guest.OpenHTTP` при `guest.SupportsHTTPStreaming() == true` и возвращает реальный потоковый `resp.Body` (`io.ReadCloser`, также поддерживающий `ReadWithTimeout` и `SetReadDeadline`), с прозрачным fallback на `guest.DoHTTP` (`http_request`) при `HostCapabilities.HTTPStreaming == false`.
  - **Важный нюанс `http.Client.Timeout`:** сейчас `wasmhttp.NewClient` задаёт `http.Client.Timeout = t.Timeout`. Для долгих потоков `http.Client.Timeout` не должен преждевременно убивать тело ответа, если это не задумано как `total_timeout`. Сохраняется обратная совместимость для `WithTimeout`, и добавляются явные опции `WithHeadersTimeout`, `WithReadTimeout` и `WithTotalTimeout` на `wasmhttp.Transport`.

---

## 2. Отклонённые альтернативы

1. **Чанки через JSON + `base64` и `hostBufStore` (`http_read_chunk`):**
   - Отклонено: +33% оверхед на base64, JSON-сериализация/десериализация и 2 вызова хоста (`http_read_chunk` + `read_host_buf`) на каждый чанк. Прямая запись сырых байт в `dstPtr[:n]` быстрее и проще.
2. **ABI v2 с полным удалением `http_request`:**
   - Отклонено: ломает обратную совместимость со всеми существующими `.mcpw` бандлами без необходимости. Аддитивное расширение ABI v1 сохраняет совместимость старых модулей с новым хостом.
3. **Разрушающий `read_timeout` (немедленное закрытие потока при idle-таймауте):**
   - Отклонено: не даёт гостю отличить временную паузу (например, медленный SSE keepalive или ожидание SQL-батча) от фатального обрыва и решить, ждать дальше или вернуть частичный результат.
4. **Переживающие вызов `mcp_call_tool` потоки (cursor/poll между вызовами LLM):**
   - Отклонено: создаёт риск утечек сокетов и горутин, усложняет сессионную изоляцию и taint recovery; не требуется для сценария потокового чтения HTTP-ответа внутри одного вызова тула.
5. **Только opt-in `wasmhttp.WithStreaming()` (оставить `wasmhttp.NewClient()` на буферизованном `http_request`):**
   - Осознанный выбор пользователя: переключить весь `wasmhttp.NewClient()` на потоковый путь с runtime-fallback по `HostCapabilities.HTTPStreaming`, чтобы все модули автоматически получили потоковое чтение без переписывания клиентского кода.

---

## 3. Последствия и компромиссы

- **Плюсы:**
  - Долгие, SSE и chunked HTTP-ответы читаются инкрементально с контролируемым backpressure (64 KiB на поток, до 8 потоков на модуль).
  - При подвисании или обрыве соединения («что-то пришло, но не до конца») гость сохраняет все уже прочитанные байты и может корректно вернуть частичный результат.
  - Нет base64+JSON оверхеда на тело ответа; 100% переиспользование `httpbridge`, `policy.yaml` (`max_http_response_mb`) и `dlp.Scrubber`.
- **Компромисс обратной совместимости (Go `wasip1`):**
  - Старые `.mcpw` бандлы (собранные до `REQ-016`) продолжают работать на новом хосте без пересборки через `http_request`.
  - Однако **пересобранные** с обновлённым `sdk/guest/wasmhttp` модули начнут импортировать `http_open`, `http_read` и `http_close` (линкер Go `wasip1` вырезает только неиспользуемые `//go:wasmimport`), поэтому им потребуется обновлённый хост, даже если на рантайме сработает fallback по `HostCapabilities.HTTPStreaming == false`.
- **Ограничение сложности:** необходимо аккуратно синхронизировать закрытие потока и остановку reader-горутины, чтобы не было гонок (`-race`) и утечек горутин при `taintLocked` и `Close`.
