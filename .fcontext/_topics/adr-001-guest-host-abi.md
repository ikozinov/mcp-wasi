---
type: ADR
title: "ADR-001: Tool-level Guest-Host ABI (Go wasip1 Reactor)"
status: accepted
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [adr, abi, wasm, wasip1, wazero, guest-sdk, mcp-go]
---

# ADR-001: Собственный Tool-level Guest-Host ABI (`wasip1` Reactor)

## Контекст

Необходимо определить границу взаимодействия между хост-рантаймом `mcp-wasi` (на базе `wazero`) и скомпилированными в Wasm Go MCP-серверами (`confl-mcp`, `jira-mcp` и др.).

В системе используется стандартный Go (`1.27.3`, `GOOS=wasip1 GOARCH=wasm`) без TinyGo и без CGo. В `wasip1` отсутствуют встроенные TCP-сокеты, DNS и TLS — все внешние запросы должны выполняться через Host Functions `wazero`.

Связано с [Architecture Overview](./architecture-overview.md) и [REQ-001](../_requirements/docs/REQ-001.md).

## Решение

1. **Весь MCP-протокол живёт исключительно на хосте** (на базе `github.com/mark3labs/mcp-go`). Внутри Wasm-модулей нет зависимостей от MCP SDK и парсинга JSON-RPC.
2. **Wasm-модуль собирается как `wasip1` Reactor** стандартным компилятором Go:
   ```bash
   GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o module.wasm .
   ```
   При инстанцировании в `wazero` вызывается стартовая функция `_initialize` (а не `_start`).
3. **Собственный Tool-level ABI (`abi_version: "v1"`)** строится на нативных директивах Go `//go:wasmexport` и `//go:wasmimport` с обменом UTF-8 JSON-payload через линейную память Wasm.
4. **Тонкий Go Guest SDK (`sdk/guest`)** скрывает всю работу с указателями, pinning буферов и `//go:wasmimport`, предоставляя авторам модулей:
   - Декларативную регистрацию Tools (`AddTool`) и Resource Templates (`AddResourceTemplate` — необходимо для `jira-mcp` `attachment://{token}`).
   - Стандартный `http.RoundTripper` / `*http.Client` (`wasmhttp.NewClient()`), прозрачно маршрутизирующий HTTP-запросы через Host Function `mcpwasi.http_request` — это позволяет без изменений использовать `net/http` (`confl-mcp`) и `github.com/andygrunwald/go-jira` (`jira-mcp`).

---

## Спецификация ABI v1

### 1. Кодирование `(ptr, len)` и управление памятью (GC Pinning)

Все функции ABI передают пары `(ptr uint32, size uint32)` и возвращают упакованный дескриптор `uint64`:
```text
packed = (uint64(ptr) << 32) | uint64(size)
```

> **Критическая деталь Go GC в Wasm:** Go-сборщик мусора не знает, что хост читает слайс по сырому `uintptr`. Поэтому `sdk/guest` обязан удерживать все выданные буферы в глобальной карте `pinned map[uint32][]byte` (защищённой мьютексом) от момента аллокации до вызова `mcp_dealloc(ptr, size)`.

### 2. Экспортируемые функции гостя (`//go:wasmexport`)

| Экспорт | Сигнатура Wasm | Назначение |
|---|---|---|
| `_initialize` | `()` | Генерируется Go `-buildmode=c-shared`; запускает `init()` модулей и регистрацию SDK. Вызывается хостом ровно 1 раз. |
| `mcp_alloc` | `(size uint32) -> (ptr uint32)` | Выделяет `make([]byte, size)`, пинит буфер в `pinned[ptr]` и возвращает `ptr`. |
| `mcp_dealloc` | `(ptr uint32, size uint32)` | Удаляет `ptr` из `pinned`, освобождая память для Go GC. |
| `mcp_abi_version` | `() -> (version uint32)` | Возвращает `1` (числовую версию ABI для быстрой проверки совместимости). |
| `mcp_describe` | `() -> (packed uint64)` | Возвращает JSON `DescribeResponse` (метаданные, список `tools`, список `resource_templates`). Хост обязан вызвать `mcp_dealloc` для возвращённого буфера. |
| `mcp_init` | `(ptr uint32, size uint32) -> (packed uint64)` | Передаёт `InitRequest` JSON (разрешённые non-secret настройки и опциональные `expose_to_guest` секреты). Возвращает `InitResponse` JSON (`{ok, error}`). |
| `mcp_call_tool` | `(ptr uint32, size uint32) -> (packed uint64)` | Передаёт `CallToolRequest` JSON (`{name, arguments}`). Возвращает `CallToolResponse` JSON (`{content[], is_error, error}`). |
| `mcp_read_resource` | `(ptr uint32, size uint32) -> (packed uint64)` | *(Опциональный экспорт; обязателен если модуль объявил `resource_templates`)* Передаёт `ReadResourceRequest` JSON (`{uri}`). Возвращает `ReadResourceResponse` JSON (`{contents[], error}`). |

### 3. Импортируемые функции хоста (`//go:wasmimport mcpwasi ...`)

Чтобы **избежать реентерабельных вызовов `host -> guest.mcp_alloc` внутри `wasmimport`** (что нежелательно для планировщика Go Wasm), возврат буферов переменной длины от хоста к гостю реализован **двухшаговым pull-протоколом через Host Buffer Handle**:

| Импорт (модуль `mcpwasi`) | Сигнатура | Назначение |
|---|---|---|
| `http_request` | `(reqPtr, reqLen uint32) -> (packed uint64)` | Хост читает `HTTPRequest` JSON, проверяет политику, подставляет Zero-Exposure Auth, выполняет HTTP-вызов, кладёт `HTTPResponse` JSON во временный буфер инстанса и возвращает `(uint64(handle) << 32) \| uint64(respLen)`. |
| `config_get` | `(keyPtr, keyLen uint32) -> (packed uint64)` | Возвращает значение разрешённого ключа конфигурации (или `expose_to_guest` секрета) через тот же `(handle, len)` протокол. `len == 0 && handle == 0` означает отсутствие/запрет. |
| `read_host_buf` | `(handle, dstPtr, dstLen uint32) -> (written uint32)` | Копирует байты из временного буфера хоста `handle` в выделенный гостем буфер `dstPtr` и **немедленно удаляет** буфер на хосте. |
| `log` | `(level uint32, msgPtr, msgLen uint32)` | Структурированное логирование гостя в логгер хоста (`slog`, с прохождением через DLP-скраббер!). Levels: `0=DEBUG, 1=INFO, 2=WARN, 3=ERROR`. |

### 4. Ключевые JSON-схемы ABI v1

```json
// DescribeResponse
{
  "name": "jira-mcp",
  "version": "1.0.0",
  "tools": [
    {
      "name": "create_issue",
      "description": "Create a new Jira issue",
      "input_schema": { "type": "object", "properties": { ... }, "required": ["project", "summary"] }
    }
  ],
  "resource_templates": [
    {
      "uri_template": "attachment://{token}",
      "name": "Jira attachment download",
      "description": "One-time download of a Jira attachment"
    }
  ]
}

// CallToolResponse
{
  "content": [
    { "type": "text", "text": "..." },
    { "type": "image", "data": "<base64>", "mime_type": "image/png" }
  ],
  "is_error": false
}

// ReadResourceResponse
{
  "contents": [
    { "uri": "attachment://...", "mime_type": "image/png", "blob_base64": "..." }
  ]
}

// HTTPRequest (guest -> host)
{
  "method": "GET",
  "url": "https://company.atlassian.net/wiki/rest/api/content/123",
  "headers": { "Accept": ["application/json"] },
  "body_base64": "",
  "auth_profile": "confluence",
  "timeout_ms": 30000
}

// HTTPResponse (host -> guest)
{
  "status_code": 200,
  "headers": { "Content-Type": ["application/json"] },
  "body_base64": "...",
  "error": ""
}
```

> **Примечание о состоянии в Reactor-режиме:** Поскольку Go Reactor-инстанс активен только во время вызова экспортированной функции, фоновые горутины с `time.NewTicker` (как `cleanupLoop` в оригинальном `jira-mcp`) не тикают между вызовами. В портированных модулях очистка кэшей с TTL выполняется лениво при обращении (`put`/`take`).

## Последствия

### Плюсы
- Единая версия MCP-спецификации (`mark3labs/mcp-go`) обновляется только на хосте без пересборки модулей.
- Минимальный размер и минимальная поверхность атаки Wasm-модуля (нет парсера JSON-RPC и сетевого стека внутри гостя).
- Чистые синхронные границы вызова: легко вешать `context.WithTimeout` + `wazero.WithCloseOnContextDone(true)`, делать пул инстансов и атомарный hot-swap.
- Отсутствие реентерабельности `host -> guest` при HTTP-ответах.

### Компромиссы
- При портировании существующих MCP-серверов нужно заменить слой объявления тулов (`mcp.NewTool` -> `guest.Tool`) и подменить `*http.Client` на `wasmhttp.NewClient()`. Бизнес-логика серверов при этом сохраняется почти без изменений.
- Гостевые модули на других языках в будущем должны будут реализовать тонкую обёртку поверх этого ABI (что просто благодаря JSON-формату и 6 экспортам).
