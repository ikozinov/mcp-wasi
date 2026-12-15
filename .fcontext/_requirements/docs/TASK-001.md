---
id: TASK-001
type: Task
title: "M1: Tool-level ABI v1, Go Guest SDK (sdk/guest), wazero Reactor Engine & hello fixture"
status: done
priority: P0
parent_id: REQ-001
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [m1, abi, sdk, wazero]
---

# TASK-001: M1 — Tool-level ABI v1, Go Guest SDK, `wazero` Reactor Engine & `hello`

Parent: [REQ-001](./REQ-001.md) | ADR: [ADR-001](../../_topics/adr-001-guest-host-abi.md)

## Описание

Заложить фундамент репозитория (`go.mod` `github.com/ikozinov/mcp-wasi`), реализовать общий контракт ABI v1, zero-dependency Go Guest SDK (сборка под `GOOS=wasip1 GOARCH=wasm -buildmode=c-shared`), `wazero` Reactor Engine с лимитами памяти/таймаутов и авто-восстановлением после trap, а также тестовый модуль `examples/hello`.

## Объём работ

1. **Инициализация Go-модуля и `internal/abi`:**
   - Общие JSON-структуры: `DescribeResponse`, `ToolSpec`, `ResourceTemplateSpec`, `InitRequest`, `InitResponse`, `CallToolRequest`, `CallToolResponse`, `ContentBlock` (`text`, `image`), `ReadResourceRequest`, `ReadResourceResponse`, `ResourceContent`, `HTTPRequest`, `HTTPResponse`.
   - Хелперы упаковки/распаковки `uint64` `(ptr, size)`.
2. **Go Guest SDK (`sdk/guest`):**
   - Нулевые внешние зависимости (только stdlib).
   - `//go:wasmexport`: `mcp_alloc`, `mcp_dealloc` (с GC-pinning map!), `mcp_abi_version`, `mcp_describe`, `mcp_init`, `mcp_call_tool`, `mcp_read_resource`.
   - `//go:wasmimport mcpwasi`: `http_request`, `config_get`, `read_host_buf`, `log`.
   - Эргономичный Go API: `guest.NewServer(name, version)`, `OnInit(fn)`, `AddTool(spec, handler)`, `AddResourceTemplate(spec, handler)`, `guest.ConfigGet(key)`, `guest.Log(level, msg)`.
   - Подпакет `sdk/guest/wasmhttp`: реализация `http.RoundTripper` поверх `mcpwasi.http_request` + `read_host_buf` (`wasmhttp.NewClient(opts...)` с поддержкой `WithAuthProfile`, `WithTimeout`).
   - Build tags `//go:build wasm` для `wasmimport`/`wasmexport` + stub-файлы для native `go test` на хосте.
3. **`wazero` Reactor Engine (`internal/runtime`):**
   - Компиляция и инстанцирование `wasip1` Reactor (`WithStartFunctions("_initialize")`).
   - Лимит памяти (`WithMemoryLimitPages(maxMemoryMB * 16)`) и отмена по таймауту (`WithCloseOnContextDone(true)`).
   - Host Buffer Store (per-instance map для `read_host_buf` с лимитом буферов и удалением после чтения).
   - Регистрация `mcpwasi` host-функций (подключаемые обработчики для HTTP/Config/Log).
   - Потокобезопасный вызов `Describe`, `Init`, `CallTool`, `ReadResource` + авто-пересоздание инстанса при `tainted`/trap/timeout.
4. **Тестовые Wasm-фикстуры `examples/hello` и `internal/testutil/testdata/evil-module`:**
   - `examples/hello`: чистый zero-capability модуль (`hello_world`).
   - `evil-module`: тестовый Wasm-модуль с инструментами для проверки песочницы в компонентных тестах (бесконечный цикл для `call_timeout`, OOM-аллокация для `max_memory_mb`, попытка чтения ФС, попытка HTTP-вызова, попытка вытащить секрет через `config_get` / утечь секрет в ответ тула).

## Критерии приёмки

- `examples/hello` и `evil-module` компилируются стандартным `GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared` и проходят `GOOS=wasip1 GOARCH=wasm golangci-lint` (`.golangci-wasm.yml`).
- Компонентный тест (`internal/runtime`) с `go test -race` загружает `hello.wasm`, выполняет `Describe` -> `Init` -> `CallTool("hello_world", {"name": "World"})` и получает `"Hello, World!"`.
- Компонентный тест на `call_timeout` (бесконечный цикл в `evil-module`) прерывает вызов по таймауту, а следующий вызов успешно выполняется на пересозданном чистом инстансе.
- Компонентный тест на `max_memory_mb` (OOM в `evil-module`) завершается ошибкой OOM без падения хост-процесса.
- `task check` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`, `test -race`) полностью зелёный.

## Changelog

- **created**: `2026-12-14 17:41`
