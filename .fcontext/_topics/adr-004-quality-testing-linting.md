---
type: ADR
title: "ADR-004: Стратегия тестирования, статический анализ Go/WASI и архитектурные линтеры"
status: accepted
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [adr, testing, component-tests, linting, golangci-lint, go-arch-lint, wasmlint, security]
---

# ADR-004: Тестирование с фейками, статический анализ (Go + WASI) и архитектурные линтеры

## Контекст

Для корпоративного security-first проекта на Go `1.27+` с Wasm/WASI-модулями критично:
1. Не тратить время на хрупкие юнит-тесты с моками каждого внутреннего интерфейса, но иметь максимальную уверенность в реальном взаимодействии `wazero` + `.mcpw` + `policy` + `updater` + `mcphost`.
2. Поддерживать современный, чистый и безопасный Go-код (идиомы Go 1.24–1.27, защита от утечек и гонок).
3. Автоматически предотвращать деградацию слоистой архитектуры (утечку `wazero`, `mark3labs/mcp-go`, `os/exec` или `os.Getenv` в неразрешённые пакеты).
4. Проверять **обе** стороны WASI-модулей: и Go-исходники под `GOOS=wasip1 GOARCH=wasm` (которые пропускаются обычным хост-линтером!), и скомпилированный `.wasm` бинарник до его упаковки и запуска.

Связано с [Architecture Overview](./architecture-overview.md) и [REQ-001](../_requirements/docs/REQ-001.md).

---

## 1. Стратегия тестирования (Component Tests + E2E Happy Paths)

Отказываемся от автогенерируемых моков (`gomock`/`mockery`) и 1-в-1 юнит-тестов на тривиальные обёртки. Тестовая пирамида состоит из трёх целенаправленных слоёв:

### Слой 1 (Основной): Чёрно-ящичные компонентные тесты (`package *_test`)
- Поднимают **реальные** внутренние компоненты (`wazero`, `bundle`, `policy`, `provider`, `httpbridge`, `updater`, `mcphost`) и скомпилированные тестовые `.mcpw` бандлы (`examples/hello`, `testdata/evil-module`, а на M6 — `confl-mcp` и `jira-mcp`).
- **Фейки используются строго на внешних границах системы** (рукописные, компактные, в `internal/testutil`):
  - **Fake Upstream HTTP (`httptest.NewTLSServer` / `httptest.NewServer`):** эмулируют Confluence REST API, Jira REST API и Media CDN (`303 See Other` редирект), записывают входящие заголовки (для проверки Zero-Exposure Basic Auth и очистки `Authorization` на редиректах).
  - **Fake Provider (`MapProvider`):** in-memory карта, реализующая `provider.Provider` рядом с реальным `EnvProvider` (`t.Setenv`) — проверяет `ChainProvider` и `ScopedResolver` без загрязнения реального окружения.
  - **Изолированная ФС (`t.TempDir()`):** реальные временные директории для `ro`/`rw` WASI FS mounts, Ed25519 ключей и атомарных подмен `.mcpw` при тестах in-place обновлений.
  - **Evil Wasm Fixture (`testdata/evil-module`):** специальный Wasm-модуль с инструментами-атаками (попытка чтения `/etc/passwd`, запрос на неразрешённый домен, попытка вытащить токен через `config_get`, бесконечный цикл для проверки `call_timeout`, OOM-аллокация для `max_memory_mb`, утечка `expose_to_guest` секрета для DLP).
- Обязательный запуск с детектором гонок: `go test -race ./...` (критично для конкурентных `tools/call` + in-place update + graceful drain).

### Слой 2 (Сквозной): Хостовые E2E-тесты (`tests/e2e`)
- Покрывают **большинство happy paths целиком на уровне собранного бинарника / полного стека хоста**, даже если часть сценариев уже проверена в компонентных тестах:
  - полный цикл CLI: `keygen` -> `pack` -> `verify`;
  - режим `mcp-wasi run` (stdio JSON-RPC pipe): `initialize` -> `tools/list` -> `tools/call` -> live-замена `.mcpw` -> `notifications/tools/list_changed` -> вызов новой версии;
  - режим `mcp-wasi serve` (Streamable HTTP на `127.0.0.1:0` с двумя модулями `confl-mcp` + `jira-mcp` против Fake HTTP-серверов): проверка `tool_prefix` (`jira_*` и `confluence_*`), Zero-Exposure Auth, `ro` FS upload в Confluence, `download_attachment` + `resources/read` (`attachment://{token}`) в Jira, независимое обновление одного модуля и `keep-previous` откат при подмене невалидным бандлом.

### Слой 3 (Точечный): Алгоритмические / Security-критичные юнит-тесты
- Пишутся **только** для чистых функций с высокой ценой ошибки:
  - парсинг и матчинг wildcard-доменов (`*.atlassian.net` vs `evil-atlassian.net`, порты, регистр, IP);
  - защита распаковщика `.mcpw` (tar-bomb > 64 MB, `../` path traversal, симлинки, лишние файлы, битая Ed25519 подпись);
  - DLP-скраббинг (raw, base64, URL-encoded варианты секретов).

---

## 2. Статический анализ Go-кода (`golangci-lint v2` + `govulncheck`)

Используется **`golangci-lint v2`** (собранный под Go 1.27+, конфиг `version: "2"` в `.golangci.yml`), установленный через `task install-tools`, плюс **`govulncheck ./...`**.

### Профиль правил `.golangci.yml` (Modern Security-First)

| Категория | Включённые инструменты / правила | Цель |
|---|---|---|
| **Форматирование** (`formatters`) | `gofumpt`, `goimports` (local-prefix `github.com/ikozinov/mcp-wasi`) | Единый современный стиль форматирования и импортов |
| **Современный Go 1.24–1.27** | `modernize`, `intrange`, `copyloopvar`, `perfsprint`, `exptostd` | Чистый идиоматичный Go (`any`, `slices`/`maps`, `for range n`, `min`/`max`, `strings.Cut`) |
| **Безопасность** | `gosec`, `govulncheck`, `depguard`, `forbidigo` | Криптография, path traversal, CVE в зависимостях, запрет утечек |
| **Надёжность и контекст** | `govet` (вкл. `shadow`), `staticcheck` (`all`), `errorlint`, `errcheck`, `nilerr`, `nilnil`, `bodyclose`, `noctx`, `contextcheck`, `exhaustive` | Закрытие HTTP body, сквозной `context.Context`, корректный `%w`/`errors.Is`, полнота `switch` по enum |
| **Логирование и стиль** | `sloglint` (key-value/attr, `context`), `revive`, `gocritic`, `unconvert`, `unparam`, `unused`, `misspell` | Единый стиль `log/slog` без мусора и мёртвого кода |
| **Сложность (умеренная)** | `gocognit` (порог `<= 20`), `nestif` (`<= 4`) | Читаемость без искусственного дробления (без токсичных `lll`, `wsl`, `varnamelen`, `exhaustruct`) |
| **Тесты** | `thelper`, `testifylint` (если используется testify) | Чистые и диагностируемые компонентные тесты |

### Ключевые правила `forbidigo` (хост)
- В `internal/**`: запрещены `fmt\.Print.*`, `println`, `print`, `log\.Print.*` / `log\.Fatal.*` — чтобы случайно не записать мусор в `stdout` (сломав MCP stdio JSON-RPC) и использовать только инжектированный `*slog.Logger`.
- Вне `internal/provider/**` и `cmd/**`: запрещены `os\.Getenv`, `os\.LookupEnv`, `os\.Environ` — все настройки и секреты обязаны идти исключительно через `Provider` / `ScopedResolver`!

---

## 3. Архитектурный линтинг (`go-arch-lint` + `depguard`)

Используется комбинация двух инструментов, запускаемая на каждом `task lint`:

### 3.1. `go-arch-lint` (`.go-arch-lint.yml`) — Матрица слоёв и запрет «беспризорных» пакетов

Все пакеты обязаны принадлежать ровно одному объявленному компоненту (`allow.depOnAnyVendor: false` для доменных слоёв):

```mermaid
flowchart TD
    CMD["cmd/mcp-wasi (Composition Root)"]
    MCP["internal/mcphost (ONLY layer with mark3labs/mcp-go)"]
    UPD["internal/updater (In-Place Swap & Drain)"]
    RT["internal/runtime (ONLY execution layer with wazero)"]
    HB["internal/httpbridge (HTTP Allowlist + Zero-Exposure Auth)"]
    WL["internal/wasmlint (Wasm Binary Static Analyzer, wazero)"]
    DOM["Domain & Security: bundle | policy | provider | dlp"]
    ABI["internal/abi (Zero-Dep Contract, stdlib only)"]
    SDK["sdk/guest & sdk/guest/wasmhttp (Zero-Dep Guest SDK)"]
    EX["examples/* (WASI Guest Modules: hello, confl-mcp, jira-mcp)"]

    CMD --> MCP & UPD & DOM & WL
    MCP --> UPD & DOM & ABI
    UPD --> RT & DOM & WL & ABI
    RT --> HB & DOM & ABI
    HB --> DOM & ABI
    WL --> ABI
    EX --> SDK
```

**Ключевые архитектурные запреты (проверяются автоматически):**
- `internal/abi`: 0 внутренних и 0 сторонних зависимостей (только stdlib).
- `sdk/guest` и `sdk/guest/wasmhttp`: только stdlib (+ опционально `internal/abi`); **запрещены** `wazero`, `mark3labs/mcp-go`, `internal/runtime`, `internal/policy`, `internal/provider`.
- `internal/bundle`, `internal/policy`, `internal/provider`, `internal/dlp`: **не зависят** от `wazero`, `mark3labs/mcp-go`, `runtime`, `updater`, `mcphost`.
- `internal/httpbridge`: **не зависит** от `wazero`, `runtime`, `updater`, `mcphost`.
- `internal/runtime`: **не зависит** от `updater`, `mcphost`, `mark3labs/mcp-go`.
- `internal/updater`: **не зависит** от `mcphost`, `mark3labs/mcp-go`.
- `internal/mcphost`: **единственный** пакет, импортирующий `github.com/mark3labs/mcp-go`; **не импортирует** `wazero` напрямую.
- `examples/*`: **не могут** импортировать `internal/*`, `wazero`, `mark3labs/mcp-go`.

### 3.2. `depguard` (в `.golangci.yml`) — Запрет опасных stdlib и вендоров
- **Глобально во всём репозитории** (кроме `tests/e2e` для запуска бинарника `mcp-wasi`): запрещены `os/exec`, `plugin`, `github.com/joho/godotenv`.
- **`unsafe`**: разрешён **только** в `sdk/guest` (для работы с линейной памятью Wasm `//go:wasmexport`/`wasmimport`) и запрещён во всём хосте!
- **`github.com/tetratelabs/wazero`**: разрешён только в `internal/runtime` и `internal/wasmlint`.
- **`github.com/mark3labs/mcp-go`**: разрешён только в `internal/mcphost` (и `tests/e2e`).

---

## 4. Двухуровневый статический анализ WASI-модулей

### Уровень 1 — Go-исходники под `GOOS=wasip1 GOARCH=wasm` (`.golangci-wasm.yml`)
Поскольку хостовый прогон `golangci-lint` на `darwin/arm64` пропускает файлы с `//go:build wasm`, в `Taskfile.yml` выделен обязательный шаг:
```bash
GOOS=wasip1 GOARCH=wasm golangci-lint run --config .golangci-wasm.yml ./sdk/guest/... ./examples/...
```
Дополнительные правила `.golangci-wasm.yml`:
- `depguard`: запрещает в гостевом коде `os/exec`, `syscall`, `plugin`, `github.com/joho/godotenv`, `github.com/mark3labs/mcp-go`, `github.com/tetratelabs/wazero`, `internal/*` (кроме `internal/abi` для `sdk/guest`).
- `forbidigo`: запрещает в `examples/**` вызовы `http\.Get`, `http\.Post`, `http\.Head`, `http\.DefaultClient`, `http\.DefaultTransport`, `os\.Getenv`, `os\.UserHomeDir` — вынуждает использовать `wasmhttp.NewClient()` и `guest.ConfigGet()`.

### Уровень 2 — Бинарный анализ `.wasm` (`internal/wasmlint` + опциональный `wasm-tools`)
Встроенный pure-Go пакет **`internal/wasmlint`** запускается автоматически внутри `mcp-wasi pack`, `mcp-wasi verify` и `task lint-wasm`:
1. **Валидация Wasm-модуля:** компиляция/валидация байткода через `wazero.Runtime.CompileModule` (без инстанцирования и исполнения!).
2. **Проверка контракта ABI v1 по сигнатурам экспортов:**
   - Обязательные экспорты с точными типами:
     - `_initialize() -> ()`
     - `mcp_alloc(i32) -> (i32)`
     - `mcp_dealloc(i32, i32) -> ()`
     - `mcp_abi_version() -> (i32)`
     - `mcp_describe() -> (i64)`
     - `mcp_init(i32, i32) -> (i64)`
     - `mcp_call_tool(i32, i32) -> (i64)`
   - Опциональный экспорт (если присутствует — проверяется сигнатура): `mcp_read_resource(i32, i32) -> (i64)`.
   - **Запрет `_start`:** модуль обязан быть Reactor (`-buildmode=c-shared`), а не Command.
3. **Allowlist импортов (Security-First):**
   - Разрешены импорты **только** из модулей `wasi_snapshot_preview1` и `mcpwasi`.
   - Из `mcpwasi` разрешены только известные функции ABI v1 (`http_request`, `config_get`, `read_host_buf`, `log`).
   - Из `wasi_snapshot_preview1` **запрещены** сетевые сокет-импорты (`sock_accept`, `sock_recv`, `sock_send`, `sock_shutdown`).
4. **Контроль размера бинарника:** мягкий порог предупреждения (например, `> 25 MB`) и жёсткий лимит бандла (`<= 64 MB`).
5. **Опциональный `wasm-tools validate`:** в `task lint-wasm`, если в `PATH` установлен `wasm-tools` (Bytecode Alliance), дополнительно прогоняется `wasm-tools validate <file.wasm>` для независимой проверки Core Wasm Spec (если не установлен — выводится понятная подсказка `brew install wasm-tools` без ломки pure-Go сборки).

---

## 5. Единый конвейер качества (`Taskfile.yml`)

- `task install-tools` — ставит/проверяет актуальные `golangci-lint` v2, `go-arch-lint`, `govulncheck` (с фиксацией версий).
- `task lint` — запускает последовательно: `lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`.
- `task test` — собирает тестовые Wasm-фикстуры и запускает `go test -race ./...` (компонентные + security unit + E2E).
- `task check` — полный quality gate (`task lint` + `task test`), обязательный перед завершением каждой задачи `TASK-*`.
