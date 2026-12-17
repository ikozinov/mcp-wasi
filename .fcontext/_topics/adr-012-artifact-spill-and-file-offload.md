---
type: ADR
title: "ADR-012: Сохранение результатов MCP-тулов в файлы и артефакты (Zero-FS Hybrid Spill, MCP Resource Fallback и Dual-Mode совместимость)"
status: accepted
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [adr, artifacts, spill, workspace, mcp, stdio, http-streaming, engine, security, zero-fs, jsonl, testing]
---

# ADR-012: Сохранение результатов MCP-тулов в файлы и артефакты (Zero-FS Hybrid Spill, MCP Resource Fallback и Dual-Mode совместимость)

## Контекст

`mcp-wasi` исполняет один и тот же подписанный `.mcpw` бандл в двух фундаментально разных сценариях:
1. **Стандартный MCP-сервер (`mcp-wasi run` по `stdio` и `mcp-wasi serve` по `Streamable HTTP`):** клиент (Cursor, Claude Desktop, Antigravity или удалённый HTTP-агент) ожидает стандартный MCP JSON-RPC ответ (`tools/call` -> `Content[]`, либо `resources/read` по URI), при этом при удалённом HTTP клиент вообще не имеет доступа к локальному диску сервера.
2. **Встроенный кастомный агентлуп (`pkg/engine`, [ADR-010](./adr-010-embeddable-runtime-sdk.md)):** хост-приложение поднимает per-workspace `Engine` с изолированной рабочей директорией `${WORK_DIR}` (смонтированной как `/work` в Zero-Network песочнице вроде `quickjs-mcpw`), где агенту критически важно выгружать крупные табличные выборки (например, результаты SQL-запросов из `snowflake-mcp`), бинарные вложения (`confl-mcp`, `jira-mcp`) и исходники/диффы (`gitlab-mcp`) напрямую в файлы workspace, чтобы обрабатывать их потоково (`jsonl.forEach` / `fs.forEachLine`) без переполнения контекстного окна LLM и без base64-мусора в промпте.

Ранее в [ADR-007](./adr-007-middleware-subsystem.md) / [REQ-007](../_requirements/docs/REQ-007.md) был заложен только минимальный интерфейс-заглушка `WorkspaceSpillStore` (`NoopSpillStore`) и флаг `hints.spill_to_work` в мидлварях, чего недостаточно:
- нет декларативной политики спилла в `policy.yaml` и привязки к `${WORK_DIR}` через `BindPathVars`;
- нет готовых реализаций стора (`filesystem` для агентлупа и `mcp_resource` для стандартного MCP / Streamable HTTP);
- в Tool ABI v1 нет канала передачи структурированных/бинарных артефактов и информирования гостя о наличии `artifact_sink`, из-за чего `snowflake-mcp` вынужден резать ответы в Markdown (до 1000 строк, с усечением ячеек 4096 рун), `confl-mcp` кодирует до 50 MiB вложений в `content_base64` внутри JSON-текста, `jira-mcp` требует отдельного roundtrip `ReadResource`, а `gitlab-mcp` отвергает бинарные файлы;
- нет эталонного конформанс-набора тестов на фейках, доказывающего эквивалентность поведения всех example-модулей во всех трёх режимах (`stdio`, `http-streaming`, встроенный `pkg/engine`).

Связано с [ADR-001](./adr-001-guest-host-abi.md), [ADR-002](./adr-002-security-secrets-providers.md), [ADR-004](./adr-004-quality-testing-linting.md), [ADR-006](./adr-006-tool-scopes-and-access-control.md), [ADR-007](./adr-007-middleware-subsystem.md), [ADR-010](./adr-010-embeddable-runtime-sdk.md), [ADR-011](./adr-011-tool-discovery-and-search.md) и спецификацией [REQ-013](../_requirements/docs/REQ-013.md).

---

## 1. Архитектурные решения

### 1.1. Гибридная Zero-FS модель: гости не получают `rw`-маунтов, файлы всегда пишет хост

Сетевые модули (`snowflake-mcp`, `gitlab-mcp`, `jira-mcp`, `confl-mcp`, `slack-publisher-mcp`) **никогда не получают WASI `rw`-маунт к `/work`**. Предоставление `rw`-доступа к рабочему каталогу сетевому Wasm-модулю нарушило бы принцип наименьших привилегий и открыло бы вектор эксфильтрации файлов сессии через разрешённый HTTP-домен модуля (confused deputy).

Вместо этого применяется **гибридная Zero-FS архитектура**:
1. **Вся запись на диск (или в сессионный MCP Resource Store) выполняется исключительно на хосте** — через `WorkspaceSpillStore` в конце конвейера `Engine.CallTool` строго *после* DLP-скраббинга и *после* выполнения `post_call` мидлварей.
2. **Прозрачный авто-спилл для любых тулов (0 изменений в госте):** любой существующий `.mcpw` или нативный `HostModule` (например, `hello`, `slack-publisher-mcp` или сторонний модуль) автоматически участвует в спилле, если размер его `Content` превышает порог `max_inline_bytes`, если политика модуля/тула задаёт `mode: "always"`, либо если мидлварь вернула `hints.spill_to_work: true`.
3. **Опциональный богатый канал артефактов для умных модулей:** модули вроде `snowflake-mcp`, `confl-mcp`, `jira-mcp`, `gitlab-mcp` используют обратно совместимое расширение Tool ABI v1 (`HostCapabilities` + `CallToolResponse.Artifacts`) для выдачи чистых потоковых/бинарных файлов без дублирования данных в Wasm-памяти.

```mermaid
flowchart LR
    Guest["WASI Guest (.mcpw)\nZero-FS (no /work mount)"]
    DLP["Host DLP Scrubber\n(Content + Artifacts)"]
    Post["Onion Pipeline post_call\n(sees MWArtifactMeta; can deny)"]
    Store{"SpillStore Backend"}
    FS["FileSpillStore\n(${WORK_DIR}/.artifacts/<session>/<mod>/...)"]
    Res["MCPResourceSpillStore\n(mcpwasi://artifacts/<id>)"]
    Pass["Noop / Pass-Through\n(Standard MCP inline)"]
    LLM["LLM Tool Result\n(Compact Preview + GuestPath / URI)"]
    QJS["Downstream WASI Sandbox\n(quickjs-mcpw: /work RO)"]

    Guest -->|"Content + optional Artifacts"| DLP
    DLP --> Post
    Post -->|"deny => 0 bytes written"| Store
    Store -->|"Agent Loop (pkg/engine)\nor policy backend=filesystem"| FS
    Store -->|"Standard MCP opt-in\nbackend=mcp_resource"| Res
    Store -->|"Default stdio / HTTP\nbackend=none"| Pass
    FS --> LLM
    FS -.->|"/work/.artifacts/..."| QJS
    Res -->|"resources/read (session-bound)"| LLM
    Pass --> LLM
```

### 1.2. Автоматический триггер без изменения JSON-схем инструментов

Сохранение в файлы запускается **автоматически** (по декларативной политике `spill:` в `policy.yaml`, порогу размера, наличию гостевых `Artifacts` или `hints.spill_to_work: true`) без инжекции виртуальных параметров (`save_to`, `output_file`) в `InputSchema` инструментов.

Почему это принципиально:
- `tools/list` и JSON-схемы тулов остаются **на 100% идентичными** в `stdio`, `http-streaming` и встроенном `pkg/engine`;
- не расходуются лишние токены на каждую схему и сохраняется стабильность Prompt Cache ([ADR-011](./adr-011-tool-discovery-and-search.md));
- если агенту нужно переименовать или трансформировать сохранённый файл — он делает это в следующем шаге через `quickjs-mcpw` / локальные файловые тулы по выданному `guest_path`.

### 1.3. Обратно совместимое расширение Tool ABI v1 и Middleware ABI v1

1. **Tool ABI v1 (`pkg/abi/abi.go`, версия ABI остаётся `1`):**
   - В `InitRequest` и `CallToolRequest` добавляется опциональное поле `HostCapabilities *HostCapabilities` (`ArtifactSink bool`, `MaxInlineBytes int`). Старые гости игнорируют неизвестное JSON-поле; старые хосты не передают его (`nil` -> `ArtifactSink=false`).
   - В `CallToolResponse` добавляется опциональное поле `Artifacts []Artifact` (`Name`, `MIMEType`, `Kind` — `data|text|binary`, `Text`, `DataBase64`, `MustPersist`, `Metadata`).
   - **Ноль 2x-расхода Wasm-памяти:** когда хост сообщает `ArtifactSink: true`, один и тот же `.mcpw`-бинарник (например, `snowflake-mcp`) формирует в `Content` только компактное превью (первые N строк + схема), а полные не-усечённые данные кладёт один раз в `Artifacts`. Когда `ArtifactSink: false` (стандартный MCP без спилла), тот же бинарник возвращает привычный стандартный MCP-ответ (`Content` инлайн или `attachment://` resource).
   - `internal/runtime.Module.Init` сохраняет клон `HostCapabilities` в `savedReq` для корректного taint recovery.
2. **Middleware ABI v1 (`pkg/abi/middleware.go`, версия остаётся `1`):**
   - В `MWCallEnvelope` добавляется лёгкое поле `Artifacts []MWArtifactMeta` (`Name`, `MIMEType`, `Kind`, `SizeBytes`, `MustPersist`, `Metadata`) — **без** пересылки многомегабайтных бинарных тел в 64 MiB Wasm-мидлварь. `post_call` мидлвари могут инспектировать метаданные артефактов, вешать `audit`-теги/`taints` или возвращать `deny` (блокируя запись файла на диск).

### 1.4. Стандартный MCP (`stdio` / `http-streaming`) vs встроенный агентлуп (`pkg/engine`)

Для полной совместимости со стандартом MCP вводятся два встроенных zero-vendor стора в `pkg/middleware` (рядом с `WorkspaceSpillStore` и `NoopSpillStore`, без зависимости от `mcp-go` и `wazero`):
1. **Режим по умолчанию в `mcp-wasi run` / `serve` (`backend: "none"`):**
   - Хост НЕ создаёт файлы на диске без явного разрешения в `policy.yaml`.
   - `HostCapabilities.ArtifactSink` выставляется в `false`, поэтому все модули работают как классические MCP-серверы (`Content` инлайн, `jira-mcp` через `attachment://<token>`).
   - Защитный фоллбэк: если сторонний `.mcpw` всё же вернул `Artifacts` с `MustPersist: true` и пустым инлайн-телом при `backend: "none"`, хост автоматически публикует их через внутренний ограниченный `MCPResourceSpillStore` (`mcpwasi://artifacts/...`) с `resources/read` (или как `ImageContent` для небольших картинок) — никогда не теряя данные и не записывая ничего на диск.
2. **Opt-in `backend: "mcp_resource"` (стандартный MCP, в т.ч. удалённый `Streamable HTTP`):**
   - `MCPResourceSpillStore` хранит спилленные артефакты в ограниченной памяти с TTL и привязкой к `session_id`, генерирует криптостойкий URI `mcpwasi://artifacts/<artifact_id>` и отдаёт их через стандартный MCP `resources/read` (`Engine.ReadResourceForSession` + шаблон `mcpwasi://artifacts/{artifact_id}` в `ListResourceTemplates`).
   - Кросс-сессионное чтение чужого `artifact_id` в multi-session HTTP жёстко отклоняется fail-closed.
3. **Режим `backend: "filesystem"` (встроенный агентлуп `pkg/engine` или локальный CLI opt-in):**
   - `FileSpillStore` сохраняет файлы в `host_dir` (с поддержкой `${WORK_DIR}` через `policy.BindPathVars`) с раскладкой `<session>/<module>/<call_id>-<sanitized_name>.<ext>`, используя `os.Root`, атомарную запись (`temp + rename`) и права `0600`.
   - **Разделение `host_dir` и `guest_prefix`:** хост-приложение получает в `engine.CallResult.Artifacts` полные структуры (`GuestPath`, `HostPath`, `URI`, `Bytes`, `MIMEType`, `SHA256`, `Metadata`), а **LLM в `Content` видит только `guest_path`** (например `/work/.artifacts/<session>/snowflake/...jsonl`) — реальный путь на хосте никогда не утекает в промпт и напрямую читается `quickjs-mcpw`!

### 1.5. Канонические форматы артефактов по примерам

- **`snowflake-mcp`:** в режиме `ArtifactSink=true` выгружает полный типизированный результат в потоковый **JSONL / NDJSON** (`.jsonl`, `application/x-ndjson`, 1 JSON-объект на строку, без усечения ячеек 4096 рун, потолок `SNOWFLAKE_MAX_ROWS` поднят до `50000` через `policy.yaml` при безопасном дефолте `100`), а в `Content` возвращает компактное Markdown-превью первых `N` строк (дефолт 20) + схему колонок. Формат `.jsonl` напрямую совместим с потоковым `jsonl.forEach(...)` в `quickjs-mcpw` за `O(1)` памяти.
- **`confl-mcp`:** `confluence_download_attachment`, `confluence_download_content_attachments`, `confluence_get_page_images` в режиме `ArtifactSink=true` отдают нативные бинарные `Artifact` (`MustPersist: true`, реальное имя и MIME-тип, **без** `content_base64` в `Content`); крупные страницы/диффы (`confluence_get_page`, `confluence_get_page_diff`) получают чистые `.md`/`.diff` артефакты. При `ArtifactSink=false` сохраняется 100% обратная совместимость.
- **`jira-mcp`:** `download_attachment` в режиме `ArtifactSink=true` отдаёт бинарный `Artifact` (`MustPersist: true`) напрямую за 1 вызов (без второго `ReadResource` roundtrip), а при `ArtifactSink=false` сохраняет существующий `attachment://<token>` MCP Resource.
- **`gitlab-mcp`:** `get_file_contents` в режиме `ArtifactSink=true` отдаёт сырой декодированный файл с исходным расширением (включая бинарные файлы в пределах `GITLAB_MAX_FILE_KB`) + компактные метаданные в `Content`; `get_merge_request_diffs` отдаёт `.diff` (при `unidiff: true`) или `.json`. При `ArtifactSink=false` поведение 100% прежнее.
- **`slack-publisher-mcp` и `hello`:** не содержат специальной artifact-логики и служат эталонным доказательством прозрачного хостового авто-спилла для обычных тулов.

### 1.6. Безопасность, политика ошибок (`Degrade-to-truncated`) и жизненный цикл

- **Порядок выполнения:** `Guest Wasm` -> `DLP Scrubber` (включая `Artifact.Name`, `Artifact.Text`, `Artifact.Metadata` и текстовые `DataBase64`) -> `Onion Pipeline post_call` (при `deny` запись не происходит!) -> `ResponseCache.Set` (кешируется pre-spill ответ, чтобы каждая сессия материализовала файл в собственный workspace без кросс-сессионных утечек!) -> `WorkspaceSpillStore.Spill` -> `AuditSink`.
- **Совместимость с `tools.mode: "ro"` / `--read-only`:** спилл результатов read-only инструментов в сессионную песочницу артефактов является хостовой проекцией вывода и **разрешён** в `ro`-режиме (например, `snowflake` в `ro` + `mw-sqlguard-snowflake` свободно выгружает `.jsonl` для `quickjs`).
- **Обработка ошибок ФС и квот (`Degrade-to-truncated`):**
  - Для обычных текстовых/табличных результатов (`MustPersist == false`) при превышении `max_file_bytes` / `max_session_bytes` или ошибке записи хост **не падает с `IsError`** — возвращает ограниченное усечённое превью с явным предупреждением `spill_warning` и записью в `AuditSink`.
  - Для обязательных бинарных артефактов (`MustPersist == true`, например вложение PDF/PNG), где усечённый текст бессмысленен, возвращается явная ошибка инструмента `IsError: true`.
- **Автоочистка на `CleanupSession`:** `Engine.CleanupSession(sessionID)` вызывает очистку активного `SpillStore` — в `MCPResourceSpillStore` освобождаются записи сессии, в `FileSpillStore` удаляется строго директория/трекинг самой сессии (`.artifacts/<session>`), не затрагивая пользовательские файлы в `/work` и другие сессии.

### 1.7. Двухуровневая стратегия эталонных тест-кейсов на фейках

1. **Уровень 1 (быстрые контрактные тесты внутри каждого из 6 `examples/*`):** каждый пример-модуль получает детерминированные тесты на `httptest.Server` фейках, проверяющие оба режима (`ArtifactSink=false` vs `ArtifactSink=true`), корректность форматов, границ размеров и бинарной целостности.
2. **Уровень 2 (сквозная E2E конформанс-матрица в `tests/e2e/artifacts_test.go`):** один и тот же скомпилированный подписанный `.mcpw` каждого из 6 примеров прогоняется против локальных фейков через все 3 режима (`mcp-wasi run` stdio, `mcp-wasi serve` Streamable HTTP default + `mcp_resource` `resources/read`, встроенный `pkg/engine` с `FileSpillStore` + чтение сохранённого файла из `/work` WASI-песочницей), плюс полный набор security/adversarial кейсов (DLP, `post_call deny`, path traversal/symlinks, quota degrade vs `MustPersist`, кросс-сессионная изоляция, `CleanupSession`, `--read-only`, `call_tool` Discovery).

---

## 2. Рассмотренные альтернативы

1. **Выдавать сетевым `.mcpw` опциональный WASI `rw`-маунт `/work` для прямой записи из гостя:**
   - *Отклонено:* нарушает Zero-FS модель безопасности `mcp-wasi` — скомпрометированный или ошибочный сетевой модуль получил бы доступ на чтение/запись в `/work` и мог бы эксфильтровать чужие файлы по HTTP. Кроме того, усложняет `Capability Diff`, санитизацию имён, квоты и DLP-контроль.
2. **Чисто хостовый Post-Call Spill без расширения ABI (`Artifacts` / `HostCapabilities`):**
   - *Отклонено:* не решает ключевые проблемы реальных модулей — `snowflake-mcp` всё равно выдавал бы на диск усечённую Markdown-таблицу вместо чистого потокового JSONL, `confl-mcp` писал бы на диск JSON с base64 вместо реального `.pdf`/`.png`, а `gitlab-mcp` продолжил бы резать бинарные файлы.
3. **Инжектировать виртуальный параметр `save_to` во все схемы инструментов:**
   - *Отклонено:* раздувает `InputSchema` всех инструментов, создаёт расхождение схем между `stdio`/`http-streaming` и агентлупом и ухудшает стабильность Prompt Cache.
4. **Всегда возвращать `IsError: true` при переполнении квоты спилла для всех типов ответов:**
   - *Отклонено:* в агентном цикле при переполнении квоты на текстовой выборке пользователю и LLM полезнее получить ограниченное превью с явным `spill_warning` (`Degrade-to-truncated`), оставляя строгий `IsError` только для бинарных `MustPersist` артефактов.

---

## 3. Последствия

### Плюсы
- **Единый `.mcpw` бандл для всех сред:** один и тот же подписанный артефакт работает как эталонный MCP-сервер в Cursor / Claude Desktop / удалённом Streamable HTTP и «магически» сохраняет чистые `.jsonl` / бинарные / исходные файлы в `/work/.artifacts` внутри кастомного агентлупа на `pkg/engine`.
- **Нулевое ослабление безопасности:** сетевые модули остаются 100% Zero-FS; DLP и `post_call` мидлвари гарантированно срабатывают до записи на диск; `os.Root` и санитизация исключают побег за пределы каталога артефактов.
- **Идеальная связка с `quickjs-mcpw`:** Snowflake `.jsonl` артефакты читаются за `O(1)` памяти через `jsonl.forEach('/work/.artifacts/...')` без утечки хостовых путей.
- **Ноль новых внешних зависимостей:** `FileSpillStore` и `MCPResourceSpillStore` реализуются на чистом Go stdlib в `pkg/middleware`, не нарушая `.go-arch-lint.yml` (`pkg/engine` по-прежнему без `mcp-go` и `oras-go`).

### Компромиссы
- Расширение `WorkspaceSpillStore` / `SpillRequest` и добавление опционального метода очистки/ресурсов потребует аккуратной эволюции `pkg/middleware` и `internal/middleware/pipeline.go` с сохранением простоты кастомных реализаций.
- Все 6 примеров в `examples/` потребуют обновления контрактов (4 модульных адаптации + 6 наборов контрактных тестов на фейках), но это создаёт прочный эталонный контур регрессии для любых будущих `.mcpw` модулей.
