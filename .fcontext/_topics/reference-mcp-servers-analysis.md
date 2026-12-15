---
type: Topic
title: Анализ эталонных серверов mcp-servers-go и план портирования
status: active
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [analysis, porting, confl-mcp, jira-mcp, hello, reference]
---

# Анализ `/Users/ivk/work/mcp-servers-go` и план портирования

## 1. Обзор исходного репозитория

В `/Users/ivk/work/mcp-servers-go` находятся 8 серверов на Go (`mark3labs/mcp-go`, stdio):

| Сервер | Внешние зависимости | Пригодность для WASI MVP |
|---|---|---|
| `confl-mcp` | `net/http` (Confluence REST v1/v2), Basic Auth, `os.ReadFile` для загрузки вложений | **Выбран в MVP (Пилот #1)** — проверяет чистый HTTP, Zero-Exposure Basic Auth, конфиги и опциональный `ro` WASI FS mount |
| `jira-mcp` | `github.com/andygrunwald/go-jira` поверх `*http.Client`, Basic Auth, in-memory `attachmentStore` + MCP Resource Template `attachment://{token}` | **Выбран в MVP (Пилот #2)** — проверяет сторонний Go HTTP SDK, Zero-Exposure Auth, MCP Resources и state в Reactor |
| `hello` | Нет (чистая логика) | **Тестовая фикстура** — проверяет zero-capability песочницу и e2e цикл сборки/обновления |
| `gitlab-mcp-go` | `gitlab.com/gitlab-org/api/client-go`, PAT токен | Отличный кандидат для добавления после MVP (проверка `header`/`bearer` профиля) |
| `deepwiki-mcp` | `http.Get`, `bluemonday`, `html-to-markdown` | Совместим с WASI, но без секретов — менее показателен для MVP |
| `postgres` | `database/sql` + `lib/pq` (raw TCP сокет) | Требует отдельного TCP/SQL host capability (выходит за рамки HTTP MVP) |
| `godoc-mcp` | `os/exec` (`go doc`, `go mod init`) + ФС | Несовместим с моделью WASI-изоляции |
| `error-inspector-mcp` | Заготовка OpenAPI | Не завершён |

---

## 2. Детальный план портирования `confl-mcp`

**Исходник:** `/Users/ivk/work/mcp-servers-go/servers/confl-mcp` (17 инструментов, все уже имеют префикс `confluence_*`).

### Что меняется при портировании
1. **Конфигурация и секреты:**
   - Удаляем `godotenv` и чтение `~/scp_servers.env` / `~/.mcp_servers.env` (в WASI нет доступа к `$HOME`).
   - В `mcp_init` получаем только non-secret настройки: `CONFLUENCE_URL` (required) и `CONFLUENCE_SPACES_FILTER` (optional).
   - `CONFLUENCE_USERNAME` и `CONFLUENCE_API_TOKEN` **удаляются из кода гостя**: убираем `req.SetBasicAuth(cs.username, cs.apiToken)` в `client.go` и `attachments.go`. Basic Auth подставляется на хосте через `auth_profile: "confluence"`.
2. **HTTP-клиент:**
   - В `NewConflServer` вместо `&http.Client{Timeout: 75 * time.Second}` используем `wasmhttp.NewClient(wasmhttp.WithAuthProfile("confluence"), wasmhttp.WithTimeout(75*time.Second))`.
   - Весь код `doJSON`, `doRaw`, `pages.go`, `comments.go`, `convert.go` (`html-to-markdown/v2`, `goldmark`, `go-difflib`) является pure Go и компилируется в `wasip1/wasm` без переписывания логики!
3. **Файловая система (вложения):**
   - В `attachments.go` инструменты `confluence_upload_attachment` и `confluence_upload_attachments` вызывают `os.ReadFile(filePath)`.
   - В `manifest.yaml` объявляется опциональный mount `/uploads` (`mode: "ro"`, `optional: true`).
   - В `policy.yaml` пользователь сам решает: либо не монтировать ФС (тогда работают все 15 остальных тулов и base64-загрузка), либо смонтировать безопасную папку (например, `~/Downloads/mcp-uploads -> /uploads:ro`).
4. **Регистрация инструментов:**
   - Заменяем `mcp.NewTool(...)` / `server.ServeStdio` на `guest.NewServer("confl-mcp", "1.0.0")` + `s.AddTool(...)`.
   - В `policy.yaml` для режима Gateway выставляем `tool_prefix: ""` (так как все 17 имён уже начинаются с `confluence_`).

### Необходимые домены в `policy.yaml`
- `*.atlassian.net` (или конкретный `<company>.atlassian.net`) — с привязкой `auth_profile: confluence`.
- Опционально `api.media.atlassian.com` (если Confluence Cloud редиректит скачивание вложений на медиа-CDN; без отправки `Authorization` при редиректе!).

---

## 3. Детальный план портирования `jira-mcp`

**Исходник:** `/Users/ivk/work/mcp-servers-go/servers/jira-mcp` (7 инструментов БЕЗ префикса: `create_issue`, `get_user`, `get_issue`, `get_issues`, `search_issues`, `list_fields`, `download_attachment`, плюс 1 MCP Resource Template: `attachment://{token}`).

### Что меняется при портировании
1. **Конфигурация и секреты:**
   - Удаляем `godotenv` и чтение `~/.mcp_servers.env`.
   - В `mcp_init` получаем только `JIRA_HOST` (required).
   - `JIRA_EMAIL` и `JIRA_API_TOKEN` **не попадают в Wasm**: убираем `jira.BasicAuthTransport`; хост подставляет Basic Auth через `auth_profile: "jira"`.
2. **HTTP-клиент и `go-jira`:**
   - `jira.NewClient(wasmhttp.NewClient(wasmhttp.WithAuthProfile("jira")), "https://"+config.Host)` — библиотека `github.com/andygrunwald/go-jira` принимает произвольный `*http.Client` и полностью совместима с `wasip1/wasm` (pure Go)!
3. **Кэш вложений и MCP Resource Template (`attachment://{token}`):**
   - В `attachmentStore` убираем фоновую горутину `go s.cleanupLoop()` (в WASI Reactor таймер не тикает между вызовами) и вызываем `s.cleanupExpired()` лениво в начале `put()` и `take()`.
   - Регистрируем шаблон ресурса через `guest.AddResourceTemplate("attachment://{token}", ...)` — хост экспонирует его через `mark3labs/mcp-go` и проксирует `resources/read` в экспорт `mcp_read_resource`.
   - **Память:** оригинальный `attachmentMaxBytes` равен `150 MB`. Для Wasm-песочницы делаем лимит вложения конфигурируемым (или по умолчанию `32 MB` при `max_memory_mb: 128`, с возможностью увеличить оба лимита в `policy.yaml`), чтобы не упираться в OOM линейной памяти.
4. **Неймспейсинг в Gateway:**
   - В `policy.yaml` для режима Gateway используется `tool_prefix: "jira_"` (по умолчанию `<module_id>_`), поэтому инструменты выглядят как `jira_create_issue`, `jira_get_issue`, `jira_download_attachment` и не конфликтуют с другими модулями.

### Необходимые домены в `policy.yaml`
- `<company>.atlassian.net` (с привязкой `auth_profile: jira`).
- `api.media.atlassian.com` (для `303 See Other` редиректа при `download_attachment`, **без** передачи Basic Auth).
