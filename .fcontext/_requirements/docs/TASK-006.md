---
id: TASK-006
type: Task
title: "M6: Port confl-mcp & jira-mcp to .mcpw Modules + Local macOS E2E & Taskfile"
status: done
priority: P1
parent_id: REQ-001
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [m6, porting, confl-mcp, jira-mcp, e2e, taskfile]
---

# TASK-006: M6 — Портирование `confl-mcp` и `jira-mcp` + `Taskfile.yml` и E2E на macOS

Parent: [REQ-001](./REQ-001.md) | Reference Analysis: [Анализ mcp-servers-go](../../_topics/reference-mcp-servers-analysis.md)

## Описание

Портировать два боевых MCP-сервера (`confl-mcp` и `jira-mcp`) из `/Users/ivk/work/mcp-servers-go` в формат Wasm/WASI-модулей `mcp-wasi` (`.mcpw`), подготовить `Taskfile.yml`, пример `configs/policy.example.yaml` и провести полную E2E-верификацию (как на локальных HTTP-моках в автотестах, так и с инструкцией подключения к локальному AI-клиенту на macOS).

## Объём работ

1. **Портирование `examples/confl-mcp`:**
   - Перенос бизнес-логики (`client.go`, `pages.go`, `comments.go`, `convert.go`, `attachments.go`, `convert_test.go`).
   - Удаление `godotenv`, чтения `~/scp_servers.env`, `CONFLUENCE_USERNAME`, `CONFLUENCE_API_TOKEN` и `req.SetBasicAuth(...)`.
   - Подключение `sdk/guest` и `wasmhttp.NewClient(wasmhttp.WithAuthProfile("confluence"), wasmhttp.WithTimeout(75*time.Second))`.
   - Регистрация всех 17 инструментов `confluence_*` через `guest.Server`.
   - Манифест `examples/confl-mcp/manifest.yaml` (домены, `auth_profile: confluence`, config `CONFLUENCE_URL` / `CONFLUENCE_SPACES_FILTER`, опциональный `ro` mount `/uploads`).
2. **Портирование `examples/jira-mcp`:**
   - Перенос бизнес-логики (`main.go`, `attachments.go`, `attachments_test.go`) с сохранением `github.com/andygrunwald/go-jira`.
   - Удаление `godotenv`, `jira.BasicAuthTransport`, `JIRA_EMAIL`, `JIRA_API_TOKEN`.
   - Инициализация `jira.NewClient(wasmhttp.NewClient(wasmhttp.WithAuthProfile("jira")), "https://"+host)`.
   - Замена фонового `cleanupLoop` в `attachmentStore` на ленивую очистку протухших токенов при `put()` / `take()` + конфигурируемый лимит вложений (дефолт `32 MB`).
   - Регистрация всех 7 инструментов + Resource Template `attachment://{token}` через `guest.Server`.
   - Манифест `examples/jira-mcp/manifest.yaml`.
3. **Автоматизация и документация запуска (`Taskfile.yml`, `configs/policy.example.yaml`, `README.md`):**
   - `Taskfile.yml`: задачи `keygen`, `build-host`, `build-hello`, `build-confl`, `build-jira`, `pack-all`, `verify-all`, `test`, `serve`, `run-confl`, `run-jira`.
   - Пример конфига для подключения в локальный AI-клиент (Cursor / Claude Desktop / Antigravity) для обоих режимов (`run` stdio и `serve` Streamable HTTP).
4. **Сквозные хостовые E2E-тесты happy paths (`tests/e2e`) на Fake Confluence и Fake Jira (`httptest`):**
   - Полный цикл на собранном бинарнике `mcp-wasi` в обоих режимах (`run` stdio и `serve` Streamable HTTP), намеренно покрывающий основные happy paths целиком (даже при частичном дублировании с компонентными тестами):
     - `confl-mcp.mcpw`: поиск, получение страницы с HTML->Markdown, загрузка вложения из `ro` WASI mount `/uploads`, проверка Zero-Exposure Basic Auth.
     - `jira-mcp.mcpw`: `jira_get_issue`, `jira_search_issues`, `jira_download_attachment` с редиректом `303` на Fake CDN без утечки `Authorization` + чтение ресурса `attachment://{token}`.
     - Live in-place обновление `confl-mcp` / `jira-mcp` в работающем Gateway без разрыва сессии.

## Критерии приёмки

- `task check` (`lint-go`, `lint-arch`, `lint-wasm` включая `.golangci-wasm.yml` на `confl-mcp` и `jira-mcp`, `vulncheck`, `go test -race ./...`) и `task build` полностью зелёные на macOS (`darwin/arm64`) под Go `1.27+`.
- Оба `.mcpw` бандла проходят `mcp-wasi verify` (подпись Ed25519, SHA-256, `wasmlint` ABI/импорты и Capability Diff против `configs/policy.example.yaml`).
- Сквозные E2E-тесты в `tests/e2e` подтверждают работу обоих серверов в `mcp-wasi run` и `mcp-wasi serve` (включая `jira_` prefix, Zero-Exposure Auth, `ro` FS mount для Confluence и `attachment://{token}` resource read для Jira).

## Changelog

- **created**: `2026-12-14 17:41`
