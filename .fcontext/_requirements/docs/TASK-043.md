---
id: TASK-043
type: Task
title: "Artifact Spill (3/4): Dual-Mode Rollout across All 6 Examples & Tier-1 Fake Contract Tests inside Every examples/*"
status: todo
priority: P1
parent_id: REQ-013
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [artifacts, spill, examples, snowflake, confluence, jira, gitlab, slack, hello, fakes, contract-tests, jsonl]
---

# TASK-043: Адаптация всех 6 примеров (`examples/*`) и Tier-1 эталонные контрактные тесты на фейках

Parent: [REQ-013](./REQ-013.md) | Depends on: [TASK-041](./TASK-041.md) | ADR: [ADR-012](../../_topics/adr-012-artifact-spill-and-file-offload.md)

## Описание

Обновить эталонные WASI-модули в `examples/` для поддержки единого dual-mode поведения (`ArtifactSink=false` -> 100% стандартный MCP, `ArtifactSink=true` -> чистые структурированные/бинарные артефакты без 2x расхода памяти и без добавления WASI FS mounts), а также внедрить быстрые детерминированные эталонные контрактные тесты на `httptest`-фейках (`TC-EX-01..11`) внутрь **каждого** из 6 модулей в `examples/`.

## Объём работ

1. **`examples/snowflake-mcp` (`client.go`, `format.go`, `main.go` + `artifacts_test.go`):**
   - Поднять верхний потолок `maxMaxRows` с `1000` до `50000` (сохранив безопасный дефолт `defaultMaxRows = 100` и стандартный лимит `1000` при `ArtifactSink == false`, если конфиг не переопределён выше).
   - Добавить потоковый JSONL-форматтер `formatJSONL(res *QueryResult) (string, error)` (1 строка = 1 JSON-объект с декодированными типами Snowflake `DATE`/`TIME`/`TIMESTAMP_*`/`BOOLEAN`/`NULL`, **без** усечения ячеек 4096 рун) и превью-форматтер `formatMarkdownPreview(res *QueryResult, previewRows int)` (дефолт `20` строк + шапка `Statement`, `Rows`, `Columns`).
   - Во всех 5 инструментах (`execute_query`, `list_databases`, `list_schemas`, `list_tables`, `describe_table`):
     - при `!req.SupportsArtifactSink()` -> 100% прежнее поведение;
     - при `req.SupportsArtifactSink()` -> возвращать `guest.TextResultWithArtifacts(previewMD, guest.DataArtifact(toolName+".jsonl", "application/x-ndjson", jsonlText, meta))`.
   - Написать `examples/snowflake-mcp/artifacts_test.go` с фейковым Snowflake SQL API v2 (`TC-EX-01`, `TC-EX-02`, `TC-EX-03`).
2. **`examples/confl-mcp` (`attachments.go`, `pages.go` + `artifacts_test.go`):**
   - В `confluence_download_attachment`, `confluence_download_content_attachments`, `confluence_get_page_images`: при `req.SupportsArtifactSink()` возвращать `BinaryArtifact(filename, mimeType, data, meta)` (`MustPersist: true`) и компактный JSON метаданных **без** `content_base64`! При `ArtifactSink == false` сохранить прежний JSON с `content_base64`.
   - В `confluence_get_page`, `confluence_get_page_history` (при markdown) и `confluence_get_page_diff`: при `req.SupportsArtifactSink()` отдавать `TextArtifact("<id>.md" / "<id>-diff.diff", ...)` + компактное превью.
   - Написать `examples/confl-mcp/artifacts_test.go` на `httptest` Fake Confluence API (`TC-EX-04`, `TC-EX-05`).
3. **`examples/jira-mcp` (`attachments.go`, `main.go` + `artifacts_test.go`):**
   - В `download_attachment`: при `req.SupportsArtifactSink()` отдавать `BinaryArtifact(filename, mimeType, data, meta)` (`MustPersist: true`) напрямую за 1 вызов (не складывая в `attachmentStore`), а при `ArtifactSink == false` сохранить прежний `attachment://<token>` MCP Resource.
   - В `search_issues`: при `req.SupportsArtifactSink()` отдавать компактную сводку + `DataArtifact("search_issues.json", "application/json", ...)` (при `ArtifactSink == false` — без изменений).
   - Написать `examples/jira-mcp/artifacts_test.go` на `httptest` Fake Jira API (`TC-EX-06`, `TC-EX-07`).
4. **`examples/gitlab-mcp` (`main.go` + `artifacts_test.go`):**
   - В `get_file_contents`: при `req.SupportsArtifactSink()` декодировать файл в пределах `GITLAB_MAX_FILE_KB`, определять `isBinary := bytes.IndexByte(decoded, 0) >= 0 || !utf8.Valid(decoded)`, отдавать `BinaryArtifact` (для бинарников — **разрешая их!**) или `TextArtifact` (для текста, с оригинальным `path.Base(filePath)`), а в `Content` — компактный JSON метаданных без дублирования `content`. При `ArtifactSink == false` сохранить 100% прежнее поведение (отклонять бинарники).
   - В `get_merge_request_diffs`: при `req.SupportsArtifactSink()` отдавать `TextArtifact("mr-<iid>.diff", "text/x-diff", ...)` (при `unidiff: true`) или `DataArtifact("mr-<iid>-diffs.json", "application/json", ...)`.
   - Написать `examples/gitlab-mcp/artifacts_test.go` на `httptest` Fake GitLab API (`TC-EX-08`, `TC-EX-09`).
5. **`examples/slack-publisher-mcp` и `examples/hello`:**
   - Код продакшн-хендлеров не меняется (эталон Zero-Boilerplate прозрачного авто-спилла).
   - Добавить `examples/slack-publisher-mcp/artifacts_test.go` (`TC-EX-10`) и `examples/hello/artifacts_test.go` (`TC-EX-11`), проверяющие стабильность контракта в обоих режимах `ArtifactSink`.

## Критерии приёмки

- `manifest.yaml` ни одного сетевого модуля не добавляет `capabilities.fs.mounts` (`Zero-FS` инвариант `TC-SEC-12` сохранён).
- `InputSchema` всех инструментов во всех 6 примерах остались без breaking-изменений.
- Все 6 примеров собираются в `GOOS=wasip1 GOARCH=wasm`, проходят `task lint-wasm`, `task verify-all` и `go test -race ./examples/...`.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-013](./REQ-013.md).
