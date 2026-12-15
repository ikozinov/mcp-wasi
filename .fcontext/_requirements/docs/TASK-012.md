---
id: TASK-012
type: Task
title: "GitLab 2/3: Implement examples/gitlab-mcp (client-go over wasmhttp, 4 Tools, Pagination, File Guard & Unit Tests)"
status: done
priority: P1
parent_id: REQ-004
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [gitlab, examples, wasm, client-go, pagination, unit-tests]
---

# TASK-012: Реализация `examples/gitlab-mcp` (`client-go` поверх `wasmhttp`, 4 тула, unit-тесты)

Parent: [REQ-004](./REQ-004.md) | Depends on: [TASK-011](./TASK-011.md)

## Описание

Портировать `/Users/ivk/work/mcp-servers-go/servers/gitlab-mcp-go` в WASI Reactor модуль `examples/gitlab-mcp` с использованием `gitlab.com/gitlab-org/api/client-go` поверх `sdk/guest/wasmhttp`, Zero-Exposure auth, явной пагинации и защиты от бинарных/слишком больших файлов.

## Объём работ

1. **Зависимости и архитектурные правила (`go.mod`, `.go-arch-lint.yml`):**
   - Добавить `gitlab.com/gitlab-org/api/client-go` в `go.mod` (версия без уязвимостей в `govulncheck`, компилируется под `GOOS=wasip1 GOARCH=wasm`).
   - Добавить `gitlab.com/gitlab-org/api/client-go` в `vendors.guest-vendors.in` в `.go-arch-lint.yml`.
2. **Манифест `examples/gitlab-mcp/manifest.yaml`:**
   - `name: "gitlab-mcp"`, `version: "1.0.0"`, `abi_version: 1`.
   - `capabilities.http.domain_from_config: ["GITLAB_API_URL"]`, `capabilities.http.auth_profiles: ["gitlab"]`.
   - `capabilities.config.required: ["GITLAB_API_URL"]`, `optional: ["GITLAB_DEFAULT_PER_PAGE", "GITLAB_MAX_FILE_KB"]`.
   - `capabilities.secrets.expose_to_guest: []`, `resources.recommended_memory_mb: 128`.
3. **Клиент и нормализация (`examples/gitlab-mcp/client.go`):**
   - `Config` (`APIURL`, `DefaultPerPage`, `MaxFileBytes`) с парсингом и клампингом дефолтов (`per_page`: `1..100`, дефолт `50`; `max_file_kb`: `1..16384`, дефолт `1024`).
   - `normalizeAPIURL`: поддержка `https://...`, `https://.../api/v4`, sub-path self-hosted, голого hostname (`-> https://`), `http://` (контролируется политикой хоста), запрет `userinfo`/query/fragment/неподдерживаемых схем.
   - `normalizeProjectID`: поддержка числового ID, `group/subgroup/project` и уже закодированного `group%2Fsubgroup%2Fproject` (однократный unescape во избежание двойного кодирования в `client-go`).
   - `normalizeFilePath`: обрезка ведущего `/`, запрет пустого пути, управляющих символов и `..` traversal.
   - `stripAuthTransport`: `http.RoundTripper` поверх `wasmhttp.NewTransport(wasmhttp.WithAuthProfile("gitlab"), ...)`, клонирующий запрос и удаляющий `PRIVATE-TOKEN`, `Authorization`, `JOB-TOKEN` (устраняет пустой `PRIVATE-TOKEN: ""` от `client-go` и обеспечивает совместимость с `header` и `bearer` профилями) + `User-Agent: mcp-wasi-gitlab/1.0.0`.
   - `NewGitLabServer` поверх `gitlab.NewClient("", gitlab.WithHTTPClient(...), gitlab.WithBaseURL(...), gitlab.WithCustomRetryMax(2), gitlab.WithCustomRetryWaitMinMax(200ms, 1s), gitlab.WithCustomLogger(nil))`.
   - Обобщённая структура `PaginatedResult[T]` (`items`, `page`, `per_page`, `next_page`, `total_pages`, `total_items`; пустой слайс сериализуется в `[]`).
4. **Точка входа и 4 инструмента (`examples/gitlab-mcp/main.go`):**
   - `OnInit` с потокобезопасным holder-ом (аналогично `examples/jira-mcp`).
   - Строгие парсеры аргументов (`requirePositiveInt`, `optionalPage`, `optionalPerPage`, `normalizeProjectID`, `normalizeFilePath`).
   - Единый форматтер ошибок GitLab API (`401`/`403`/`404`/прочие статусы без утечки секретов).
   - 4 инструмента (без префикса):
     - `get_merge_request(project_id, merge_request_iid)`
     - `get_merge_request_diffs(project_id, merge_request_iid, page?, per_page?, unidiff?)`
     - `get_file_contents(project_id, file_path, ref?)` с проверкой `GITLAB_MAX_FILE_KB`, декодированием `base64` и отклонением бинарных файлов (`\x00` / invalid UTF-8)
     - `list_merge_request_discussions(project_id, merge_request_iid, page?, per_page?)`
5. **Unit-тесты (`examples/gitlab-mcp/client_test.go`, `main_test.go`):**
   - Полное покрытие нормализации URL/project_id/file_path, `stripAuthTransport`, валидации аргументов, всех 4 инструментов на `httptest`, пагинации, защиты файлов (размер и бинарность) и ошибок API (`401`/`403`/`404`/`500`).

## Критерии приёмки

- `GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -ldflags="-s -w" -o dist/gitlab-mcp.wasm ./examples/gitlab-mcp` компилируется чисто и проходит `internal/wasmlint` (в пределах бюджета размера).
- `GOOS=wasip1 GOARCH=wasm .bin/golangci-lint run --config .golangci-wasm.yml ./examples/gitlab-mcp/...`, `.bin/go-arch-lint check` и `.bin/govulncheck ./...` проходят без замечаний.
- `go test -race ./examples/gitlab-mcp/...` полностью зелёный.

## Changelog

- **created**: `2026-12-14 22:05`
- **done**: `2026-12-14 22:26` — Реализован `examples/gitlab-mcp` (`manifest.yaml`, `client.go`, `main.go`, `client_test.go`, `main_test.go`) на `gitlab.com/gitlab-org/api/client-go v1.46.0` поверх `wasmhttp`, добавлен в `go.mod` и `.go-arch-lint.yml`, собран `dist/gitlab-mcp.wasm` и пройдены `golangci-lint` (`.golangci-wasm.yml`), `go-arch-lint` и `go test -race`.
