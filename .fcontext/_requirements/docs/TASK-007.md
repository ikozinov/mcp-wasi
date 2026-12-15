---
id: TASK-007
type: Task
title: "M0: Quality Gate & Tooling Bootstrap (golangci-lint v2, go-arch-lint, govulncheck, .golangci-wasm.yml, Taskfile)"
status: done
priority: P0
parent_id: REQ-001
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [m0, tooling, lint, arch-lint, wasmlint, taskfile]
---

# TASK-007: M0 — Quality Gate & Tooling Bootstrap (выполняется ПЕРВОЙ до M1)

Parent: [REQ-001](./REQ-001.md) | ADR: [ADR-004](../../_topics/adr-004-quality-testing-linting.md)

## Описание

Настроить современный конвейер статического анализа, архитектурного контроля и запуска тестов с самого первого коммита, чтобы весь последующий код (`TASK-001`..`TASK-006`) с рождения проходил строгий quality gate.

## Объём работ

1. **Инициализация Go-модуля и базового каркаса:**
   - `go.mod` (`module github.com/ikozinov/mcp-wasi`, `go 1.27`).
   - `.gitignore` (бинарники `bin/`, `dist/`, `keys/`, `*.mcpw`, `*.wasm`).
2. **Конфигурация `golangci-lint v2` для хоста (`.golangci.yml`):**
   - `version: "2"`, `formatters`: `gofumpt`, `goimports` (`local-prefixes: github.com/ikozinov/mcp-wasi`).
   - Включённые линтеры согласно [ADR-004](../../_topics/adr-004-quality-testing-linting.md): `modernize`, `intrange`, `copyloopvar`, `perfsprint`, `exptostd`, `gosec`, `govet` (с `shadow`), `staticcheck`, `errorlint`, `errcheck`, `nilerr`, `nilnil`, `bodyclose`, `noctx`, `contextcheck`, `exhaustive`, `sloglint`, `revive`, `gocritic`, `unconvert`, `unparam`, `unused`, `misspell`, `gocognit` (`<= 20`), `nestif` (`<= 4`), `thelper`, `forbidigo`, `depguard`.
   - Правила `forbidigo`: запрет `fmt.Print*`/`log.Print*` в `internal/**`; запрет `os.Getenv`/`os.LookupEnv`/`os.Environ` вне `internal/provider/**` и `cmd/**`.
   - Правила `depguard`: глобальный запрет `os/exec`, `plugin`, `godotenv` (исключение `os/exec` только для `tests/e2e`); `unsafe` только в `sdk/guest`; `wazero` только в `internal/runtime` и `internal/wasmlint`; `mark3labs/mcp-go` только в `internal/mcphost` и `tests/e2e`.
3. **Конфигурация `golangci-lint v2` для WASI-модулей (`.golangci-wasm.yml`):**
   - Запускается с `GOOS=wasip1 GOARCH=wasm` на `./sdk/guest/...` и `./examples/...`.
   - Запрещает `os/exec`, `syscall`, `plugin`, `godotenv`, `mark3labs/mcp-go`, `wazero`, `internal/*` (кроме `internal/abi` в `sdk/guest`), а также `http.Get`/`http.Post`/`http.DefaultClient`/`os.Getenv`/`os.UserHomeDir` в `examples/**`.
4. **Архитектурный линтер (`.go-arch-lint.yml`):**
   - Полная декларация компонентов `cmd`, `mcphost`, `updater`, `runtime`, `httpbridge`, `wasmlint`, `bundle`, `policy`, `provider`, `dlp`, `abi`, `guest`, `testutil`, `examples` и их матрицы разрешённых зависимостей (с запретом неклассифицированных пакетов).
5. **`Taskfile.yml`:**
   - `install-tools` — установка `golangci-lint` v2 (замена устаревшего v1.53.3 в системе!), `go-arch-lint`, `govulncheck` (в локальный `GOBIN`/`.bin` или `GOPATH/bin` с проверкой версий).
   - `lint-go`, `lint-arch`, `lint-wasm` (Go `wasip1` lint + вызов `mcp-wasi verify`/`wasmlint` + опциональный `wasm-tools validate`), `vulncheck`, агрегатор `lint`.
   - `test` (`go test -race ./...`), `check` (`lint` + `test`).

## Критерии приёмки

- `task install-tools` устанавливает актуальные `golangci-lint` v2 (совместимый с Go 1.27), `go-arch-lint` и `govulncheck`.
- `task lint` и `task check` успешно выполняются на базовом каркасе и **доказанно падают** на негативной проверке (намеренный запрещённый импорт, например `mark3labs/mcp-go` в `internal/policy` или `os/exec` в госте — проверяется вручную и откатывается).

## Changelog

- **created**: `2026-12-14 17:55`
