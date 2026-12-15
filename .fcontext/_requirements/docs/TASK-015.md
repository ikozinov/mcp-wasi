---
id: TASK-015
type: Task
title: "OCI 2/3: CLI Commands (push, pull, inspect, verify oci://) & CLI Tests"
status: done
priority: P1
parent_id: REQ-005
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-15
tags: [oci, cli, push, pull, inspect, verify, security, tests]
---

# TASK-015: CLI-команды `push`, `pull`, `inspect` и поддержка `oci://` в `verify`

Parent: [REQ-005](./REQ-005.md) | Depends on: [TASK-014](./TASK-014.md) | ADR: [ADR-005](../../_topics/adr-005-oci-bundle-distribution.md)

## Описание

Добавить в единый CLI `cmd/mcp-wasi` команды верхнего уровня `push`, `pull`, `inspect` и расширить `verify` для удалённой проверки `oci://...` ссылок в памяти, с безопасной обработкой учётных данных (`--username`/`--password-stdin`, env `MCP_WASI_REGISTRY_USERNAME`/`MCP_WASI_REGISTRY_PASSWORD`, Docker config) и опциональной предзаписной верификацией Ed25519 + `wasmlint` + Capability Diff в `pull`.

## Объём работ

1. **Новый файл `cmd/mcp-wasi/oci.go` и обновление `cmd/mcp-wasi/main.go`:**
   - Обновить маршрутизатор `execute` и `printUsage` (`<keygen|pack|verify|push|pull|inspect|run|serve>`).
   - Вынести общую структуру OCI-флагов (`--username`, `--password-stdin`, `--ca-file`, `--plain-http`) и хелпер разрешения кредов:
     - `--password` намеренно не существует;
     - чтение пароля из `stdin` при `--password-stdin` (с очисткой `\r\n`, ошибкой при пустом вводе);
     - fallback на `MCP_WASI_REGISTRY_USERNAME` и `MCP_WASI_REGISTRY_PASSWORD` через `os.Getenv` (в `cmd/`);
     - иначе передача пустых `Username`/`Password` в `internal/oci` (задействуется `~/.docker/config.json` + OS keychain или анонимный доступ);
     - запрет вывода секретов в `stdout`/`stderr`.
   - Реализовать `runPush`:
     - Флаги: `--bundle`, `--ref`, опциональные `--policy`, `--key`, `--key-id`, `--module`, `--source`, `--description`, повторяемый `--annotation k=v`, общие OCI-флаги.
     - При наличии `--policy` или `--key` предварительно прогонять полную проверку (`OpenAndVerify` + `wasmlint` + Capability Diff).
     - Публикация через `oci.Client.Push` и краткий структурированный отчёт в `stdout` (с `manifest` и `layer` digests).
   - Реализовать `runPull`:
     - Флаги: `--ref`, `--out`, опциональные `--policy`, `--key`, `--key-id`, `--module`, общие OCI-флаги.
     - Скачивание через `oci.Client.Pull` (автоматически проверяет OCI digest, лимиты, структуру `.mcpw`, `wasm_sha256` и консистентность `ArtifactConfig`).
     - Если переданы `--policy` или `--key` — полная проверка Ed25519 + `wasmlint` + Capability Diff **до** записи на диск.
     - Атомарная запись через `bundle.WriteAtomic(*outPath, res.BundleBytes)`.
   - Реализовать `runInspect`:
     - Флаги: `--ref`, `--json`, общие OCI-флаги.
     - Вызов `oci.Client.Inspect` (без загрузки слоя `.mcpw`), человекочитаемый вывод (с явным предупреждением о неверифицированности метаданных до `verify`) или JSON-вывод при `--json`.
   - Расширить `runVerify`:
     - При `oci.IsOCIRef(*bundlePath)` загружать байты бандла в память через `oci.Client.Pull` (с поддержкой общих OCI-флагов) и передавать в существующий конвейер `OpenAndVerify` -> `wasmlint.Check` -> `checkVerifyCapabilities`.
     - Сохранить 100% обратную совместимость для локальных путей.
2. **CLI-тесты (`cmd/mcp-wasi/cli_test.go`):**
   - Проверить `push`, `inspect` (текст и `--json`), `verify --bundle oci://...`, `pull` (с `--policy` и без) против локального Fake OCI Registry (`--plain-http`).
   - Проверить передачу токена через `--password-stdin` и через `MCP_WASI_REGISTRY_USERNAME`/`MCP_WASI_REGISTRY_PASSWORD`.
   - Проверить, что при провале Ed25519 или Capability Diff в `mcp-wasi pull --policy` существующий локальный файл `--out` остаётся байт-в-байт неизменным.
   - Убедиться, что цикломатическая/когнитивная сложность функций соответствует `gocognit <= 20` и `nestif <= 4`.

## Критерии приёмки

- `go test -race ./cmd/mcp-wasi/...` полностью зелёные.
- `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) полностью зелёный.
- Все существующие CLI-тесты (`keygen`, `pack`, `verify` локального файла, `run`, `serve`) проходят без регрессий.

## Changelog

- **created**: `2026-12-14 22:30`
- **done**: `2026-12-15`
