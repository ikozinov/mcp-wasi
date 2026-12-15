---
id: TASK-002
type: Task
title: "M2: Signed .mcpw Bundle Format (Ed25519 + SHA-256), Manifest & CLI (keygen/pack/verify)"
status: done
priority: P0
parent_id: REQ-001
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [m2, bundle, crypto, cli, ed25519]
---

# TASK-002: M2 — Формат подписанного бандла `.mcpw`, криптография и CLI

Parent: [REQ-001](./REQ-001.md) | ADRs: [ADR-003](../../_topics/adr-003-bundle-and-inplace-update.md), [ADR-004](../../_topics/adr-004-quality-testing-linting.md)

## Описание

Реализовать пакет `internal/bundle` для сборки, подписи и верификации `.mcpw` бандлов (`tar.gz`: `manifest.yaml`, `manifest.sig`, `module.wasm`) с использованием Ed25519 и SHA-256, встроенный pure-Go бинарный анализатор Wasm-модулей `internal/wasmlint`, а также CLI-подкоманды `mcp-wasi keygen`, `mcp-wasi pack` и `mcp-wasi verify`.

## Объём работ

1. **Бинарный статический анализатор `internal/wasmlint`:**
   - Компиляция/валидация `.wasm` байткода через `wazero.CompileModule` (без исполнения!).
   - Проверка точных сигнатур экспортов ABI v1 (`_initialize`, `mcp_alloc`, `mcp_dealloc`, `mcp_abi_version`, `mcp_describe`, `mcp_init`, `mcp_call_tool`, опционально `mcp_read_resource`) и запрет `_start`.
   - Allowlist импортов: разрешены только `wasi_snapshot_preview1` (запрет `sock_*`) и известные функции `mcpwasi`.
   - Контроль бюджета размера (warning `> 25 MB`, hard limit `<= 64 MB`).
2. **Схемы и парсер `internal/bundle`:**
   - Структуры `Manifest`, `Capabilities`, `Signature`.
   - Загрузка/сохранение ключей Ed25519 (`GenerateKeyPair`, `LoadPrivateKey`, `LoadPublicKey`, поддержка PEM / base64).
   - `Pack(opts)`: запуск `wasmlint.Check(wasmBytes)`, вычисление `wasm_sha256`, подстановка `wasm_sha256` и `built_at` в `manifest.yaml`, подпись Ed25519 точных байтов `manifest.yaml`, запись `tar.gz` во временный файл `.tmp` + атомарный `os.Rename`.
   - `OpenAndVerify(bundleBytes, trustedKeys)`:
     - лимит распаковки (`64 MB`, защита от tar-bomb);
     - строгая проверка ровно 3 regular files (`manifest.yaml`, `manifest.sig`, `module.wasm`), запрет `..`, абсолютных путей, симлинков и лишних файлов;
     - проверка Ed25519 подписи над точными сырыми байтами `manifest.yaml`;
     - проверка `sha256(module.wasm) == manifest.wasm_sha256`;
     - проверка `schema_version == "1"` и `abi_version == 1`.
3. **CLI-каркас `cmd/mcp-wasi`:**
   - Подкоманды `keygen`, `pack`, `verify` (вызывает `bundle.OpenAndVerify` + `wasmlint.Check`, с понятным отчётом и ненулевыми кодами возврата при ошибках).

## Критерии приёмки

- Security-критичные тесты `bundle` и `wasmlint`: валидный бандл `hello.mcpw`; подмена 1 байта в `module.wasm` (SHA-256 fail); подмена 1 байта в `manifest.yaml` (Ed25519 fail); неизвестный `key_id`; лишний файл / path traversal `../` / симлинк / tar-bomb; невалидный `.wasm` (с `_start` вместо `_initialize`, без `mcp_call_tool` или с запрещённым импортом).
- Компонентный/CLI тест полного цикла `keygen -> pack -> verify` на `examples/hello` в `t.TempDir()`.
- `task check` (включая `lint-wasm` и опциональный `wasm-tools validate`) полностью зелёный.

## Changelog

- **created**: `2026-12-14 17:41`
