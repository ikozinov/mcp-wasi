---
id: TASK-031
type: Task
title: "Slack 1/2: Implement examples/slack-publisher-mcp (manifest, Zero-Deps stdlib Client over wasmhttp, Channel Allowlist, Word-Boundary Chunking, 429 Retry & Unit Tests)"
status: todo
priority: P1
parent_id: REQ-010
author: ivk
created_at: 2026-12-16
updated_at: 2026-12-16
tags: [slack, examples, wasm, wasmhttp, chunking, retry, unit-tests]
---

# TASK-031: Реализация `examples/slack-publisher-mcp` (Zero-Deps stdlib поверх `wasmhttp`, allowlist каналов, чанкинг, `429` retry, unit-тесты)

Parent: [REQ-010](./REQ-010.md)

## Описание

Реализовать минималистичный WASI Reactor модуль `examples/slack-publisher-mcp` для публикации текстовых сообщений в каналы Slack через `POST <SLACK_API_URL>/chat.postMessage` с Zero-Exposure Bearer Auth (`auth_profile: "slack"`), опциональным allowlist каналов, опциональным каналом по умолчанию, UTF-8-безопасным авторазбиением длинных сообщений по границе слов и ограниченным retry на `HTTP 429 Too Many Requests`.

## Объём работ

1. **Инициализация Go-модуля и workspace (`examples/slack-publisher-mcp/go.mod`, `go.work`):**
   - Создать `examples/slack-publisher-mcp/go.mod` (`module github.com/ikozinov/mcp-wasi/examples/slack-publisher-mcp`, `go 1.27`, единственная зависимость `github.com/ikozinov/mcp-wasi v0.0.0` через `replace ../..`, 0 сторонних пакетов).
   - Добавить `./examples/slack-publisher-mcp` в `go.work`.
2. **Манифест `examples/slack-publisher-mcp/manifest.yaml`:**
   - `schema_version: "1"`, `kind: "tool"`, `name: "slack-publisher-mcp"`, `version: "1.0.0"`, `abi_version: 1`.
   - `capabilities.http.domain_from_config: ["SLACK_API_URL"]`, `capabilities.http.auth_profiles: ["slack"]`.
   - `capabilities.config.required: ["SLACK_API_URL"]`, `optional: ["SLACK_DEFAULT_CHANNEL", "SLACK_ALLOWED_CHANNELS", "SLACK_MAX_TEXT_LEN"]`.
   - `capabilities.secrets.expose_to_guest: []`, `capabilities.tools.scopes: ["messages:write"]`, `resources.recommended_memory_mb: 64`.
3. **Конфигурация, чанкинг и HTTP-клиент (`examples/slack-publisher-mcp/client.go`):**
   - `Config` (`APIURL`, `DefaultChannel`, `AllowedChannels`, `MaxTextLen`) + `parseConfig(raw map[string]string) (Config, error)`:
     - `normalizeAPIURL`: поддержка `https://slack.com/api`, `https://slack.com` (`-> /api`), голого хоста (`-> https://<host>/api`), custom proxy path, `http://` (проверяется хостом); запрет `userinfo`, `query`, `fragment`, неподдерживаемых схем.
     - `normalizeChannel`: `TrimSpace`, запрет пустых значений, пробелов/управляющих символов, `,` и длины > 128 рун; каноническая форма для сравнения `strings.TrimPrefix(ch, "#")`.
     - `parseAllowedChannels`: пустая строка -> `nil` (без ограничения); непустая -> CSV с fail-closed ошибкой при пустом результате (`",,,"`) или невалидном элементе.
     - Проверка консистентности: если заданы и `SLACK_ALLOWED_CHANNELS`, и `SLACK_DEFAULT_CHANNEL`, последний обязан входить в allowlist.
     - `SLACK_MAX_TEXT_LEN`: дефолт `4000`, диапазон `[100, 40000]`.
   - `splitMessage(text string, maxRunes int) []string`:
     - нормализация `\r\n` -> `\n`;
     - возврат исходного текста 1 чанком, если `len(runes) <= maxRunes`;
     - разрез по `\n` в окне `[maxRunes/2, maxRunes]` -> fallback по последнему `unicode.IsSpace` (граница слова) -> жёсткий разрез по `maxRunes` рун (UTF-8 safe);
     - верхний предел `maxChunksPerCall = 10` (проверяется до отправки первого HTTP-запроса).
   - `SlackServer` на `sdk/guest/wasmhttp.NewClient(wasmhttp.WithAuthProfile("slack"), wasmhttp.WithTimeout(30*time.Second))` с инжектируемыми `httpClient` и `sleepFn`:
     - `POST <baseURL>/chat.postMessage` (`Content-Type: application/json; charset=utf-8`, `User-Agent: mcp-wasi-slack/1.0.0`, без заголовка `Authorization` со стороны гостя); при `len(chunks) > 1` чанк `0` уходит в канал без `thread_ts`, а чанки `1..N-1` автоматически отправляются с `"thread_ts": first.ts` в тред к первому сообщению;
     - ограниченный retry строго на `HTTP 429` (до `2` повторов, `Retry-After` с фоллбэком `1s` и отказом при `> 15s`, `guest.Log(LogWarn, ...)`);
     - fail-fast без retry на `HTTP 200` + `{"ok": false, "error": "..."}`, `401`/`403`/`5xx` и сетевых ошибках;
     - при ошибке на чанке `i > 0` остановка отправки и явный отчёт о частичной доставке с уже полученными `ts`.
4. **Точка входа и регистрация тула (`examples/slack-publisher-mcp/main.go`):**
   - Потокобезопасный `slackHolder`, `guest.NewServer("slack-publisher-mcp", "1.0.0")`, `OnInit`, `guest.SetDefault(s)`.
   - Один инструмент `post_message` (`Scopes: ["messages:write"]`, `Tags: ["messaging", "messaging:slack"]`, `Annotations: ReadOnly=false, Destructive=false, Idempotent=false, OpenWorld=true`, аргументы `text` (required) и `channel` (optional)).
   - Структурированный JSON-ответ (`ok`, `channel`, `chunks_sent`, `thread_ts` (`omitempty`, при `chunks_sent > 1`), `messages: [{ts}]`).
5. **Unit-тесты (`examples/slack-publisher-mcp/client_test.go`, `main_test.go`):**
   - Покрытие всех веток `normalizeAPIURL`, `normalizeChannel`, `parseAllowedChannels`, валидации `Config`, `splitMessage` (ASCII, кириллица, эмодзи, `\r\n`, переносы строк, границы слов, длинные слова без пробелов, превышение `maxChunksPerCall`), `429` retry (успех после ретрая, фоллбэк `1s`, отказ при `Retry-After > 15s`, исчерпание попыток), ошибок Slack API (`ok: false`, `401`, `500`), частичной доставки и валидации аргументов тула.

## Критерии приёмки

- `GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -ldflags="-s -w" -o dist/slack-publisher-mcp.wasm ./examples/slack-publisher-mcp` компилируется чисто и проходит `internal/wasmlint`.
- `(cd examples/slack-publisher-mcp && GOOS=wasip1 GOARCH=wasm ../../.bin/golangci-lint run --config ../../.golangci-wasm.yml ./...)` и `.bin/govulncheck -C examples/slack-publisher-mcp ./...` проходят без замечаний.
- `go test -race ./examples/slack-publisher-mcp/...` полностью зелёный.

## Changelog

- **created**: `2026-12-16`
- **updated**: `2026-12-16` — Чанки `2..N` при авторазбиении автоматически уходят в тред к первому сообщению (`thread_ts = first.ts`).
