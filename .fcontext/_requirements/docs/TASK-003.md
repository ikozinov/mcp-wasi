---
id: TASK-003
type: Task
title: "M3: ChainProvider (EnvProvider), Policy Engine, Host HTTP Bridge (Zero-Exposure Auth + DLP) & WASI FS"
status: done
priority: P0
parent_id: REQ-001
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [m3, security, policy, provider, http, dlp, wasi-fs]
---

# TASK-003: M3 — `ChainProvider`, Policy Engine, Host HTTP Bridge & WASI FS

Parent: [REQ-001](./REQ-001.md) | ADR: [ADR-002](../../_topics/adr-002-security-secrets-providers.md)

## Описание

Реализовать слой безопасности и провайдеров: парсер и валидатор `policy.yaml`, проверку Capability Diff, `ChainProvider` с `EnvProvider`, `dlp.Scrubber`, Host HTTP Bridge с Zero-Exposure Auth Injection и интеграцию WASI FS mounts (`off` по умолчанию + `ro`/`rw`).

## Объём работ

1. **`internal/policy`:**
   - Парсинг `policy.yaml` (см. схему в [REQ-001](./REQ-001.md#4-спецификация-конфигурации-хоста-policyyaml)).
   - Валидация: запрет статического `value` в секции `secrets`; `auth_profiles.*.allowed_domains ⊆ http.allowed_domains`; валидность `fs.mounts` и `trusted_keys`.
   - `CheckCapabilities(manifest, modulePolicy) error`: Capability Diff с подробным списком неавторизованных доменов, auth-профилей, config-ключей, `expose_to_guest` секретов и обязательных FS mounts.
   - Domain matcher: exact match (`company.atlassian.net`) + wildcard (`*.atlassian.net`, строго один или несколько поддоменов, без совпадения с произвольными суффиксами).
2. **`internal/provider`:**
   - Интерфейс `Provider` (`Name()`, `Resolve(ctx, key, kind) (*ResolvedValue, bool, error)`).
   - `EnvProvider` (с опциональным префиксом).
   - `StaticConfigProvider` (разрешён только для `KindConfig`, всегда отказывает для `KindSecret`).
   - `ChainProvider` (упорядоченная цепочка провайдеров + `slog` логирование `provider_name` без значений).
   - `ScopedResolver` — строгий per-module фильтр ключей (модуль А не может запросить ключи модуля Б).
3. **`internal/dlp`:**
   - `Scrubber`: регистрирует разрезолвленные секреты модуля (raw, base64, URL-encoded для значений длиной >= 6), заменяет вхождения на `[REDACTED]` в строках `CallToolResponse`, ошибках и логах `mcpwasi.log`.
4. **`internal/httpbridge`:**
   - Обработчик `mcpwasi.http_request`:
     - проверка схемы (`https`, либо `http` только при `allow_insecure_http: true`);
     - проверка `url.Hostname()` по `allowed_domains`;
     - Zero-Exposure Auth Injection (`basic`, `bearer`, `header`) по `auth_profile` с проверкой `auth_profile.allowed_domains` и запретом ручного `Authorization` от гостя;
     - `CheckRedirect`: валидация нового домена по `allowed_domains` + удаление `Authorization` и секретных заголовков при смене хоста (макс. 5 редиректов);
     - ограничение размера ответа (`max_http_response_mb`).
5. **Интеграция в `internal/runtime`:**
   - Подключение `httpbridge`, `ScopedResolver`, `dlp.Scrubber` и WASI `WithFSConfig` (`WithReadOnlyDirMount` / `WithDirMount`, пустой `FSConfig` если `mounts` не заданы).
   - Доработка `mcp-wasi verify` для проверки Capability Diff против `policy.yaml`.

## Критерии приёмки

- Точечные security-тесты чистых алгоритмов: wildcard domain matcher (`*.atlassian.net` vs `evil-atlassian.net`), запрет секрета-литерала в `policy.yaml`, Capability Diff, DLP-варианты (raw/base64/URL-encoded).
- Компонентные тесты (`package *_test`, `go test -race`) поверх реального `wazero` + `evil-module` + фейков (`internal/testutil`: `httptest.Server`, `MapProvider`, `t.TempDir()`):
  - `ChainProvider` fallback (`MapProvider` -> `EnvProvider`) и блокировка чтения чужого ключа через `ScopedResolver`;
  - HTTP-запрос на разрешённый хост получает инжектированный `Authorization: Basic ...`, при этом сам Wasm-модуль токен через `config_get` не видит (Zero-Exposure);
  - HTTP-запрос на неразрешённый хост отклонён; редирект `303` на второй разрешённый хост проходит **без** `Authorization`; редирект на неразрешённый хост блокируется;
  - WASI FS: без mount чтение запрещено; с `ro` mount чтение разрешено, запись запрещена; чтение вне примонтированной папки запрещено;
  - DLP: при `expose_to_guest: true` утечка токена в ответе тула или `mcpwasi.log` маскируется в `[REDACTED]`.
- `task check` полностью зелёный (включая `forbidigo` против `os.Getenv` вне `internal/provider`).

## Changelog

- **created**: `2026-12-14 17:41`
