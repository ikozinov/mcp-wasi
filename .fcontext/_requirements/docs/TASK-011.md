---
id: TASK-011
type: Task
title: "GitLab 1/3: Self-Hosted capabilities.http.domain_from_config in bundle, policy & updater + Tests"
status: done
priority: P1
parent_id: REQ-004
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [gitlab, bundle, policy, capdiff, updater, self-hosted, security]
---

# TASK-011: `capabilities.http.domain_from_config` в `internal/bundle`, `internal/policy` и `internal/updater`

Parent: [REQ-004](./REQ-004.md) | ADR: [ADR-002](../../_topics/adr-002-security-secrets-providers.md), [ADR-003](../../_topics/adr-003-bundle-and-inplace-update.md)

## Описание

Добавить обратно совместимый механизм `capabilities.http.domain_from_config` в схему манифеста (`schema_version: "1"`), статический Capability Diff и рантайм-валидацию `ModuleSlot`, чтобы self-hosted Wasm-модули (начиная с `gitlab-mcp`) явно декларировали привязку целевого HTTP-домена к config-ключу и работали одним подписанным `.mcpw` бандлом с любым доменом, разрешённым в `policy.yaml`.

## Объём работ

1. **Схема манифеста (`internal/bundle/manifest.go`):**
   - Добавить `DomainFromConfig []string `yaml:"domain_from_config,omitempty"`` в `bundle.HTTPCapability`.
2. **Статический и рантайм Capability Diff (`internal/policy/capdiff.go`):**
   - Реализовать `ValidateConfigURL(raw string, hp HTTPPolicy) error`: парсинг полного URL (`https://...`, `http://...`) или голого hostname (как `https://<host>`), запрет пустого host, `userinfo` и неподдерживаемых схем, проверка `http` через `hp.AllowInsecureHTTP` и хоста через `DomainAllowed(hp.AllowedDomains, host)`.
   - В `CheckCapabilities(manifest, mod)` добавить `checkHTTPDomainFromConfig`:
     - При непустом `domain_from_config` требовать `len(mod.HTTP.AllowedDomains) > 0`.
     - Для каждого ключа требовать непустое имя и наличие ключа в `mod.Config`.
     - Если у `mod.Config[key]` задан непустой статический `Value`, провалидировать его через `ValidateConfigURL(spec.Value, mod.HTTP)`.
   - Добавить `CheckResolvedCapabilities(manifest, mod, resolvedCfg)` для проверки непустых резолвленных значений `domain_from_config` против `mod.HTTP`.
3. **Интеграция в рантайм-загрузчик (`internal/updater/slot.go`):**
   - В `ModuleSlot.loadRevision` после `ResolveAllInitConfig(ctx)` и до `runtime.NewModule` вызывать `policy.CheckResolvedCapabilities(b.Manifest, s.cfg.Policy, initCfg)`; при ошибке возвращать стадию `"capability_diff"` (`fail-closed` на холодном старте / `keep-previous` при обновлении).
4. **Компонентные тесты (`internal/policy/policy_test.go`, `internal/updater/slot_test.go`):**
   - Покрыть позитивные сценарии (`gitlab.com`, self-hosted `gitlab.company.com`, `gitlab.company.com/api/v4`, `http://127.0.0.1` при `allow_insecure_http: true`).
   - Покрыть негативные сценарии: пустой `http.allowed_domains`, необъявленный config-ключ, несовпадение статического `value` (offline), несовпадение resolved env-значения в `ModuleSlot` (cold start fail-closed и `keep-previous` откат при обновлении), `http://` при `allow_insecure_http: false`, `userinfo` и невалидные схемы.
   - Убедиться, что существующие манифесты без `domain_from_config` проходят без изменений.

## Критерии приёмки

- `go test -race ./internal/bundle/... ./internal/policy/... ./internal/updater/...` полностью зелёные.
- `task check` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`, `test -race`) полностью зелёный.
- Обратная совместимость `schema_version: "1"` и `task verify-all` для всех существующих бандлов сохранена.

## Changelog

- **created**: `2026-12-14 22:05`
- **done**: `2026-12-14 22:26` — Реализовано `DomainFromConfig` в `internal/bundle/manifest.go`, `ValidateConfigURL` и `CheckResolvedCapabilities` в `internal/policy/capdiff.go`, вызов в `ModuleSlot.loadRevision` (`internal/updater/slot.go`) и тесты (`internal/policy/policy_test.go`, `internal/updater/slot_test.go`).
