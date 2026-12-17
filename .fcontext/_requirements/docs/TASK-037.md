---
id: TASK-037
type: Task
title: "Embeddable SDK M2 (2/2): Structured policy.DiffCapabilities & Dynamic Hot-Register / Hot-Swap in pkg/engine"
status: done
priority: P1
parent_id: REQ-011
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [sdk, embed, capdiff, hot-install, bundle, engine, m2]
---

# TASK-037: Структурированный `policy.DiffCapabilities` и динамический Hot-Register / Hot-Swap в `pkg/engine`

Parent: [REQ-011](./REQ-011.md) | Depends on: [TASK-035](./TASK-035.md) | ADR: [ADR-010](../../_topics/adr-010-embeddable-runtime-sdk.md)

## Описание

Добавить машиночитаемый расчёт разницы запрашиваемых прав (`policy.DiffCapabilities`) и потокобезопасное динамическое добавление, горячую замену и удаление `.mcpw`/`.mcpwm` бандлов в работающем `pkg/engine.Engine` без перезапуска хост-процесса (база для интерактивной установки/обновления плагинов через UI, CLI или Admin API).

## Объём работ

1. **Структурированный `CapabilityDiff` (`pkg/policy/capdiff.go`, `policy_test.go`):**
   - Добавить структуру `CapabilityDiff` (`HasEscalations`, `AddedHTTPDomains`, `AddedDomainFromConfig`, `AddedAuthProfiles`, `AddedRequiredConfig`, `AddedExposedSecrets`, `AddedFSMounts`, `AddedToolScopes`, `InvalidEntries`).
   - Реализовать `DiffCapabilities(manifest bundle.Manifest, mod ModulePolicy) CapabilityDiff` с детерминированной сортировкой списков.
   - Перевести `CheckCapabilities(manifest, mod)` поверх `DiffCapabilities` с сохранением обратной совместимости текстов ошибок.
   - Покрыть табличными тестами (установка нового модуля против пустой политики, апдейт без эскалации, добавление домена / wildcard / `rw` FS mount / `expose_to_guest` секрета / нового scope).
2. **Инспекция и динамическое управление бандлами в `pkg/engine` (`dynamic.go`, `dynamic_test.go`):**
   - `InspectBundleBytes(ctx, bundleBytes, targetModuleID)` -> проверяет Ed25519 по `Policy.ResolvedKeys`, `wasmlint`, возвращает `BundleInspection{Manifest, Kind, KeyID, BundleSHA256, WasmSize, CapabilityDiff}`.
   - `RegisterModule(ctx, id, modPol)` -> потокобезопасно добавляет новый `.mcpw` слот с fail-closed проверкой и проверкой отсутствия коллизий имён, вызывает `OnCatalogChanged`.
   - `HotSwapModuleBytes(ctx, id, bundleBytes, updatedPolicy)` -> проверяет подпись/wasmlint/CapabilityDiff/shadow warm-up -> атомарно переключает слот (при наличии `BundlePath` — атомарная запись через `bundle.WriteAtomic`) -> graceful drain старой ревизии -> `keep-previous` при любой ошибке.
   - `RemoveModule(ctx, id)` -> удаляет модуль из каталога, запускает graceful drain и вызывает `OnCatalogChanged`.
   - Написать компонентные тесты с `-race`: установка нового `.mcpw` в рантайме, апдейт `v1 -> v2` с эскалацией прав (отклоняется без `updatedPolicy`, проходит после явного подтверждения `updatedPolicy`), откат `keep-previous` при битой подписи/коллизии имён, `RemoveModule` под конкурентной нагрузкой.

## Критерии приёмки

- `go test -race ./pkg/policy/... ./pkg/engine/...` полностью зелёные.
- `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) и `task verify-all` полностью зелёные.
- Ни одна динамическая операция не способна загрузить неподписанный или не прошедший `wasmlint` бандл либо создать коллизию имён тулов.

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-011](./REQ-011.md) (M2).
