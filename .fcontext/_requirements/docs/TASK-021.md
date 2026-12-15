---
id: TASK-021
type: Task
title: "Middleware 2/4: Policy Schema (context/middlewares/pipeline/Matchers), Warm Instance Pool & In-Place MiddlewareSlot"
status: todo
priority: P1
parent_id: REQ-007
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [middleware, policy, matcher, warm-pool, wazero, updater, hot-reload, security, tests]
---

# TASK-021: Схема `policy.yaml`, `Warm Instance Pool` и `MiddlewareSlot`

Parent: [REQ-007](./REQ-007.md) | Depends on: [TASK-020](./TASK-020.md) | ADR: [ADR-007](../../_topics/adr-007-middleware-subsystem.md), [ADR-003](../../_topics/adr-003-bundle-and-inplace-update.md)

## Описание

Реализовать парсинг и валидацию конфигурации мидлварей в `internal/policy` (`context`, `middlewares`, упорядоченный `pipeline`, `modules.<id>.tags`, динамический Matcher включая `match.args`), а также рантайм-слой `internal/middleware`: `Warm Instance Pool` поверх `wazero` Reactor с контролем конкурентности/памяти/poisoning и `MiddlewareSlot` с fail-closed холодным стартом и `keep-previous` горячим обновлением `.mcpwm`.

## Объём работ

1. **Пакет `internal/policy` (`policy.go`, `middleware.go`, `policy_test.go`):**
   - Добавить `Tags []string` (`yaml:"tags,omitempty"`) в `ModulePolicy`.
   - Добавить секции `Context ContextPolicy` (`defaults`, `trusted_headers`, `state` квоты и `session_idle_ttl`), `Defaults.Middleware MiddlewareLimits` (`init_mode: "lazy" | "eager"`, `min_warm`, `pool_size`, `idle_timeout`, `max_memory_mb`, `recycle_memory_mb`, `call_timeout`, `drain_timeout`), `Middlewares map[string]MiddlewareDefPolicy` (`bundle` или `builtin`, `failure_policy`, `limits`, `config`) и `Pipeline []PipelineStepPolicy` (`middleware`, `instance_id`, `enabled`, `failure_policy`, `config`, `match`).
   - Добавить `(*Policy).ApplyEagerInitOverride()` (для CLI `--eager-init`).
   - Реализовать строгую валидацию: взаимоисключимость `bundle` и `builtin`, проверка поддерживаемых `builtin` (`kill_switch`), `failure_policy` (`fail_closed` дефолт, `require_approval`, `fail_open`), `init_mode` ∈ `{"", "lazy", "eager"}`, `0 <= min_warm <= pool_size`, `idle_timeout >= 0`, `recycle_memory_mb <= max_memory_mb`, уникальность `instance_id` в `pipeline`, валидность `path.Match` паттернов и `match.args` предикатов (`equals`/`in`/`glob`/`exists`, строго 1 оператор на правило).
   - Реализовать `MatchContext` и методы `MatchStep(step, meta, toolInfo, currentArgs) bool` (с dot-path извлечением по JSON `currentArgs` и поддержкой режима каталога `MatchStepForCatalog` без `match.args`).
   - Покрыть табличными тестами в `policy_test.go`.
2. **Пакет `internal/middleware` — `Warm Instance Pool` (`pool.go`, `pool_test.go`):**
   - Реализовать `InstancePool` для одной ревизии `.mcpwm`:
     - **ленивая инициализация по умолчанию** (`init_mode: "lazy"`, `min_warm: 0`): 0 инстансов Wasm на старте, создание `_initialize` + `mw_abi_version` + `mw_describe` (сверка `Hooks`) + `mw_init` при первом вызове;
     - режим `Warmup(ctx)` для `init_mode: "eager"` / `min_warm > 0` / CLI `--eager-init` (проверка `mw_describe` + `mw_init` fail-closed на старте; при `min_warm == 0` проверочный инстанс освобождается сразу после проверки);
     - ограничение конкурентности `pool_size` с ожиданием освобождения в пределах `call_timeout` (и `ctx.Done()`);
     - вытеснение простаивающих инстансов сверх `min_warm` после `idle_timeout`;
     - `WithCloseOnContextDone(true)` и `WithMemoryLimitPages(max_memory_mb * 16)`;
     - немедленный poisoning (закрытие без возврата в пул) при любом trap, таймауте или OOM;
     - проверка `inst.Memory().Size()` после успешного вызова: если `> recycle_memory_mb * 1 MiB` -> закрыть и освободить слот;
     - `DrainAndClose(ctx, drainTimeout)` с ожиданием in-flight вызовов.
   - Покрыть тестами в `pool_test.go` (ленивый старт = 0 инстансов до первого вызова, `Warmup` в eager/min_warm режимах, вытеснение по `idle_timeout`, конкурентные горутины `-race`, backpressure timeout, poisoning на loop/OOM, recycling на росте памяти, graceful drain).
3. **Пакет `internal/middleware` — `MiddlewareSlot` и мерж конфигов (`slot.go`, `config.go`, `slot_test.go`):**
   - Реализовать детерминированный мерж JSON-конфигов (`bundle config.json` <- `middlewares.<id>.config` <- `pipeline[i].config`) и вычисление `Fingerprint() string` (`sha256(bundle_sha256 || effective_config_json)`).
   - Реализовать `MiddlewareSlot`:
     - `LoadInitial(ctx)`: static pre-flight **всегда fail-closed** (`OpenAndVerifyMiddleware` -> `wasmlint.CheckMiddleware` -> мерж конфига); при `init_mode == "eager"` или `min_warm > 0` дополнительно выполняет `pool.Warmup(ctx)` (проверка `mw_describe.Hooks` и `mw_init` fail-closed на старте); при `init_mode == "lazy"` и `min_warm == 0` откладывает создание инстанса до первого вызова;
     - `EnsureLatest(ctx)`: `OnCallStatTrigger` -> проверка `bundle_sha256` и `lastRejectedSHA256` -> shadow warm-up нового `InstancePool` (проверка `mw_describe.Hooks` и `mw_init` до переключения) -> атомарный swap -> async drain старого пула -> `keep-previous` при любой ошибке.
   - Обновить `.go-arch-lint.yml` и `.golangci.yml` (`depguard` `wazero-isolated`: добавить `!**/internal/middleware/**` и компонент `middleware`).
   - Покрыть тестами в `slot_test.go` (lazy cold start не вызывает `mw_init` до первого обращения, но fail-closed на битой подписи/wasmlint; eager cold start fail-closed на ошибке `mw_init` даже при `fail_open`; hot-swap v1 -> v2 с обновлённым `config.json` и сменой `Fingerprint()`; `keep-previous` при битой подписи/конфиге/ошибке `mw_init`; кэш `lastRejectedSHA256`).

## Критерии приёмки

- `go test -race ./internal/policy/... ./internal/middleware/...` полностью зелёные.
- `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) полностью зелёный.
- Конкурентная нагрузка на `Warm Instance Pool` под `-race` не приводит к гонкам, утечкам инстансов и переиспользованию poisoned экземпляров.

## Changelog

- **updated**: `2026-12-15` — Добавлены ленивая инициализация по умолчанию (`init_mode: "lazy"`, `min_warm: 0`, `idle_timeout: "5m"`), `init_mode: "eager"` и `(*Policy).ApplyEagerInitOverride()`.
- **created**: `2026-12-15` — Создана по спецификации [REQ-007](./REQ-007.md).
