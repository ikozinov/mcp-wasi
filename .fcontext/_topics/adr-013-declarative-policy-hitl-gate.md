---
type: ADR
title: "ADR-013: Декларативный HITL-гейт в policy.yaml (tools.approval_scopes / tools.approval_tools)"
status: accepted
created_at: 2026-12-20
updated_at: 2026-12-20
tags: [adr, hitl, policy, scopes, middleware, security, approval, engine]
---

# ADR-013: Декларативный HITL-гейт в `policy.yaml` (`tools.approval_scopes` / `tools.approval_tools`)

## Контекст

В [ADR-010](./adr-010-embeddable-runtime-sdk.md) / [REQ-011](../_requirements/docs/REQ-011.md) (`TASK-036`) в `mcp-wasi` был реализован полный криптографически привязанный контур отложенного подтверждения человеком (Async HITL): `pkg/middleware.ApprovalHandler`, режимы `ApprovalModeApprove` / `ApprovalModeReject` / `ApprovalModeDefer` / `ApprovalModeDryRun`, рестарт-устойчивый чекпоинт `PendingApproval` (`CanonicalArgs`, `ArgsSHA256`, `StepInstanceID`, `StepFingerprint`) и `ApprovalGrant`.

Однако на текущий момент единственным источником триггера `require_approval` в `internal/middleware/pipeline.go` остаётся Wasm-мидлварь (`.mcpwm`), возвращающая `action: "require_approval"` в `pre_call` (либо `failure_policy: "require_approval"` при ошибке шага).

При встраивании `pkg/engine` в хост-приложения вроде **`myassistant`** (Telegram Interactive Widgets + выборочные HITL-планы) выявился практический разрыв:
- типовой сценарий «требовать подтверждение человека на все `*:write` / `notes:write` тулы в профиле `hitl.yaml`, но не требовать на `quickjs_` в песочнице `/work`» сейчас требует сборки, подписи и подключения отдельного `.mcpwm` бандла;
- дублирование логики HITL-гейта снаружи `mcp-wasi` (например, в адаптере агентного цикла `bridgeTools`) ломает единый контур безопасности: теряются канонизация аргументов `CanonicalJSON`, криптографическая привязка `ArgsSHA256` + `StepFingerprint` и унифицированные аудит-события `approval_pending` в `AuditSink`.

Связано с [ADR-006](./adr-006-tool-scopes-and-access-control.md), [ADR-007](./adr-007-middleware-subsystem.md), [ADR-010](./adr-010-embeddable-runtime-sdk.md), [REQ-006](../_requirements/docs/REQ-006.md), [REQ-011](../_requirements/docs/REQ-011.md) и спецификацией [REQ-015](../_requirements/docs/REQ-015.md).

---

## 1. Архитектурные решения

### 1.1. Декларативные поля в `ToolsPolicy` (`policy.yaml`)

В существующую секцию `tools:` (как в `defaults.tools`, так и в `modules.<id>.tools`) добавляются два опциональных поля:

```yaml
defaults:
  tools:
    mode: "rw"
    approval_scopes:
      - "*:write"
      - "write"
      - "*:delete"
      - "delete"
    approval_tools:
      - "edit_note"

modules:
  quickjs:
    bundle: "../../bundles/quickjs-mcp.mcpw"
    tools:
      mode: "rw"
      approval_scopes: []   # явное переопределение: песочница /work не требует HITL
```

**Правила наследования и переопределения:**
- `approval_scopes` валидируются через существующий `ValidateScopePattern`; `approval_tools` — через `ValidateToolPattern` (raw-имя инструмента, согласованно с `allowed_tools`/`denied_tools` из `REQ-006`).
- В `ResolveModuleToolsPolicy`:
  - если у модуля `modules.<id>.tools.approval_scopes != nil` (включая явный пустой список `[]`), оно переопределяет `defaults.tools.approval_scopes`; если `nil` — наследуется от `defaults.tools.approval_scopes`;
  - аналогично для `approval_tools` (`nil` = наследовать, `[]` = очистить на модуле).
- Для `HostModule` (нативных Go-тулов хоста) применяются те же правила наследования от `defaults.tools` (и при наличии `modules.<host_id>.tools` — переопределение на конкретный `HostModule`).
- **Порядок приоритетов с `REQ-006`:** `denied_tools` / `denied_scopes` / `allowed_scopes` по-прежнему выполняются первыми — запрещённый тул отклоняется полностью и до HITL-гейта не доходит. HITL применяется только к **разрешённым** политикой инструментам.

### 1.2. Встроенный виртуальный шаг `policy_hitl_gate` в `internal/middleware/pipeline.go`

Вместо отдельного `.mcpwm`-бандла декларативный гейт исполняется как встроенный виртуальный шаг конвейера `policy_hitl_gate` строго **после** всех `pre_call` шагов пользовательского `pipeline:` и **непосредственно перед** вызовом `invoker` (когда `finalArgs` уже окончательно мутированы и канонизированы):

```mermaid
flowchart LR
    Scope["REQ-006 Scope/Tool Check"] --> Pre["User pre_call pipeline\n(Wasm .mcpwm / Go built-ins)"]
    Pre --> Gate{"policy_hitl_gate\nRequiresApproval(rawTool, scopes)?"}
    Gate -->|No| Inv["Tool Invoker\n(.mcpw / HostModule)"]
    Gate -->|Yes| Grant{"Valid ApprovalGrant?\n(StepID, Fingerprint, Tool, ArgsSHA256)"}
    Grant -->|Yes| Inv
    Grant -->|No| Handler["ApprovalHandler.RequestApproval"]
    Handler -->|approve| Inv
    Handler -->|defer| Pending["CallResult.PendingApproval\n(origin=approval_pending)"]
    Handler -->|reject / nil fail-closed| Reject["APPROVAL_REQUIRED / REJECTED"]
    Inv --> Post["Outer post_call unwind"]
    Pending --> Post
    Reject --> Post
```

**Криптографическая привязка и стабильность `StepFingerprint`:**
- Фиксированный `StepInstanceID = "policy:hitl"`.
- Детерминированный `StepFingerprint = sha256("policy:hitl:v1:" + moduleID + ":" + rawTool + ":" + canonicalApprovalRule)` — при изменении `approval_scopes` / `approval_tools` в профиле (например, при переключении `/profile` в хосте) старый `ApprovalGrant` fail-closed отклоняется!
- `CanonicalArgs` и `ArgsSHA256` вычисляются поверх `finalArgs` ровно тем же `pkgmw.CanonicalJSON` / `pkgmw.ArgsSHA256`, что и для Wasm-мидлварей.
- При `ApprovalModeDefer` возвращается стандартный `CallResult.PendingApproval` с `CallOrigin = abi.MWOriginApprovalPending`, а внешние `post_call` мидлвари раскручиваются единообразно (`REQ-007` Onion Pipeline).
- При `ApprovalGrant` на replay выполняются все предшествующие `pre_call` шаги (шаги `1..N` пользовательского `pipeline:` не обходятся!), после чего `policy_hitl_gate` проверяет совпадение `StepInstanceID`, `StepFingerprint`, `Tool` и `ArgsSHA256(finalArgs)`.

### 1.3. Поведение при `DryRun: true` и с многошаговыми планами хоста

- Если хост использует `ApprovalModeDefer` для сбора многошагового плана (например, Case 1 в `myassistant`: агент вызывает 5 write-тулов за один ход, хост собирает `PendingApproval[]` в буфер и возвращает LLM `staged_for_hitl`), `mcp-wasi` не требует никаких изменений в `agentloop` или гостевых тулах — каждый вызов независимо и детерминированно даёт свой `PendingApproval` и позже независимо проигрывается через `Engine.CallTool(..., ApprovalGrant: ...)`.
- При `CallRequest.DryRun == true` `policy_hitl_gate` уважает существующую семантику `DryRun` из `TASK-036`: передаёт контекст в `ApprovalHandler` (или возвращает `dry_run` без реального исполнения `invoker`).

---

## 2. Отклонённые альтернативы

1. **Отдельный Wasm-бандл `hitl-gate.mcpwm` без изменений в `mcp-wasi`:**
   - Отклонено: вынуждает каждый хост-проект собирать, подписывать, распространять и прописывать в `pipeline:` каждого профиля дополнительный `.mcpwm` артефакт ради базовой декларативной политики «спрашивать подтверждение на `*:write`». При этом Wasm-мидлвари по-прежнему остаются доступными для сложной условной логики (инспекция SQL AST в `mw-sqlguard`, лимиты сумм и т.д.).
2. **Реализация HITL-гейта целиком на стороне хоста (`myassistant/internal/agent/bridgeTools`):**
   - Отклонено: нарушает принцип единого контура безопасности `mcp-wasi` (`ADR-010`), дублирует вычисление скоупов/паттернов и лишает хост встроенных гарантий `ArgsSHA256`, `StepFingerprint` и `AuditSink`.

---

## 3. Последствия

- **Плюсы:** включение HITL на любые скоупы/тулы одной строкой в `policy.yaml`; 100% переиспользование `ApprovalHandler`, `PendingApproval`, `ApprovalGrant`, `AuditSink` и существующих механизмов безопасности `REQ-011`; нулевое влияние на Wasm ABI и существующие `.mcpw`/`.mcpwm` бандлы.
- **Ограничения / риски:** необходимо внимательно обработать взаимодействие с `modules.<id>.tools` для `HostModule` и гарантировать fail-closed отклонение при несовпадении `StepFingerprint` после смены профиля.
