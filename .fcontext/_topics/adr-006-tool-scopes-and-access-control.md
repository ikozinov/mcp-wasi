---
type: ADR
title: "ADR-006: Модель доступа к тулам (Tool Scopes, RO/RW/Full режимы, адаптивные Guards и MCP ToolAnnotations)"
status: accepted
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [adr, security, rbac, scopes, read-only, read-write, annotations, policy, abi, sqlguard]
---

# ADR-006: Модель доступа к тулам (`Tool Scopes`, режимы `ro`/`rw`/`full`, адаптивные Guards и MCP `ToolAnnotations`)

## Контекст

`mcp-wasi` уже изолирует Wasm-модули по сети (`http.allowed_domains`), файловой системе (`fs.mounts[].mode: ro | rw`), секретам (Zero-Exposure `auth_profiles`) и ресурсам (`max_memory_mb`, `call_timeout`). Однако на уровне самих MCP-инструментов (tools) в MVP действовал принцип «всё или ничего»: подключённый бандл выставлял клиенту **все** свои тулы, включая мутирующие и деструктивные (`jira.create_issue`, `confl-mcp.confluence_add_comment`, `confl-mcp.confluence_delete_attachment`), а для ограничения записи в `snowflake-mcp` приходилось заводить отдельный модульно-специфичный конфиг `SNOWFLAKE_READ_ONLY`.

Кроме того:
1. В корпоративной и повседневной эксплуатации один и тот же подписанный `.mcpw` бандл (например, `confl-mcp.mcpw` из `ghcr.io`) должен безопасно запускаться в разных профилях доступа: строго `read-only` для ревью/анализа, `read + comments:write` для ассистента без права удаления, или `full` для административных сценариев — **без пересборки бандла**.
2. В стандарте MCP (поддерживается в `github.com/mark3labs/mcp-go v0.50.0`) определены `ToolAnnotation` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), по которым клиенты (Claude, Cursor, IDE) принимают решения об авто-апруве или запросе подтверждения у пользователя. В MVP эти аннотации не передавались через Guest-Host ABI.
3. Существуют **адаптивные (guarded) тулы** — такие как `snowflake-mcp.execute_query` (с уже реализованным `sqlguard.go`) или будущий `postgres.query` — где один инструмент может безопасно исполняться в `ro` режиме (с включённым guard, блокирующим DML/DDL) и в `rw` режиме (с разрешением write-запросов).

Связано с [Architecture Overview](./architecture-overview.md), [ADR-001](./adr-001-guest-host-abi.md), [ADR-002](./adr-002-security-secrets-providers.md), [ADR-003](./adr-003-bundle-and-inplace-update.md), [ADR-005](./adr-005-oci-bundle-distribution.md), [REQ-002](../_requirements/docs/REQ-002.md) и [REQ-006](../_requirements/docs/REQ-006.md).

---

## 1. Архитектурные решения

### 1.1. Таксономия: OAuth/RBAC-скоупы (`scopes`) с AND-семантикой

Вместо жёстко зашитого бинарного флага `ro`/`rw` на уровне тула выбрана расширяемая модель **произвольных скоупов (`scopes`)** в OAuth/RBAC-стиле:

1. **Грамматика конкретного скоупа** (в `manifest.yaml` и `sdk/guest`):
   ```text
   ^[a-z][a-z0-9_-]*(:[a-z][a-z0-9_-]*)?$
   ```
   - Запрещены пробелы, заглавные буквы, пустые сегменты, более одного двоеточия и wildcard `*` (wildcard допустимы **только** в `policy.yaml`).
   - Простые модули используют базовые скоупы: `read`, `write`, `delete`, `admin`.
   - Многодоменные модули используют квалифицированные скоупы `<resource>:<action>`: `pages:read`, `comments:read`, `comments:write`, `attachments:delete`, `issues:write`, `query:read`, `query:write`, `pipelines:trigger`.
2. **AND-семантика требуемых прав (Capability Subset):**
   - По аналогии с инвариантом `manifest.capabilities ⊆ policy.grants` ([ADR-002](./adr-002-security-secrets-providers.md)), список `tool.Scopes` задаёт **обязательные права** тула.
   - Тул разрешён, **только если ВСЕ** его обязательные скоупы разрешены политикой (`allowed_scopes`) и **ни один** из них не попал в `denied_scopes`.
   - Приоритет правил: **`deny > allow`** (`denied_tools` и `denied_scopes` всегда перевешивают `allowed_scopes` и `allowed_tools`).
   - **Почему AND, а не OR-теги:** при OR-включении плоских тегов `["write", "comments"]` разрешение домена `comments` случайно открыло бы запись (если оператор забыл дописать `deny: ["write"]`). В модели `<resource>:<action>` + AND-семантика такой класс ошибок исключён структурно: `allowed_scopes: ["*:read", "comments:write"]` даёт чтение всех ресурсов и запись исключительно в комментарии.

### 1.2. Шорткаты `tools.mode` (`ro` | `rw` | `full`) и Read-Only по умолчанию

В `policy.yaml` настройки доступа к тулам размещаются в выделенной секции **`tools:`** на уровне `defaults.tools` и `modules.<id>.tools` (консистентно с `http:`, `fs:`, `limits:`):

```yaml
defaults:
  tools:
    mode: "ro" # дефолт, даже если секция tools полностью опущена

modules:
  confluence:
    tools:
      allowed_scopes: ["read", "*:read", "comments:write"]
      denied_scopes: ["*:delete"]
      allowed_tools: [] # опциональный сужающий glob-фильтр по raw-имени тула
      denied_tools: ["confluence_upload_attachments"]
```

1. **Три шортката `tools.mode`** (консистентно с `fs.mounts[].mode: ro | rw`, но с явным отделением деструктивных операций):

   | `tools.mode` | Эквивалент `allowed_scopes` | Что разрешено | Что заблокировано по умолчанию |
   |---|---|---|---|
   | `ro` *(дефолт)* | `["read", "*:read"]` | Только чтение (`read` и `<resource>:read`) | Любая запись, удаление, `admin`, кастомные экшены |
   | `rw` | `["read", "*:read", "write", "*:write"]` | Чтение и недеструктивная запись | `delete` / `*:delete`, `admin`, кастомные привилегированные экшены (например, `pipelines:trigger`) |
   | `full` | `["*"]` | Все скоупы, объявленные модулем | Только явно указанное в `denied_scopes` / `denied_tools` |

2. **Взаимоисключительность:** в одном блоке `tools:` нельзя одновременно указывать `mode` и `allowed_scopes` (ошибка валидации при `policy.Load`). При этом `denied_scopes`, `allowed_tools` и `denied_tools` свободно комбинируются как с `mode`, так и с `allowed_scopes`.
3. **Безопасность по умолчанию (Read-Only by Default):** если ни в `defaults.tools`, ни в `modules.<id>.tools` не заданы `mode` или `allowed_scopes`, применяется `mode: "ro"` (`["read", "*:read"]`). Любая запись, удаление или админ-операция требуют явного opt-in в `policy.yaml`.
4. **CLI-флаг `--read-only` для `mcp-wasi run` и `mcp-wasi serve`:** работает как **строго монотонное сужение** (`ReadOnlyOverride = true`) поверх эффективной политики каждого модуля — блокирует все non-read скоупы и **никогда не расширяет** права (если в `policy.yaml` был запрещён `pages:read`, `--read-only` его не откроет).

### 1.3. Источник истины, строгий Fail-Closed и интеграция с `manifest.yaml` / OCI

1. **Двухслойная декларация:**
   - **Per-tool (в коде гостя -> `mcp_describe`):** каждый тул в `sdk/guest` объявляет `Scopes` (и опционально `OptionalScopes` и `Annotations`). Расширение JSON-схемы `abi.ToolSpec` обратно совместимо с ABI v1 (`abi_version: 1`).
   - **Module-level inventory (в подписанном `manifest.yaml`):** секция `capabilities.tools.scopes` перечисляет все скоупы, которые модуль *может* использовать.
     - Это поле зеркалируется в OCI `ArtifactConfig` (`capabilities.tools.scopes`), отображается в `mcp-wasi inspect` **до скачивания Wasm** и проверяется на консистентность при `mcp-wasi pull` (реестр не может подменить список скоупов для `inspect`).
     - В отличие от `http.domains`, частичное разрешение скоупов в `policy.yaml` **не роняет** загрузку бандла: один подписанный `.mcpw` универсально работает и в `ro`, и в `rw`, и в `full`.
2. **Строгий Fail-Closed (без legacy-обходов):**
   - `Scopes` **строго обязательны** для каждого тула в каждом бандле.
   - При загрузке ревизии (`ModuleSlot.loadRevision`) хост валидирует `mcp_describe` против подписанного `manifest.yaml`:
     - каждый тул обязан иметь непустой `Scopes`;
     - каждый скоуп в `Scopes` и `OptionalScopes` обязан проходить синтаксическую проверку (без `*`, без дубликатов) и входить в `manifest.capabilities.tools.scopes`;
     - `OptionalScopes` не должен пересекаться с `Scopes` того же тула.
   - Любое нарушение немедленно отклоняет ревизию: **fail-closed** на холодном старте и **`keep-previous` откат** при in-place обновлении.

### 1.4. Адаптивные (Guarded) тулы: `OptionalScopes` + `granted_scopes` в ABI

Для гибридных инструментов, способных безопасно понижаться до read-only с помощью встроенного guard (как `snowflake-mcp.execute_query` с `sqlguard.go`), вводится механизм **адаптивных скоупов**:

```mermaid
flowchart LR
    Pol["policy.yaml + --read-only"] -->|"ComputeGrantedScopes(manifest.tools.scopes)"| Init["mcp_init (granted_scopes)"]
    Pol -->|"EvaluateTool(spec)"| Host["mcphost (tools/list + ToolAnnotations)"]
    Pol -->|"EvaluateTool(spec)"| Call["ModuleSlot.CallTool (req.granted_scopes)"]
    Call -->|"granted_scopes: [query:read]"| Guard["Guest sqlguard: RO enforced"]
    Call -->|"granted_scopes: [query:read, query:write]"| Write["Guest sqlguard: RW allowed"]
```

1. Адаптивный тул объявляет:
   - `Scopes`: минимальные обязательные скоупы, без которых тул вообще не показывается (например, `["query:read"]`);
   - `OptionalScopes`: дополнительные скоупы, расширяющие поведение тула при наличии разрешения в политике (например, `["query:write"]`).
2. Хост вычисляет эффективные скоупы:
   - на уровне модуля — `InitRequest.GrantedScopes` (подмножество `manifest.capabilities.tools.scopes`, разрешённое политикой; сохраняется в `runtime.Module.savedReq` для корректного taint-восстановления!);
   - на уровне конкретного вызова тула — `CallToolRequest.GrantedScopes` (= `decision.EffectiveScopes`: все обязательные `Scopes` + разрешённые `OptionalScopes`).
3. Гостевой SDK (`sdk/guest`) предоставляет `req.HasScope("query:write")` и `server.HasScope("query:write")`. В `snowflake-mcp` это заменяет отдельный конфиг `SNOWFLAKE_READ_ONLY`, делая `policy.yaml` (`tools.mode` / `allowed_scopes`) и `--read-only` **единым источником истины**.

> **Эволюция (Фаза 2, [REQ-002](../_requirements/docs/REQ-002.md)):** внешние подключаемые host-side / Wasm Guard-модули (перехватывающие аргументы `CallToolRequest` на стороне хоста до входа в целевой Wasm) и опциональная фильтрация HTTP-методов (`http.allowed_methods`) осознанно оставлены за рамками этой спецификации и зафиксированы в roadmap Фазы 2.

### 1.5. Интеграция со стандартными MCP `ToolAnnotations`

`abi.ToolSpec` дополняется опциональным полем `Annotations *ToolAnnotations` (`title`, `read_only_hint`, `destructive_hint`, `idempotent_hint`, `open_world_hint`). При публикации инструментов в `mcphost` формируется стандартный `mcp.ToolAnnotation` на базе **эффективных (реально выданных) скоупов** тула:

- **`readOnlyHint`:** по умолчанию `true`, если все эффективные скоупы — read (`read` или `*:read`), иначе `false`. Хост **принудительно зажимает (clamp)** `readOnlyHint` в `false`, если среди эффективных скоупов есть non-read — гость не может ввести MCP-клиент в заблуждение.
- **`destructiveHint`:**
  - `false`, если все эффективные скоупы — read (адаптивный `execute_query` в `mode: ro` получает `readOnlyHint: true, destructiveHint: false`!);
  - `true`, если среди эффективных скоупов есть `delete` / `*:delete` (принудительный clamp в `true`);
  - для `write` и прочих non-read скоупов — используется явное значение автора (`Annotations.DestructiveHint`), иначе `false` (например, `snowflake.execute_query` при активном `query:write` задаёт `DestructiveHint: true`, т.к. произвольный SQL допускает `DROP`/`DELETE`).
- **`title`, `idempotentHint`, `openWorldHint`:** пробрасываются из `ToolSpec.Annotations` как есть.

---

## 2. Конвенции для авторов MCP-модулей

Чтобы все модули `mcp-wasi` предсказуемо работали с `mode: ro | rw | full`, `--read-only` и glob-правилами в `policy.yaml`, устанавливаются следующие нормативные конвенции:

### 2.1. Именование скоупов

| Действие | Базовый скоуп | Квалифицированный скоуп | Покрывается режимами | Семантика |
|---|---|---|---|---|
| Чтение / поиск / метаданные | `read` | `<resource>:read` | `ro`, `rw`, `full` | Без побочных эффектов во внешней системе (`get_*`, `list_*`, `search_*`, `describe_*`, `download_*`) |
| Недеструктивная запись | `write` | `<resource>:write` | `rw`, `full` | Создание, добавление комментариев, загрузка вложений, обратимое обновление (`create_*`, `add_*`, `reply_*`, `update_*`, `upload_*`) |
| Деструктивное удаление | `delete` | `<resource>:delete` | `full` (или явный allow) | Необратимое удаление данных/артефактов (`delete_*`, `remove_*`, `purge_*`) |
| Администрирование / спец-действия | `admin` | `<resource>:admin`, `<resource>:<custom>` | `full` (или явный allow) | Управление правами, конфигурацией, запуск пайплайнов (`pipelines:trigger`, `users:admin`) |

**Правила выбора имён ресурсов и скоупов:**
1. Имя `<resource>` — во множественном числе в `snake_case` (если это коллекция сущностей: `pages`, `comments`, `attachments`, `issues`, `users`, `fields`, `merge_requests`) или в единственном числе для абстрактного домена (`repository`, `metadata`, `query`).
2. Простые утилитарные модули с одним тривиальным доменом (как `hello`) используют базовый `read` / `write`.
3. Каждый тул указывает **минимальный достаточный** набор скоупов (как правило, ровно 1 в `Scopes`). Не добавляйте дублирующий `read` рядом с `pages:read` (режим `ro` уже включает `["read", "*:read"]`).
4. `OptionalScopes` используется **только** для адаптивных тулов со встроенным guard-механизмом, который обязан проверять `req.HasScope(...)` и при отсутствии опционального скоупа отказывать в небезопасной операции (fail-closed внутри гостя).
5. В `manifest.yaml` секция `capabilities.tools.scopes` перечисляет полный отсортированный список всех уникальных скоупов, встречающихся в `Scopes` и `OptionalScopes` модуля.

### 2.2. Конвенция именования тулов

- Имена тулов — `snake_case` с явным глаголом-префиксом, отражающим характер операции:
  - **Read:** `get_*`, `list_*`, `search_*`, `describe_*`, `download_*`, `read_*`
  - **Write:** `create_*`, `add_*`, `reply_*`, `update_*`, `set_*`, `upload_*`
  - **Delete:** `delete_*`, `remove_*`
  - **Adaptive:** `execute_query` (с обязательным описанием RO/RW поведения и `OptionalScopes`)
- В `policy.yaml` поля `allowed_tools` и `denied_tools` всегда матчатся по **raw-имени тула** (до применения `tool_prefix`), чтобы политика модуля не зависела от режима запуска (`run` vs `serve`).

### 2.3. Маппинг скоупов для эталонных модулей репозитория

| Модуль | `manifest.yaml` (`capabilities.tools.scopes`) | Тулы -> `Scopes` (+ `OptionalScopes` / `Annotations`) |
|---|---|---|
| `hello` | `["read"]` | `hello_world` -> `["read"]` (`IdempotentHint: true, OpenWorldHint: false`) |
| `gitlab-mcp` | `["merge_requests:read", "repository:read"]` | `get_merge_request`, `get_merge_request_diffs`, `list_merge_request_discussions` -> `["merge_requests:read"]`; `get_file_contents` -> `["repository:read"]` |
| `jira-mcp` | `["attachments:read", "fields:read", "issues:read", "issues:write", "users:read"]` | `get_issue`, `get_issues`, `search_issues` -> `["issues:read"]`; `create_issue` -> `["issues:write"]` (`IdempotentHint: false`); `get_user` -> `["users:read"]`; `list_fields` -> `["fields:read"]`; `download_attachment` -> `["attachments:read"]` |
| `confl-mcp` | `["attachments:delete", "attachments:read", "attachments:write", "comments:read", "comments:write", "pages:read", "users:read"]` | `confluence_get_page`, `confluence_get_page_history`, `confluence_get_page_diff`, `confluence_search` -> `["pages:read"]`; `confluence_search_user` -> `["users:read"]`; `confluence_get_comments`, `confluence_get_inline_comments` -> `["comments:read"]`; `confluence_add_comment`, `confluence_reply_to_comment`, `confluence_add_inline_comment` -> `["comments:write"]`; `confluence_get_attachments`, `confluence_download_attachment`, `confluence_download_content_attachments`, `confluence_get_page_images` -> `["attachments:read"]`; `confluence_upload_attachment`, `confluence_upload_attachments` -> `["attachments:write"]`; `confluence_delete_attachment` -> `["attachments:delete"]` (авто `destructiveHint: true`) |
| `snowflake-mcp` | `["metadata:read", "query:read", "query:write"]` | `list_databases`, `list_schemas`, `list_tables`, `describe_table` -> `["metadata:read"]`; `execute_query` -> `Scopes: ["query:read"]`, `OptionalScopes: ["query:write"]`, `Annotations: {DestructiveHint: true}` (`sqlguard` включается автоматически, если `query:write` не выдан; `SNOWFLAKE_READ_ONLY` удаляется) |

---

## 3. Рассмотренные альтернативы

1. **Фиксированная 2-уровневая (`read`/`write`) или 3-уровневая (`read`/`write`/`destructive`) классификация:** отклонена как менее гибкая для корпоративных сценариев вроде «разрешить только комментарии в Confluence, но не загрузку вложений». Выбранная модель `scopes` + шорткаты `mode: ro | rw | full` даёт и простоту базовых режимов, и произвольную гранулярность.
2. **Плоские теги с OR-включением (`["write", "comments"]`):** отклонены из-за риска случайной утечки `write`-тулов при включении доменного тега без явного `deny: ["write"]`.
3. **Разделение `snowflake-mcp.execute_query` на два отдельных тула (`execute_query` + `execute_statement`):** отклонено, чтобы сохранить уже проверенный паттерн адаптивного `sqlguard` и не плодить дублирующие SQL-тулы для LLM. Механизм `OptionalScopes` + `granted_scopes` решает задачу единообразно и переиспользуется для будущих БД/GraphQL-модулей.
4. **Soft-legacy пропуск неаннотированных тулов в `mode: full`:** отклонено в пользу строгого fail-closed с первого дня — проект на активной стадии развития, и все модули в репозитории обновляются синхронно, без накопления технического долга в безопасности.
5. **Фильтрация HTTP-методов (`http.allowed_methods`) в этой же спеке:** отложена в [REQ-002](../_requirements/docs/REQ-002.md), т.к. реальные read-only API (`jira.search_issues`, `snowflake`) используют HTTP `POST` и автоматическая связка с `mode: ro` сломала бы их.

---

## Последствия

### Плюсы
- **Безопасность из коробки:** все модули стартуют в `mode: ro`, деструктивные операции (`*:delete`, `admin`) изолированы даже от `mode: rw`, а `--read-only` гарантирует строгое сужение на уровне всего Gateway.
- **Один бандл — множество политик:** один подписанный `.mcpw` в OCI-реестре обслуживает read-only, read-write, гранулярные и full-сценарии; `mcp-wasi inspect` показывает скоупы до скачивания Wasm.
- **Нативный UX в MCP-клиентах:** корректные, проверенные хостом `readOnlyHint` и `destructiveHint` (включая динамический пересчёт для адаптивных тулов).
- **Обратная совместимость ABI v1:** все новые поля JSON опциональны (`omitempty`), сигнатуры `wasmexport`/`wasmimport` не меняются.

### Компромиссы
- Строгий fail-closed требует пересборки существующих `.mcpw` бандлов (включая тестовые фикстуры `hello`, `hello-v2`, `evil-module` и 4 реальных сервера) с объявлением `Scopes` и `capabilities.tools.scopes`.
- Безопасность адаптивных тулов (`OptionalScopes`) в `ro`-режиме опирается на корректность guard-логики внутри подписанного гостевого модуля (покрывается тестами модуля и доверяется через Ed25519-подпись; zero-trust host-side guards запланированы в Фазе 2).
