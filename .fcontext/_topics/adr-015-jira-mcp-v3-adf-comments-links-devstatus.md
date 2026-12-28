---
type: ADR
title: "ADR-015: Унификация чтения examples/jira-mcp на Jira REST API v3 (ADF → Markdown, комментарии, связи, bulkfetch и dev-status)"
status: accepted
created_at: 2026-12-28
updated_at: 2026-12-28
tags: [adr, jira-mcp, rest-api-v3, adf, markdown, bulkfetch, dev-status, comments, issuelinks, wasm]
---

# ADR-015: Унификация чтения `examples/jira-mcp` на Jira REST API v3 (`ADF → Markdown`, комментарии, связи, `bulkfetch` и `dev-status`)

## Контекст

Эталонный Wasm-модуль `examples/jira-mcp` разрабатывается как универсальный MCP-сервер для сценариев работы LLM-агентов с Jira Cloud: первичного разбора задач, анализа графа зависимостей, подготовки контекста к код-ревью и релизам, а также массовых выборок по JQL. В текущей реализации накопился ряд структурных ограничений:

1. **Расхождение версий REST API (v2 vs v3).** Ранее `get_issue` и `get_issues` обращались к REST API v2 через `github.com/andygrunwald/go-jira` и получали текстовые поля в Jira Wiki Markup, тогда как `search_issues` уже работал с усиленным эндпоинтом `POST /rest/api/3/search/jql` и получал сырой Atlassian Document Format (ADF) JSON. В результате формат выдачи был несогласован между тулами, а сырой ADF в `search_issues` (деревья узлов, `localId`, `avatarUrls`, `self`) резко раздувал контекстное окно модели и расход токенов.
2. **Отсутствие контекста обсуждений.** `get_issue` и `get_issues` не возвращают комментарии, а отдельного постраничного инструмента чтения обсуждений нет — агент теряет уточнения требований и решения, принятые в комментариях.
3. **Неполный граф связей задачи.** Выдача `get_issue` и `get_issues` опускает `issuelinks` (с направлением и типом отношения вроде `blocks` / `relates to`) и `subtasks`, из-за чего агенту приходится восстанавливать зависимости косвенными JQL-запросами без семантики связей.
4. **Неоднородное управление полями (`fields`).** `get_issue` и `get_issues` не принимают параметр `fields` и не позволяют запрашивать кастомные поля (например, спринт, story points, ревьюеров, командные поля). В `search_issues` параметр `fields` реализован аддитивно (дополняет фиксированный набор полей), что не соответствует семантике Jira REST API и мешает компактным выборкам.
5. **Латентность пакетного чтения в однопоточном Wasm.** `get_issues` выполняет `N` последовательных `GET`-запросов, что на пачках из десятков задач создаёт ощутимую задержку.
6. **Неполное обнаружение Merge/Pull Request.** Ссылки на код извлекаются только в `get_issue` и только из `remotelink` (с узкой эвристикой по GitLab), игнорируя данные интеграции Development в Jira Cloud (`/rest/dev-status/...`), где хранятся актуальные статусы и ветки MR/PR для GitLab, GitHub, Bitbucket и других провайдеров.

Связано со спецификацией [REQ-017](../_requirements/docs/REQ-017.md), а также с [ADR-006](./adr-006-tool-scopes-and-access-control.md), [ADR-012](./adr-012-artifact-spill-and-file-offload.md) и [обзором эталонных MCP-серверов](./reference-mcp-servers-analysis.md).

---

## 1. Архитектурные решения

### 1.1. Унификация всех read-путей на Jira REST API v3

- Все инструменты чтения переходят на REST API v3:
  - `get_issue`: `GET /rest/api/3/issue/{key}?fields=...`
  - `get_issues`: `POST /rest/api/3/issue/bulkfetch` (с fallback на `GET /rest/api/3/issue/{key}?fields=...` при HTTP `404`/`405`)
  - `get_comments`: `GET /rest/api/3/issue/{key}/comment?startAt=...&maxResults=...&orderBy=...`
  - `search_issues`: существующий `POST /rest/api/3/search/jql`
  - remote links: `GET /rest/api/3/issue/{key}/remotelink`
- Инструменты `create_issue` (`POST /rest/api/3/issue` с преобразованием описания в минимальный ADF и резолвом `assignee` по email), `get_user` (`GET /rest/api/3/user/search?query=...`) и `list_fields` (`GET /rest/api/3/field`) также переведены на прямой JSON-клиент поверх `wasmhttp.Client`; зависимость `github.com/andygrunwald/go-jira` и все её транзитивные пакеты полностью удалены из `examples/jira-mcp/go.mod`.
- Структура `apiIssue` расширяется полем `ID string` (`json:"id"`), необходимым для обращений к `/rest/dev-status/...`.
- Весь текстовый контент во всех read-ответах приходит в едином формате ADF и преобразуется одним общим конвейером; отдельный парсер Jira Wiki Markup не требуется.

### 1.2. Пакетное чтение `get_issues` через `bulkfetch` с автоматическим fallback

- В однопоточном окружении WASI вместо `N` последовательных HTTP-запросов `get_issues` отправляет запросы `POST /rest/api/3/issue/bulkfetch` батчами по `<= 100` ключей.
- Порядок задач в ответе строго соответствует порядку ключей в запросе. Ненайденные или ошибочные ключи выводятся построчно без срыва всей пачки.
- При ответе HTTP `404` или `405` (например, на совместимых инстансах без `bulkfetch`) выполняется автоматический откат на последовательные `GET /rest/api/3/issue/{key}?fields=...` с сохранением единого формата вывода и пер-ключевой обработки ошибок.

### 1.3. Самодостаточный zero-dep конвертер `ADF → Markdown`

- Внутри `examples/jira-mcp` добавляется автономный pure-Go модуль `adf.go` (функции `isADFDocument` и `adfToMarkdown`) без новых внешних зависимостей и без правок общего SDK репозитория.
- Обеспечивается сквозной возврат обычных строк (plain-string passthrough), поддержка стандартных блочных и строчных узлов ADF (заголовки, абзацы, marks, списки, блоки кода, цитаты, разделители, таблицы, информационные блоки, спойлеры, task/decision lists, упоминания, эмодзи, карточки, статусы, даты, медиа-вложения) и безопасный рекурсивный fallback для неизвестных типов узлов.
- **Нормализация артефакта `search_issues.json`:** в режиме `ArtifactSink` ([ADR-012](./adr-012-artifact-spill-and-file-offload.md)) ADF-значения полей (`description` и кастомные ADF-поля) преобразуются в Markdown-строки также и внутри артефакта, а `fields.comment` сжимается до компактной структуры `{total, shown, comments: [{id, author, created, updated, body}]}` без `avatarUrls`, `localId` и `self`. Верхнеуровневый JSON-контракт артефакта (`jql`, `count`, `has_more`, `issues`) полностью сохраняется.

### 1.4. Модель комментариев: `get_comments` и превью в карточке

- Добавляется новый инструмент `get_comments(issueKey, startAt, maxResults, orderBy)` со скоупом `issues:read` (без изменения `manifest.yaml` и существующих политик доступа).
- Дефолтная сортировка — `-created` (новые сверху), допустимы `-created` и `created`; `maxResults` по умолчанию `20` (диапазон `1..100`).
- В `get_issue` по умолчанию выводится превью последних 5 комментариев (в порядке от новых к старым) и строка-счётчик с подсказкой обратиться к `get_comments`.
  - **Нюанс Jira REST API v3:** `GET /rest/api/3/issue/{key}` встраивает комментарии начиная со `startAt=0` и ограничивает размер встроенного списка (обычно первыми 20 записями). Поэтому при `total > len(comments)` сервер выполняет один дополнительный запрос `GET /rest/api/3/issue/{key}/comment?orderBy=-created&maxResults=5`; если `len(comments) >= total`, последние 5 комментариев выбираются в памяти без лишнего HTTP-вызова.
- В `get_issues` комментарии **не запрашиваются и не отображаются по умолчанию**, чтобы не раздувать контекст при массовом чтении; если пользователь явно указал `comment` в `fields`, рендерится то же компактное превью последних 5 записей.

### 1.5. Унифицированная заменяющая семантика `fields`, динамический рендеринг и связи

- Во **всех трёх** инструментах (`get_issue`, `get_issues`, `search_issues`) параметр `fields` получает единую **заменяющую** семантику, совпадающую с Jira REST API:
  - Если `fields` не задан (пустой), используется дефолтный набор соответствующего тула:
    - `get_issue`: базовые 12 полей + `attachment`, `issuelinks`, `subtasks`, `comment`;
    - `get_issues`: базовые 12 полей + `attachment`, `issuelinks`, `subtasks` (без `comment`);
    - `search_issues`: базовые 12 полей (`summary`, `status`, `issuetype`, `project`, `assignee`, `reporter`, `priority`, `labels`, `description`, `created`, `updated`, `parent`).
  - Если `fields` задан, в Jira API передаётся ровно запрошенный список (включая синтаксис `*navigable`, `*all` и исключения вида `-comment`).
- `formatIssueMaps` переходит на **динамический рендеринг**: всегда выводятся `Issue <KEY>:` и `Web Link: <url>`, а остальные стандартные и кастомные поля — только если они присутствуют в ответе (или были явно запрошены). Это исключает ложные строки вроде `Assignee: Unassigned` или пустого `Description:` при точечных запросах.
- Улучшается форматирование объектных полей: Sprint (`Name (state)`), User (`displayName`), Option (`value`), массивы значений и вложенные ADF-документы (`type == "doc"` → Markdown).
- `issuelinks` (с направлением и формулировкой отношения `outward`/`inward`, ключом, статусом и summary связанной задачи) и `subtasks` включаются по умолчанию в `get_issue` / `get_issues`, а в `search_issues` остаются opt-in через `fields=issuelinks,subtasks` и выводятся тем же форматтером.

### 1.6. Объединение `dev-status` и `remotelink` для MR/PR

- Для получения связанных Merge/Pull Request используются два дополняющих источника с дедупликацией по нормализованному URL (при совпадении сохраняется более богатая запись из `dev-status`):
  1. **Первичный (`dev-status`):** `GET /rest/dev-status/latest/issue/summary?issueId={numericId}` определяет `summary.pullrequest.overall.count` и подключённые ключи `applicationType` из `summary.pullrequest.byInstanceType` (GitLab, GitHub, Bitbucket, Stash — без хардкода одного провайдера или регистра). При `count == 0` запрос деталей пропускается; иначе для каждого активного `applicationType` вызывается `GET /rest/dev-status/latest/issue/detail?issueId={numericId}&applicationType={appType}&dataType=pullrequest` (поля `name`, `status`, `url`, `source.branch`, `destination.branch`).
  2. **Вторичный (`remotelink`):** `GET /rest/api/3/issue/{key}/remotelink` дополняет список внешними MR/PR-ссылками (GitLab, GitHub, Bitbucket), если они отсутствуют в `dev-status`.
- **Грациозная деградация:** при HTTP `403`/`404` или ошибке сети/декодирования на любом из источников пишется предупреждение через `guest.Log(guest.LogWarn, ...)`, а чтение самой задачи завершается успешно.
- Новый булев параметр `includeDevInfo`: по умолчанию `true` в `get_issue`, по умолчанию `false` в `get_issues` (во избежание `N × (2..3)` дополнительных HTTP-вызовов при пакетном чтении).

### 1.7. Поток выполнения (`get_issue` и `get_issues`)

```mermaid
sequenceDiagram
    participant Agent as MCP Client / LLM
    participant JiraMCP as jira-mcp (Wasm)
    participant APIv3 as Jira REST API v3
    participant Dev as Jira dev-status API

    Note over Agent,Dev: Сценарий A — get_issue(issueKey, fields?, includeDevInfo=true)
    Agent->>JiraMCP: get_issue("ENG-123")
    JiraMCP->>APIv3: GET /rest/api/3/issue/ENG-123?fields=...
    APIv3-->>JiraMCP: issue (id, key, fields with ADF + comment)
    opt comment присутствует и total > len(comments)
        JiraMCP->>APIv3: GET /rest/api/3/issue/ENG-123/comment?orderBy=-created&maxResults=5
        APIv3-->>JiraMCP: последние 5 комментариев
    end
    opt includeDevInfo == true
        JiraMCP->>Dev: GET /rest/dev-status/latest/issue/summary?issueId={id}
        Dev-->>JiraMCP: pullrequest.overall.count, byInstanceType
        opt overall.count > 0
            JiraMCP->>Dev: GET /rest/dev-status/latest/issue/detail?issueId={id}&applicationType=...&dataType=pullrequest
            Dev-->>JiraMCP: MR/PR (name, status, url, branches)
        end
        JiraMCP->>APIv3: GET /rest/api/3/issue/ENG-123/remotelink
        APIv3-->>JiraMCP: remote links (дедупликация по URL)
    end
    JiraMCP-->>Agent: Markdown-карточка задачи

    Note over Agent,Dev: Сценарий B — get_issues(issueKeys, fields?, includeDevInfo=false)
    Agent->>JiraMCP: get_issues("ENG-123, ENG-456")
    JiraMCP->>APIv3: POST /rest/api/3/issue/bulkfetch (батчи <= 100)
    alt HTTP 404 / 405
        JiraMCP->>APIv3: fallback GET /rest/api/3/issue/{key}?fields=...
    end
    APIv3-->>JiraMCP: issues (сохранение порядка ключей)
    JiraMCP-->>Agent: Карточки без комментариев и dev-info (если не запрошены)
```

---

## 2. Рассмотренные альтернативы и компромиссы

| Вопрос | Рассмотренный вариант | Решение и обоснование |
|---|---|---|
| Версия Jira REST API для чтения | Оставить `get_issue`/`get_issues` на v2 (`go-jira`) и добавить парсер Jira Wiki Markup рядом с ADF | **Полный переход read-путей на v3.** Убирает дублирование форматов, исключает поддержку двух конвертеров и даёт единый `apiIssue` с числовым `id`. |
| Реализация `ADF → Markdown` | Подключить внешнюю Go-зависимость или вынести пакет в общий `pkg/` | **Автономный zero-dep `adf.go` в `examples/jira-mcp`.** Не раздувает `.wasm` и `go.mod` примера, не меняет контракты ядра `mcp-wasi`. |
| Семантика `fields` | Оставить `search_issues.fields` аддитивным, а заменяющим сделать только в `get_issue`/`get_issues` | **Единая заменяющая семантика во всех трёх тулах.** Полное соответствие Jira REST API и возможность минимальных выборок (экономия токенов и памяти Wasm). |
| Транспорт `get_issues` | Всегда последовательные `GET /rest/api/3/issue/{key}` | **`POST /rest/api/3/issue/bulkfetch` (до 100 ключей) + fallback на `404`/`405`.** Существенно ниже латентность в однопоточном Wasm при сохранении совместимости. |
| Скоуп для `get_comments` | Выделить новый скоуп `comments:read` | **Переиспользовать `issues:read`.** Не ломает существующие `policy.yaml` и гранты доступа. |
| `includeDevInfo` в `get_issues` | Включать по умолчанию для всех задач пачки | **Выключен по умолчанию (`includeDevInfo=false`).** Предотвращает шторм из `N × (2..3)` лишних HTTP-запросов на больших списках. |
| Артефакт `search_issues.json` | Оставлять сырой ADF JSON в артефакте либо сменить формат на `.md` | **Нормализовать ADF и `comment` в Markdown-строки внутри JSON.** Сохраняет контракт `search_issues.json` (`TC-EX-07`) и радикально уменьшает размер артефакта. |

---

## 3. Обратная совместимость и миграция

- **Breaking change (явный):** параметр `fields` в `search_issues` меняет семантику с **аддитивной** (добавить к базовым 12 полям) на **заменяющую** (вернуть только указанные поля). Клиентам, которым нужны базовые поля вместе с кастомными, следует перечислить их явно (либо использовать `*navigable`).
- **Нулевые изменения в `manifest.yaml` и ABI:**
  - Tool ABI v1 не меняется.
  - Скоупы `manifest.yaml` (`issues:read` и др.) и список доменов (`*.atlassian.net` покрывает и `/rest/api/3/...`, и `/rest/dev-status/...`) остаются прежними.
- **Совместимость контракта артефактов:** `TC-EX-06` (`download_attachment`) и верхнеуровневая структура `search_issues.json` в `TC-EX-07` сохраняются без изменений.
- **Формат вывода `get_issue` / `get_issues`:** текстовый формат остаётся человеко- и LLM-читаемым с предсказуемыми секциями; поля без данных при фильтрации `fields` больше не печатаются пустыми строками.

---

## 4. Последствия и риски

### Плюсы
- Единый предсказуемый формат (Markdown) во всех read-инструментах и в артефакте `search_issues.json`, кратное снижение расхода токенов.
- Полный контекст задачи за минимальное число вызовов: комментарии (превью + пагинация), связи с типом отношения, подзадачи, кастомные поля, MR/PR из `dev-status` и `remotelink`.
- Снижение числа HTTP-запросов и потребления памяти Wasm за счёт `bulkfetch` и фильтрации `?fields=...`.

### Минусы и риски
- **Неофициальный контракт `/rest/dev-status/...`:** структура ответа или доступность эндпоинта могут отличаться на некоторых инстансах Jira Cloud или при ограниченных правах токена. **Митигация:** graceful degradation на `403`/`404`/ошибках парсинга с логированием предупреждения и fallback на `remotelink`.
- **Потенциальный риск ломающего изменения `search_issues.fields`:** существующие промпты/агенты, передающие в `search_issues` только `fields: "customfield_10020"`, теперь получат только ключ, web-ссылку и запрошенное поле. **Митигация:** явно зафиксировать поведение в описании схемы инструмента (`InputSchema`).
- **Неполный срез встроенных комментариев в `GET /rest/api/3/issue/{key}`:** при большом числе комментариев (>20) требуется один дополнительный запрос за последними 5 записями. **Митигация:** выполняется только при `total > len(comments)`.
