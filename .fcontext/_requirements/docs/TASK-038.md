---
id: TASK-038
type: Task
title: "Tool Discovery (1/3): ToolSpec.Keywords, Policy discovery/keywords Schema & Zero-Dep Lexical/BM25 Search Engine"
status: done
priority: P1
parent_id: REQ-012
author: ivk
created_at: 2026-12-17
updated_at: 2026-12-17
tags: [discovery, search-tools, abi, policy, bm25, keywords, tests]
---

# TASK-038: `ToolSpec.Keywords`, схема `policy.yaml` и Zero-Dep лексический поиск (`BM25`)

Parent: [REQ-012](./REQ-012.md) | ADR: [ADR-011](../../_topics/adr-011-tool-discovery-and-search.md)

## Описание

Добавить обратно совместимую поддержку `Keywords` в `pkg/abi` и `pkg/policy`, схему секции `discovery:` в `policy.yaml` и чистый zero-dep движок лексического поиска (Unicode-токенайзер + exact/glob/prefix + взвешенный BM25 + фильтры `module`/`tags`) в `pkg/engine`.

## Объём работ

1. **Пакет `pkg/abi` (`abi.go`):**
   - Добавить опциональное поле `Keywords []string` (`json:"keywords,omitempty"`) в `ToolSpec`.
   - Проверить совместимость `sdk/guest` и JSON round-trip тесты.
2. **Пакет `pkg/policy` (`policy.go`, `discovery.go`, `policy_test.go`):**
   - Добавить `DiscoveryPolicy` в `Policy`:
     - `Enabled bool` (`yaml:"enabled"`, дефолт `false`)
     - `PinnedTools []string` (`yaml:"pinned_tools,omitempty"`)
     - `DefaultLimit int` (`yaml:"default_limit,omitempty"`, дефолт `5`)
     - `MaxLimit int` (`yaml:"max_limit,omitempty"`, дефолт `20`, допустимо `1..100`)
   - Добавить `Keywords []string` (`yaml:"keywords,omitempty"`) и `ToolKeywords map[string][]string` (`yaml:"tool_keywords,omitempty"`) в `ModulePolicy`.
   - Реализовать валидацию (синтаксис `path.Match` для `PinnedTools`, непустые паттерны, `1 <= DefaultLimit <= MaxLimit <= 100`) и глубокое копирование в `Policy.Clone()`.
   - Добавить хелпер `MatchPinnedTool(patterns []string, exposedName string) bool`.
   - Покрыть unit-тестами в `policy_test.go`.
3. **Поисковый движок (`pkg/engine/search.go`, `pkg/engine/search_test.go`):**
   - Определить публичные структуры `SearchQuery`, `SearchMatch`, `SearchResult`.
   - Реализовать чистый токенайзер на Go stdlib: Unicode (латиница + кириллица + цифры), разбиение `snake_case`, `kebab-case`, `dot.case`, `camelCase`/`PascalCase`.
   - Реализовать безопасное извлечение имён и описаний верхнего уровня `properties` из `InputSchema` (с защитой на невалидный JSON и лимитом `<= 64` свойств).
   - Реализовать скоринг:
     - предварительные фильтры `Module` (case-insensitive) и `Tags` (AND);
     - обзорный режим при пустом `Query` / `"*"`;
     - glob-матчинг (`*`, `?`) по `Name` и `RawName`;
     - exact name (`+1000`/`+900`), prefix/substring по имени, exact phrase по `Keywords`/`Tags`, взвешенный BM25 (`k1=1.2`, `b=0.75`) с весами (`Name`/`RawName` 6.0, `Keywords`/`Tags` 5.0, `ModuleID`/`Title` 3.0, `Description` 2.0, `Schema` 1.0) + префиксный фоллбэк для токенов длиной `>= 3`;
     - детерминированная сортировка `(Score DESC, Name ASC)` и усечение по `Limit`.
   - Покрыть табличными тестами в `search_test.go`: точное имя, glob, camelCase/snake_case, кириллические ключевые слова и префиксы («задач» -> «задачи»), поиск по параметру `InputSchema` (`jql`), фильтры `module` и `tags`, обзорный режим, детерминизм порядка при равном score.

## Критерии приёмки

- `go test -race ./pkg/abi/... ./pkg/policy/... ./pkg/engine/...` полностью зелёные.
- В `pkg/engine/search.go` используются только пакеты стандартной библиотеки Go (0 внешних зависимостей).
- Существующие `policy.yaml` без секции `discovery:` загружаются без изменений поведения (`Discovery.Enabled == false`).

## Changelog
- **created**: `2026-12-17` — Создана по спецификации [REQ-012](./REQ-012.md).
