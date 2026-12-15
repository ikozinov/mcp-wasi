---
id: TASK-024
type: Task
title: "SQLGuard 1/4: Core Classifier Pipeline (internal/guard) & Middleware Shell (internal/shell)"
status: todo
priority: P1
parent_id: REQ-008
author: ivk
created_at: 2026-12-15
updated_at: 2026-12-15
tags: [middleware, sqlguard, security, wasm, mcpwm, lexer, policy, tests]
---

# TASK-024: Ядро классификатора (`internal/guard`) и оболочка мидлвари (`internal/shell`)

Parent: [REQ-008](./REQ-008.md) | ADR: [ADR-008](../../_topics/adr-008-mw-sqlguard.md), [ADR-007](../../_topics/adr-007-middleware-subsystem.md), [ADR-004](../../_topics/adr-004-quality-testing-linting.md)

## Описание

Создать изолированный Go-модуль `examples/mw-sqlguard` (подключённый в `go.work`, без добавления внешних зависимостей в корневой `go.mod`) и реализовать в нём:
1. Чистое бесрежимное ядро классификации (`internal/guard`): бюджеты ввода, единый Pre-Parse Lexical Ambiguity Gate (включая двойную интерпретацию `\'` и нормализацию не-ASCII пробелов), лексический сплиттер, канонизацию имён функций, оркестратор 4-стадийного SQL-конвейера с ограниченным рекурсивным разбором вложенного SQL и panic-safe `defer recover()`.
2. Оболочку мидлвари (`internal/shell` поверх `sdk/middleware`): строгий парсинг и валидацию `config.json`, извлечение **всех** присутствующих `arg_paths` (инспекция без `mutated_args`), маппинг `Decision -> MWVerdict` (`continue` / `deny` / `require_approval`, поддержка `allow_if_scope` + `EffectiveScopes`), `MWApprovalContext` и `effects.audit`.

## Объём работ

1. **Инициализация модуля `examples/mw-sqlguard`:**
   - Создать `examples/mw-sqlguard/go.mod` (`module github.com/ikozinov/mcp-wasi/examples/mw-sqlguard`, `go 1.27`, зависимость `github.com/ikozinov/mcp-wasi`, `github.com/bytebase/omni`) и добавить `./examples/mw-sqlguard` в `go.work`.
   - Убедиться, что корневой `go.mod` и `examples/*-mcp/go.mod` не затрагиваются (`NFR-6`).
2. **Пакет `internal/guard`:**
   - `types.go`: 6 классов `Class` (`read`, `write`, `server_function`, `ambiguous_text`, `unclassified`, `empty`), закрытый набор из 8 `ReasonCode` (`read`, `write_statement`, `write_token`, `server_function`, `ambiguous_text`, `unclassified`, `empty`, `multi_statement`), `Decision` (с `SubReason` и `ByteOffset`), `Limits` (дефолты `262144` байт, `max_paren_depth=500`, `max_ast_depth=128`, `max_ast_nodes=50000`, `max_nested_sql_depth=3`, `max_json_depth=64`, `max_pipeline_stages=128`), `TemplateGuardMode` (`strict` | `unquoted` | `off`), `SQLDialect` и `Classifier` интерфейсы.
   - `budgets.go` (Stage 0): проверка `max_query_bytes`, `utf8.ValidString`, запрет `\x00` (с `ByteOffset`), пустой/комментарный ввод -> `ClassEmpty` (`ReasonEmpty`).
   - `precheck.go` (Stage 1 — Pre-Parse Lexical Ambiguity Gate, с точным `ByteOffset`):
     - отклонение вложенных `/* /* */`, исполняемых `/*! ... */` и `/*M! ... */`, C-комментариев `//` (с подсказкой про `--`), `;` внутри `--`-комментария без пробела после маркера, одиночного `\r` / `\f` / `\v` / `U+2028` / `U+2029` с последующим кодом внутри `--` (обычный CRLF `\r\n` разрешён), Unicode-escape кавычек `U&"..."` / `U&'...'`, незакрытых строковых/долларовых/идентификаторных литералов и блочных комментариев;
     - проверка нерендеренных шаблонов `{{`, `{%`, `{#` согласно `template_guard` (дефолт `"strict"` — везде, включая строки);
     - лексический подсчёт глубины скобок `max_paren_depth` (дефолт `500`) до парсера -> `ClassUnclassified` без запуска `omni`;
     - обнаружение не-ASCII пробелов и невидимых символов `unicode.Cf` (`U+00A0`, `U+200B` ZWSP, `U+200C`, `U+200D`, `U+FEFF`, `U+00AD`, `U+3000` и др.) вне строк/комментариев с нормализующим вторичным проходом (если вскрывается ведущее слово записи -> `ClassWrite`/`ReasonWriteToken`, иначе `ClassAmbiguousText`);
     - двойная интерпретация `\'` в одинарных кавычках (стандартный SQL vs backslash-escape): при вскрытии записи -> `ClassWrite`/`ReasonWriteToken`, при расхождении границ -> `ClassAmbiguousText`; сохранение флага `hasBackslash` для Stage 4.
   - `splitter.go` (Stage 2): разбиение операторов верхнего уровня по `;`, контроль пустых `;`/`;;`, определение ведущих ключевых слов, выставление `MultiStatement` и `StatementCount` (при multi-read и `!allow_multi_read` -> `ReasonMultiStatement`).
   - `functions.go`: канонизация имён функций (lower-case, снятие кавычек `"..."`/`` `...` ``/`[...]` и схем), проверка неизменяемых критичных write-функций и префиксных write-семейств, трёхзонной модели Snowflake `system$*`, `server_function` семейств, аддитивных `extra_*` и `allow_functions` с запретом ослабления критичных write-функций и префиксных write-семейств.
   - `sql_pipeline.go`: единый 4-стадийный оркестратор (`Stage 0 -> Stage 1 -> Stage 2 -> Dialect.ParseAndCheckAST -> Nested SQL recursion`) с запретом `\` во всём внешнем запросе при вызове nested-SQL функции, поддержкой позиционных и именованных (`=>`, `:=`) аргументов, ограничением глубины `max_nested_sql_depth`, `defer recover()` -> fail-closed `unclassified` и приоритетным объединением решений.
3. **Пакет `internal/shell`:**
   - `config.go`: JSON-декодирование с `DisallowUnknownFields()`, дефолты (`allow_explain_analyze: true`, `max_paren_depth: 500`, без `expression_paths` в v1), строгая валидация (`on_write`, `write_scopes`, `template_guard`, верхние предохранители лимитов, запрет критичных write-функций в `allow_functions`).
   - `extract.go`: dot-path извлечение **всех** присутствующих путей из `env.Args` для SQL (`arg_paths`) и MongoDB (`command_paths`, `pipeline_paths`, `filter_paths`); fail-closed при 0 найденных путях или неверном типе значения.
   - `middleware.go`: фабрика `NewMiddleware(name, version, desc, classifier, defaultCfg)` на базе `sdk/middleware` (`OnInit` + `OnPreCall`), маппинг `Decision -> MWVerdict` по таблице из `REQ-008 §6.3` (включая защиту `MultiStatement` и `ClassEmpty`), строгие правила гигиены сообщений (`query:write` упоминается **только** при доказанной записи, байтовая позиция для `ambiguous_text`, отсутствие внутренних маркеров и названий продуктов/компаний), `MWApprovalContext` (`RiskLevel` `high`/`critical`, `Summary`, `Details`) и `effects.audit`.
4. **Модульные тесты (с `-race` и фейк-диалектом):**
   - `internal/guard/precheck_test.go`, `splitter_test.go`, `functions_test.go`, `sql_pipeline_test.go` — покрытие всех лексических обходов (`/*M! */`, `--nospace;`, одиночный `\r` vs CRLF, `U&"..."`, `{#`, `U+200B`, двойная `\'`, `max_paren_depth > 500`), лимитов, `ClassEmpty`, рекурсии вложенного SQL (именованные аргументы и запрет `\`) и `recover()`.
   - `internal/shell/shell_test.go` — валидация конфига, извлечение нескольких `arg_paths` (контрабанда во втором аргументе), все 3 режима `on_write`, `MultiStatement` в RW, проверка гигиены сообщений (отсутствие упоминания прав записи для `server_function`/`ambiguous_text`/`unclassified`/`empty`), `MWApprovalContext` и `effects.audit`.

## Критерии приёмки

- `go test -race ./internal/guard/... ./internal/shell/...` внутри `examples/mw-sqlguard` полностью зелёные.
- `GOOS=wasip1 GOARCH=wasm .bin/golangci-lint run --config .golangci-wasm.yml ./...` внутри `examples/mw-sqlguard` без замечаний (`gocognit <= 20`, Zero I/O, без `unsafe`, без прямого `internal/abi`).
- Корневой `go.mod` не содержит `github.com/bytebase/omni`.

## Changelog

- **updated**: `2026-12-15` — Уточнены 6-классовая таксономия (`empty`), 8 `ReasonCode`, `ByteOffset`, гигиена сообщений, 6 усилений Stage 1 (`/*M! */`, `--nospace;`, одиночный `\r`, `U&"..."`, `{#`, `unicode.Cf`), `max_paren_depth=500`, `allow_explain_analyze: true` и защита `\` / именованных аргументов в nested SQL.
- **created**: `2026-12-15` — Создана по спецификации [REQ-008](./REQ-008.md).
