---
type: ADR
title: "ADR-003: Формат подписанного бандла (.mcpw) и безопасное In-Place обновление"
status: accepted
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [adr, bundle, ed25519, inplace-update, hot-reload, rollback]
---

# ADR-003: Подписанный бандл `.mcpw` и движок безопасного In-Place обновления

## Контекст

Главная продуктовая фича `mcp-wasi` — **безопасное in-place обновление** MCP-модулей без разрыва активной сессии AI-клиента и с гарантиями supply-chain безопасности. Формат артефакта должен работать локально на macOS в MVP и без переделок переноситься в корпоративный OCI-реестр.

Связано с [Architecture Overview](./architecture-overview.md) и [ADR-002](./adr-002-security-secrets-providers.md).

---

## 1. Пакетный формат бандла `.mcpw`

Бандл `.mcpw` — это стандартный сжатый архив **`tar.gz`** (совместимый с OCI-слоем), содержащий ровно 3 обязательных файла в корне архива (защита от path traversal `..` и zip/tar-bomb по максимальному размеру при распаковке в память):

```text
confl-mcp-1.0.0.mcpw (tar.gz)
├── manifest.yaml    # Канонический манифест метаданных, хэша Wasm и требуемых capabilities
├── manifest.sig     # Подпись Ed25519 (raw 64 bytes в hex/base64 + key_id) по байтам manifest.yaml
└── module.wasm      # Скомпилированный wasip1/wasm reactor-бинарник
```

### Схема `manifest.yaml`

```yaml
schema_version: "1"
name: "confl-mcp"
version: "1.0.0"
abi_version: 1
wasm_sha256: "e3b0c44298fc1c149afbf4c8996fb924..."
built_at: "2026-12-14T17:00:00Z"

capabilities:
  http:
    domains:
      - "*.atlassian.net"
      - "api.media.atlassian.com"
    auth_profiles:
      - "confluence"
  config:
    required:
      - "CONFLUENCE_URL"
    optional:
      - "CONFLUENCE_SPACES_FILTER"
  secrets:
    # Только ключи, которым действительно нужен expose_to_guest (обычно пусто!)
    expose_to_guest: []
  fs:
    mounts:
      - guest_path: "/uploads"
        mode: "ro"
        optional: true
  resources:
    recommended_memory_mb: 128
```

### Криптографическая модель (Zero-Execution Pre-Flight)

1. При сборке `mcp-wasi pack` вычисляет `sha256(module.wasm)`, записывает его в `manifest.yaml` и подписывает **точные байты `manifest.yaml`** приватным ключом **Ed25519** (в `manifest.sig` сохраняются `key_id` и `signature`).
2. При загрузке хост **до компиляции и запуска Wasm**:
   - распаковывает `.mcpw` в память с лимитом размера (например, 64 MB);
   - проверяет `manifest.sig` против списка доверенных публичных ключей (`trusted_keys` в `policy.yaml`);
   - сверяет `sha256(module.wasm) == manifest.wasm_sha256`;
   - проверяет `manifest.abi_version == 1` и совпадение `manifest.name`;
   - выполняет **Capability Diff Check**: все `domains`, `auth_profiles`, `config.required`, `secrets.expose_to_guest` и не-опциональные `fs.mounts` из `manifest.yaml` должны быть разрешены в `policy.yaml`. Если новая версия запрашивает хоть одно неавторизованное право — **загрузка немедленно отклоняется**.

### Инструменты CLI для работы с бандлами (MVP)
- `mcp-wasi keygen --out-dir ./keys --key-id local-dev` — генерация локальной пары Ed25519.
- `mcp-wasi pack --wasm ./module.wasm --manifest ./manifest.yaml --key ./keys/local-dev.key --out ./dist/confl-mcp.mcpw` — простановка `wasm_sha256`, подпись и сборка `.mcpw`.
- `mcp-wasi verify --bundle ./dist/confl-mcp.mcpw --policy ./policy.yaml` — оффлайн-проверка подписи, SHA-256 и соответствия политике с читаемым отчётом.

---

## 2. Движок безопасного In-Place обновления

### Триггер в MVP: проверка при каждом вызове (`OnCallStatTrigger`)

Архитектурно триггер вынесен за интерфейс, чтобы в Фазе 2 добавить `--watch`, локальный Admin Unix Socket API и OCI pull без переделки ядра обновлений.

В MVP перед каждым `tools/call`, `tools/list` и `resources/read` для модуля вызывается `slot.EnsureLatest(ctx)`:
1. **Быстрый путь (Fast Path):** `os.Stat(bundlePath)` сравнивает `(ModTime, Size)` с последним обработанным состоянием (под `RLock`). Если файл не менялся — нулевой оверхед, сразу вызывается текущий активный инстанс.
2. **Обнаружение изменения (Singleflight Update):** под `updateMu` перепроверяется `stat`, вычисляется `bundle_sha256` файла `.mcpw`:
   - Если `bundle_sha256 == active.BundleSHA256` (файл перезаписан тем же содержимым) — обновляем кеш `stat` и выходим.
   - Если `bundle_sha256 == lastRejectedSHA256` (этот битый/невалидный бандл уже отклоняли) — не повторяем дорогую компиляцию, остаёмся на `active` (`v1`).

### Пайплайн безопасного свопа

```mermaid
stateDiagram-v2
    [*] --> FastPathCheck: tools/call или tools/list
    FastPathCheck --> ServeActive: stat не изменился
    FastPathCheck --> ReadAndHash: stat изменился
    ReadAndHash --> ServeActive: SHA256 == active или lastRejected
    ReadAndHash --> PreFlightVerify: новый SHA256
    PreFlightVerify --> KeepPrevious: ошибка подписи / SHA256 / Capability Diff
    PreFlightVerify --> ShadowWarmup: pre-flight OK
    ShadowWarmup --> KeepPrevious: ошибка compile / _initialize / mcp_init / mcp_describe / tool collision
    ShadowWarmup --> AtomicCutover: shadow instance готов
    AtomicCutover --> GracefulDrain: переключение указателя active=v2
    GracefulDrain --> NotifyClient: v1 завершает in-flight и закрывается
    NotifyClient --> ServeActive: notifications/tools/list_changed (если изменились тулы)
    KeepPrevious --> ServeActive: запись lastRejectedSHA256 + лог ошибки; v1 продолжает работу
```

### Семантика отказоустойчивости

- **Холодный старт (`v1` ещё нет):** строгий **Fail-Closed**. Если бандл не прошёл проверку подписи, SHA-256, `policy.yaml` или упал на `mcp_init`/`mcp_describe`, модуль не запускается, и хост возвращает ошибку старта.
- **In-place обновление (`v1` уже работает):** всегда **`keep-previous`**.
  - При **любой** ошибке (битая подпись, неполная запись файла, эскалация capabilities, паника при `mcp_init`, конфликт имён инструментов в Gateway) активной остаётся проверенная `v1`.
  - В `slog` пишется структурированное предупреждение/ошибка с точной причиной (например, `capability_diff: unauthorized domain evil.com`).
  - `lastRejectedSHA256` кэшируется до следующего изменения файла на диске, чтобы не тормозить последующие вызовы.
  - Текущий `tools/call` выполняется на `v1` без простоя для пользователя.
- **Graceful Drain старого инстанса `v1`:** каждый активный инстанс хранит счётчик in-flight запросов (`sync.WaitGroup` / `atomic.Int64`). После переключения `active = v2` старый инстанс помечается `draining` и в фоновой горутине дожидается завершения текущих запросов (с таймаутом `drain_timeout`, по умолчанию `30s`), после чего корректно вызывает `Close(ctx)` в `wazero`, освобождая линейную память.
- **Уведомление AI-клиента:** если хэш списка инструментов (`tools`) или шаблонов ресурсов изменился между `v1` и `v2`, хост синхронизирует реестр в `mark3labs/mcp-go` и отправляет клиенту `notifications/tools/list_changed`.

> **Практическая рекомендация для атомарной замены файла на macOS:** `mcp-wasi pack` пишет выходной файл во временный `.mcpw.tmp` в той же директории и делает атомарный `os.Rename`, чтобы хост не прочитал наполовину записанный архив. Даже если сторонний инструмент записал файл неатомарно, `keep-previous` безопасно переживёт ошибку чтения `tar.gz` и подхватит файл на следующем изменении `stat`.
