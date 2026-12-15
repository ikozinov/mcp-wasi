---
type: ADR
title: "ADR-002: Security-First модель, Zero-Exposure секреты и ChainProvider"
status: accepted
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [adr, security, secrets, providers, policy, dlp, wasi]
---

# ADR-002: Security-First модель, Zero-Exposure секреты и `ChainProvider`

## Контекст

Проект ориентирован на дальнейшее внедрение в корпоративном секторе. Компрометация стороннего или обновлённого MCP-сервера (supply-chain атака, prompt injection через данные Jira/Confluence) не должна приводить к:
- утечке API-токенов и учётных данных;
- чтению произвольных файлов на диске разработчика (`~/.ssh`, `~/.mcp_servers.env`, `~/.aws`);
- отправке данных на неавторизованные внешние домены;
- бесконтрольному потреблению CPU/RAM.

Связано с [Architecture Overview](./architecture-overview.md), [ADR-001](./adr-001-guest-host-abi.md) и [ADR-003](./adr-003-bundle-and-inplace-update.md).

---

## Решения

### 1. Политика Deny-by-Default (`policy.yaml`)

Без явного разрешения в `policy.yaml` Wasm-модуль получает:
- **0 сетевых доменов** (любой `http_request` возвращает ошибку политики);
- **0 директорий файловой системы** (WASI FS не монтируется);
- **0 ключей конфигурации и секретов** (никакого наследования `os.Environ()` хоста);
- жёсткие лимиты памяти и времени выполнения (`max_memory_mb`, `call_timeout`).

Модуль декларирует **требуемые** capabilities в своём подписанном `manifest.yaml` (внутри `.mcpw`), а хост проверяет, что `manifest.capabilities ⊆ policy.grants`.

### 2. Гибридная модель секретов с приоритетом Zero-Exposure

1. **Настройки (Config)** — нечувствительные значения (`CONFLUENCE_URL`, `CONFLUENCE_SPACES_FILTER`, `JIRA_HOST`, `JIRA_EMAIL`) передаются модулю при `mcp_init` (и доступны через `config_get`) согласно per-module allowlist.
2. **Секреты (Secrets) — Zero-Exposure по умолчанию:**
   - Секреты (`CONFLUENCE_API_TOKEN`, `JIRA_API_TOKEN`) **не передаются в линейную память Wasm**.
   - Вместо этого в `policy.yaml` определяются **Auth Profiles** (`basic`, `bearer`, `header`), жёстко привязанные к allowlist-доменам.
   - Когда модуль вызывает `mcpwasi.http_request` с `auth_profile: "confluence"` (или по автоматическому совпадению домена), **Host HTTP Bridge** сам резолвит секрет через `ChainProvider` и добавляет заголовок `Authorization` непосредственно перед отправкой HTTPS-запроса.
   - **Защита при редиректах:** если целевой сервер отвечает `301/302/303/307` на другой хост (например, Confluence/Jira редиректят скачивание вложений на `api.media.atlassian.com`), Host HTTP Bridge:
     - проверяет целевой хост редиректа по `allowed_domains`;
     - **обязательно удаляет** подставленные хостом `Authorization`/секретные заголовки при смене домена!
3. **Opt-in escape hatch (`expose_to_guest: true`) + DLP Scrubbing:**
   - Для редких сценариев, когда секрет необходим внутри гостя (например, HMAC-подпись тела), политика может явно разрешить `expose_to_guest: true` для конкретного ключа.
   - Хост прогоняет все текстовые ответы тулов, сообщения об ошибках и логи гостя через **DLP Scrubber**, который заменяет точные (и base64-кодированные) вхождения всех разрезолвленных для данного модуля секретов на `[REDACTED]`.

### 3. Архитектура провайдеров (`ChainProvider`)

Провайдеры настроек и секретов построены по паттерну **Chain of Responsibility (каскадная цепочка)** без обязательных URI-префиксов в ключах:

```go
type ValueKind string // "config" | "secret"

type ResolvedValue struct {
    Value        []byte     // для секретов затирается при освобождении, не логируется
    ProviderName string     // имя провайдера-источника (для аудита/диагностики)
    Version      string     // опционально (для Vault/KMS в будущем)
    ExpiresAt    *time.Time // опционально (для динамических leases/OAuth в будущем)
}

type Provider interface {
    Name() string
    Resolve(ctx context.Context, key string, kind ValueKind) (*ResolvedValue, bool, error)
}
```

- **`ChainProvider`** обходит зарегистрированных провайдеров в заданном порядке до первого `found == true`.
- **Per-Module Isolation Wrapper (`ScopedResolver`)**: перед обращением к `ChainProvider` проверяет, что запрашиваемый `key` входит в `allowed_config` или `allowed_secrets` данного модуля (и поддерживает маппинг `module_key -> provider_key`, чтобы, например, `API_TOKEN` внутри модуля мог браться из `CONFLUENCE_API_TOKEN` на хосте).
- **MVP реализация:**
  - `StaticConfigProvider` — plain-настройки, заданные прямо в `policy.yaml` в секции `config` (строго **отказывает** при `kind == "secret"`, чтобы исключить хардкод токенов в YAML!).
  - `EnvProvider` — читает значения из переменных окружения процесса хоста (с опциональным префиксом).
- **Расширение (Фаза 2):** без изменения интерфейсов подключаются `DotEnvProvider`, `KeychainProvider` (macOS Keychain), `VaultProvider` (HashiCorp Vault с TTL/auto-refresh), `AWSSecretsProvider`, `FileProvider` (K8s secrets).

### 4. Границы MVP (Фаза 1) vs Corporate Hardening (Фаза 2)

**Входит в MVP (Фаза 1):**
- Ed25519 подпись + SHA-256 + Capability Diff проверка бандла `.mcpw`.
- HTTP Domain & Scheme allowlist (точные домены и wildcard `*.atlassian.net`, только `https` по умолчанию, безопасная обработка редиректов без утечки Auth).
- Zero-Exposure HTTP Auth Injection (`basic`, `bearer`, `header`) + opt-in `expose_to_guest` + базовый DLP-скраббер.
- WASI FS выключена по умолчанию; явные `ro` / `rw` preopened mounts в `policy.yaml` (например, `/uploads` `ro` для `confl-mcp`).
- Лимиты `wazero`: `max_memory_mb` (через `WithMemoryLimitPages`, 1 page = 64 KiB) и `call_timeout` (через `context.WithTimeout` + `WithCloseOnContextDone(true)` + автоматическое пересоздание чистого инстанса после принудительной остановки).
- Базовое структурное логирование (`log/slog`) на `stderr` (с фиксацией `provider_name`, но без значений секретов).

**Запланировано на Фазу 2 (архитектурные точки расширения закладываются в MVP):**
- **SSRF-фильтр:** DNS pinning на кастомном `net.Dialer` с блокировкой loopback/private/link-local сетей (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`, `::1`, `fc00::/7`) и явным флагом `allow_private_networks` для self-hosted корпоративных инстансов.
- **Tool-level RBAC на хосте:** `allowed_tools` / `denied_tools` с glob-масками (принудительный read-only режим даже для write-модулей).
- **SIEM JSONL аудит-лог:** выделенный поток событий (`tool_call`, `http_request`, `policy_denied`, `update_applied`, `update_rejected`, `secret_scrubbed`).
- **Downgrade protection и Egress quotas:** запрет отката semver без явного флага, лимит числа HTTP-запросов на вызов тула.
