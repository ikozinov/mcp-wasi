---
type: ADR
title: "ADR-005: Хранение и дистрибуция бандлов .mcpw в стандартных OCI-реестрах"
status: proposed
created_at: 2026-12-14
updated_at: 2026-12-14
tags: [adr, oci, distribution, oras, ghcr, nexus, docker, bundle, security]
---

# ADR-005: Хранение и дистрибуция бандлов `.mcpw` в стандартных OCI-реестрах

## Контекст

Формат подписанного бандла `.mcpw` ([ADR-003](./adr-003-bundle-and-inplace-update.md)) представляет собой компактный `tar.gz` архив (`manifest.yaml`, `manifest.sig`, `module.wasm`), который уже работает локально и поддерживает безопасное in-place обновление через `OnCallStatTrigger`.

Для командной и корпоративной эксплуатации поднимать отдельный кастомный сервис хранения артефактов (S3 + метаданные + RBAC + UI + ротация) экономически и операционно невыгодно. В любой организации уже развёрнут стандартный OCI-совместимый реестр контейнеров: **GitHub Container Registry (`ghcr.io`)**, **Docker Hub**, **Sonatype Nexus 3**, **Harbor**, **JFrog Artifactory**, **AWS ECR / Azure ACR / Google GAR**.

Дополнительное архитектурное преимущество WASI (`wasip1/wasm`) перед Docker-контейнерами: один и тот же `.mcpw` артефакт **архитектуронезависим** — он одинаково исполняется в `wazero` на `darwin/arm64`, `linux/amd64`, `linux/arm64` и `windows/amd64` без сборки multi-arch Image Index.

Связано с [Architecture Overview](./architecture-overview.md), [ADR-002](./adr-002-security-secrets-providers.md), [ADR-003](./adr-003-bundle-and-inplace-update.md) и [REQ-005](../_requirements/docs/REQ-005.md).

---

## 1. Архитектурные решения

### 1.1. Однослойный OCI 1.0-совместимый профиль артефакта (`mcpw` OCI Profile v1)

Бандл `.mcpw` публикуется как стандартный **OCI Image Manifest** (`application/vnd.oci.image.manifest.v1+json`, `schemaVersion: 2`) в режиме совместимости **OCI Image Spec v1.0** (`oras.PackManifestVersion1_0` с явным `config`-блобом):

1. **Без поля верхнего уровня `artifactType` и без `application/vnd.oci.empty.v1+json`:**
   - Хотя OCI Image Spec v1.1 вводит `artifactType` + пустой config `{}` (`empty.v1+json`), на практике **Sonatype Nexus 3** (Docker hosted repository) и ряд корпоративных прокси-реестров отклоняют манифесты с `artifactType` или `empty.v1+json`.
   - По официальному OCI v1.1 «Guidelines for Artifact Usage» (совместимый режим), тип артефакта однозначно определяется через `config.mediaType` с непустым JSON-блобом. Такой манифест принимается **везде**: GHCR, Docker Hub, Sonatype Nexus 3, Harbor, Artifactory, ECR, ACR, GAR.
2. **Точно один слой (`layers[0]` = байт-в-байт `.mcpw`):**
   - `layers[0].mediaType = "application/vnd.mcpw.bundle.v1+tar+gzip"`.
   - Содержимое слоя — **точный бинарный `.mcpw` (`tar.gz`)** без перепаковки и без двойного tar.
   - **Инвариант байтовой идентичности:** `layers[0].digest == "sha256:" + bundle.BundleSHA256`. Локальный файл и артефакт в реестре имеют одинаковый SHA-256, что упрощает аудит, air-gapped перенос и работу `internal/bundle.OpenAndVerify` без изменений.
3. **Информационный `config`-блоб (`application/vnd.mcpw.config.v1+json`):**
   - Содержит легковесное JSON-представление метаданных из `manifest.yaml` и `manifest.sig` (`name`, `version`, `abi_version`, `wasm_sha256`, `built_at`, `signature.key_id`, `signature.algorithm`, `capabilities`).
   - Позволяет команде `mcp-wasi inspect` и UI реестров показывать версию, требуемые права (`capabilities`), `key_id` и `wasm_sha256` **без скачивания многомегабайтного Wasm-слоя**.
   - **Критическое правило безопасности:** `config` JSON и OCI `annotations` считаются **недоверенными транспортными метаданными** — решения безопасности принимаются **только** по криптографически проверенным `manifest.yaml` + `manifest.sig` внутри слоя `.mcpw`.

#### Реестр Media Types

| Компонент OCI | Media Type | Назначение |
|---|---|---|
| Manifest | `application/vnd.oci.image.manifest.v1+json` | Стандартный OCI Image Manifest (`schemaVersion: 2`) |
| Config | `application/vnd.mcpw.config.v1+json` | Информационный JSON-профиль бандла (макс. 1 MiB) |
| Layer (`layers[0]`) | `application/vnd.mcpw.bundle.v1+tar+gzip` | Подписанный `.mcpw` (`tar.gz`) байт-в-байт (макс. 64 MiB) |

#### Канонический пример OCI Manifest

```json
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "config": {
    "mediaType": "application/vnd.mcpw.config.v1+json",
    "digest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "size": 412
  },
  "layers": [
    {
      "mediaType": "application/vnd.mcpw.bundle.v1+tar+gzip",
      "digest": "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
      "size": 2145920,
      "annotations": {
        "org.opencontainers.image.title": "gitlab-mcp-1.0.0.mcpw"
      }
    }
  ],
  "annotations": {
    "org.opencontainers.image.title": "gitlab-mcp",
    "org.opencontainers.image.version": "1.0.0",
    "org.opencontainers.image.created": "2026-12-14T22:00:00Z",
    "org.opencontainers.image.description": "Signed mcp-wasi (.mcpw) WASI MCP server bundle",
    "io.mcpw.schema.version": "1",
    "io.mcpw.abi.version": "1",
    "io.mcpw.key.id": "local-dev",
    "io.mcpw.wasm.sha256": "e3b0c44298fc1c149afbf4c8996fb924..."
  }
}
```

> Аннотация `org.opencontainers.image.title: "<name>-<version>.mcpw"` на слое обеспечивает совместимость со стандартным CLI `oras pull`: при необходимости артефакт можно скачать даже обычным `oras` и получить готовый файл `<name>-<version>.mcpw`.

#### Схема `config` (`application/vnd.mcpw.config.v1+json`)

```json
{
  "schema_version": "1",
  "name": "gitlab-mcp",
  "version": "1.0.0",
  "abi_version": 1,
  "wasm_sha256": "e3b0c44298fc1c149afbf4c8996fb924...",
  "built_at": "2026-12-14T22:00:00Z",
  "signature": {
    "key_id": "local-dev",
    "algorithm": "ed25519"
  },
  "capabilities": {
    "http": {
      "domain_from_config": ["GITLAB_API_URL"],
      "auth_profiles": ["gitlab"]
    },
    "config": {
      "required": ["GITLAB_API_URL"],
      "optional": ["GITLAB_DEFAULT_PER_PAGE", "GITLAB_MAX_FILE_KB"]
    },
    "resources": {
      "recommended_memory_mb": 128
    }
  }
}
```

#### Матрица совместимости с реестрами

| Реестр | OCI Manifest v1 (`schemaVersion: 2`) | Custom `config.mediaType` | Custom `layer.mediaType` | Примечание |
|---|---|---|---|---|
| **GitHub Container Registry (`ghcr.io`)** | Да | Да | Да | Пакеты приватные по умолчанию; опциональный `--source` привязывает пакет к GitHub-репозиторию |
| **Docker Hub (`docker.io`)** | Да | Да | Да | Поддерживает кастомные OCI artifacts (`oras-go` резолвит `docker.io` -> `registry-1.docker.io`) |
| **Sonatype Nexus 3** | Да | Да | Да | Отсутствие `artifactType` и `empty.v1+json` критично для совместимости с Nexus Docker hosted repo |
| **Harbor (2.x+)** | Да | Да | Да | Отображает аннотации и кастомный config media type в UI |
| **JFrog Artifactory / ECR / ACR / GAR** | Да | Да | Да | Полная совместимость через OCI Distribution v1.0+ |

---

### 1.2. Разделённая архитектура (Decoupled / Pull-Only)

Выбрана модель **строгого разделения доставки и исполнения (Decoupled / Pull-Only)**:

```mermaid
flowchart LR
    Dev["CI / Developer"] -->|"mcp-wasi pack"| LocalSrc["dist/module.mcpw (signed)"]
    LocalSrc -->|"mcp-wasi push"| Registry["OCI Registry (GHCR / Docker Hub / Nexus / Harbor)"]
    Registry -->|"mcp-wasi inspect (config only)"| Audit["Metadata & Capabilities Audit"]
    Registry -->|"mcp-wasi verify --bundle oci://..."| Verify["Remote Ed25519 + wasmlint + CapDiff"]
    Registry -->|"mcp-wasi pull [--policy] (atomic rename)"| LocalDst["/path/to/module.mcpw"]
    LocalDst -->|"OnCallStatTrigger (existing)"| Runtime["mcp-wasi run / serve (zero registry deps)"]
```

**Почему Decoupled / Pull-Only:**
1. **Нулевая поверхность атаки в рантайме:** процессы `mcp-wasi run` и `mcp-wasi serve` не имеют кредов от реестров, не ходят в сеть за артефактами и не зависят от доступности GHCR/Nexus при `tools/call`.
2. **Бесшовная интеграция с безопасным in-place обновлением:** `mcp-wasi pull` записывает скачанный `.mcpw` во временный файл в целевой директории (`0600`), вызывает `fsync` и делает атомарный `os.Rename`. Запущенный `mcp-wasi run`/`serve` автоматически подхватывает новую версию через `OnCallStatTrigger` (shadow warm-up -> graceful drain -> `notifications/tools/list_changed` / `keep-previous` при ошибке).
3. **Статическая гарантия изоляции:** в `.go-arch-lint.yml` и `.golangci.yml` (`depguard`) пакет `internal/oci` и зависимость `oras.land/oras-go/v2` разрешены **только** для `internal/oci` и `cmd/mcp-wasi`. Пакеты `internal/runtime`, `internal/updater`, `internal/mcphost`, `internal/policy`, `internal/httpbridge` физически не могут импортировать OCI-клиент.

---

### 1.3. Клиентская библиотека: `oras.land/oras-go/v2`

Внутри нового пакета `internal/oci` используется CNCF-библиотека **`oras.land/oras-go/v2`** (pure Go, без CGo):
- Стандарт де-факто для OCI Artifacts в экосистеме CNCF.
- Компактное дерево зависимостей (`oras.land/oras-go/v2`, `github.com/opencontainers/image-spec`, `github.com/opencontainers/go-digest`, `golang.org/x/sync`).
- Из коробки обрабатывает Bearer/Basic `WWW-Authenticate` challenges, Docker Hub namespace normalization, редиректы на S3/CDN, chunked/monolithic uploads и Docker credential helpers (`oras.land/oras-go/v2/registry/remote/credentials`).

**Рассмотренные альтернативы (отклонены):**
- *Собственный pure-Go OCI Distribution клиент на `net/http`*: требует ручной поддержки всех нюансов Nexus/Artifactory/Docker Hub (challenge scopes, relative `Location`, monolithic vs chunked upload, credential helpers).
- *Обёртка над внешним CLI (`oras` / `crane`)*: нарушает принцип «единого бинарника без внешних зависимостей» и запрет `os/exec` вне `tests/e2e`.

---

### 1.4. Модель доверия, аутентификация и корпоративный TLS

1. **Реестр = недоверенное хранилище:**
   - Единственный криптографический источник доверия — Ed25519-подпись `manifest.sig` внутри `.mcpw` и локальные `trusted_keys` в `policy.yaml` / `--key`.
   - При `mcp-wasi pull`:
     - **До скачивания слоя** проверяются `config.mediaType`, `len(layers) == 1`, `layers[0].mediaType` и лимиты размера (`config <= 1 MiB`, `layer <= 64 MiB`). Попытка скачать обычный Docker-образ (например, `ubuntu:latest`) немедленно отклоняется без скачивания гигабайтных слоёв.
     - **После скачивания слоя** всегда проверяются: совпадение SHA-256 слоя с `layers[0].digest`, строгая структура `.mcpw` (`bundle.InspectUnverified`: лимит распаковки 64 MiB, отсутствие `..`/симлинков/лишних файлов, валидный `manifest.yaml`, корректный формат `manifest.sig`, `sha256(module.wasm) == manifest.wasm_sha256`), а также консистентность полей `name`, `version`, `abi_version`, `wasm_sha256`, `key_id` между OCI `config` и подписанным `manifest.yaml`.
     - **Опционально (при передаче `--policy` или `--key`)** дополнительно выполняются `bundle.OpenAndVerify` (Ed25519), `wasmlint.Check` и Capability Diff (при наличии `--module` или совпадении `manifest.Name`) **до** атомарного `os.Rename` в `--out`. При ошибке проверки существующий файл на диске остаётся нетронутым.
   - При `mcp-wasi verify --bundle oci://...`: полная проверка (Ed25519 + SHA-256 + `wasmlint` + Capability Diff) выполняется полностью в памяти без записи на диск.
2. **Цепочка аутентификации (от высшего приоритета к низшему):**
   1. Явные флаги CLI: `--username` + `--password-stdin` (**флаг `--password` намеренно запрещён**, чтобы исключить утечку токена в `ps aux` и историю shell).
   2. Переменные окружения (читаются только в `cmd/mcp-wasi` в соответствии с `forbidigo`): `MCP_WASI_REGISTRY_USERNAME` и `MCP_WASI_REGISTRY_PASSWORD`.
   3. Стандартный Docker credential store (`~/.docker/config.json`, `DOCKER_CONFIG`, нативные OS helpers вроде `docker-credential-osxkeychain`) через `oras-go/v2/registry/remote/credentials`.
   4. Анонимный доступ (публичные репозитории GHCR / Docker Hub).
3. **Корпоративный TLS:**
   - По умолчанию разрешён **только HTTPS** (`TLS >= 1.2`).
   - `--ca-file <path>`: подключение корпоративного корневого CA (PEM) для self-hosted Nexus / Harbor / Artifactory.
   - `--plain-http`: явный opt-in для локального HTTP-реестра разработки (например, `localhost:5000` или `127.0.0.1` в тестах).

---

## 2. Эволюция (Фаза 2 / Future Work)

В рамках текущей спецификации осознанно не реализуются (но архитектура оставляет чистые точки расширения):
- Прямая поддержка `bundle: "oci://..."` внутри `policy.yaml` с фоновым polling/кэшем (отложено в пользу Decoupled/Pull-only; при необходимости реализуется поверх того же `internal/oci`).
- Внешние подписи OCI-манифеста через Sigstore Cosign / OCI 1.1 Referrers API (добавляются поверх того же артефакта без изменения `layers[0]` и `config`).
- Lockfile / digest pinning для массовой синхронизации наборов модулей.

---

## Последствия

- **Положительные:** нулевые затраты на отдельную инфраструктуру хранения (используются уже имеющиеся GHCR/Docker Hub/Nexus/Harbor); полная совместимость с Sonatype Nexus 3; байтовая идентичность локального и OCI `.mcpw`; рантайм остаётся полностью изолированным от сети реестров; существующий `OnCallStatTrigger` получает безопасные обновления из OCI без единой правки в `internal/updater`.
- **Компромиссы:** обновление модулей требует отдельного шага `mcp-wasi pull` (вручную, по cron или через CI/CD-агента); добавляется зависимость `oras.land/oras-go/v2`, изолированная в `internal/oci` через `go-arch-lint` и `depguard`.
