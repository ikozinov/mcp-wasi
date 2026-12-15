---
id: TASK-014
type: Task
title: "OCI 1/3: Bundle InspectUnverified/WriteAtomic & internal/oci Package (oras-go v2, Auth, TLS, Fake Registry Tests)"
status: done
priority: P1
parent_id: REQ-005
author: ivk
created_at: 2026-12-14
updated_at: 2026-12-15
tags: [oci, oras, bundle, auth, tls, nexus, security, tests]
---

# TASK-014: Расширение `internal/bundle` и реализация пакета `internal/oci`

Parent: [REQ-005](./REQ-005.md) | ADR: [ADR-005](../../_topics/adr-005-oci-bundle-distribution.md), [ADR-003](../../_topics/adr-003-bundle-and-inplace-update.md), [ADR-004](../../_topics/adr-004-quality-testing-linting.md)

## Описание

Добавить структурную инспекцию и атомарную запись в `internal/bundle`, подключить `oras.land/oras-go/v2` с жёсткой архитектурной изоляцией и реализовать пакет `internal/oci` (OCI 1.0-совместимый однослойный артефакт для GHCR / Docker Hub / Sonatype Nexus 3 / Harbor) с полным покрытием компонентными тестами на локальном Fake OCI Distribution v2 Registry.

## Объём работ

1. **Расширение `internal/bundle` (`internal/bundle/bundle.go`, `bundle_test.go`):**
   - Добавить `InspectUnverified(bundleBytes []byte) (*Bundle, error)`: строгая распаковка `tar.gz` (лимит 64 MiB, только 3 регулярных файла), проверка формата `manifest.sig` (`ed25519`, непустой `key_id`, 64 байта в base64), валидация `manifest.yaml`, сверка `sha256(module.wasm) == manifest.wasm_sha256`, вычисление `BundleSHA256`. Сохранить строгий порядок verify-before-parse в `OpenAndVerify`.
   - Добавить `WriteAtomic(outPath string, data []byte) error` (`MkdirAll 0o750`, temp file в той же директории, `Sync`, `Close`, `Chmod 0o600`, `os.Rename`).
   - Покрыть позитивными и негативными тестами в `internal/bundle/bundle_test.go`.
2. **Зависимости и архитектурные ограничения (`go.mod`, `.go-arch-lint.yml`, `.golangci.yml`):**
   - Добавить `oras.land/oras-go/v2` (+ `github.com/opencontainers/image-spec`, `github.com/opencontainers/go-digest`) в `go.mod` и проверить `govulncheck`.
   - В `.go-arch-lint.yml` завести vendor-группу `oras` и компонент `oci` (`internal/oci`), разрешив `oci` только для `cmd` (запретив для `runtime`, `updater`, `mcphost`, `policy`, `httpbridge`, `provider`).
   - В `.golangci.yml` (`depguard`) добавить правило `oras-isolated` (разрешить `oras.land/oras-go/v2` и `github.com/opencontainers/image-spec` только в `internal/oci`).
3. **Пакет `internal/oci` (`doc.go`, `types.go`, `ref.go`, `client.go`):**
   - Определить константы `MediaTypeManifest`, `MediaTypeConfig` (`application/vnd.mcpw.config.v1+json`), `MediaTypeBundleLayer` (`application/vnd.mcpw.bundle.v1+tar+gzip`), лимиты `MaxManifestBytes` / `MaxConfigBytes` (1 MiB) / `MaxBundleArchiveBytes` (64 MiB) и структуры `ArtifactConfig`, `ClientOptions`, `PushOptions`/`PushResult`, `PullResult`, `InspectResult`.
   - Реализовать `IsOCIRef` и `ParseRef(raw, requireTag)` (поддержка опционального `oci://`, `:tag`, `@sha256:...`, `:tag@sha256:...`).
   - Реализовать `Client` на `oras.land/oras-go/v2`:
     - Auth chain: явные `Username`/`Password` -> Docker config (`credentials.NewStoreFromDocker`, с мягким fallback при отсутствии `~/.docker/config.json`) -> анонимный доступ.
     - Корпоративный TLS: `TLS >= 1.2`, `--ca-file` (PEM) и opt-in `PlainHTTP`.
     - `Push`: `InspectUnverified` + `wasmlint.Check`, сборка `ArtifactConfig` JSON, пуш `config` и `layers[0]` (`org.opencontainers.image.title: <name>-<version>.mcpw`), `oras.PackManifestVersion1_0` (без `artifactType` и без `empty.v1+json` для Nexus 3), стандартные и `io.mcpw.*` аннотации, `repo.Tag`.
     - `Inspect`: чтение и строгая валидация манифеста, скачивание **только** `config`-блоба (слой `layers[0]` не загружается).
     - `Pull`: строгая валидация манифеста и лимитов размера **до** скачивания слоя, скачивание `layers[0]` с проверкой OCI digest и `MaxBundleArchiveBytes`, `InspectUnverified` и перекрёстная сверка `ArtifactConfig` с внутренним `manifest.yaml` и `manifest.sig`.
4. **Компонентные тесты (`internal/oci/oci_test.go`):**
   - Рукописный Fake OCI Distribution v2 Registry на `httptest.NewServer` / `NewTLSServer` с Basic/Bearer auth и **strict Nexus-like режимом** (отклоняет `artifactType` и `empty.v1+json`).
   - Покрыть `Push` -> `Inspect` (убедиться, что GET слоя не вызывался) -> `Pull` по `:tag` и `@sha256:...`, байтовую идентичность `bundle_sha256 == layer_digest`, идемпотентность повторного `Push`, авторизацию (explicit / Bearer / Docker `config.json`), кастомный TLS CA (`--ca-file`).
   - Покрыть негативные кейсы: Docker container image отклоняется до скачивания слоя, `layer.size > 64 MiB` отклоняется до скачивания, подмена байтов слоя (digest mismatch), расхождение `ArtifactConfig` и `manifest.yaml`, запрет `http://` без `PlainHTTP`, `401 Unauthorized`, запрет `Push` без тега, запрет перезаписи `io.mcpw.*` аннотаций.

## Критерии приёмки

- `go test -race ./internal/bundle/... ./internal/oci/...` полностью зелёные без доступа к внешнему интернету.
- `task lint` (`lint-go`, `lint-arch`, `lint-wasm`, `vulncheck`) полностью зелёный.
- Статически подтверждено, что `internal/runtime`, `internal/updater`, `internal/mcphost` не имеют зависимостей от `internal/oci` и `oras-go`.

## Changelog

- **created**: `2026-12-14 22:30`
- **done**: `2026-12-15`
