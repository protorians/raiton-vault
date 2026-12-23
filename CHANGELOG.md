# Changelog

All notable changes to `@raiton/vault` are documented here.

## 0.1.0-beta.2 — 2026-12-23

### Added

- Decorated mountable artifacts (controllers, CQRS handlers, GraphQL resolvers, MCP servers, schedulers and queue processors) with `@Hookable()` so host applications can observe them with `@HookFor` hooks, plus `tests/hookable.test.ts`.

### Changed

- Raised the Raiton target framework range to `6.23.2-beta.51` across the manifest, configuration and documentation.
- Aligned bilingual documentation with English as the default version.

## 0.1.0-beta.1 — 2026-12-21

### Added

- `pqc` capability implemented on top of Raiton's audited `raiton/pqc` primitives and the lazy `@noble/post-quantum` dependency:
  - ML-KEM-768, ML-KEM-1024 and hybrid X25519+ML-KEM-768 envelopes (`pqc.encrypt`, `pqc.decrypt`, `pqc.seal`, `pqc.open`).
  - ML-DSA-44/65/87 and SLH-DSA detached signatures (`pqc.sign`, `pqc.verify`, `pqc.exportPublicKey`).
  - PQC keys use the regular lifecycle (generation, rotation, destruction), tenant isolation, audit trail, events and KMS boundary.
  - `pqc.enforceHybrid` and `pqc.maxPayloadBytes` configuration, fail-closed KMS capability check and health check.
  - CQRS commands/queries, HTTP contracts, CLI commands (`raiton vault pqc ...`) and error catalogue entries.
  - `publicKey` persisted on key versions and `public_key` column in the canonical persistence model.
- `KmsProvider.ready()` optional readiness probe; `LocalKmsProvider` supports the `pqc` capability.

### Changed

- Raised the Raiton target framework range to `^6.22.0-beta.48` across the manifest, configuration and documentation.

## 0.0.1 — 2026-12-04

### Added

- Initialisation of the `@raiton/vault` package and repository.
- Capability model with dependency resolution, presets and fail-closed validation.
- `VaultAdapter` persistance contract and `MemoryVaultAdapter`.
- `KmsProvider` contract and `LocalKmsProvider` backed by `node:crypto` (AES-256-GCM, Ed25519, ECDSA P-256, RSA-OAEP).
- `VaultKernel` and `VaultRuntime` with key lifecycle, envelope encryption, audit and health.
- Key generation, rotation, destruction, tenant isolation and usage checks.
- `@Encrypted()` metadata decorator for the future ORM integration.
- Schema-first HTTP contracts, CQRS commands/queries and Raiton handlers.
- Canonical persistence model, SQL generator and ORM adapter skeleton.
- `raiton vault` CLI: `init`, `doctor`, `capabilities`, `inspect`, `rotate`, `export`, `generate`.
- Raiton plugin, lifecycle events, diagnostic and capability summary.
- Error catalogue, docs FR/EN, `AGENTS.md`, `llms.txt`, SpecKit scaffold and tests.
- npm publish workflow (main/beta/alpha, dist-tags, provenance).
