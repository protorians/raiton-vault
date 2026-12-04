# Changelog

All notable changes to `@raiton/vault` are documented here.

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
