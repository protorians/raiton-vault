# AGENTS.md — @raiton/vault

## Mission

Maintain the cryptographic vault of the Raiton framework. The module orchestrates audited primitives, KMS providers and persistence adapters. It never implements its own cryptography.

## Invariants

1. **No home-made primitive.** Use `node:crypto`, an audited library, a cloud KMS or an HSM through `KmsProvider`.
2. **Key material stays inside the provider.** `encrypt`, `decrypt`, `sign` and `verify` happen behind `KmsProvider`; the core only stores opaque references.
3. **Fail closed.** Unknown capability, missing dependency, incomplete adapter, missing secret, destroyed key or unavailable KMS must throw a `VaultError` with a stable code.
4. **Audit everything sensitive.** Key generation, rotation, destruction, usage and refusals are recorded with actor, tenant and correlation id.
5. **Tenant isolation.** Never reveal whether a resource exists in another tenant; return the same refusal.
6. **No secret in logs.** Errors, events, snapshots and traces must not contain key material or clear-text personal data.
7. **Capabilities are explicit.** A capability that is not implemented is declared but rejected at startup. Do not silently enable it.

## Layout

| Path | Purpose |
|---|---|
| `source/types.ts` | Capabilities, domain model, adapter and KMS contracts, configuration types. |
| `source/config.ts` | Defaults, presets, capability resolution, validation and config loading. |
| `source/kernel.ts` | `VaultKernel`, `VaultRuntime`, services wiring, health and events. |
| `source/services/` | Key lifecycle, envelope encryption and audit services. |
| `source/adapters/` | `MemoryVaultAdapter`, `LocalKmsProvider`. |
| `source/cqrs/` | Schema-first commands/queries and Raiton handlers. |
| `source/http/` | REST/OpenAPI schema-first contracts. |
| `source/persistence/` | Canonical model, SQL and ORM adapter generator. |
| `source/plugin.ts` | Raiton plugin, adapter injection, health export. |
| `source/commands/` + `source/bin/` | `raiton vault ...` CLI. |
| `tests/` | Foundation, key lifecycle, CLI, exports and CQRS tests. |
| `specs/` | SpecKit programme. |

## Commands

```bash
bun install
bun run typecheck
bun test tests
bunx raiton-vault doctor --json
```

## Adding a capability

1. Read `specs/001-vault-foundation/spec.md` and the capability definition in `source/types.ts`.
2. Add its contract to the adapter/KMS only when necessary; keep the core ORM-agnostic.
3. Implement the service, wire it in `VaultKernel`, add schema-first contracts and CQRS handlers.
4. Add the capability to `IMPLEMENTED_CAPABILITIES` only after tests cover the happy path and each failure mode.
5. Audit success and refusal; add an event and a health check.
6. Update docs FR/EN, `llms.txt`, `CHANGELOG.md` and contract snapshots.

## Testing

- Use `MemoryVaultAdapter` and `LocalKmsProvider` with an injectable clock.
- Cover rotation with old ciphertexts, destruction, tenant isolation, usage denial and audit evidence.
- Never assert on a real cloud KMS or real secret in tests.
