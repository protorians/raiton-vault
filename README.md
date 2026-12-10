# @raiton/vault — Cryptographic vault

**English** | [Français](./README.fr.md)

> Key lifecycle, KMS, envelope and field encryption, signing, secrets, crypto-shredding, PKI and audit for Raiton.

**Family**: Trust, Crypto & Compliance  
**Target framework**: Raiton `6.20.1-beta.42`

## Role

`@raiton/vault` turns Raiton's cryptographic primitives into lifecycle management: keys and versions, KMS, DEK/KEK envelope, field encryption, blind indexes, JWS/JWE/COSE signing, secrets, crypto-shredding, PKI, audit and post-quantum roadmap. It never reimplements a primitive: it orchestrates audited libraries, KMS and HSM behind testable contracts.

## Capabilities

| Capability | Description | Depends on | Foundation |
|---|---|---|---|
| `keys` | Generation, versioning, rotation, retirement and tenant keys. | audit | Implemented |
| `kms` | Local, AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault and HSM adapters. | keys | Local provider implemented |
| `envelope` | DEK/KEK envelope encryption and encryption at rest. | kms | Implemented |
| `field` | `@Encrypted()` decorator on entities and DTOs, deterministic or random mode. | envelope | Metadata decorator implemented |
| `blind-index` | Blind index for searching and joining encrypted data. | field | Declared |
| `signing` | JWS/JWE/COSE, detached signatures and canonicalization. | keys | Declared |
| `secrets` | Secret references, rotation, leak detection and controlled reads. | kms | Declared |
| `shredding` | Crypto-shredding for GDPR erasure and destruction evidence. | keys | Declared |
| `pki` | X.509, mTLS, CSR and ACME for service certificates. | keys | Declared |
| `audit` | Key usage, access, rotation and integrity evidence. | foundation | Implemented |
| `pqc` | Post-quantum roadmap: ML-KEM, ML-DSA and hybrid mode. | keys | Declared |

> Declared-but-unimplemented capabilities fail closed at startup with `VAULT_CAPABILITY_NOT_IMPLEMENTED`.

## Quick start

```bash
bun install
bun run typecheck
bun test tests

bunx raiton-vault init --preset local --orm generic
bunx raiton-vault doctor --json
bunx raiton-vault capabilities --json
```

## Programmatic use

```ts
import {
  LocalKmsProvider,
  MemoryVaultAdapter,
  createVaultKernel,
  VaultRuntime,
} from "@raiton/vault"

const kernel = createVaultKernel(
  {capabilities: ["keys", "kms", "envelope", "audit"]},
  {adapter: new MemoryVaultAdapter(), kms: new LocalKmsProvider()},
)
VaultRuntime.use(kernel)

await kernel.keys.generate({alias: "pii"})
const envelope = await kernel.envelope.encrypt({plaintext: "secret", key: "pii"})
const plaintext = await kernel.envelope.decrypt({envelope})
```

## Artifact Bridge

The Bolt is consumed through the Raiton **Artifact Bridge**, the default integration path. Its `package.json` declares:

```json
"raiton": { "artifacts": "./source/artifacts.ts" }
```

The bridge discovers and mounts `VaultPlugin`, the CQRS handlers, events and HTTP contracts. Application code does not call `app.register(new VaultPlugin())` or wire a surface manually. The programmatic plugin stays available through `@raiton/vault/plugin` for integrations outside the bridge.

## Surfaces

- **REST**: routes generated from the schema-first contracts in `source/http/contracts.ts`.
- **GraphQL**: optional surface delegated to the same handlers and guards.
- **MCP**: `vault.encrypt`, `vault.decrypt`, `vault.sign`, `vault.verify`, `vault.keys`, `vault.rotate`.
- **CLI**: `raiton vault init`, `rotate`, `inspect`, `doctor`, `export`, `generate`, `capabilities`.
- **Studio**: admin resources generated from contracts (roadmap).

## Security invariants

- No home-made cryptographic primitive: `node:crypto`, audited libraries, KMS or HSM only.
- Key material never crosses the `KmsProvider` boundary in clear text.
- Every key operation and refusal is audited with actor, tenant and correlation id.
- Tenants are isolated; an unknown or foreign tenant receives the same refusal.
- Logs, errors and snapshots never contain a secret or clear-text personal data.

## Documentation

- [Error catalogue](./docs/errors.md) — [Catalogue FR](./docs/errors.fr.md)
- [Specification 001](./specs/001-vault-foundation/spec.md)
- [Programme](./specs/README.md)

## SpecKit

The `.specify/` scaffold and `.agents/skills/` are already present:

```bash
$speckit-clarify specs/001-vault-foundation/spec.md
$speckit-plan specs/001-vault-foundation/spec.md
$speckit-tasks specs/001-vault-foundation/spec.md
```
