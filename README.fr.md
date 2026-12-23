# @raiton/vault — Coffre-fort cryptographique

[English](./README.md) | **Français**

> Cycle de vie des clés, KMS, chiffrement d'enveloppe et de champ, signature, secrets, crypto-shredding, PKI, post-quantique et audit pour Raiton.

**Famille** : Trust, Crypto & Compliance  
**Framework cible** : Raiton `6.23.2-beta.51`

## Rôle

`@raiton/vault` transforme les primitives cryptographiques de Raiton en gestion de cycle de vie : clés et versions, KMS, enveloppe DEK/KEK, chiffrement de champ, index aveugle, signature JWS/JWE/COSE, secrets, crypto-shredding, PKI, audit et post-quantique. Il ne réimplémente aucune primitive : il orchestre des bibliothèques auditées, des KMS et des HSM derrière des contrats testables.

## Capacités

| Capacité | Description | Dépend de | Socle |
|---|---|---|---|
| `keys` | Génération, versioning, rotation, retrait et clés par tenant ou organisation. | audit | Implémenté |
| `kms` | Adaptateurs local, AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault et HSM. | keys | Adaptateur local implémenté |
| `envelope` | Chiffrement d'enveloppe DEK/KEK et chiffrement au repos. | kms | Implémenté |
| `field` | Décorateur `@Encrypted()` sur entités et DTO, mode déterministe ou aléatoire. | envelope | Décorateur de métadonnées implémenté |
| `blind-index` | Index aveugle pour rechercher et joindre des données chiffrées. | field | Déclaré |
| `signing` | JWS/JWE/COSE, signatures détachées et canonicalisation. | keys | Déclaré |
| `secrets` | Références de secrets, rotation, détection de fuite et lecture contrôlée. | kms | Déclaré |
| `shredding` | Crypto-shredding pour l'effacement RGPD et la preuve de destruction. | keys | Déclaré |
| `pki` | X.509, mTLS, CSR et ACME pour les certificats de service. | keys | Déclaré |
| `audit` | Usage des clés, accès, rotation et preuves d'intégrité. | foundation | Implémenté |
| `pqc` | ML-KEM, signatures ML-DSA/SLH-DSA et mode hybride X25519+ML-KEM. | keys | Implémenté |

> Les capacités déclarées mais non implémentées échouent au démarrage en mode fail-closed avec `VAULT_CAPABILITY_NOT_IMPLEMENTED`.

## Démarrage rapide

```bash
bun install
bun run typecheck
bun test tests

bunx raiton-vault init --preset local --orm generic
bunx raiton-vault doctor --json
bunx raiton-vault capabilities --json
```

## Utilisation programmatique

```ts
import {
  LocalKmsProvider,
  MemoryVaultAdapter,
  createVaultKernel,
  VaultRuntime,
} from "@raiton/vault"

const kernel = createVaultKernel(
  {capabilities: ["keys", "kms", "envelope", "audit", "pqc"]},
  {adapter: new MemoryVaultAdapter(), kms: new LocalKmsProvider()},
)
VaultRuntime.use(kernel)

await kernel.keys.generate({alias: "pii"})
const envelope = await kernel.envelope.encrypt({plaintext: "secret", key: "pii"})
const plaintext = await kernel.envelope.decrypt({envelope})
```

## Post-quantique (PQC)

La capacité `pqc` consomme les primitives auditées `raiton/pqc` de Raiton (adossées au paquet optionnel `@noble/post-quantum`, chargé paresseusement au premier usage) :

- **Chiffrement hybride** : `hybrid-x25519-ml-kem-768` (par défaut), plus `ml-kem-768` et `ml-kem-1024`.
- **Signatures** : ML-DSA-44/65/87 et SLH-DSA (jeux de paramètres SHA-2).
- **Cycle de vie** : les clés PQC utilisent le cycle de vie standard des clés, la rotation, l'isolation des tenants, la destruction, l'audit et la frontière KMS.
- **Fail-closed** : un KMS non supporté ou une dépendance absente produit une erreur stable ; `pqc.enforceHybrid` refuse le ML-KEM pur lorsqu'il est activé.

```ts
const pqc = kernel.pqc
await pqc.generateKey({alias: "pqc-archive", usage: "kem"})
const pqcEnvelope = await pqc.encrypt({plaintext: "secret", key: "pqc-archive", aad: "tenant:acme"})
const clear = await pqc.decrypt({envelope: pqcEnvelope, aad: "tenant:acme"})

await pqc.generateKey({alias: "pqc-signer", usage: "signature", algorithm: "ml-dsa-65"})
const signature = await pqc.sign({data: "contract:v1", key: "pqc-signer"})
const valid = await pqc.verify({data: "contract:v1", signature})
```

Configuration (section `pqc`) : `defaultScheme`, `defaultSignature`, `enforceHybrid` et `maxPayloadBytes`.

```bash
raiton vault pqc health --json
raiton vault pqc keygen pqc-archive --usage kem --json
raiton vault pqc sign pqc-signer "contract:v1" --json
```

## Artifact Bridge

Le Bolt se consomme via l'**Artifact Bridge** Raiton, chemin d'intégration par défaut. Son `package.json` déclare :

```json
"raiton": { "artifacts": "./source/artifacts.ts" }
```

Le bridge découvre et monte `VaultPlugin`, les handlers CQRS, événements et contrats HTTP. Le code applicatif n'appelle pas `app.register(new VaultPlugin())` et ne câble aucune surface à la main. Le plugin programmatique reste disponible via `@raiton/vault/plugin` pour les intégrations hors bridge.

## Surfaces

- **REST** : routes générées depuis les contrats schema-first dans `source/http/contracts.ts`.
- **GraphQL** : surface optionnelle déléguée aux mêmes handlers et gardes.
- **MCP** : `vault.encrypt`, `vault.decrypt`, `vault.sign`, `vault.verify`, `vault.keys`, `vault.rotate`.
- **CLI** : `raiton vault init`, `rotate`, `inspect`, `doctor`, `export`, `generate`, `capabilities`, `pqc health|keygen|encrypt|decrypt|sign|verify|public-key`.
- **Studio** : ressources d'administration générées depuis les contrats (feuille de route).

## Invariants de sécurité

- Aucune primitive cryptographique maison : `node:crypto`, bibliothèques auditées (dont `raiton/pqc`), KMS ou HSM uniquement.
- Le matériel de clé ne franchit jamais la frontière `KmsProvider` en clair, y compris les clés ML-KEM et ML-DSA.
- Chaque opération de clé et chaque refus sont audités avec acteur, tenant et corrélateur.
- Les tenants sont isolés ; un tenant inconnu ou étranger reçoit le même refus.
- Les journaux, erreurs et snapshots ne contiennent jamais de secret ni de donnée personnelle en clair.

## Documentation

- [Catalogue d'erreurs](./docs/errors.fr.md) — [Catalogue EN](./docs/errors.md)
- [Spécification 001](./specs/001-vault-foundation/spec.md)
- [Programme](./specs/README.md)

## SpecKit

Le scaffold `.specify/` et les skills `.agents/skills/` sont déjà présents :

```bash
$speckit-clarify specs/001-vault-foundation/spec.md
$speckit-plan specs/001-vault-foundation/spec.md
$speckit-tasks specs/001-vault-foundation/spec.md
```
