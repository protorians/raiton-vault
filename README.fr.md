# @raiton/vault — Coffre-fort cryptographique

[English](./README.md) | **Français**

> Cycle de vie des clés, KMS, chiffrement de champ, signature, secrets, crypto-shredding et PKI.

**Famille** : Trust, Crypto & Compliance  
**Framework cible** : Raiton `6.20.1-beta.42`

## Rôle

`@raiton/vault` transforme les primitives crypto de Raiton en gestion de cycle de vie : clés et versions, KMS, enveloppe DEK/KEK, chiffrement de champ, index aveugle, signature JWS/JWE/COSE, secrets, crypto-shredding, PKI, audit et feuille de route post-quantique. Il ne réimplémente aucune primitive : il orchestre des bibliothèques auditées, des KMS et des HSM derrière des contrats testables.

## Capacités

| Capacité | Description | Dépend de |
|---|---|---|
| `keys` | Génération, versioning, rotation, retrait et clés par tenant ou organisation. | — |
| `kms` | Adaptateurs local, AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault et HSM. | keys |
| `envelope` | Chiffrement d'enveloppe DEK/KEK et chiffrement au repos. | kms |
| `field` | Décorateur `@Encrypted()` sur entités et DTO, mode déterministe ou aléatoire. | envelope |
| `blind-index` | Index aveugle pour rechercher et joindre des données chiffrées. | field |
| `signing` | JWS/JWE/COSE, signatures détachées et canonicalisation. | keys |
| `secrets` | Références de secrets, rotation, détection de fuite et lecture contrôlée. | kms |
| `shredding` | Crypto-shredding pour l'effacement RGPD et la preuve de destruction. | keys |
| `pki` | X.509, mTLS, CSR et ACME pour les certificats de service. | keys |
| `audit` | Usage des clés, accès, rotation et preuves d'intégrité. | keys |
| `pqc` | Feuille de route post-quantique : ML-KEM, ML-DSA et mode hybride. | keys |

## Artifact Bridge

Le Bolt se consomme via l'**Artifact Bridge** Raiton, chemin d'intégration par défaut. Son `package.json` déclare :

```json
"raiton": { "artifacts": "./source/artifacts.ts" }
```

Le bridge découvre et monte `VaultPlugin`, les handlers CQRS, les événements et les contrats HTTP. Le code applicatif n'appelle pas `app.register(new VaultPlugin())` et ne câble aucune surface à la main. Le plugin programmatique reste disponible via `@raiton/vault/plugin` pour les intégrations hors bridge.

## Surfaces

- **REST** : routes générées depuis les contrats schema-first.
- **GraphQL** : surface optionnelle déléguée aux mêmes handlers et gardes.
- **MCP** : `vault.encrypt`, `vault.decrypt`, `vault.sign`, `vault.verify`, `vault.keys`, `vault.rotate`.
- **CLI** : `raiton vault init`, `raiton vault rotate`, `raiton vault inspect`, `raiton vault doctor`, `raiton vault export`.
- **Studio** : ressources d'administration générées depuis les contrats.

## Dépendances

- **`@raiton/auth`** : principal, tenant, organisations et scopes.
- **`@raiton/compliance`** : classification, rétention, DSR et preuves.
- **`@raiton/trust`** : signatures qualifiées, VC et horodatage.
- **`@raiton/storage`** : chiffrement des objets et médias.
- **`@raiton/agents`** : identité, secrets d'outils et signature de traces.

## Spécifications

| Code | Spécification | Priorité | Statut |
|---|---|---|---|
| 001 | [Socle @raiton/vault](./specs/001-vault-foundation/spec.md) | P0 | Brouillon |
| 001-Q | [Checklist de qualité](./specs/001-vault-foundation/checklists/requirements.md) | — | Validée |

## Standard « Raiton Bolt 2026 »

- [x] Capacités activables et configuration validée.
- [x] Contrat d'adaptateur + in-memory + génération ORM.
- [x] Contrats schema-first → REST, OpenAPI, client, MCP, structured outputs.
- [x] CQRS, événements, files, outbox et idempotence.
- [x] CLI, diagnostic, migrations et ressources Studio.
- [x] Hooks vault, compliance et IA.
- [x] Documentation FR/EN, tests et snapshots de contrats.

## Démarrer avec SpecKit

Le scaffold `.specify/` et les skills `.agents/skills/` sont déjà présents dans le module. Les commandes se lancent depuis le dossier du module :

```bash
# Depuis le dossier du module
$speckit-clarify specs/001-vault-foundation/spec.md
$speckit-plan specs/001-vault-foundation/spec.md
$speckit-tasks specs/001-vault-foundation/spec.md
```

## Démarrage rapide

```bash
bun install
bun run typecheck
bun test tests

# Initialiser une application Raiton
bunx raiton-vault init --preset local --orm generic
bunx raiton-vault doctor --json
```

Le socle livre le cycle de vie des clés, un KMS local adossé à `node:crypto`, le chiffrement d'enveloppe, l'audit et le diagnostic. Les capacités `field`, `blind-index`, `signing`, `secrets`, `shredding`, `pki` et `pqc` sont déclarées mais refusées au démarrage tant qu'elles ne sont pas implémentées.
