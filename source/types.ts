/**
 * Public contracts of @raiton/vault.
 *
 * The module orchestrates audited cryptographic libraries and KMS providers; it
 * never implements its own primitives. These types describe the lifecycle and
 * the adapter boundaries consumed by the Raiton kernel.
 */

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

export const CAPABILITIES = [
  "foundation",
  "keys",
  "kms",
  "envelope",
  "field",
  "blind-index",
  "signing",
  "secrets",
  "shredding",
  "pki",
  "audit",
  "pqc",
] as const

export type CapabilityId = (typeof CAPABILITIES)[number]

export const CAPABILITY_CODES = {
  foundation: "001",
  keys: "002",
  kms: "003",
  envelope: "004",
  field: "005",
  "blind-index": "006",
  signing: "007",
  secrets: "008",
  shredding: "009",
  pki: "010",
  audit: "011",
  pqc: "012",
} as const

export type CapabilityCode = (typeof CAPABILITY_CODES)[CapabilityId]
export type CapabilityInput = CapabilityId | CapabilityCode | string

export interface CapabilityDefinition {
  id: CapabilityId
  code: CapabilityCode
  label: string
  summary: string
  requires: readonly CapabilityId[]
  aliases: readonly string[]
  service: string | null
}

export const CAPABILITY_DEFINITIONS: readonly CapabilityDefinition[] = [
  {
    id: "foundation",
    code: "001",
    label: "Socle et configuration",
    summary: "Noyau, configuration validée, adaptateur, plugin Raiton, diagnostic et cycle de vie.",
    requires: [],
    aliases: ["core", "socle", "base"],
    service: "VaultKernel",
  },
  {
    id: "keys",
    code: "002",
    label: "Cycle de vie des clés",
    summary: "Génération, alias, versions, rotation, dépréciation, retrait et destruction.",
    requires: ["foundation", "audit"],
    aliases: ["key", "keyring"],
    service: "KeyService",
  },
  {
    id: "kms",
    code: "003",
    label: "KMS",
    summary: "Contrat KMS et adaptateurs local, cloud et HSM sans exposer le matériel au cœur.",
    requires: ["keys"],
    aliases: ["key-management", "hsm"],
    service: "KmsProvider",
  },
  {
    id: "envelope",
    code: "004",
    label: "Chiffrement d'enveloppe",
    summary: "Chiffrement DEK/KEK et chiffrement au repos des champs, fichiers et secrets.",
    requires: ["kms"],
    aliases: ["envelope-encryption", "dek", "kek"],
    service: "EnvelopeService",
  },
  {
    id: "field",
    code: "005",
    label: "Chiffrement de champ",
    summary: "Décorateur @Encrypted(), intégration ORM, modes déterministe et aléatoire.",
    requires: ["envelope"],
    aliases: ["fields", "encrypted"],
    service: "FieldEncryption",
  },
  {
    id: "blind-index",
    code: "006",
    label: "Index aveugle",
    summary: "Recherches d'égalité et jointures sur données chiffrées, avec séparation des clés.",
    requires: ["field"],
    aliases: ["blind-indexes", "searchable-encryption"],
    service: "BlindIndexService",
  },
  {
    id: "signing",
    code: "007",
    label: "Signature",
    summary: "JWS/JWE/COSE, signatures détachées et canonicalisation documentée.",
    requires: ["keys"],
    aliases: ["sign", "jws", "jwe", "cose"],
    service: "SigningService",
  },
  {
    id: "secrets",
    code: "008",
    label: "Secrets",
    summary: "Références de secrets, rotation, révocation et détection de fuite.",
    requires: ["kms"],
    aliases: ["secret", "credentials"],
    service: "SecretService",
  },
  {
    id: "shredding",
    code: "009",
    label: "Crypto-shredding",
    summary: "Effacement RGPD par destruction de clé et preuve horodatée et signée.",
    requires: ["keys"],
    aliases: ["shred", "crypto-shred", "erasure"],
    service: "ShreddingService",
  },
  {
    id: "pki",
    code: "010",
    label: "PKI",
    summary: "CSR, certificats X.509, mTLS et ACME pour les certificats de service.",
    requires: ["keys"],
    aliases: ["certificates", "x509", "acme", "mtls"],
    service: "PkiService",
  },
  {
    id: "audit",
    code: "011",
    label: "Audit",
    summary: "Usage des clés, accès, rotation et preuves d'intégrité attribuables.",
    requires: ["foundation"],
    aliases: ["audit-trail", "evidence"],
    service: "AuditService",
  },
  {
    id: "pqc",
    code: "012",
    label: "Post-quantique",
    summary: "Feuille de route ML-KEM, ML-DSA et mode hybride lorsque le KMS le supporte.",
    requires: ["keys"],
    aliases: ["post-quantum", "ml-kem", "ml-dsa"],
    service: "PqcService",
  },
]

export const CAPABILITY_BY_ID: Readonly<Record<CapabilityId, CapabilityDefinition>> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.map(definition => [definition.id, definition]),
) as Record<CapabilityId, CapabilityDefinition>

export const CAPABILITY_BY_CODE: Readonly<Record<string, CapabilityDefinition>> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.map(definition => [definition.code, definition]),
) as Record<string, CapabilityDefinition>

/** Capabilities with a working implementation in this revision. */
export const IMPLEMENTED_CAPABILITIES: readonly CapabilityId[] = [
  "foundation",
  "keys",
  "kms",
  "envelope",
  "audit",
]

// ---------------------------------------------------------------------------
// Domain model
// ---------------------------------------------------------------------------

export type KeyUsage = "encrypt" | "decrypt" | "sign" | "verify" | "wrap" | "unwrap"
export type KeyAlgorithm = "aes-256-gcm" | "ed25519" | "ecdsa-p256" | "rsa-oaep-256"
export type KeyStatus = "active" | "deprecated" | "retired" | "destroyed"
export type KeyVersionStatus = "active" | "deprecated" | "retired" | "destroyed"
export type AuditAction =
  | "key.generate"
  | "key.rotate"
  | "key.destroy"
  | "key.use.encrypt"
  | "key.use.decrypt"
  | "key.use.sign"
  | "key.use.verify"
  | "secret.create"
  | "secret.read"
  | "secret.rotate"
  | "secret.revoke"
  | "shred.execute"
export type AuditOutcome = "success" | "failure" | "denied"

export interface RotationPolicy {
  intervalDays: number
  graceDays: number
  autoRotate: boolean
  reencrypt: boolean
}

export interface VaultKey {
  id: string
  tenantId?: string
  alias: string
  usage: KeyUsage
  algorithm: KeyAlgorithm
  status: KeyStatus
  currentVersion: number
  rotation: RotationPolicy
  ownerId?: string
  metadata?: Record<string, unknown>
  createdAt: string
  updatedAt: string
}

export interface KeyVersion {
  id: string
  keyId: string
  version: number
  materialRef: string
  algorithm: KeyAlgorithm
  status: KeyVersionStatus
  createdAt: string
  activatedAt?: string
  deprecatedAt?: string
  destroyedAt?: string
}

export interface EncryptedEnvelope {
  keyId: string
  keyAlias: string
  keyVersion: number
  algorithm: KeyAlgorithm
  ciphertext: string
  aad?: string
  createdAt: string
}

export interface AuditEntry {
  id: string
  action: AuditAction
  outcome: AuditOutcome
  resourceType: "key" | "key-version" | "secret" | "shred"
  resourceId: string
  keyId?: string
  keyVersion?: number
  tenantId?: string
  actorId?: string
  correlationId?: string
  context?: Record<string, unknown>
  occurredAt: string
}

export interface VaultActor {
  actorId?: string
  tenantId?: string
  scopes?: readonly string[]
  correlationId?: string
}

export interface KeyFilter {
  tenantId?: string
  usage?: KeyUsage
  status?: KeyStatus
  alias?: string
}

export interface AuditFilter {
  tenantId?: string
  actorId?: string
  action?: AuditAction
  resourceId?: string
  since?: string
  limit?: number
}

// ---------------------------------------------------------------------------
// Adapter contracts
// ---------------------------------------------------------------------------

/**
 * ORM-agnostic persistence contract. The core never imports an ORM.
 * Implementations must be tenant-aware and fail closed on unknown tenants.
 */
export interface VaultAdapter {
  readonly name: string
  readonly capabilities: readonly string[]

  createKey(key: VaultKey): Promise<void>
  updateKey(key: VaultKey): Promise<void>
  deleteKey(id: string): Promise<void>
  getKey(id: string): Promise<VaultKey | null>
  findKeyByAlias(alias: string, tenantId?: string): Promise<VaultKey | null>
  listKeys(filter?: KeyFilter): Promise<VaultKey[]>

  createKeyVersion(version: KeyVersion): Promise<void>
  updateKeyVersion(version: KeyVersion): Promise<void>
  getKeyVersion(keyId: string, version: number): Promise<KeyVersion | null>
  listKeyVersions(keyId: string): Promise<KeyVersion[]>

  appendAudit(entry: AuditEntry): Promise<void>
  listAudit(filter?: AuditFilter): Promise<AuditEntry[]>
}

/** KMS capabilities declared by a provider. */
export type KmsCapability =
  | "generate"
  | "encrypt"
  | "decrypt"
  | "sign"
  | "verify"
  | "destroy"
  | "pqc"
  | "hsm"

export interface KmsGenerateInput {
  keyId: string
  version: number
  algorithm: KeyAlgorithm
  tenantId?: string
}

export interface KmsKeyRef {
  ref: string
  algorithm: KeyAlgorithm
  publicKey?: string
}

/**
 * Provider contract. Key material never crosses this boundary in clear text:
 * encrypt/decrypt/sign/verify happen inside the provider (local KMS, cloud KMS
 * or HSM).
 */
export interface KmsProvider {
  readonly name: string
  readonly capabilities: readonly KmsCapability[]

  generate(input: KmsGenerateInput): Promise<KmsKeyRef>
  encrypt(ref: string, plaintext: Uint8Array, aad?: string): Promise<string>
  decrypt(ref: string, ciphertext: string, aad?: string): Promise<Uint8Array>
  sign(ref: string, data: Uint8Array): Promise<string>
  verify(ref: string, data: Uint8Array, signature: string): Promise<boolean>
  destroy(ref: string): Promise<void>
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

export type VaultMode = "single" | "multi"
export type KmsProviderName = "local" | "custom"

export interface VaultKeyConfig {
  defaultAlgorithm: KeyAlgorithm
  rotation: RotationPolicy
}

export interface VaultKmsConfig {
  provider: KmsProviderName
  keyCacheSeconds: number
}

export interface VaultEnvelopeConfig {
  algorithm: "aes-256-gcm"
  bindAad: boolean
}

export interface VaultAuditConfig {
  enabled: boolean
  retentionDays: number
}

export interface VaultPersistenceConfig {
  orm: string | null
  dialect: "postgres" | "mysql" | "sqlite"
  directory: string
}

export interface VaultConfig {
  mode: VaultMode
  capabilities: CapabilityId[]
  keys: VaultKeyConfig
  kms: VaultKmsConfig
  envelope: VaultEnvelopeConfig
  audit: VaultAuditConfig
  persistence: VaultPersistenceConfig
}

export interface VaultConfigInput {
  mode?: VaultMode
  capabilities?: CapabilityInput[]
  keys?: Partial<Omit<VaultKeyConfig, "rotation">> & {rotation?: Partial<RotationPolicy>}
  kms?: Partial<VaultKmsConfig>
  envelope?: Partial<VaultEnvelopeConfig>
  audit?: Partial<VaultAuditConfig>
  persistence?: Partial<VaultPersistenceConfig>
}

// ---------------------------------------------------------------------------
// Service inputs and reports
// ---------------------------------------------------------------------------

export interface GenerateKeyInput {
  alias: string
  tenantId?: string
  usage?: KeyUsage
  algorithm?: KeyAlgorithm
  ownerId?: string
  rotation?: Partial<RotationPolicy>
  metadata?: Record<string, unknown>
  actor?: VaultActor
}

export interface GeneratedKey {
  key: VaultKey
  version: KeyVersion
}

export interface RotateKeyInput {
  key: string
  tenantId?: string
  actor?: VaultActor
  reason?: string
}

export interface DestroyKeyInput {
  key: string
  tenantId?: string
  actor?: VaultActor
  reason?: string
}

export interface EncryptInput {
  plaintext: string | Uint8Array
  key: string
  tenantId?: string
  aad?: string
  actor?: VaultActor
}

export interface DecryptInput {
  envelope: EncryptedEnvelope
  tenantId?: string
  aad?: string
  actor?: VaultActor
}

export interface SignInput {
  data: string | Uint8Array
  key: string
  tenantId?: string
  actor?: VaultActor
}

export interface VerifyInput {
  data: string | Uint8Array
  signature: string
  key: string
  tenantId?: string
  actor?: VaultActor
}

export interface VaultCheck {
  name: string
  status: "pass" | "warn" | "fail"
  message: string
  remediation?: string
}

export interface VaultHealthReport {
  status: "healthy" | "degraded" | "unhealthy"
  mode: VaultMode
  adapter: string
  kms: string
  capabilities: CapabilityId[]
  contractVersion: string
  migrations: {applied: number; pending: string[]}
  keys: {total: number; active: number}
  checks: VaultCheck[]
}

export interface VaultEventContext {
  tenantId?: string
  actorId?: string
  correlationId?: string
}
