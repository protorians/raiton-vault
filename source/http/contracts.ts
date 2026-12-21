import {t} from "raiton/contracts"

const actor = {
  actorId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
}

export const GenerateKeyBody = t.object({
  alias: t.string().min(1),
  tenantId: t.optional(t.string()),
  usage: t.optional(t.string()),
  algorithm: t.optional(t.string()),
  ownerId: t.optional(t.string()),
  rotation: t.optional(t.any()),
  metadata: t.optional(t.any()),
  ...actor,
})

export const RotateKeyBody = t.object({
  key: t.string().min(1),
  tenantId: t.optional(t.string()),
  reason: t.optional(t.string()),
  ...actor,
})

export const DestroyKeyBody = t.object({
  key: t.string().min(1),
  tenantId: t.optional(t.string()),
  reason: t.optional(t.string()),
  ...actor,
})

export const EncryptBody = t.object({
  plaintext: t.string(),
  key: t.string().min(1),
  tenantId: t.optional(t.string()),
  aad: t.optional(t.string()),
  ...actor,
})

export const DecryptBody = t.object({
  envelope: t.any(),
  tenantId: t.optional(t.string()),
  aad: t.optional(t.string()),
  ...actor,
})

export const KeyListQuery = t.object({
  tenantId: t.optional(t.string()),
  usage: t.optional(t.string()),
  status: t.optional(t.string()),
  alias: t.optional(t.string()),
})

export const AuditQuery = t.object({
  tenantId: t.optional(t.string()),
  actorId: t.optional(t.string()),
  action: t.optional(t.string()),
  resourceId: t.optional(t.string()),
  since: t.optional(t.string()),
  limit: t.optional(t.number()),
})

export const PqcGenerateKeyBody = t.object({
  alias: t.string().min(1),
  usage: t.optional(t.string()),
  algorithm: t.optional(t.string()),
  tenantId: t.optional(t.string()),
  ownerId: t.optional(t.string()),
  metadata: t.optional(t.any()),
  ...actor,
})

export const PqcEncryptBody = t.object({
  plaintext: t.string(),
  key: t.string().min(1),
  scheme: t.optional(t.string()),
  tenantId: t.optional(t.string()),
  aad: t.optional(t.string()),
  ...actor,
})

export const PqcDecryptBody = t.object({
  envelope: t.any(),
  tenantId: t.optional(t.string()),
  aad: t.optional(t.string()),
  ...actor,
})

export const PqcSignBody = t.object({
  data: t.string(),
  key: t.string().min(1),
  algorithm: t.optional(t.string()),
  tenantId: t.optional(t.string()),
  ...actor,
})

export const PqcVerifyBody = t.object({
  data: t.string(),
  signature: t.any(),
  key: t.optional(t.string()),
  tenantId: t.optional(t.string()),
  ...actor,
})

export const PqcPublicKeyQuery = t.object({
  key: t.string().min(1),
  version: t.optional(t.number()),
  tenantId: t.optional(t.string()),
})

export const PqcEnvelopeOutput = t.object({
  v: t.number(),
  kind: t.string(),
  scheme: t.string(),
  kem: t.string(),
  dem: t.string(),
  keyId: t.string(),
  keyVersion: t.number(),
  encapsulation: t.string(),
  salt: t.string(),
  nonce: t.string(),
  tag: t.string(),
  ciphertext: t.string(),
  createdAt: t.string(),
})

export const PqcSignatureOutput = t.object({
  v: t.number(),
  kind: t.string(),
  algorithm: t.string(),
  keyId: t.string(),
  keyVersion: t.number(),
  signature: t.string(),
  createdAt: t.string(),
})

export const PqcPublicKeyOutput = t.object({
  algorithm: t.string(),
  keyId: t.string(),
  keyVersion: t.number(),
  publicKey: t.string(),
})

export const VaultKeyOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  alias: t.string(),
  usage: t.string(),
  algorithm: t.string(),
  status: t.string(),
  currentVersion: t.number(),
  rotation: t.any(),
  ownerId: t.optional(t.string()),
  metadata: t.optional(t.any()),
  createdAt: t.string(),
  updatedAt: t.string(),
})

export const EncryptedEnvelopeOutput = t.object({
  keyId: t.string(),
  keyAlias: t.string(),
  keyVersion: t.number(),
  algorithm: t.string(),
  ciphertext: t.string(),
  aad: t.optional(t.string()),
  createdAt: t.string(),
})

export const HealthOutput = t.object({
  status: t.string(),
  mode: t.string(),
  adapter: t.string(),
  kms: t.string(),
  capabilities: t.array(t.string()),
  contractVersion: t.string(),
  migrations: t.any(),
  keys: t.any(),
  checks: t.array(t.any()),
})

/** Schema-first surface consumed by REST, OpenAPI, MCP and AI structured outputs. */
export const VAULT_HTTP_CONTRACTS = {
  "vault.keys.generate": {method: "POST", path: "/vault/keys", input: GenerateKeyBody, output: VaultKeyOutput},
  "vault.keys.rotate": {method: "POST", path: "/vault/keys/rotate", input: RotateKeyBody, output: VaultKeyOutput},
  "vault.keys.destroy": {method: "POST", path: "/vault/keys/destroy", input: DestroyKeyBody, output: VaultKeyOutput},
  "vault.keys.list": {method: "GET", path: "/vault/keys", input: KeyListQuery, output: t.array(VaultKeyOutput)},
  "vault.encrypt": {method: "POST", path: "/vault/encrypt", input: EncryptBody, output: EncryptedEnvelopeOutput},
  "vault.decrypt": {method: "POST", path: "/vault/decrypt", input: DecryptBody, output: t.object({plaintext: t.string()})},
  "vault.pqc.keys.generate": {method: "POST", path: "/vault/pqc/keys", input: PqcGenerateKeyBody, output: VaultKeyOutput},
  "vault.pqc.encrypt": {method: "POST", path: "/vault/pqc/encrypt", input: PqcEncryptBody, output: PqcEnvelopeOutput},
  "vault.pqc.decrypt": {method: "POST", path: "/vault/pqc/decrypt", input: PqcDecryptBody, output: t.object({plaintext: t.string()})},
  "vault.pqc.sign": {method: "POST", path: "/vault/pqc/sign", input: PqcSignBody, output: PqcSignatureOutput},
  "vault.pqc.verify": {method: "POST", path: "/vault/pqc/verify", input: PqcVerifyBody, output: t.object({valid: t.boolean()})},
  "vault.pqc.public-key": {method: "GET", path: "/vault/pqc/public-key", input: PqcPublicKeyQuery, output: PqcPublicKeyOutput},
  "vault.audit.list": {method: "GET", path: "/vault/audit", input: AuditQuery, output: t.array(t.any())},
  "vault.health": {method: "GET", path: "/vault/health", input: t.object({}), output: HealthOutput},
} as const
