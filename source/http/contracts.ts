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
  "vault.audit.list": {method: "GET", path: "/vault/audit", input: AuditQuery, output: t.array(t.any())},
  "vault.health": {method: "GET", path: "/vault/health", input: t.object({}), output: HealthOutput},
} as const
