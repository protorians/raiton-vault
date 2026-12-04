import {defineCommand, defineQuery, t} from "raiton/contracts"

const ctx = {
  actorId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
}

// Key lifecycle -------------------------------------------------------------

export const GenerateKeyCommand = defineCommand({
  name: "vault.keys.generate",
  version: 1,
  payload: t.object({
    alias: t.string().min(1),
    tenantId: t.optional(t.string()),
    usage: t.optional(t.string()),
    algorithm: t.optional(t.string()),
    ownerId: t.optional(t.string()),
    rotation: t.optional(t.any()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const RotateKeyCommand = defineCommand({
  name: "vault.keys.rotate",
  version: 1,
  payload: t.object({
    key: t.string().min(1),
    tenantId: t.optional(t.string()),
    reason: t.optional(t.string()),
    ...ctx,
  }),
})

export const DestroyKeyCommand = defineCommand({
  name: "vault.keys.destroy",
  version: 1,
  payload: t.object({
    key: t.string().min(1),
    tenantId: t.optional(t.string()),
    reason: t.optional(t.string()),
    ...ctx,
  }),
})

export const GetKeyQuery = defineQuery({
  name: "vault.keys.get",
  version: 1,
  payload: t.object({
    key: t.string().min(1),
    tenantId: t.optional(t.string()),
  }),
})

export const ListKeysQuery = defineQuery({
  name: "vault.keys.list",
  version: 1,
  payload: t.object({
    tenantId: t.optional(t.string()),
    usage: t.optional(t.string()),
    status: t.optional(t.string()),
    alias: t.optional(t.string()),
  }),
})

// Crypto --------------------------------------------------------------------

export const EncryptCommand = defineCommand({
  name: "vault.crypto.encrypt",
  version: 1,
  payload: t.object({
    plaintext: t.string(),
    key: t.string().min(1),
    tenantId: t.optional(t.string()),
    aad: t.optional(t.string()),
    ...ctx,
  }),
})

export const DecryptCommand = defineCommand({
  name: "vault.crypto.decrypt",
  version: 1,
  payload: t.object({
    envelope: t.any(),
    tenantId: t.optional(t.string()),
    aad: t.optional(t.string()),
    ...ctx,
  }),
})

// Audit ---------------------------------------------------------------------

export const ListAuditQuery = defineQuery({
  name: "vault.audit.list",
  version: 1,
  payload: t.object({
    tenantId: t.optional(t.string()),
    actorId: t.optional(t.string()),
    action: t.optional(t.string()),
    resourceId: t.optional(t.string()),
    since: t.optional(t.string()),
    limit: t.optional(t.number()),
  }),
})

export const VaultHealthQuery = defineQuery({
  name: "vault.health",
  version: 1,
  payload: t.object({}),
})
