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

// Post-quantum --------------------------------------------------------------

export const PqcGenerateKeyCommand = defineCommand({
  name: "vault.pqc.keys.generate",
  version: 1,
  payload: t.object({
    alias: t.string().min(1),
    usage: t.optional(t.string()),
    algorithm: t.optional(t.string()),
    tenantId: t.optional(t.string()),
    ownerId: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const PqcEncryptCommand = defineCommand({
  name: "vault.pqc.encrypt",
  version: 1,
  payload: t.object({
    plaintext: t.string(),
    key: t.string().min(1),
    scheme: t.optional(t.string()),
    tenantId: t.optional(t.string()),
    aad: t.optional(t.string()),
    ...ctx,
  }),
})

export const PqcDecryptCommand = defineCommand({
  name: "vault.pqc.decrypt",
  version: 1,
  payload: t.object({
    envelope: t.any(),
    tenantId: t.optional(t.string()),
    aad: t.optional(t.string()),
    ...ctx,
  }),
})

export const PqcSignCommand = defineCommand({
  name: "vault.pqc.sign",
  version: 1,
  payload: t.object({
    data: t.string(),
    key: t.string().min(1),
    algorithm: t.optional(t.string()),
    tenantId: t.optional(t.string()),
    ...ctx,
  }),
})

export const PqcVerifyCommand = defineCommand({
  name: "vault.pqc.verify",
  version: 1,
  payload: t.object({
    data: t.string(),
    signature: t.any(),
    key: t.optional(t.string()),
    tenantId: t.optional(t.string()),
    ...ctx,
  }),
})

export const PqcExportPublicKeyQuery = defineQuery({
  name: "vault.pqc.public-key",
  version: 1,
  payload: t.object({
    key: t.string().min(1),
    version: t.optional(t.number()),
    tenantId: t.optional(t.string()),
  }),
})

export const PqcHealthQuery = defineQuery({
  name: "vault.pqc.health",
  version: 1,
  payload: t.object({}),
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
