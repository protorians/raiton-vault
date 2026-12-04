import {defineEvent, t} from "raiton/contracts"

const envelope = {
  eventId: t.string(),
  occurredAt: t.string(),
  tenantId: t.optional(t.string()),
  actorId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
}

export const VaultInstallationCompleted = defineEvent({
  name: "vault.installation.completed",
  version: 1,
  payload: t.object({
    ...envelope,
    mode: t.string(),
    capabilities: t.array(t.string()),
    adapter: t.string(),
    kms: t.string(),
  }),
})

export const VaultStarted = defineEvent({
  name: "vault.started",
  version: 1,
  payload: t.object({
    ...envelope,
    capabilities: t.array(t.string()),
    adapter: t.string(),
    kms: t.string(),
  }),
})

export const VaultKeyCreated = defineEvent({
  name: "vault.key.created",
  version: 1,
  payload: t.object({
    ...envelope,
    keyId: t.string(),
    alias: t.string(),
    usage: t.string(),
    algorithm: t.string(),
    version: t.number(),
  }),
})

export const VaultKeyRotated = defineEvent({
  name: "vault.key.rotated",
  version: 1,
  payload: t.object({
    ...envelope,
    keyId: t.string(),
    alias: t.string(),
    fromVersion: t.number(),
    toVersion: t.number(),
  }),
})

export const VaultKeyDestroyed = defineEvent({
  name: "vault.key.destroyed",
  version: 1,
  payload: t.object({
    ...envelope,
    keyId: t.string(),
    alias: t.string(),
    versions: t.array(t.number()),
  }),
})

export const VaultKeyUsed = defineEvent({
  name: "vault.key.used",
  version: 1,
  payload: t.object({
    ...envelope,
    keyId: t.string(),
    alias: t.string(),
    version: t.number(),
    action: t.string(),
    outcome: t.string(),
  }),
})

export const VaultAuditRecorded = defineEvent({
  name: "vault.audit.recorded",
  version: 1,
  payload: t.object({
    ...envelope,
    auditId: t.string(),
    action: t.string(),
    outcome: t.string(),
    resourceType: t.string(),
    resourceId: t.string(),
  }),
})

export const VAULT_EVENTS = {
  VaultInstallationCompleted,
  VaultStarted,
  VaultKeyCreated,
  VaultKeyRotated,
  VaultKeyDestroyed,
  VaultKeyUsed,
  VaultAuditRecorded,
} as const
