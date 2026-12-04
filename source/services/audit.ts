import {randomUUID} from "node:crypto"
import type {AuditAction, AuditEntry, AuditFilter, AuditOutcome, VaultAdapter, VaultAuditConfig, VaultEventContext} from "../types.ts"
import {VAULT_ERRORS, VaultError} from "../errors.ts"

export interface AuditRecordInput {
  action: AuditAction
  outcome: AuditOutcome
  resourceType: AuditEntry["resourceType"]
  resourceId: string
  keyId?: string
  keyVersion?: number
  context?: Record<string, unknown>
  actor?: VaultEventContext
}

export class AuditService {
  constructor(
    private readonly adapter: VaultAdapter,
    private readonly config: VaultAuditConfig,
    private readonly now: () => number = () => Date.now(),
  ) {}

  get enabled(): boolean {
    return this.config.enabled
  }

  async record(input: AuditRecordInput): Promise<AuditEntry> {
    if (!this.config.enabled) {
      throw new VaultError(VAULT_ERRORS.AUDIT_DISABLED, {action: input.action})
    }
    const entry: AuditEntry = {
      id: randomUUID(),
      action: input.action,
      outcome: input.outcome,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      keyId: input.keyId,
      keyVersion: input.keyVersion,
      tenantId: input.actor?.tenantId,
      actorId: input.actor?.actorId,
      correlationId: input.actor?.correlationId,
      context: input.context,
      occurredAt: new Date(this.now()).toISOString(),
    }
    await this.adapter.appendAudit(entry)
    return entry
  }

  async list(filter: AuditFilter = {}): Promise<AuditEntry[]> {
    return this.adapter.listAudit(filter)
  }
}
