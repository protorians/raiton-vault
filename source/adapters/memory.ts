import type {
  AuditEntry,
  AuditFilter,
  KeyFilter,
  KeyVersion,
  VaultAdapter,
  VaultKey,
} from "../types.ts"

function clone<T>(value: T): T {
  return structuredClone(value)
}

/**
 * Deterministic in-memory adapter for tests, demonstrations and agent
 * evaluations. It preserves tenant separation and never mutates returned
 * records by reference.
 */
export class MemoryVaultAdapter implements VaultAdapter {
  readonly name = "memory"
  readonly capabilities: readonly string[] = [
    "foundation",
    "keys",
    "kms",
    "envelope",
    "audit",
    "pqc",
  ]

  private readonly keys = new Map<string, VaultKey>()
  private readonly versions = new Map<string, KeyVersion>()
  private readonly audit: AuditEntry[] = []

  async createKey(key: VaultKey): Promise<void> {
    this.keys.set(key.id, clone(key))
  }

  async updateKey(key: VaultKey): Promise<void> {
    this.keys.set(key.id, clone(key))
  }

  async deleteKey(id: string): Promise<void> {
    this.keys.delete(id)
    for (const [versionId, version] of this.versions) {
      if (version.keyId === id) this.versions.delete(versionId)
    }
  }

  async getKey(id: string): Promise<VaultKey | null> {
    const key = this.keys.get(id)
    return key ? clone(key) : null
  }

  async findKeyByAlias(alias: string, tenantId?: string): Promise<VaultKey | null> {
    for (const key of this.keys.values()) {
      if (key.alias === alias && (key.tenantId ?? undefined) === (tenantId ?? undefined)) return clone(key)
    }
    return null
  }

  async listKeys(filter: KeyFilter = {}): Promise<VaultKey[]> {
    return [...this.keys.values()]
      .filter(key => {
        if (filter.tenantId !== undefined && (key.tenantId ?? undefined) !== filter.tenantId) return false
        if (filter.usage && key.usage !== filter.usage) return false
        if (filter.status && key.status !== filter.status) return false
        if (filter.alias && key.alias !== filter.alias) return false
        return true
      })
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
      .map(clone)
  }

  async createKeyVersion(version: KeyVersion): Promise<void> {
    this.versions.set(version.id, clone(version))
  }

  async updateKeyVersion(version: KeyVersion): Promise<void> {
    this.versions.set(version.id, clone(version))
  }

  async getKeyVersion(keyId: string, version: number): Promise<KeyVersion | null> {
    for (const candidate of this.versions.values()) {
      if (candidate.keyId === keyId && candidate.version === version) return clone(candidate)
    }
    return null
  }

  async listKeyVersions(keyId: string): Promise<KeyVersion[]> {
    return [...this.versions.values()]
      .filter(version => version.keyId === keyId)
      .sort((left, right) => left.version - right.version)
      .map(clone)
  }

  async appendAudit(entry: AuditEntry): Promise<void> {
    this.audit.push(clone(entry))
  }

  async listAudit(filter: AuditFilter = {}): Promise<AuditEntry[]> {
    const entries = this.audit
      .filter(entry => {
        if (filter.tenantId !== undefined && (entry.tenantId ?? undefined) !== filter.tenantId) return false
        if (filter.actorId && entry.actorId !== filter.actorId) return false
        if (filter.action && entry.action !== filter.action) return false
        if (filter.resourceId && entry.resourceId !== filter.resourceId) return false
        if (filter.since && entry.occurredAt < filter.since) return false
        return true
      })
      .sort((left, right) => left.occurredAt.localeCompare(right.occurredAt))
      .map(clone)
    return filter.limit && filter.limit > 0 ? entries.slice(-filter.limit) : entries
  }

  /** Remove every record. Intended for test isolation. */
  clear(): void {
    this.keys.clear()
    this.versions.clear()
    this.audit.length = 0
  }
}
