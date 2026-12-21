import {randomUUID} from "node:crypto"
import type {
  DestroyKeyInput,
  GeneratedKey,
  GenerateKeyInput,
  KeyAlgorithm,
  KeyFilter,
  KeyUsage,
  KeyVersion,
  KmsProvider,
  RotateKeyInput,
  RotationPolicy,
  VaultAdapter,
  VaultConfig,
  VaultEventContext,
  VaultKey,
} from "../types.ts"
import {VAULT_ERRORS, VaultError} from "../errors.ts"
import {AuditService} from "./audit.ts"
import {PQC_SCHEME_KEM} from "../types.ts"

export type VaultEventSink = (
  name: string,
  payload: Record<string, unknown>,
  context?: VaultEventContext,
) => Promise<void>

export interface KeyServiceOptions {
  now?: () => number
  emit?: VaultEventSink
}

const ENCRYPT_USAGES: KeyUsage[] = ["encrypt", "wrap"]
const DECRYPT_USAGES: KeyUsage[] = ["encrypt", "wrap", "decrypt", "unwrap"]
const SIGN_USAGES: KeyUsage[] = ["sign", "verify"]

export class KeyService {
  private readonly now: () => number
  private readonly emit: VaultEventSink

  constructor(
    private readonly adapter: VaultAdapter,
    private readonly kms: KmsProvider,
    private readonly config: VaultConfig,
    private readonly audit: AuditService,
    options: KeyServiceOptions = {},
  ) {
    this.now = options.now ?? (() => Date.now())
    this.emit = options.emit ?? (async () => {})
  }

  async generate(input: GenerateKeyInput): Promise<GeneratedKey> {
    this.assertCapability("keys")
    const alias = String(input.alias ?? "").trim()
    if (!alias) throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {field: "alias"})

    const existing = await this.adapter.findKeyByAlias(alias, input.tenantId)
    if (existing) throw new VaultError(VAULT_ERRORS.KEY_ALIAS_CONFLICT, {alias, tenantId: input.tenantId})

    const usage = input.usage ?? "encrypt"
    const algorithm = input.algorithm ?? this.defaultAlgorithm(usage)
    const timestamp = new Date(this.now()).toISOString()
    const keyId = randomUUID()
    const rotation = this.resolveRotation(input.rotation)

    const material = await this.kms.generate({
      keyId,
      version: 1,
      algorithm,
      tenantId: input.tenantId,
    })

    const key: VaultKey = {
      id: keyId,
      tenantId: input.tenantId,
      alias,
      usage,
      algorithm,
      status: "active",
      currentVersion: 1,
      rotation,
      ownerId: input.ownerId ?? input.actor?.actorId,
      metadata: input.metadata,
      createdAt: timestamp,
      updatedAt: timestamp,
    }
    const version: KeyVersion = {
      id: randomUUID(),
      keyId,
      version: 1,
      materialRef: material.ref,
      algorithm,
      status: "active",
      createdAt: timestamp,
      activatedAt: timestamp,
      ...(material.publicKey ? {publicKey: material.publicKey} : {}),
    }

    await this.adapter.createKey(key)
    await this.adapter.createKeyVersion(version)

    const actor = this.actorOf(input, key)
    await this.audit.record({
      action: "key.generate",
      outcome: "success",
      resourceType: "key",
      resourceId: key.id,
      keyId: key.id,
      keyVersion: version.version,
      actor,
      context: {alias, usage, algorithm},
    })
    await this.emit("VaultKeyCreated", {
      keyId: key.id,
      alias: key.alias,
      usage: key.usage,
      algorithm: key.algorithm,
      version: version.version,
    }, actor)

    return {key, version}
  }

  async rotate(input: RotateKeyInput): Promise<GeneratedKey> {
    this.assertCapability("keys")
    const key = await this.resolve(input.key, input.tenantId)
    if (key.status === "destroyed") throw new VaultError(VAULT_ERRORS.KEY_DESTROYED, {keyId: key.id})
    if (key.status === "retired") throw new VaultError(VAULT_ERRORS.KEY_RETIRED, {keyId: key.id})

    const previous = await this.activeVersion(key)
    const nextVersion = key.currentVersion + 1
    const timestamp = new Date(this.now()).toISOString()
    const material = await this.kms.generate({
      keyId: key.id,
      version: nextVersion,
      algorithm: key.algorithm,
      tenantId: key.tenantId,
    })

    const version: KeyVersion = {
      id: randomUUID(),
      keyId: key.id,
      version: nextVersion,
      materialRef: material.ref,
      algorithm: key.algorithm,
      status: "active",
      createdAt: timestamp,
      activatedAt: timestamp,
      ...(material.publicKey ? {publicKey: material.publicKey} : {}),
    }

    previous.status = "deprecated"
    previous.deprecatedAt = timestamp
    await this.adapter.updateKeyVersion(previous)
    await this.adapter.createKeyVersion(version)

    key.currentVersion = nextVersion
    key.status = "active"
    key.updatedAt = timestamp
    await this.adapter.updateKey(key)

    const actor = this.actorOf(input, key)
    await this.audit.record({
      action: "key.rotate",
      outcome: "success",
      resourceType: "key",
      resourceId: key.id,
      keyId: key.id,
      keyVersion: nextVersion,
      actor,
      context: {fromVersion: previous.version, toVersion: nextVersion, reason: input.reason},
    })
    await this.emit("VaultKeyRotated", {
      keyId: key.id,
      alias: key.alias,
      fromVersion: previous.version,
      toVersion: nextVersion,
    }, actor)

    return {key, version}
  }

  async destroy(input: DestroyKeyInput): Promise<VaultKey> {
    this.assertCapability("keys")
    const key = await this.resolve(input.key, input.tenantId)
    if (key.status === "destroyed") return key

    const versions = await this.adapter.listKeyVersions(key.id)
    const timestamp = new Date(this.now()).toISOString()
    for (const version of versions) {
      if (version.status === "destroyed") continue
      await this.kms.destroy(version.materialRef)
      version.status = "destroyed"
      version.destroyedAt = timestamp
      await this.adapter.updateKeyVersion(version)
    }

    key.status = "destroyed"
    key.updatedAt = timestamp
    await this.adapter.updateKey(key)

    const actor = this.actorOf(input, key)
    await this.audit.record({
      action: "key.destroy",
      outcome: "success",
      resourceType: "key",
      resourceId: key.id,
      keyId: key.id,
      actor,
      context: {versions: versions.map(version => version.version), reason: input.reason},
    })
    await this.emit("VaultKeyDestroyed", {
      keyId: key.id,
      alias: key.alias,
      versions: versions.map(version => version.version),
    }, actor)

    return key
  }

  async resolve(reference: string, tenantId?: string): Promise<VaultKey> {
    const byId = await this.adapter.getKey(reference)
    const key = byId ?? await this.adapter.findKeyByAlias(reference, tenantId)
    if (!key) throw new VaultError(VAULT_ERRORS.KEY_NOT_FOUND, {reference})
    if (key.tenantId !== undefined && tenantId !== undefined && key.tenantId !== tenantId) {
      throw new VaultError(VAULT_ERRORS.TENANT_FORBIDDEN, {resource: "key"})
    }
    if (key.status === "destroyed") throw new VaultError(VAULT_ERRORS.KEY_DESTROYED, {keyId: key.id})
    if (key.status === "retired") throw new VaultError(VAULT_ERRORS.KEY_RETIRED, {keyId: key.id})
    return key
  }

  async get(reference: string, tenantId?: string): Promise<VaultKey> {
    return this.resolve(reference, tenantId)
  }

  async list(filter: KeyFilter = {}): Promise<VaultKey[]> {
    this.assertCapability("keys")
    return this.adapter.listKeys(filter)
  }

  async activeVersion(key: VaultKey): Promise<KeyVersion> {
    const version = await this.adapter.getKeyVersion(key.id, key.currentVersion)
    if (!version) {
      throw new VaultError(VAULT_ERRORS.KEY_VERSION_NOT_FOUND, {
        keyId: key.id,
        version: key.currentVersion,
      })
    }
    if (version.status === "destroyed") {
      throw new VaultError(VAULT_ERRORS.KEY_DESTROYED, {keyId: key.id, version: version.version})
    }
    return version
  }

  async version(key: VaultKey, version: number): Promise<KeyVersion> {
    const record = await this.adapter.getKeyVersion(key.id, version)
    if (!record) {
      throw new VaultError(VAULT_ERRORS.KEY_VERSION_NOT_FOUND, {keyId: key.id, version})
    }
    if (record.status === "destroyed") {
      throw new VaultError(VAULT_ERRORS.KEY_DESTROYED, {keyId: key.id, version})
    }
    return record
  }

  async listVersions(key: VaultKey): Promise<KeyVersion[]> {
    return this.adapter.listKeyVersions(key.id)
  }

  assertUsage(key: VaultKey, action: "encrypt" | "decrypt" | "sign" | "verify"): void {
    const allowed = action === "encrypt"
      ? ENCRYPT_USAGES
      : action === "decrypt"
        ? DECRYPT_USAGES
        : action === "sign"
          ? SIGN_USAGES
          : SIGN_USAGES
    if (!allowed.includes(key.usage)) {
      throw new VaultError(VAULT_ERRORS.KEY_USAGE_INVALID, {
        keyId: key.id,
        usage: key.usage,
        action,
      })
    }
  }

  async recordUse(
    key: VaultKey,
    version: KeyVersion,
    action: "encrypt" | "decrypt" | "sign" | "verify",
    outcome: "success" | "failure" | "denied",
    actor?: VaultEventContext,
    context?: Record<string, unknown>,
  ): Promise<void> {
    await this.audit.record({
      action: `key.use.${action}`,
      outcome,
      resourceType: "key",
      resourceId: key.id,
      keyId: key.id,
      keyVersion: version.version,
      actor: {...actor, tenantId: actor?.tenantId ?? key.tenantId},
      context,
    })
    await this.emit("VaultKeyUsed", {
      keyId: key.id,
      alias: key.alias,
      version: version.version,
      action,
      outcome,
    }, {...actor, tenantId: actor?.tenantId ?? key.tenantId})
  }

  private assertCapability(capability: "keys" | "envelope"): void {
    if (!this.config.capabilities.includes(capability)) {
      throw new VaultError(VAULT_ERRORS.CAPABILITY_DISABLED, {capability})
    }
  }

  private defaultAlgorithm(usage: KeyUsage): KeyAlgorithm {
    if (usage === "sign" || usage === "verify") return "ed25519"
    if (usage === "signature") return this.config.pqc.defaultSignature
    if (usage === "kem") return PQC_SCHEME_KEM[this.config.pqc.defaultScheme]
    return this.config.keys.defaultAlgorithm
  }

  private resolveRotation(input?: Partial<RotationPolicy>): RotationPolicy {
    const base = this.config.keys.rotation
    return {
      intervalDays: input?.intervalDays ?? base.intervalDays,
      graceDays: input?.graceDays ?? base.graceDays,
      autoRotate: input?.autoRotate ?? base.autoRotate,
      reencrypt: input?.reencrypt ?? base.reencrypt,
    }
  }

  private actorOf(input: GenerateKeyInput | RotateKeyInput | DestroyKeyInput, key: VaultKey): VaultEventContext {
    return {
      actorId: input.actor?.actorId,
      tenantId: input.actor?.tenantId ?? key.tenantId,
      correlationId: input.actor?.correlationId,
    }
  }
}
