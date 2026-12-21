import type {
  DestroyKeyInput,
  GeneratePqcKeyInput,
  GeneratedKey,
  KmsProvider,
  PqcDecryptInput,
  PqcEncryptInput,
  PqcEnvelope,
  PqcExportedPublicKey,
  PqcExportPublicKeyInput,
  PqcHealth,
  PqcInspection,
  PqcKeyRecord,
  PqcScheme,
  PqcSignature,
  PqcSignInput,
  PqcVerifyInput,
  RotateKeyInput,
  VaultConfig,
  VaultEventContext,
  VaultKey,
} from "../types.ts"
import {
  PQC_ALGORITHMS,
  PQC_KEM_ALGORITHMS,
  PQC_SCHEMES,
  PQC_SCHEME_KEM,
  PQC_SIGNATURE_ALGORITHMS,
} from "../types.ts"
import {VAULT_ERRORS, VaultError, type VaultErrorDefinition} from "../errors.ts"
import type {KeyService, VaultEventSink} from "./keys.ts"

export interface PqcServiceOptions {
  now?: () => number
  emit?: VaultEventSink
}

const encoder = new TextEncoder()
const decoder = new TextDecoder()

function mapPqcError(error: unknown, fallback: VaultErrorDefinition, details: Record<string, unknown> = {}): VaultError {
  if (error instanceof VaultError) return error
  const code = (error as any)?.code as string | undefined
  switch (code) {
    case "PQC_DEPENDENCY_MISSING":
      return new VaultError(VAULT_ERRORS.PQC_DEPENDENCY_MISSING, {
        ...details,
        hint: "Installez la dépendance optionnelle @noble/post-quantum.",
      })
    case "PQC_HYBRID_ENFORCED":
      return new VaultError(VAULT_ERRORS.PQC_HYBRID_REQUIRED, details)
    case "PQC_ENVELOPE_INVALID":
    case "PQC_ENVELOPE_VERSION_UNSUPPORTED":
      return new VaultError(VAULT_ERRORS.PQC_ENVELOPE_INVALID, details)
    case "PQC_SIGNATURE_MALFORMED":
    case "PQC_SIGNATURE_INVALID":
      return new VaultError(VAULT_ERRORS.SIGNATURE_INVALID, details)
    case "PQC_KEY_DESTROYED":
      return new VaultError(VAULT_ERRORS.KEY_DESTROYED, details)
    case "PQC_KEY_NOT_FOUND":
      return new VaultError(VAULT_ERRORS.KEY_NOT_FOUND, details)
    case "PQC_PAYLOAD_TOO_LARGE":
      return new VaultError(VAULT_ERRORS.PQC_PAYLOAD_TOO_LARGE, details)
    case "PQC_KEY_USAGE_MISMATCH":
      return new VaultError(VAULT_ERRORS.KEY_USAGE_INVALID, details)
    case "PQC_KEY_ALGORITHM_MISMATCH":
      return new VaultError(VAULT_ERRORS.PQC_ALGORITHM_MISMATCH, details)
    case "PQC_AAD_MISMATCH":
      return new VaultError(VAULT_ERRORS.DECRYPT_FAILED, {...details, reason: "aad"})
    default:
      return new VaultError(fallback, {...details, ...(code ? {pqcCode: code} : {})})
  }
}

/**
 * Post-quantum capability orchestration.
 *
 * The primitive work (ML-KEM, ML-DSA, SLH-DSA, hybrid KEM, envelope
 * construction) is delegated to Raiton's audited `raiton/pqc` primitives
 * through `KmsProvider`. Key material never leaves the KMS boundary, and every
 * key operation goes through the regular key lifecycle, tenant checks and
 * audit trail.
 */
export class PqcService {
  private sdkPromise: Promise<typeof import("raiton/pqc")> | null = null
  private readonly emit: VaultEventSink

  constructor(
    private readonly keys: KeyService,
    private readonly kms: KmsProvider,
    private readonly config: VaultConfig,
    options: PqcServiceOptions = {},
  ) {
    this.emit = options.emit ?? (async () => {})
  }

  /** Generate a KEM or signature key through the regular key lifecycle. */
  async generateKey(input: GeneratePqcKeyInput): Promise<GeneratedKey> {
    this.assertEnabled()
    const usage = input.usage ?? "kem"
    if (usage !== "kem" && usage !== "signature") {
      throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
        field: "usage",
        value: usage,
        allowed: ["kem", "signature"],
      })
    }
    const algorithm = input.algorithm
      ?? (usage === "signature"
        ? this.config.pqc.defaultSignature
        : PQC_SCHEME_KEM[this.config.pqc.defaultScheme])
    if (usage === "kem" && !(PQC_KEM_ALGORITHMS as readonly string[]).includes(algorithm)) {
      throw new VaultError(VAULT_ERRORS.PQC_ALGORITHM_MISMATCH, {
        usage,
        algorithm,
        allowed: PQC_KEM_ALGORITHMS,
      })
    }
    if (usage === "signature" && !(PQC_SIGNATURE_ALGORITHMS as readonly string[]).includes(algorithm)) {
      throw new VaultError(VAULT_ERRORS.PQC_ALGORITHM_MISMATCH, {
        usage,
        algorithm,
        allowed: PQC_SIGNATURE_ALGORITHMS,
      })
    }
    return this.keys.generate({
      alias: input.alias,
      tenantId: input.tenantId,
      usage,
      algorithm,
      ownerId: input.ownerId,
      rotation: input.rotation,
      metadata: input.metadata,
      actor: input.actor,
    })
  }

  async rotate(input: RotateKeyInput): Promise<GeneratedKey> {
    this.assertEnabled()
    return this.keys.rotate(input)
  }

  async destroy(input: DestroyKeyInput): Promise<VaultKey> {
    this.assertEnabled()
    return this.keys.destroy(input)
  }

  /** Encrypt with ML-KEM or the hybrid X25519+ML-KEM scheme. */
  async encrypt(input: PqcEncryptInput): Promise<PqcEnvelope> {
    this.assertEnabled()
    const key = await this.keys.resolve(input.key, input.tenantId)
    this.assertTenant(key, input.tenantId)
    const version = await this.keys.activeVersion(key)
    const actor = this.actorOf(key, input)

    const inferredScheme = (Object.entries(PQC_SCHEME_KEM) as Array<[PqcScheme, typeof key.algorithm]>)
      .find(([, algorithm]) => algorithm === key.algorithm)?.[0]
    const scheme = input.scheme ?? inferredScheme ?? this.config.pqc.defaultScheme
    if (!(PQC_SCHEMES as readonly string[]).includes(scheme)) {
      await this.keys.recordUse(key, version, "encrypt", "denied", actor, {reason: "scheme", scheme})
      throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
        field: "pqc.scheme",
        value: scheme,
        allowed: PQC_SCHEMES,
      })
    }
    if (this.config.pqc.enforceHybrid && scheme !== "hybrid-x25519-ml-kem-768") {
      await this.keys.recordUse(key, version, "encrypt", "denied", actor, {reason: "hybrid", scheme})
      throw new VaultError(VAULT_ERRORS.PQC_HYBRID_REQUIRED, {scheme})
    }
    const kem = PQC_SCHEME_KEM[scheme]

    if (key.usage !== "kem") {
      await this.keys.recordUse(key, version, "encrypt", "denied", actor, {reason: "usage", scheme})
      throw new VaultError(VAULT_ERRORS.KEY_USAGE_INVALID, {keyId: key.id, usage: key.usage, action: "encrypt"})
    }
    if (key.algorithm !== kem) {
      await this.keys.recordUse(key, version, "encrypt", "denied", actor, {reason: "algorithm", scheme})
      throw new VaultError(VAULT_ERRORS.PQC_ALGORITHM_MISMATCH, {
        keyId: key.id,
        algorithm: key.algorithm,
        expected: kem,
        scheme,
      })
    }

    const plaintext = typeof input.plaintext === "string" ? encoder.encode(input.plaintext) : input.plaintext
    if (plaintext.length > this.config.pqc.maxPayloadBytes) {
      await this.keys.recordUse(key, version, "encrypt", "failure", actor, {
        reason: "payload",
        scheme,
        length: plaintext.length,
      })
      throw new VaultError(VAULT_ERRORS.PQC_PAYLOAD_TOO_LARGE, {
        length: plaintext.length,
        maxPayloadBytes: this.config.pqc.maxPayloadBytes,
      })
    }

    try {
      const raw = await this.kms.encrypt(version.materialRef, plaintext, input.aad)
      let envelope: PqcEnvelope
      try {
        envelope = JSON.parse(raw) as PqcEnvelope
      } catch {
        throw new VaultError(VAULT_ERRORS.ENCRYPT_FAILED, {reason: "invalid-kms-output"})
      }
      await this.keys.recordUse(key, version, "encrypt", "success", actor, {
        algorithm: key.algorithm,
        scheme,
        pqc: true,
        aad: Boolean(input.aad),
      })
      await this.emit("VaultPqcEncrypted", {
        keyId: key.id,
        alias: key.alias,
        version: version.version,
        scheme,
        kem,
        algorithm: key.algorithm,
      }, actor)
      return envelope
    } catch (error) {
      await this.keys.recordUse(key, version, "encrypt", "failure", actor, {
        reason: "kms",
        scheme,
        pqc: true,
      })
      throw mapPqcError(error, VAULT_ERRORS.ENCRYPT_FAILED, {operation: "encrypt", scheme})
    }
  }

  /** Decrypt a PQC envelope; any authentication failure reveals no plaintext. */
  async decrypt(input: PqcDecryptInput): Promise<string> {
    return decoder.decode(await this.decryptBytes(input))
  }

  async decryptBytes(input: PqcDecryptInput): Promise<Uint8Array> {
    this.assertEnabled()
    const sdk = await this.sdk()
    let raw: unknown = input.envelope
    if (typeof raw === "string") {
      try {
        raw = JSON.parse(raw)
      } catch {
        throw new VaultError(VAULT_ERRORS.PQC_ENVELOPE_INVALID, {reason: "json"})
      }
    }
    const inspection = sdk.inspectPqcValue(raw)
    if (inspection.format !== "pqc-envelope") {
      throw new VaultError(VAULT_ERRORS.PQC_ENVELOPE_INVALID, {
        format: inspection.format,
        reason: inspection.reason,
      })
    }
    let envelope: PqcEnvelope
    try {
      envelope = sdk.parsePqcEnvelope(raw, {maxBytes: this.config.pqc.maxPayloadBytes})
    } catch (error) {
      throw mapPqcError(error, VAULT_ERRORS.PQC_ENVELOPE_INVALID, {operation: "decrypt"})
    }
    if (this.config.pqc.enforceHybrid && envelope.scheme !== "hybrid-x25519-ml-kem-768") {
      throw new VaultError(VAULT_ERRORS.PQC_HYBRID_REQUIRED, {scheme: envelope.scheme})
    }
    // Envelopes explicitly carry their key id and version; resolution stays
    // tenant-scoped just like every other key operation.

    const key = await this.keys.resolve(envelope.keyId, input.tenantId)
    this.assertTenant(key, input.tenantId)
    if (key.id !== envelope.keyId) {
      throw new VaultError(VAULT_ERRORS.KEY_VERSION_MISMATCH, {keyId: envelope.keyId})
    }
    const version = await this.keys.version(key, envelope.keyVersion)
    const actor = this.actorOf(key, input)

    if (key.usage !== "kem") {
      await this.keys.recordUse(key, version, "decrypt", "denied", actor, {
        reason: "usage",
        scheme: envelope.scheme,
      })
      throw new VaultError(VAULT_ERRORS.KEY_USAGE_INVALID, {keyId: key.id, usage: key.usage, action: "decrypt"})
    }
    if (key.algorithm !== envelope.kem) {
      await this.keys.recordUse(key, version, "decrypt", "denied", actor, {
        reason: "algorithm",
        scheme: envelope.scheme,
      })
      throw new VaultError(VAULT_ERRORS.PQC_ALGORITHM_MISMATCH, {
        keyId: key.id,
        algorithm: key.algorithm,
        expected: envelope.kem,
        scheme: envelope.scheme,
      })
    }

    try {
      const plaintext = await this.kms.decrypt(version.materialRef, JSON.stringify(envelope), input.aad)
      await this.keys.recordUse(key, version, "decrypt", "success", actor, {
        algorithm: key.algorithm,
        scheme: envelope.scheme,
        pqc: true,
      })
      await this.emit("VaultPqcDecrypted", {
        keyId: key.id,
        alias: key.alias,
        version: version.version,
        scheme: envelope.scheme,
        kem: envelope.kem,
        algorithm: key.algorithm,
      }, actor)
      return plaintext
    } catch (error) {
      await this.keys.recordUse(key, version, "decrypt", "failure", actor, {
        reason: "kms",
        scheme: envelope.scheme,
        pqc: true,
      })
      throw mapPqcError(error, VAULT_ERRORS.DECRYPT_FAILED, {operation: "decrypt", scheme: envelope.scheme})
    }
  }

  async seal(value: unknown, options?: Omit<PqcEncryptInput, "plaintext">): Promise<PqcEnvelope> {
    if (value === undefined) {
      throw new VaultError(VAULT_ERRORS.PQC_OPERATION_FAILED, {reason: "serialization"})
    }
    if (!options?.key) {
      throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {field: "key"})
    }
    let text: string
    try {
      const serialized = JSON.stringify(value)
      if (serialized === undefined) throw new Error("undefined")
      text = serialized
    } catch {
      throw new VaultError(VAULT_ERRORS.PQC_OPERATION_FAILED, {reason: "serialization"})
    }
    return this.encrypt({...options, plaintext: text})
  }

  async open<T = unknown>(envelope: PqcDecryptInput["envelope"], options: Omit<PqcDecryptInput, "envelope"> = {}): Promise<T> {
    const text = await this.decrypt({...options, envelope})
    try {
      return JSON.parse(text) as T
    } catch {
      throw new VaultError(VAULT_ERRORS.PQC_OPERATION_FAILED, {reason: "serialization"})
    }
  }

  /** Sign with ML-DSA or SLH-DSA (detached, domain-separated signature). */
  async sign(input: PqcSignInput): Promise<PqcSignature> {
    this.assertEnabled()
    const sdk = await this.sdk()
    const algorithm = input.algorithm ?? this.config.pqc.defaultSignature
    if (!(PQC_SIGNATURE_ALGORITHMS as readonly string[]).includes(algorithm)) {
      throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
        field: "pqc.algorithm",
        value: algorithm,
        allowed: PQC_SIGNATURE_ALGORITHMS,
      })
    }
    const key = await this.keys.resolve(input.key, input.tenantId)
    this.assertTenant(key, input.tenantId)
    const version = await this.keys.activeVersion(key)
    const actor = this.actorOf(key, input)

    if (!this.isSignatureUsage(key.usage)) {
      await this.keys.recordUse(key, version, "sign", "denied", actor, {reason: "usage"})
      throw new VaultError(VAULT_ERRORS.KEY_USAGE_INVALID, {keyId: key.id, usage: key.usage, action: "sign"})
    }
    if (key.algorithm !== algorithm) {
      await this.keys.recordUse(key, version, "sign", "denied", actor, {reason: "algorithm"})
      throw new VaultError(VAULT_ERRORS.PQC_ALGORITHM_MISMATCH, {
        keyId: key.id,
        algorithm: key.algorithm,
        expected: algorithm,
      })
    }

    const message = sdk.signatureMessage(algorithm, key.id, version.version, input.data)
    try {
      const raw = await this.kms.sign(version.materialRef, message)
      const signature = sdk.buildSignature({
        algorithm,
        keyId: key.id,
        keyVersion: version.version,
        signature: new Uint8Array(Buffer.from(raw, "base64")),
      })
      await this.keys.recordUse(key, version, "sign", "success", actor, {
        algorithm,
        pqc: true,
      })
      await this.emit("VaultPqcSigned", {
        keyId: key.id,
        alias: key.alias,
        version: version.version,
        algorithm,
      }, actor)
      return signature
    } catch (error) {
      await this.keys.recordUse(key, version, "sign", "failure", actor, {
        reason: "kms",
        algorithm,
        pqc: true,
      })
      throw mapPqcError(error, VAULT_ERRORS.PQC_OPERATION_FAILED, {operation: "sign", algorithm})
    }
  }

  /** Verify a detached PQC signature against the stored public key. */
  async verify(input: PqcVerifyInput): Promise<boolean> {
    this.assertEnabled()
    const sdk = await this.sdk()
    let parsed: PqcSignature
    try {
      parsed = sdk.parsePqcSignature(input.signature)
    } catch (error) {
      throw mapPqcError(error, VAULT_ERRORS.SIGNATURE_INVALID, {operation: "verify"})
    }

    const reference = input.key ?? parsed.keyId
    const key = await this.keys.resolve(reference, input.tenantId)
    this.assertTenant(key, input.tenantId)
    if (key.id !== parsed.keyId) {
      throw new VaultError(VAULT_ERRORS.KEY_VERSION_MISMATCH, {keyId: parsed.keyId})
    }
    const version = await this.keys.version(key, parsed.keyVersion)
    const actor = this.actorOf(key, input)

    if (!this.isSignatureUsage(key.usage)) {
      await this.keys.recordUse(key, version, "verify", "denied", actor, {reason: "usage"})
      throw new VaultError(VAULT_ERRORS.KEY_USAGE_INVALID, {keyId: key.id, usage: key.usage, action: "verify"})
    }
    if (key.algorithm !== parsed.algorithm) {
      await this.keys.recordUse(key, version, "verify", "denied", actor, {reason: "algorithm"})
      throw new VaultError(VAULT_ERRORS.PQC_ALGORITHM_MISMATCH, {
        keyId: key.id,
        algorithm: key.algorithm,
        expected: parsed.algorithm,
      })
    }

    const message = sdk.signatureMessage(parsed.algorithm, parsed.keyId, parsed.keyVersion, input.data)
    const signature = Buffer.from(parsed.signature, "base64url").toString("base64")
    try {
      const valid = await this.kms.verify(version.materialRef, message, signature)
      await this.keys.recordUse(key, version, "verify", valid ? "success" : "failure", actor, {
        algorithm: parsed.algorithm,
        pqc: true,
        valid,
      })
      await this.emit("VaultPqcVerified", {
        keyId: key.id,
        alias: key.alias,
        version: version.version,
        algorithm: parsed.algorithm,
        valid,
      }, actor)
      return valid
    } catch (error) {
      await this.keys.recordUse(key, version, "verify", "failure", actor, {
        reason: "kms",
        algorithm: parsed.algorithm,
        pqc: true,
      })
      throw mapPqcError(error, VAULT_ERRORS.PQC_OPERATION_FAILED, {operation: "verify", algorithm: parsed.algorithm})
    }
  }

  async exportPublicKey(input: PqcExportPublicKeyInput): Promise<PqcExportedPublicKey> {
    this.assertEnabled()
    const key = await this.keys.resolve(input.key, input.tenantId)
    this.assertTenant(key, input.tenantId)
    if (!(PQC_ALGORITHMS as readonly string[]).includes(key.algorithm)) {
      throw new VaultError(VAULT_ERRORS.PQC_ALGORITHM_MISMATCH, {keyId: key.id, algorithm: key.algorithm})
    }
    const version = input.version
      ? await this.keys.version(key, input.version)
      : await this.keys.activeVersion(key)
    if (!version.publicKey) {
      throw new VaultError(VAULT_ERRORS.PQC_OPERATION_FAILED, {reason: "public-key-missing", keyId: key.id})
    }
    return {
      algorithm: key.algorithm,
      keyId: key.id,
      keyVersion: version.version,
      publicKey: version.publicKey,
    }
  }

  /** Versioned PQC key inventory, never including secret material. */
  async records(tenantId?: string): Promise<PqcKeyRecord[]> {
    this.assertEnabled()
    const keys = await this.keys.list({tenantId})
    const records: PqcKeyRecord[] = []
    for (const key of keys) {
      if (!(PQC_ALGORITHMS as readonly string[]).includes(key.algorithm)) continue
      const usage: PqcKeyRecord["usage"] = this.isSignatureUsage(key.usage) ? "signature" : "kem"
      const versions = await this.keys.listVersions(key)
      for (const version of versions) {
        records.push({
          id: key.id,
          version: version.version,
          usage,
          algorithm: key.algorithm as PqcKeyRecord["algorithm"],
          status: version.status === "deprecated" ? "retired" : version.status,
          ...(version.publicKey ? {publicKey: version.publicKey} : {}),
          createdAt: version.createdAt,
          ...(version.deprecatedAt ? {rotatedAt: version.deprecatedAt} : {}),
          ...(version.destroyedAt ? {destroyedAt: version.destroyedAt} : {}),
          ...(key.metadata ? {metadata: key.metadata} : {}),
        })
      }
    }
    return records.sort((left, right) => left.id.localeCompare(right.id) || left.version - right.version)
  }

  /** Format detection without decryption and without touching a key. */
  async inspect(value: unknown): Promise<PqcInspection> {
    const sdk = await this.sdk()
    return sdk.inspectPqcValue(value)
  }

  async health(): Promise<PqcHealth> {
    if (!this.config.capabilities.includes("pqc")) {
      return {
        status: "down",
        enabled: false,
        provider: this.kms.name,
        schemes: [],
        signatures: [],
        keys: 0,
        reason: "PQC is disabled",
        code: "PQC_DISABLED",
      }
    }
    if (!this.kms.capabilities.includes("pqc")) {
      return {
        status: "down",
        enabled: true,
        provider: this.kms.name,
        schemes: [],
        signatures: [],
        keys: 0,
        reason: `KMS "${this.kms.name}" does not support PQC`,
        code: "PQC_PROVIDER_UNAVAILABLE",
      }
    }
    try {
      if (this.kms.ready) await this.kms.ready()
    } catch (error) {
      const normalized = mapPqcError(error, VAULT_ERRORS.PQC_DEPENDENCY_MISSING)
      return {
        status: "down",
        enabled: true,
        provider: this.kms.name,
        schemes: [],
        signatures: [],
        keys: 0,
        reason: normalized.message,
        code: "PQC_DEPENDENCY_MISSING",
      }
    }
    const records = await this.records()
    const active = records.some(record => record.status === "active")
    return {
      status: active ? "ok" : "degraded",
      enabled: true,
      provider: this.kms.name,
      schemes: this.config.pqc.enforceHybrid
        ? ["hybrid-x25519-ml-kem-768"]
        : [...PQC_SCHEMES],
      signatures: [...PQC_SIGNATURE_ALGORITHMS],
      keys: records.length,
      ...(active ? {} : {reason: "No active PQC key yet", code: "PQC_NO_KEY"}),
    }
  }

  private isSignatureUsage(usage: string): boolean {
    return usage === "signature" || usage === "sign" || usage === "verify"
  }

  private assertEnabled(): void {
    if (!this.config.capabilities.includes("pqc")) {
      throw new VaultError(VAULT_ERRORS.CAPABILITY_DISABLED, {capability: "pqc"})
    }
    if (!this.kms.capabilities.includes("pqc")) {
      throw new VaultError(VAULT_ERRORS.ADAPTER_INCOMPLETE, {
        adapter: this.kms.name,
        capability: "pqc",
        hint: "Le KMS doit supporter les opérations post-quantiques.",
      })
    }
  }

  private assertTenant(key: VaultKey, tenantId?: string): void {
    if (key.tenantId !== undefined && key.tenantId !== tenantId) {
      throw new VaultError(VAULT_ERRORS.TENANT_FORBIDDEN, {resource: "key"})
    }
  }

  private actorOf(key: VaultKey, input: {tenantId?: string; actor?: VaultEventContext}): VaultEventContext {
    return {
      actorId: input.actor?.actorId,
      tenantId: input.tenantId ?? input.actor?.tenantId ?? key.tenantId,
      correlationId: input.actor?.correlationId,
    }
  }

  private async sdk(): Promise<typeof import("raiton/pqc")> {
    if (!this.sdkPromise) {
      this.sdkPromise = import("raiton/pqc").catch(error => {
        this.sdkPromise = null
        throw mapPqcError(error, VAULT_ERRORS.PQC_DEPENDENCY_MISSING)
      })
    }
    return this.sdkPromise
  }
}
