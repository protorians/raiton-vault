import type {
  DecryptInput,
  EncryptInput,
  EncryptedEnvelope,
  KmsProvider,
  VaultConfig,
  VaultEventContext,
} from "../types.ts"
import {VAULT_ERRORS, VaultError} from "../errors.ts"
import {KeyService} from "./keys.ts"

export interface EnvelopeServiceOptions {
  now?: () => number
}

const encoder = new TextEncoder()
const decoder = new TextDecoder()

/**
 * Envelope encryption service.
 *
 * The data encryption key (DEK) is generated and used inside the configured KMS
 * provider. The envelope only references the key and its immutable version, so
 * rotating a key never breaks existing ciphertexts.
 */
export class EnvelopeService {
  private readonly now: () => number

  constructor(
    private readonly keys: KeyService,
    private readonly kms: KmsProvider,
    private readonly config: VaultConfig,
    options: EnvelopeServiceOptions = {},
  ) {
    this.now = options.now ?? (() => Date.now())
  }

  async encrypt(input: EncryptInput): Promise<EncryptedEnvelope> {
    this.assertEnabled()
    const key = await this.keys.resolve(input.key, input.tenantId)
    const version = await this.keys.activeVersion(key)
    const actor: VaultEventContext = {
      actorId: input.actor?.actorId,
      tenantId: input.tenantId ?? key.tenantId,
      correlationId: input.actor?.correlationId,
    }

    try {
      this.keys.assertUsage(key, "encrypt")
    } catch (error) {
      await this.keys.recordUse(key, version, "encrypt", "denied", actor, {reason: "usage"})
      throw error
    }

    const plaintext = typeof input.plaintext === "string" ? encoder.encode(input.plaintext) : input.plaintext
    const aad = this.aadFor(key.id, version.version, input.aad)
    try {
      const ciphertext = await this.kms.encrypt(version.materialRef, plaintext, aad)
      await this.keys.recordUse(key, version, "encrypt", "success", actor, {
        algorithm: key.algorithm,
        aad: Boolean(aad),
      })
      return {
        keyId: key.id,
        keyAlias: key.alias,
        keyVersion: version.version,
        algorithm: key.algorithm,
        ciphertext,
        aad: input.aad,
        createdAt: new Date(this.now()).toISOString(),
      }
    } catch (error) {
      await this.keys.recordUse(key, version, "encrypt", "failure", actor, {reason: "kms"})
      if (error instanceof VaultError) throw error
      throw new VaultError(VAULT_ERRORS.ENCRYPT_FAILED, {
        message: error instanceof Error ? error.message : String(error),
      })
    }
  }

  async decrypt(input: DecryptInput): Promise<string> {
    return decoder.decode(await this.decryptBytes(input))
  }

  async decryptBytes(input: DecryptInput): Promise<Uint8Array> {
    this.assertEnabled()
    const envelope = input.envelope
    const key = await this.keys.resolve(envelope.keyId, input.tenantId)
    if (key.id !== envelope.keyId) {
      throw new VaultError(VAULT_ERRORS.KEY_VERSION_MISMATCH, {keyId: envelope.keyId})
    }
    const version = await this.keys.version(key, envelope.keyVersion)
    const actor: VaultEventContext = {
      actorId: input.actor?.actorId,
      tenantId: input.tenantId ?? key.tenantId,
      correlationId: input.actor?.correlationId,
    }

    try {
      this.keys.assertUsage(key, "decrypt")
    } catch (error) {
      await this.keys.recordUse(key, version, "decrypt", "denied", actor, {reason: "usage"})
      throw error
    }

    const aad = this.aadFor(key.id, version.version, input.aad ?? envelope.aad)
    try {
      const plaintext = await this.kms.decrypt(version.materialRef, envelope.ciphertext, aad)
      await this.keys.recordUse(key, version, "decrypt", "success", actor, {algorithm: key.algorithm})
      return plaintext
    } catch (error) {
      await this.keys.recordUse(key, version, "decrypt", "failure", actor, {reason: "kms"})
      if (error instanceof VaultError) throw error
      throw new VaultError(VAULT_ERRORS.DECRYPT_FAILED, {
        message: error instanceof Error ? error.message : String(error),
      })
    }
  }

  private aadFor(keyId: string, version: number, provided?: string): string | undefined {
    if (provided !== undefined) return provided
    return this.config.envelope.bindAad ? `${keyId}:${version}` : undefined
  }

  private assertEnabled(): void {
    if (!this.config.capabilities.includes("envelope")) {
      throw new VaultError(VAULT_ERRORS.CAPABILITY_DISABLED, {capability: "envelope"})
    }
    if (!this.config.capabilities.includes("kms")) {
      throw new VaultError(VAULT_ERRORS.CAPABILITY_DISABLED, {capability: "kms"})
    }
  }
}
