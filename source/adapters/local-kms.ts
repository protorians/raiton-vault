import {
  createCipheriv,
  createDecipheriv,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto"
import {VAULT_ERRORS, VaultError} from "../errors.ts"
import type {KeyAlgorithm, KmsCapability, KmsGenerateInput, KmsKeyRef, KmsProvider} from "../types.ts"

interface Material {
  algorithm: KeyAlgorithm
  secret?: Buffer
  privateKey?: KeyObject
  publicKey?: KeyObject
  publicKeyPem?: string
}

const AES_IV_BYTES = 12
const AES_TAG_BYTES = 16

/**
 * Development KMS provider backed by Node/Bun's audited `node:crypto` module.
 *
 * It keeps material in memory and is intended for tests, local development and
 * demonstrations. Production deployments must provide a cloud KMS or HSM
 * adapter implementing the same contract.
 */
export class LocalKmsProvider implements KmsProvider {
  readonly name = "local"
  readonly capabilities: readonly KmsCapability[] = [
    "generate",
    "encrypt",
    "decrypt",
    "sign",
    "verify",
    "destroy",
  ]

  private readonly material = new Map<string, Material>()

  async generate(input: KmsGenerateInput): Promise<KmsKeyRef> {
    const ref = `local:${input.keyId}:${input.version}:${randomBytes(8).toString("hex")}`
    switch (input.algorithm) {
      case "aes-256-gcm": {
        this.material.set(ref, {
          algorithm: input.algorithm,
          secret: randomBytes(32),
        })
        return {ref, algorithm: input.algorithm}
      }
      case "ed25519": {
        const {publicKey, privateKey} = generateKeyPairSync("ed25519")
        this.material.set(ref, {
          algorithm: input.algorithm,
          publicKey,
          privateKey,
          publicKeyPem: publicKey.export({type: "spki", format: "pem"}).toString(),
        })
        return {ref, algorithm: input.algorithm, publicKey: this.material.get(ref)!.publicKeyPem}
      }
      case "ecdsa-p256": {
        const {publicKey, privateKey} = generateKeyPairSync("ec", {namedCurve: "P-256"})
        this.material.set(ref, {
          algorithm: input.algorithm,
          publicKey,
          privateKey,
          publicKeyPem: publicKey.export({type: "spki", format: "pem"}).toString(),
        })
        return {ref, algorithm: input.algorithm, publicKey: this.material.get(ref)!.publicKeyPem}
      }
      case "rsa-oaep-256": {
        const {publicKey, privateKey} = generateKeyPairSync("rsa", {modulusLength: 2048})
        this.material.set(ref, {
          algorithm: input.algorithm,
          publicKey,
          privateKey,
          publicKeyPem: publicKey.export({type: "spki", format: "pem"}).toString(),
        })
        return {ref, algorithm: input.algorithm, publicKey: this.material.get(ref)!.publicKeyPem}
      }
      default:
        throw new VaultError(VAULT_ERRORS.KMS_UNSUPPORTED, {algorithm: input.algorithm})
    }
  }

  async encrypt(ref: string, plaintext: Uint8Array, aad?: string): Promise<string> {
    const entry = this.requireMaterial(ref)
    if (entry.algorithm !== "aes-256-gcm" || !entry.secret) {
      throw new VaultError(VAULT_ERRORS.KMS_UNSUPPORTED, {operation: "encrypt", algorithm: entry.algorithm})
    }
    const iv = randomBytes(AES_IV_BYTES)
    const cipher = createCipheriv("aes-256-gcm", entry.secret, iv)
    if (aad) cipher.setAAD(Buffer.from(aad, "utf-8"))
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
    const tag = cipher.getAuthTag()
    return Buffer.concat([iv, tag, ciphertext]).toString("base64")
  }

  async decrypt(ref: string, ciphertext: string, aad?: string): Promise<Uint8Array> {
    const entry = this.requireMaterial(ref)
    if (entry.algorithm !== "aes-256-gcm" || !entry.secret) {
      throw new VaultError(VAULT_ERRORS.KMS_UNSUPPORTED, {operation: "decrypt", algorithm: entry.algorithm})
    }
    try {
      const raw = Buffer.from(ciphertext, "base64")
      if (raw.length < AES_IV_BYTES + AES_TAG_BYTES) {
        throw new Error("Ciphertext too short")
      }
      const iv = raw.subarray(0, AES_IV_BYTES)
      const tag = raw.subarray(AES_IV_BYTES, AES_IV_BYTES + AES_TAG_BYTES)
      const body = raw.subarray(AES_IV_BYTES + AES_TAG_BYTES)
      const decipher = createDecipheriv("aes-256-gcm", entry.secret, iv)
      decipher.setAuthTag(tag)
      if (aad) decipher.setAAD(Buffer.from(aad, "utf-8"))
      return Buffer.concat([decipher.update(body), decipher.final()])
    } catch (error: any) {
      throw new VaultError(VAULT_ERRORS.DECRYPT_FAILED, {message: error?.message ?? String(error)})
    }
  }

  async sign(ref: string, data: Uint8Array): Promise<string> {
    const entry = this.requireMaterial(ref)
    if (!entry.privateKey) {
      throw new VaultError(VAULT_ERRORS.KMS_UNSUPPORTED, {operation: "sign", algorithm: entry.algorithm})
    }
    const algorithm = entry.algorithm === "ed25519" ? null : "sha256"
    return cryptoSign(algorithm, data, entry.privateKey).toString("base64")
  }

  async verify(ref: string, data: Uint8Array, signature: string): Promise<boolean> {
    const entry = this.requireMaterial(ref)
    const publicKey = entry.publicKey ?? (entry.privateKey ? createPublicKey(entry.privateKey) : undefined)
    if (!publicKey) {
      throw new VaultError(VAULT_ERRORS.KMS_UNSUPPORTED, {operation: "verify", algorithm: entry.algorithm})
    }
    const algorithm = entry.algorithm === "ed25519" ? null : "sha256"
    try {
      return cryptoVerify(algorithm, data, publicKey, Buffer.from(signature, "base64"))
    } catch {
      return false
    }
  }

  async destroy(ref: string): Promise<void> {
    this.material.delete(ref)
  }

  /** Number of key materials held by this provider (diagnostics and tests). */
  size(): number {
    return this.material.size
  }

  private requireMaterial(ref: string): Material {
    const entry = this.material.get(ref)
    if (!entry) {
      throw new VaultError(VAULT_ERRORS.KMS_UNAVAILABLE, {
        ref,
        hint: "Le matériel de clé est absent ou a été détruit.",
      })
    }
    return entry
  }
}
