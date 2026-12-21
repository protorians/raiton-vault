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
import type {PqcProvider} from "raiton/pqc"
import {VAULT_ERRORS, VaultError, type VaultErrorDefinition} from "../errors.ts"
import {
  PQC_ALGORITHMS,
  PQC_KEM_ALGORITHMS,
  PQC_SCHEME_KEM,
  PQC_SIGNATURE_ALGORITHMS,
  type KeyAlgorithm,
  type KmsCapability,
  type KmsGenerateInput,
  type KmsKeyRef,
  type KmsProvider,
  type PqcAlgorithm,
  type PqcKemAlgorithm,
  type PqcScheme,
  type PqcSignatureAlgorithm,
} from "../types.ts"

interface Material {
  algorithm: KeyAlgorithm
  keyId: string
  version: number
  secret?: Buffer
  privateKey?: KeyObject
  publicKey?: KeyObject
  publicKeyPem?: string
  /** Post-quantum public key bytes (never secret). */
  publicKeyBytes?: Uint8Array
  /** Post-quantum secret key bytes, kept inside the provider only. */
  secretKeyBytes?: Uint8Array
}

const AES_IV_BYTES = 12
const AES_TAG_BYTES = 16

function isPqcAlgorithm(algorithm: KeyAlgorithm): algorithm is PqcAlgorithm {
  return (PQC_ALGORITHMS as readonly string[]).includes(algorithm)
}

function isPqcKemAlgorithm(algorithm: KeyAlgorithm): algorithm is PqcKemAlgorithm {
  return (PQC_KEM_ALGORITHMS as readonly string[]).includes(algorithm)
}

function isPqcSignatureAlgorithm(algorithm: KeyAlgorithm): algorithm is PqcSignatureAlgorithm {
  return (PQC_SIGNATURE_ALGORITHMS as readonly string[]).includes(algorithm)
}

function schemeForKem(algorithm: KeyAlgorithm): PqcScheme | undefined {
  return (Object.entries(PQC_SCHEME_KEM) as Array<[PqcScheme, PqcKemAlgorithm]>)
    .find(([, kem]) => kem === algorithm)?.[0]
}

function wipeBytes(value?: Uint8Array): void {
  if (value?.length) value.fill(0)
}

/**
 * Translate audited PQC provider failures into stable vault errors without
 * leaking key material, plaintext or raw AAD.
 */
function pqcError(error: unknown, fallback: VaultErrorDefinition, details: Record<string, unknown> = {}): VaultError {
  if (error instanceof VaultError) return error
  const code = (error as any)?.code
  const message = error instanceof Error ? error.message : String(error)
  if (code === "PQC_DEPENDENCY_MISSING") {
    return new VaultError(VAULT_ERRORS.PQC_DEPENDENCY_MISSING, {
      ...details,
      hint: "Installez la dépendance optionnelle @noble/post-quantum.",
    })
  }
  if (code === "PQC_HYBRID_ENFORCED") {
    return new VaultError(VAULT_ERRORS.PQC_HYBRID_REQUIRED, details)
  }
  if (code === "PQC_AAD_MISMATCH") {
    return new VaultError(VAULT_ERRORS.DECRYPT_FAILED, {...details, reason: "aad"})
  }
  if (code === "PQC_ENVELOPE_INVALID" || code === "PQC_ENVELOPE_VERSION_UNSUPPORTED") {
    return new VaultError(VAULT_ERRORS.PQC_ENVELOPE_INVALID, {...details, message})
  }
  if (code === "PQC_SIGNATURE_MALFORMED" || code === "PQC_SIGNATURE_INVALID") {
    return new VaultError(VAULT_ERRORS.SIGNATURE_INVALID, details)
  }
  if (code === "PQC_KEY_DESTROYED") {
    return new VaultError(VAULT_ERRORS.KEY_DESTROYED, details)
  }
  return new VaultError(fallback, {...details, message})
}

/**
 * Development KMS provider backed by Node/Bun's audited `node:crypto` module
 * and Raiton's audited post-quantum primitives (`raiton/pqc`, which loads
 * `@noble/post-quantum` lazily only when a PQC operation runs).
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
    "pqc",
  ]

  private readonly material = new Map<string, Material>()
  private nobleProvider: Promise<PqcProvider> | null = null

  /** Load the optional post-quantum provider on demand (fail-closed if absent). */
  async ready(): Promise<void> {
    await this.pqcProvider()
  }

  async generate(input: KmsGenerateInput): Promise<KmsKeyRef> {
    const ref = `local:${input.keyId}:${input.version}:${randomBytes(8).toString("hex")}`
    if (isPqcAlgorithm(input.algorithm)) {
      const provider = await this.pqcProvider()
      const algorithm = input.algorithm
      try {
        const pair = await provider.generateKeyPair(algorithm)
        const publicKey = provider.exportPublicKey(algorithm, pair.publicKey)
        this.material.set(ref, {
          algorithm,
          keyId: input.keyId,
          version: input.version,
          publicKeyBytes: new Uint8Array(pair.publicKey),
          secretKeyBytes: new Uint8Array(pair.secretKey),
        })
        return {ref, algorithm, publicKey}
      } catch (error) {
        throw pqcError(error, VAULT_ERRORS.PQC_OPERATION_FAILED, {operation: "generate", algorithm})
      }
    }
    switch (input.algorithm) {
      case "aes-256-gcm": {
        this.material.set(ref, {
          algorithm: input.algorithm,
          keyId: input.keyId,
          version: input.version,
          secret: randomBytes(32),
        })
        return {ref, algorithm: input.algorithm}
      }
      case "ed25519": {
        const {publicKey, privateKey} = generateKeyPairSync("ed25519")
        this.material.set(ref, {
          algorithm: input.algorithm,
          keyId: input.keyId,
          version: input.version,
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
          keyId: input.keyId,
          version: input.version,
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
          keyId: input.keyId,
          version: input.version,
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
    if (isPqcKemAlgorithm(entry.algorithm)) {
      const scheme = schemeForKem(entry.algorithm)
      if (!scheme) {
        throw new VaultError(VAULT_ERRORS.KMS_UNSUPPORTED, {operation: "encrypt", algorithm: entry.algorithm})
      }
      if (!entry.publicKeyBytes?.length) {
        throw new VaultError(VAULT_ERRORS.KEY_DESTROYED, {keyId: entry.keyId})
      }
      try {
        const provider = await this.pqcProvider()
        const {buildEnvelope} = await import("raiton/pqc")
        const envelope = await buildEnvelope({
          provider,
          scheme,
          key: {
            id: entry.keyId,
            version: entry.version,
            algorithm: entry.algorithm,
            usage: "kem",
            publicKey: new Uint8Array(entry.publicKeyBytes),
          },
          plaintext: new Uint8Array(plaintext),
          aad,
        })
        return JSON.stringify(envelope)
      } catch (error) {
        throw pqcError(error, VAULT_ERRORS.ENCRYPT_FAILED, {
          operation: "encrypt",
          algorithm: entry.algorithm,
          scheme,
        })
      }
    }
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
    if (isPqcKemAlgorithm(entry.algorithm)) {
      if (!entry.secretKeyBytes?.length) {
        throw new VaultError(VAULT_ERRORS.KEY_DESTROYED, {keyId: entry.keyId})
      }
      const secretKey = new Uint8Array(entry.secretKeyBytes)
      try {
        const provider = await this.pqcProvider()
        const {openEnvelope, parsePqcEnvelope} = await import("raiton/pqc")
        let raw: unknown
        try {
          raw = JSON.parse(ciphertext)
        } catch {
          throw new VaultError(VAULT_ERRORS.PQC_ENVELOPE_INVALID, {reason: "json"})
        }
        const envelope = parsePqcEnvelope(raw)
        if (envelope.keyId !== entry.keyId || envelope.keyVersion !== entry.version) {
          throw new VaultError(VAULT_ERRORS.KEY_VERSION_MISMATCH, {keyId: entry.keyId})
        }
        const plaintext = await openEnvelope({
          provider,
          envelope,
          key: {
            id: entry.keyId,
            version: entry.version,
            algorithm: entry.algorithm,
            usage: "kem",
            publicKey: entry.publicKeyBytes ? new Uint8Array(entry.publicKeyBytes) : undefined,
            secretKey,
          },
          aad,
        })
        return new Uint8Array(plaintext)
      } catch (error) {
        throw pqcError(error, VAULT_ERRORS.DECRYPT_FAILED, {
          operation: "decrypt",
          algorithm: entry.algorithm,
        })
      } finally {
        wipeBytes(secretKey)
      }
    }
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
    if (isPqcSignatureAlgorithm(entry.algorithm)) {
      if (!entry.secretKeyBytes?.length) {
        throw new VaultError(VAULT_ERRORS.KEY_DESTROYED, {keyId: entry.keyId})
      }
      try {
        const provider = await this.pqcProvider()
        const signature = await provider.sign(
          entry.algorithm,
          new Uint8Array(entry.secretKeyBytes),
          new Uint8Array(data),
        )
        return Buffer.from(signature).toString("base64")
      } catch (error) {
        throw pqcError(error, VAULT_ERRORS.PQC_OPERATION_FAILED, {
          operation: "sign",
          algorithm: entry.algorithm,
        })
      }
    }
    if (!entry.privateKey) {
      throw new VaultError(VAULT_ERRORS.KMS_UNSUPPORTED, {operation: "sign", algorithm: entry.algorithm})
    }
    const algorithm = entry.algorithm === "ed25519" ? null : "sha256"
    return cryptoSign(algorithm, data, entry.privateKey).toString("base64")
  }

  async verify(ref: string, data: Uint8Array, signature: string): Promise<boolean> {
    const entry = this.requireMaterial(ref)
    if (isPqcSignatureAlgorithm(entry.algorithm)) {
      if (!entry.publicKeyBytes?.length) return false
      try {
        const provider = await this.pqcProvider()
        return await provider.verify(
          entry.algorithm,
          new Uint8Array(entry.publicKeyBytes),
          new Uint8Array(data),
          new Uint8Array(Buffer.from(signature, "base64")),
        )
      } catch (error) {
        const mapped = pqcError(error, VAULT_ERRORS.PQC_OPERATION_FAILED)
        if (mapped.code === VAULT_ERRORS.PQC_DEPENDENCY_MISSING.code) throw mapped
        return false
      }
    }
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
    const entry = this.material.get(ref)
    if (entry) {
      entry.secret?.fill(0)
      wipeBytes(entry.secretKeyBytes)
      wipeBytes(entry.publicKeyBytes)
    }
    this.material.delete(ref)
  }

  /** Number of key materials held by this provider (diagnostics and tests). */
  size(): number {
    return this.material.size
  }

  private async pqcProvider(): Promise<PqcProvider> {
    if (!this.nobleProvider) {
      this.nobleProvider = import("raiton/pqc")
        .then(async module => {
          const provider = new module.NoblePqcProvider()
          if (provider.ready) await provider.ready()
          return provider
        })
        .catch(error => {
          this.nobleProvider = null
          throw pqcError(error, VAULT_ERRORS.PQC_DEPENDENCY_MISSING)
        })
    }
    return this.nobleProvider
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
