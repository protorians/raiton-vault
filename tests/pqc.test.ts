import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {CommandBus} from "raiton/core"
import {VAULT_ERRORS, VaultError} from "../source/errors.ts"
import {PQC_SCHEME_KEM} from "../source/types.ts"
import {
  PqcDecryptCommand,
  PqcEncryptCommand,
  PqcGenerateKeyCommand,
  PqcSignCommand,
  PqcVerifyCommand,
} from "../source/cqrs/contracts.ts"
import "../source/cqrs/handlers.ts"
import {clean, makeKernel} from "./helpers.ts"

afterEach(() => clean())

async function codeOf(action: Promise<unknown>): Promise<string> {
  try {
    await action
    throw new Error("expected VaultError")
  } catch (error) {
    expect(error).toBeInstanceOf(VaultError)
    return (error as VaultError).code
  }
}

describe("post-quantum capability", () => {
  it("encrypts and decrypts with the hybrid scheme without exposing plaintext", async () => {
    const {kernel} = makeKernel()
    const {key, version} = await kernel.pqc.generateKey({alias: "pqc-records", usage: "kem"})
    expect(key.algorithm).toBe(PQC_SCHEME_KEM["hybrid-x25519-ml-kem-768"])
    expect(version.publicKey).toBeTruthy()

    const envelope = await kernel.pqc.encrypt({
      plaintext: "dossier-confidentiel",
      key: "pqc-records",
      aad: "tenant:alpha",
      actor: {actorId: "alice"},
    })
    expect(envelope.kind).toBe("pqc-envelope")
    expect(envelope.scheme).toBe("hybrid-x25519-ml-kem-768")
    expect(envelope.kem).toBe("x25519+ml-kem-768")
    expect(envelope.keyVersion).toBe(1)
    expect(JSON.stringify(envelope)).not.toContain("dossier-confidentiel")

    expect(await kernel.pqc.decrypt({envelope, aad: "tenant:alpha"})).toBe("dossier-confidentiel")
    expect(await kernel.pqc.decrypt({envelope: JSON.stringify(envelope), aad: "tenant:alpha"})).toBe("dossier-confidentiel")
    expect(await codeOf(kernel.pqc.decrypt({envelope, aad: "wrong"}))).toBe(VAULT_ERRORS.DECRYPT_FAILED.code)

    const inspection = await kernel.pqc.inspect(envelope)
    expect(inspection.format).toBe("pqc-envelope")
    expect(inspection.scheme).toBe("hybrid-x25519-ml-kem-768")
  })

  it("supports ML-KEM-768, ML-KEM-1024 and seals JSON values", async () => {
    const {kernel} = makeKernel()
    for (const scheme of ["ml-kem-768", "ml-kem-1024"] as const) {
      const kem = PQC_SCHEME_KEM[scheme]
      await kernel.pqc.generateKey({alias: `key-${scheme}`, usage: "kem", algorithm: kem})
      const envelope = await kernel.pqc.encrypt({plaintext: `hello-${scheme}`, key: `key-${scheme}`, scheme})
      expect(envelope.scheme).toBe(scheme)
      expect(envelope.kem).toBe(kem)
      expect(await kernel.pqc.decrypt({envelope})).toBe(`hello-${scheme}`)
    }

    const sealed = await kernel.pqc.seal({customer: "alice", roles: ["reader"]}, {key: "key-ml-kem-768"})
    expect(JSON.stringify(sealed)).not.toContain("alice")
    expect(await kernel.pqc.open(sealed)).toEqual({customer: "alice", roles: ["reader"]})
  })

  it("enforces hybrid mode and payload limits", async () => {
    const {kernel} = makeKernel({pqc: {enforceHybrid: true}})
    await kernel.pqc.generateKey({alias: "pure", usage: "kem", algorithm: "ml-kem-768"})
    expect(await codeOf(kernel.pqc.encrypt({
      plaintext: "x",
      key: "pure",
      scheme: "ml-kem-768",
    }))).toBe(VAULT_ERRORS.PQC_HYBRID_REQUIRED.code)

    const {kernel: limited} = makeKernel({pqc: {maxPayloadBytes: 8}})
    await limited.pqc.generateKey({alias: "small", usage: "kem"})
    expect(await codeOf(limited.pqc.encrypt({
      plaintext: "0123456789",
      key: "small",
    }))).toBe(VAULT_ERRORS.PQC_PAYLOAD_TOO_LARGE.code)
  })

  it("rotates keys without breaking existing envelopes", async () => {
    const {kernel} = makeKernel()
    const created = await kernel.pqc.generateKey({alias: "rotating", usage: "kem"})
    const oldEnvelope = await kernel.pqc.encrypt({plaintext: "avant", key: "rotating"})

    const rotated = await kernel.pqc.rotate({key: "rotating", reason: "policy"})
    expect(rotated.version.version).toBe(2)
    expect(rotated.version.publicKey).toBeTruthy()
    expect(rotated.version.publicKey).not.toBe(created.version.publicKey)

    expect(await kernel.pqc.decrypt({envelope: oldEnvelope})).toBe("avant")
    const fresh = await kernel.pqc.encrypt({plaintext: "après", key: "rotating"})
    expect(fresh.keyVersion).toBe(2)
    expect(await kernel.pqc.decrypt({envelope: fresh})).toBe("après")

    const records = await kernel.pqc.records()
    expect(records.map(record => record.status)).toEqual(["retired", "active"])
    expect(records.every(record => Boolean(record.publicKey))).toBe(true)
  })

  it("destroying a key makes old envelopes undecryptable", async () => {
    const {kernel} = makeKernel()
    await kernel.pqc.generateKey({alias: "ephemeral", usage: "kem"})
    const envelope = await kernel.pqc.encrypt({plaintext: "secret", key: "ephemeral"})
    await kernel.pqc.destroy({key: "ephemeral", reason: "gdpr"})
    expect(await codeOf(kernel.pqc.decrypt({envelope}))).toBe(VAULT_ERRORS.KEY_DESTROYED.code)
  })

  it("signs and verifies with ML-DSA", async () => {
    const {kernel} = makeKernel()
    const {key} = await kernel.pqc.generateKey({
      alias: "pqc-signer",
      usage: "signature",
      algorithm: "ml-dsa-65",
    })
    const signature = await kernel.pqc.sign({data: "contrat:v1", key: "pqc-signer", actor: {actorId: "bob"}})
    expect(signature.kind).toBe("pqc-signature")
    expect(signature.algorithm).toBe("ml-dsa-65")
    expect(signature.keyId).toBe(key.id)
    expect(await kernel.pqc.verify({data: "contrat:v1", signature})).toBe(true)
    expect(await kernel.pqc.verify({data: "contrat:v2", signature})).toBe(false)

    const exported = await kernel.pqc.exportPublicKey({key: "pqc-signer"})
    expect(exported.algorithm).toBe("ml-dsa-65")
    expect(exported.publicKey.length).toBeGreaterThan(100)

    await kernel.pqc.generateKey({alias: "kem-only", usage: "kem"})
    expect(await codeOf(kernel.pqc.sign({data: "nope", key: "kem-only"}))).toBe(VAULT_ERRORS.KEY_USAGE_INVALID.code)
    expect(await codeOf(kernel.pqc.verify({data: "x", signature: {invalid: true}}))).toBe(VAULT_ERRORS.SIGNATURE_INVALID.code)
  })

  it("isolates tenants and audits every PQC operation", async () => {
    const {kernel} = makeKernel({mode: "multi"})
    const alpha = await kernel.pqc.generateKey({alias: "shared", usage: "kem", tenantId: "alpha"})
    await kernel.pqc.generateKey({alias: "shared", usage: "kem", tenantId: "beta"})

    const envelope = await kernel.pqc.encrypt({
      plaintext: "alpha-secret",
      key: alpha.key.id,
      tenantId: "alpha",
      actor: {actorId: "alice", tenantId: "alpha"},
    })
    expect(await kernel.pqc.decrypt({envelope, tenantId: "alpha"})).toBe("alpha-secret")
    expect(await codeOf(kernel.pqc.decrypt({envelope, tenantId: "beta"}))).toBe(VAULT_ERRORS.TENANT_FORBIDDEN.code)
    expect(await codeOf(kernel.pqc.decrypt({envelope}))).toBe(VAULT_ERRORS.TENANT_FORBIDDEN.code)

    const audit = await kernel.audit.list({tenantId: "alpha"})
    expect(audit.some(entry => entry.action === "key.generate")).toBe(true)
    expect(audit.some(entry => entry.action === "key.use.encrypt" && entry.outcome === "success")).toBe(true)
    expect(audit.some(entry => entry.action === "key.use.decrypt" && entry.outcome === "success")).toBe(true)
    expect(audit.every(entry => entry.tenantId === "alpha")).toBe(true)
    expect(JSON.stringify(audit)).not.toContain("alpha-secret")
  })

  it("emits PQC events and reports health", async () => {
    const {kernel} = makeKernel()
    const events: string[] = []
    kernel.on("VaultPqcEncrypted", () => {
      events.push("encrypted")
    })
    kernel.on("VaultPqcDecrypted", () => {
      events.push("decrypted")
    })
    kernel.on("VaultPqcSigned", () => {
      events.push("signed")
    })
    kernel.on("VaultPqcVerified", () => {
      events.push("verified")
    })

    const before = await kernel.pqc.health()
    expect(before.status).toBe("degraded")
    expect(before.code).toBe("PQC_NO_KEY")

    await kernel.pqc.generateKey({alias: "events-kem", usage: "kem"})
    await kernel.pqc.generateKey({alias: "events-sign", usage: "signature"})
    const envelope = await kernel.pqc.encrypt({plaintext: "hello", key: "events-kem"})
    await kernel.pqc.decrypt({envelope})
    const signature = await kernel.pqc.sign({data: "hello", key: "events-sign"})
    await kernel.pqc.verify({data: "hello", signature})
    expect(events).toEqual(["encrypted", "decrypted", "signed", "verified"])

    const health = await kernel.pqc.health()
    expect(health.status).toBe("ok")
    expect(health.schemes).toContain("hybrid-x25519-ml-kem-768")
    expect(health.keys).toBe(2)
    const report = await kernel.health()
    expect(report.status).toBe("healthy")
    expect(report.checks.find(check => check.name === "pqc")?.status).toBe("pass")
  })

  it("fails closed when disabled or when the KMS lacks PQC support", async () => {
    const {kernel} = makeKernel({capabilities: ["foundation", "keys", "audit"]})
    expect(await codeOf(kernel.pqc.generateKey({alias: "nope"}))).toBe(VAULT_ERRORS.CAPABILITY_DISABLED.code)

    const {kms} = makeKernel()
    const legacyKms = {
      name: "legacy",
      capabilities: kms.capabilities.filter(capability => capability !== "pqc"),
      generate: kms.generate.bind(kms),
      encrypt: kms.encrypt.bind(kms),
      decrypt: kms.decrypt.bind(kms),
      sign: kms.sign.bind(kms),
      verify: kms.verify.bind(kms),
      destroy: kms.destroy.bind(kms),
    }
    clean()
    expect(() => makeKernel({}, {kms: legacyKms as any})).toThrow(VaultError)
    try {
      makeKernel({}, {kms: legacyKms as any})
    } catch (error) {
      expect((error as VaultError).code).toBe(VAULT_ERRORS.ADAPTER_INCOMPLETE.code)
    }
  })

  it("validates PQC configuration", () => {
    expect(() => makeKernel({pqc: {defaultScheme: "kyber" as any}})).toThrow(VaultError)
    expect(() => makeKernel({pqc: {defaultSignature: "rsa" as any}})).toThrow(VaultError)
    expect(() => makeKernel({pqc: {maxPayloadBytes: 0}})).toThrow(VaultError)
  })

  it("runs through the Raiton CQRS bus", async () => {
    makeKernel()
    const generated: any = await CommandBus.current.execute(PqcGenerateKeyCommand, {alias: "cqrs-pqc"})
    expect(generated.key.algorithm).toBe("x25519+ml-kem-768")

    const envelope: any = await CommandBus.current.execute(PqcEncryptCommand, {
      plaintext: "bonjour",
      key: "cqrs-pqc",
    })
    const decrypted: any = await CommandBus.current.execute(PqcDecryptCommand, {envelope})
    expect(decrypted.plaintext).toBe("bonjour")

    await CommandBus.current.execute(PqcGenerateKeyCommand, {
      alias: "cqrs-sign",
      usage: "signature",
    })
    const signature: any = await CommandBus.current.execute(PqcSignCommand, {
      data: "bonjour",
      key: "cqrs-sign",
    })
    const verified: any = await CommandBus.current.execute(PqcVerifyCommand, {
      data: "bonjour",
      signature,
    })
    expect(verified.valid).toBe(true)
  })
})
