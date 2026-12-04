import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {VAULT_ERRORS, VaultError} from "../source/errors.ts"
import {clean, makeKernel} from "./helpers.ts"

afterEach(() => clean())

describe("key lifecycle and envelope encryption", () => {
  it("generates, lists and rejects duplicate aliases", async () => {
    const {kernel} = makeKernel()
    const created = await kernel.keys.generate({alias: "billing", actor: {actorId: "alice"}})
    expect(created.key.alias).toBe("billing")
    expect(created.key.status).toBe("active")
    expect(created.version.version).toBe(1)
    expect((await kernel.keys.list()).length).toBe(1)

    await expect(kernel.keys.generate({alias: "billing"})).rejects.toMatchObject({
      code: VAULT_ERRORS.KEY_ALIAS_CONFLICT.code,
    })
  })

  it("encrypts and decrypts without exposing the plaintext", async () => {
    const {kernel} = makeKernel()
    await kernel.keys.generate({alias: "pii"})

    const envelope = await kernel.envelope.encrypt({
      plaintext: "jean.dupont@example.com",
      key: "pii",
      actor: {actorId: "app"},
    })
    expect(envelope.ciphertext).not.toContain("jean.dupont")
    expect(envelope.keyVersion).toBe(1)

    const plaintext = await kernel.envelope.decrypt({
      envelope,
      actor: {actorId: "app"},
    })
    expect(plaintext).toBe("jean.dupont@example.com")
  })

  it("rotates without breaking old ciphertexts", async () => {
    const {kernel} = makeKernel()
    await kernel.keys.generate({alias: "pii"})
    const oldEnvelope = await kernel.envelope.encrypt({plaintext: "avant", key: "pii"})

    const rotated = await kernel.keys.rotate({key: "pii", reason: "policy"})
    expect(rotated.version.version).toBe(2)
    expect(rotated.key.currentVersion).toBe(2)

    expect(await kernel.envelope.decrypt({envelope: oldEnvelope})).toBe("avant")

    const fresh = await kernel.envelope.encrypt({plaintext: "après", key: "pii"})
    expect(fresh.keyVersion).toBe(2)
    expect(await kernel.envelope.decrypt({envelope: fresh})).toBe("après")

    const versions = await kernel.keys.listVersions(rotated.key)
    expect(versions.map(version => version.status)).toEqual(["deprecated", "active"])
  })

  it("destroys a key and makes its data undecryptable", async () => {
    const {kernel} = makeKernel()
    await kernel.keys.generate({alias: "ephemeral"})
    const envelope = await kernel.envelope.encrypt({plaintext: "secret", key: "ephemeral"})

    await kernel.keys.destroy({key: "ephemeral", reason: "gdpr"})
    await expect(kernel.envelope.decrypt({envelope})).rejects.toMatchObject({
      code: VAULT_ERRORS.KEY_DESTROYED.code,
    })
    await expect(kernel.keys.get("ephemeral")).rejects.toMatchObject({
      code: VAULT_ERRORS.KEY_DESTROYED.code,
    })
  })

  it("isolates tenants and audits every sensitive operation", async () => {
    const {kernel} = makeKernel({mode: "multi"})
    const alpha = await kernel.keys.generate({alias: "shared", tenantId: "alpha"})
    const beta = await kernel.keys.generate({alias: "shared", tenantId: "beta"})

    await expect(kernel.keys.get(beta.key.id, "alpha")).rejects.toMatchObject({
      code: VAULT_ERRORS.TENANT_FORBIDDEN.code,
    })

    const envelope = await kernel.envelope.encrypt({
      plaintext: "alpha-only",
      key: alpha.key.id,
      tenantId: "alpha",
      actor: {actorId: "alice", tenantId: "alpha"},
    })
    await kernel.envelope.decrypt({envelope, tenantId: "alpha", actor: {actorId: "alice", tenantId: "alpha"}})

    const audit = await kernel.audit.list({tenantId: "alpha"})
    expect(audit.some(entry => entry.action === "key.generate")).toBe(true)
    expect(audit.some(entry => entry.action === "key.use.encrypt")).toBe(true)
    expect(audit.some(entry => entry.action === "key.use.decrypt")).toBe(true)
    expect(audit.every(entry => entry.tenantId === "alpha")).toBe(true)
  })

  it("refuses an incompatible key usage and records the denial", async () => {
    const {kernel} = makeKernel()
    await kernel.keys.generate({alias: "signer", usage: "sign", algorithm: "ed25519"})

    try {
      await kernel.envelope.encrypt({plaintext: "nope", key: "signer"})
      throw new Error("expected denial")
    } catch (error) {
      expect(error).toBeInstanceOf(VaultError)
      expect((error as VaultError).code).toBe(VAULT_ERRORS.KEY_USAGE_INVALID.code)
    }

    const audit = await kernel.audit.list({action: "key.use.encrypt"})
    expect(audit.some(entry => entry.outcome === "denied")).toBe(true)
  })

  it("emits lifecycle events", async () => {
    const {kernel} = makeKernel()
    const names: string[] = []
    kernel.on("VaultKeyCreated", (_name) => {
      names.push("created")
    })
    kernel.on("VaultKeyRotated", (_name) => {
      names.push("rotated")
    })
    await kernel.keys.generate({alias: "events"})
    await kernel.keys.rotate({key: "events"})
    expect(names).toEqual(["created", "rotated"])
  })
})
