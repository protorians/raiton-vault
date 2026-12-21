import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {CommandBus, QueryBus} from "raiton/core"
import * as vault from "../source/index.ts"
import {
  DecryptCommand,
  EncryptCommand,
  GenerateKeyCommand,
  ListKeysQuery,
  RotateKeyCommand,
} from "../source/cqrs/contracts.ts"
import "../source/cqrs/handlers.ts"
import {clean, makeKernel} from "./helpers.ts"

afterEach(() => clean())

describe("vault public surface", () => {
  it("exports the contracts, adapters, services and decorators", () => {
    expect(vault.VaultKernel).toBeDefined()
    expect(vault.VaultRuntime).toBeDefined()
    expect(vault.MemoryVaultAdapter).toBeDefined()
    expect(vault.LocalKmsProvider).toBeDefined()
    expect(vault.VaultPlugin).toBeDefined()
    expect(vault.KeyService).toBeDefined()
    expect(vault.EnvelopeService).toBeDefined()
    expect(vault.PqcService).toBeDefined()
    expect(vault.AuditService).toBeDefined()
    expect(vault.Encrypted).toBeDefined()
    expect(vault.VAULT_ERRORS.KEY_NOT_FOUND.code).toBe("VAULT_KEY_NOT_FOUND")
    expect(vault.CANONICAL_ENTITIES.map(entity => entity.entity)).toEqual([
      "VaultKey",
      "KeyVersion",
      "AuditEntry",
    ])
  })

  it("collects @Encrypted metadata without transforming values", () => {
    class Customer {
      @vault.Encrypted({key: "pii", mode: "deterministic", blindIndex: true, classification: "pii"})
      email!: string

      name!: string
    }
    const fields = vault.encryptedFields(Customer)
    expect(Object.keys(fields)).toEqual(["email"])
    expect(fields.email.mode).toBe("deterministic")
    expect(fields.email.blindIndex).toBe(true)
    expect(vault.hasEncryptedFields(Customer)).toBe(true)
    expect(vault.encryptedField(Customer, "name")).toBeNull()
  })

  it("runs the same handlers through the Raiton CQRS buses", async () => {
    makeKernel()

    const generated: any = await CommandBus.current.execute(GenerateKeyCommand, {alias: "cqrs"})
    expect(generated.key.alias).toBe("cqrs")

    const keys: any = await QueryBus.current.execute(ListKeysQuery, {})
    expect(keys.length).toBe(1)

    const envelope: any = await CommandBus.current.execute(EncryptCommand, {
      plaintext: "hello",
      key: "cqrs",
    })
    expect(envelope.ciphertext).toBeTruthy()

    const decrypted: any = await CommandBus.current.execute(DecryptCommand, {envelope})
    expect(decrypted.plaintext).toBe("hello")

    const rotated: any = await CommandBus.current.execute(RotateKeyCommand, {key: "cqrs", reason: "test"})
    expect(rotated.version.version).toBe(2)
  })
})
