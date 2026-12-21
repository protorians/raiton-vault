import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import {VaultCliService} from "../source/cli/service.ts"
import {CONFIG_FILE} from "../source/config.ts"
import {clean} from "./helpers.ts"

const directories: string[] = []

function workdir(): string {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "raiton-vault-cli-"))
  directories.push(directory)
  return directory
}

afterEach(() => {
  clean()
  for (const directory of directories.splice(0)) {
    fs.rmSync(directory, {recursive: true, force: true})
  }
})

describe("vault CLI", () => {
  it("initializes a versioned configuration and the persistence plan", async () => {
    const directory = workdir()
    const service = new VaultCliService(directory)

    const dryRun = await service.init({dryRun: true})
    expect(dryRun.code).toBe(0)
    expect(fs.existsSync(path.join(directory, CONFIG_FILE))).toBe(false)

    const result = await service.init({preset: "local", orm: "generic", dialect: "postgres"})
    expect(result.code).toBe(0)
    expect(fs.existsSync(path.join(directory, CONFIG_FILE))).toBe(true)

    const config = JSON.parse(fs.readFileSync(path.join(directory, CONFIG_FILE), "utf-8"))
    expect(config.configVersion).toBe(1)
    expect(config.capabilities).toContain("envelope")
    expect(fs.existsSync(path.join(directory, "source/database/schema.sql"))).toBe(true)
    expect(fs.existsSync(path.join(directory, "source/database/adapter.ts"))).toBe(true)

    const schema = fs.readFileSync(path.join(directory, "source/database/schema.sql"), "utf-8")
    expect(schema).toContain("vault_keys")
    expect(schema).toContain("vault_key_versions")
    expect(schema).toContain("vault_audit")
  })

  it("refuses to overwrite without --force", async () => {
    const directory = workdir()
    const service = new VaultCliService(directory)
    expect((await service.init({})).code).toBe(0)
    const second = await service.init({})
    expect(second.code).toBe(2)
    expect(second.message).toContain("VAULT_CONFIG_INVALID")
  })

  it("runs doctor, capabilities and export with stable output", async () => {
    const directory = workdir()
    const service = new VaultCliService(directory)
    await service.init({})

    const doctor = await service.doctor({json: true})
    expect(doctor.code).toBe(0)
    expect((doctor.data as any).status).toBe("healthy")

    const capabilities = await service.capabilities({json: true})
    expect(capabilities.code).toBe(0)
    expect((capabilities.data as any[]).length).toBe(12)
    expect((capabilities.data as any[]).find(item => item.id === "signing").implemented).toBe(false)
    expect((capabilities.data as any[]).find(item => item.id === "pqc").implemented).toBe(true)
    expect((capabilities.data as any[]).find(item => item.id === "keys").enabled).toBe(true)

    const pqcHealth = await service.pqcHealth({json: true})
    expect(pqcHealth.code).toBe(0)
    expect((pqcHealth.data as any).enabled).toBe(true)

    const keygen = await service.pqcKeygen({alias: "cli-pqc", usage: "kem", json: true})
    expect(keygen.code).toBe(0)
    expect((keygen.data as any).key.algorithm).toBe("x25519+ml-kem-768")

    const exported = await service.export({json: true})
    expect(exported.code).toBe(0)
    expect((exported.data as any[]).length).toBe(0)

    const generated = await service.generate({orm: "prisma", dialect: "sqlite", dryRun: true})
    expect(generated.code).toBe(0)
    expect((generated.data as any).entities).toContain("VaultKey")
  })
})
