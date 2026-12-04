import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {
  CAPABILITIES,
  IMPLEMENTED_CAPABILITIES,
  MemoryVaultAdapter,
} from "../source/index.ts"
import {
  DEFAULT_VAULT_CONFIG,
  resolveVaultConfig,
} from "../source/config.ts"
import {VAULT_ERRORS, VaultError} from "../source/errors.ts"
import {clean, config, makeKernel} from "./helpers.ts"

afterEach(() => clean())

describe("vault foundation", () => {
  it("resolves safe defaults for the implemented capabilities", () => {
    const resolved = resolveVaultConfig({})
    expect(resolved.mode).toBe("single")
    expect(resolved.capabilities).toEqual([...IMPLEMENTED_CAPABILITIES])
    expect(resolved.keys.defaultAlgorithm).toBe("aes-256-gcm")
    expect(resolved.audit.enabled).toBe(true)
    expect(resolved.envelope.bindAad).toBe(true)
    expect(DEFAULT_VAULT_CONFIG.persistence.dialect).toBe("postgres")
  })

  it("normalizes codes and aliases and pulls dependencies in", () => {
    const resolved = resolveVaultConfig({capabilities: ["002", "envelope"]})
    expect(resolved.capabilities).toEqual([
      "foundation",
      "keys",
      "kms",
      "envelope",
      "audit",
    ])
  })

  it("rejects unknown capabilities", () => {
    expect(() => resolveVaultConfig({capabilities: ["nope"]})).toThrow(VaultError)
    try {
      resolveVaultConfig({capabilities: ["nope"]})
    } catch (error) {
      expect((error as VaultError).code).toBe(VAULT_ERRORS.CAPABILITY_UNKNOWN.code)
    }
  })

  it("fails closed on capabilities declared but not implemented yet", () => {
    try {
      resolveVaultConfig({capabilities: ["signing"]})
      throw new Error("expected failure")
    } catch (error) {
      expect(error).toBeInstanceOf(VaultError)
      expect((error as VaultError).code).toBe(VAULT_ERRORS.CAPABILITY_NOT_IMPLEMENTED.code)
      expect((error as VaultError).details.capability).toBe("signing")
    }
  })

  it("rejects an incomplete adapter before the first request", () => {
    const adapter = new MemoryVaultAdapter()
    ;(adapter as any).capabilities = ["foundation"]
    expect(() => makeKernel({}, {adapter})).toThrow(VaultError)
  })

  it("refuses audit disabled while the audit capability is active", () => {
    try {
      resolveVaultConfig(config({audit: {enabled: false}}))
      throw new Error("expected failure")
    } catch (error) {
      expect((error as VaultError).code).toBe(VAULT_ERRORS.CONFIG_INVALID.code)
    }
  })

  it("reports a healthy diagnostic and lists capabilities", async () => {
    const {kernel} = makeKernel()
    const health = await kernel.health()
    expect(health.status).toBe("healthy")
    expect(health.adapter).toBe("memory")
    expect(health.kms).toBe("local")
    expect(health.capabilities).toEqual([...IMPLEMENTED_CAPABILITIES])
    expect(health.checks.every(check => check.status === "pass")).toBe(true)
    expect(CAPABILITIES.length).toBe(12)
  })

  it("validates rotation and cache bounds", () => {
    expect(() => resolveVaultConfig({keys: {rotation: {intervalDays: 0}}})).toThrow(VaultError)
    expect(() => resolveVaultConfig({kms: {keyCacheSeconds: 10_000}})).toThrow(VaultError)
  })
})
