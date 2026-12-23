import fs from "node:fs"
import path from "node:path"
import {pathToFileURL} from "node:url"
import {
  CAPABILITIES,
  CAPABILITY_BY_CODE,
  CAPABILITY_BY_ID,
  CAPABILITY_DEFINITIONS,
  IMPLEMENTED_CAPABILITIES,
  PQC_SCHEMES,
  PQC_SIGNATURE_ALGORITHMS,
  type CapabilityId,
  type CapabilityInput,
  type KeyAlgorithm,
  type VaultConfig,
  type VaultConfigInput,
  type VaultMode,
} from "./types.ts"
import {VAULT_ERRORS, VaultError} from "./errors.ts"

export const CONTRACT_VERSION = "1.0.0"
export const RAITON_SUPPORTED_RANGE = ">=6.23.2-beta.51 <7.0.0"
export const CONFIG_VERSION = 1
export const CONFIG_FILE = "raiton-vault.config.json"

export const PRESETS = ["local", "team", "regulated"] as const
export type Preset = (typeof PRESETS)[number]

const MODES: VaultMode[] = ["single", "multi"]
const ALGORITHMS: KeyAlgorithm[] = ["aes-256-gcm", "ed25519", "ecdsa-p256", "rsa-oaep-256"]

export const DEFAULT_VAULT_CONFIG: VaultConfig = {
  mode: "single",
  capabilities: [...IMPLEMENTED_CAPABILITIES],
  keys: {
    defaultAlgorithm: "aes-256-gcm",
    rotation: {
      intervalDays: 90,
      graceDays: 7,
      autoRotate: false,
      reencrypt: false,
    },
  },
  kms: {
    provider: "local",
    keyCacheSeconds: 60,
  },
  envelope: {
    algorithm: "aes-256-gcm",
    bindAad: true,
  },
  audit: {
    enabled: true,
    retentionDays: 365,
  },
  pqc: {
    defaultScheme: "hybrid-x25519-ml-kem-768",
    defaultSignature: "ml-dsa-65",
    enforceHybrid: false,
    maxPayloadBytes: 16 * 1024 * 1024,
  },
  persistence: {
    orm: null,
    dialect: "postgres",
    directory: "source/database",
  },
}

const PRESET_VALUES: Record<Preset, VaultConfigInput> = {
  local: {},
  team: {
    mode: "multi",
    capabilities: [...IMPLEMENTED_CAPABILITIES],
    keys: {
      rotation: {intervalDays: 60, graceDays: 7, autoRotate: true, reencrypt: true},
    },
  },
  regulated: {
    mode: "multi",
    capabilities: [...IMPLEMENTED_CAPABILITIES],
    keys: {
      rotation: {intervalDays: 30, graceDays: 14, autoRotate: true, reencrypt: true},
    },
    audit: {enabled: true, retentionDays: 3650},
  },
}

export function presetConfig(preset: Preset): VaultConfigInput {
  const value = PRESET_VALUES[preset]
  return JSON.parse(JSON.stringify(value)) as VaultConfigInput
}

function isPlainObject(value: unknown): value is Record<string, any> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value)
}

function mergeDefined<T extends Record<string, any>>(base: T, patch?: Record<string, any>): T {
  const result: Record<string, any> = {...base}
  if (!patch) return result as T
  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) continue
    if (isPlainObject(value) && isPlainObject(base[key])) {
      result[key] = mergeDefined(base[key], value)
    } else {
      result[key] = value
    }
  }
  return result as T
}

export function normalizeCapability(input: CapabilityInput): CapabilityId {
  const raw = String(input ?? "").trim().toLowerCase()
  if (!raw) throw new VaultError(VAULT_ERRORS.CAPABILITY_UNKNOWN, {capability: input})
  if ((CAPABILITIES as readonly string[]).includes(raw)) return raw as CapabilityId
  const byCode = CAPABILITY_BY_CODE[raw]
  if (byCode) return byCode.id
  const byAlias = CAPABILITY_DEFINITIONS.find(definition =>
    definition.aliases.some(alias => alias.toLowerCase() === raw),
  )
  if (byAlias) return byAlias.id
  throw new VaultError(VAULT_ERRORS.CAPABILITY_UNKNOWN, {
    capability: input,
    available: CAPABILITIES,
  })
}

export function resolveCapabilities(input: CapabilityInput[] = [...IMPLEMENTED_CAPABILITIES]): CapabilityId[] {
  const selected = new Set<CapabilityId>()
  const visit = (capability: CapabilityId): void => {
    if (selected.has(capability)) return
    selected.add(capability)
    for (const dependency of CAPABILITY_BY_ID[capability].requires) visit(dependency)
  }
  for (const value of input) visit(normalizeCapability(value))
  return CAPABILITIES.filter(capability => selected.has(capability))
}

export interface CapabilityValidationOptions {
  /** Allow declaring capabilities that are not implemented yet (planning mode). */
  allowUnimplemented?: boolean
}

export function validateCapabilityComposition(
  config: VaultConfig,
  options: CapabilityValidationOptions = {},
): void {
  for (const capability of config.capabilities) {
    const definition = CAPABILITY_BY_ID[capability]
    if (!definition) throw new VaultError(VAULT_ERRORS.CAPABILITY_UNKNOWN, {capability})
    for (const dependency of definition.requires) {
      if (!config.capabilities.includes(dependency)) {
        throw new VaultError(VAULT_ERRORS.CAPABILITY_DEPENDENCY, {
          capability,
          missing: dependency,
        })
      }
    }
    if (!options.allowUnimplemented && !IMPLEMENTED_CAPABILITIES.includes(capability)) {
      throw new VaultError(VAULT_ERRORS.CAPABILITY_NOT_IMPLEMENTED, {
        capability,
        implemented: IMPLEMENTED_CAPABILITIES,
        hint: "Activez uniquement les capacités implémentées ou attendez la spec correspondante.",
      })
    }
  }
}

function assertRange(value: number, field: string, min: number, max: number): void {
  if (!Number.isFinite(value) || value < min || value > max) {
    throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {field, value, min, max})
  }
}

export function resolveVaultConfig(input: VaultConfigInput = {}, options: CapabilityValidationOptions = {}): VaultConfig {
  const mode = input.mode ?? DEFAULT_VAULT_CONFIG.mode
  if (!MODES.includes(mode)) {
    throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {field: "mode", value: mode})
  }

  const config = mergeDefined(DEFAULT_VAULT_CONFIG as any, input as any) as VaultConfig
  config.mode = mode
  config.capabilities = resolveCapabilities(input.capabilities ?? DEFAULT_VAULT_CONFIG.capabilities)

  if (!ALGORITHMS.includes(config.keys.defaultAlgorithm)) {
    throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
      field: "keys.defaultAlgorithm",
      value: config.keys.defaultAlgorithm,
      allowed: ALGORITHMS,
    })
  }
  assertRange(config.keys.rotation.intervalDays, "keys.rotation.intervalDays", 1, 3650)
  assertRange(config.keys.rotation.graceDays, "keys.rotation.graceDays", 0, 365)
  assertRange(config.kms.keyCacheSeconds, "kms.keyCacheSeconds", 0, 3600)
  if (!["local", "custom"].includes(config.kms.provider)) {
    throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {field: "kms.provider", value: config.kms.provider})
  }
  if (config.envelope.algorithm !== "aes-256-gcm") {
    throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
      field: "envelope.algorithm",
      value: config.envelope.algorithm,
    })
  }
  assertRange(config.audit.retentionDays, "audit.retentionDays", 0, 3650)
  if (!PQC_SCHEMES.includes(config.pqc.defaultScheme)) {
    throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
      field: "pqc.defaultScheme",
      value: config.pqc.defaultScheme,
      allowed: PQC_SCHEMES,
    })
  }
  if (!PQC_SIGNATURE_ALGORITHMS.includes(config.pqc.defaultSignature)) {
    throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
      field: "pqc.defaultSignature",
      value: config.pqc.defaultSignature,
      allowed: PQC_SIGNATURE_ALGORITHMS,
    })
  }
  if (typeof config.pqc.enforceHybrid !== "boolean") {
    throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
      field: "pqc.enforceHybrid",
      value: config.pqc.enforceHybrid,
    })
  }
  assertRange(config.pqc.maxPayloadBytes, "pqc.maxPayloadBytes", 1, 64 * 1024 * 1024)
  if (config.capabilities.includes("audit") && !config.audit.enabled) {
    throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
      field: "audit.enabled",
      hint: "La capacité audit exige l'audit activé (fail-closed).",
    })
  }
  if (!["postgres", "mysql", "sqlite"].includes(config.persistence.dialect)) {
    throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
      field: "persistence.dialect",
      value: config.persistence.dialect,
    })
  }
  validateCapabilityComposition(config, options)
  return config
}

export function configPath(workdir: string): string | null {
  const candidates = [CONFIG_FILE, "raiton.vault.json"]
  for (const candidate of candidates) {
    const target = path.join(workdir, candidate)
    if (fs.existsSync(target)) return target
  }
  return null
}

export async function loadProjectConfig(workdir: string): Promise<VaultConfigInput> {
  const file = configPath(workdir)
  if (file) {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf-8"))
      if (!isPlainObject(parsed)) {
        throw new Error("La configuration doit être un objet JSON.")
      }
      const version = parsed.configVersion
      if (version !== undefined && version !== CONFIG_VERSION) {
        throw new VaultError(VAULT_ERRORS.CONTRACT_INCOMPATIBLE, {
          file: path.relative(workdir, file),
          configVersion: version,
          supported: CONFIG_VERSION,
        })
      }
      return parsed as VaultConfigInput
    } catch (error: any) {
      if (error instanceof VaultError) throw error
      throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
        file: path.relative(workdir, file),
        message: error?.message ?? String(error),
      })
    }
  }
  for (const candidate of ["raiton.config.ts", "raiton.config.js", "raiton.config.mjs"]) {
    const target = path.join(workdir, candidate)
    if (!fs.existsSync(target)) continue
    try {
      const module = await import(pathToFileURL(target).href)
      const value = module.default ?? module.config ?? {}
      const vault = value.vault ?? value.module ?? {}
      return isPlainObject(vault) ? vault : {}
    } catch (error: any) {
      throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
        file: candidate,
        message: error?.message ?? String(error),
      })
    }
  }
  return {}
}

export async function loadResolvedConfig(workdir: string): Promise<VaultConfig> {
  return resolveVaultConfig(await loadProjectConfig(workdir))
}

export function writeProjectConfig(workdir: string, config: VaultConfigInput): string {
  const target = path.join(workdir, CONFIG_FILE)
  const payload = {configVersion: CONFIG_VERSION, ...config}
  fs.writeFileSync(target, `${JSON.stringify(payload, null, 2)}\n`, "utf-8")
  return target
}

export function capabilitySummary(config: VaultConfig): Array<{id: CapabilityId; enabled: boolean; implemented: boolean}> {
  return CAPABILITIES.map(id => ({
    id,
    enabled: config.capabilities.includes(id),
    implemented: IMPLEMENTED_CAPABILITIES.includes(id),
  }))
}
