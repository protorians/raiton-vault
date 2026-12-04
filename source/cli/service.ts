import fs from "node:fs"
import path from "node:path"
import {LocalKmsProvider} from "../adapters/local-kms.ts"
import {MemoryVaultAdapter} from "../adapters/memory.ts"
import {VaultKernel, VaultRuntime, createVaultKernel} from "../kernel.ts"
import {
  CAPABILITY_DEFINITIONS,
  IMPLEMENTED_CAPABILITIES,
  type VaultConfigInput,
} from "../types.ts"
import {
  CONFIG_FILE,
  PRESETS,
  loadProjectConfig,
  presetConfig,
  resolveVaultConfig,
  writeProjectConfig,
  type Preset,
} from "../config.ts"
import {planPersistence, writePersistence, type Dialect, type Orm} from "../persistence/generator.ts"
import {VAULT_ERRORS, VaultError, toVaultError} from "../errors.ts"

export interface CliResult {
  code: number
  message?: string
  data?: unknown
}

function splitList(value: unknown): string[] | undefined {
  if (Array.isArray(value)) return value.map(String)
  if (typeof value !== "string" || !value.trim()) return undefined
  return value.split(",").map(item => item.trim()).filter(Boolean)
}

function failure(error: unknown): CliResult {
  const normalized = toVaultError(error)
  return {
    code: normalized.status >= 500 ? 2 : 1,
    message: `${normalized.code}: ${normalized.message}`,
    data: normalized.toJSON(),
  }
}

export class VaultCliService {
  constructor(private readonly workdir: string = process.cwd()) {}

  private async input(): Promise<VaultConfigInput> {
    return loadProjectConfig(this.workdir)
  }

  async kernel(input?: VaultConfigInput): Promise<VaultKernel> {
    const config = resolveVaultConfig(input ?? await this.input())
    const kernel = createVaultKernel(config, {
      adapter: new MemoryVaultAdapter(),
      kms: new LocalKmsProvider(),
    })
    VaultRuntime.use(kernel)
    return kernel
  }

  async init(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const preset = (options.preset ?? "local") as Preset
      if (!PRESETS.includes(preset)) {
        throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {field: "preset", value: preset, allowed: PRESETS})
      }
      const capabilities = splitList(options.capabilities)
      const input: VaultConfigInput = {
        ...presetConfig(preset),
        ...(capabilities ? {capabilities} : {}),
        ...(options.mode ? {mode: options.mode as VaultConfigInput["mode"]} : {}),
        ...(options.orm || options.dialect || options.directory
          ? {
              persistence: {
                ...(options.orm ? {orm: String(options.orm)} : {}),
                ...(options.dialect ? {dialect: options.dialect} : {}),
                ...(options.directory ? {directory: String(options.directory)} : {}),
              },
            }
          : {}),
      }
      const config = resolveVaultConfig(input)
      const target = path.resolve(this.workdir, CONFIG_FILE)
      if (fs.existsSync(target) && !options.force) {
        throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
          file: CONFIG_FILE,
          hint: "Utilisez --force pour remplacer la configuration existante.",
        })
      }

      const files: string[] = []
      if (!options.dryRun) {
        files.push(writeProjectConfig(this.workdir, config))
        const plan = planPersistence({
          orm: options.orm as Orm | undefined,
          dialect: options.dialect as Dialect | undefined,
          directory: config.persistence.directory,
        })
        files.push(...writePersistence(plan, this.workdir))
      }

      const data = {
        config: CONFIG_FILE,
        capabilities: config.capabilities,
        adapter: options.adapter ?? "memory",
        kms: config.kms.provider,
        files: options.dryRun ? [] : files,
        dryRun: Boolean(options.dryRun),
      }
      return {
        code: 0,
        message: options.dryRun
          ? `Configuration prête (${config.capabilities.join(", ")}), aucune écriture.`
          : `@raiton/vault initialisé : ${config.capabilities.join(", ")}.`,
        data,
      }
    } catch (error) {
      return failure(error)
    }
  }

  async doctor(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      const health = await kernel.health()
      const failed = health.checks.filter(check => check.status === "fail")
      return {
        code: failed.length === 0 ? 0 : 2,
        message: failed.length === 0
          ? `Coffre sain (${health.adapter}, ${health.kms}, ${health.keys.total} clé(s)).`
          : `Diagnostic en échec : ${failed.map(check => check.name).join(", ")}.`,
        data: health,
      }
    } catch (error) {
      return failure(error)
    }
  }

  async capabilities(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const config = resolveVaultConfig(await this.input(), {allowUnimplemented: true})
      const enabled = new Set(config.capabilities)
      const data = CAPABILITY_DEFINITIONS.map(definition => ({
        id: definition.id,
        code: definition.code,
        label: definition.label,
        requires: definition.requires,
        implemented: IMPLEMENTED_CAPABILITIES.includes(definition.id),
        enabled: enabled.has(definition.id),
      }))
      return {code: 0, data}
    } catch (error) {
      return failure(error)
    }
  }

  async inspect(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      const filter = {
        tenantId: options.tenant,
        alias: options.alias,
      }
      const keys = await kernel.keys.list(filter)
      const data = await Promise.all(keys.map(async key => ({
        ...key,
        versions: await kernel.keys.listVersions(key),
      })))
      return {
        code: 0,
        message: `${data.length} clé(s).`,
        data,
      }
    } catch (error) {
      return failure(error)
    }
  }

  async rotate(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      const reference = options.key ?? options.alias
      if (!reference) throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {field: "key"})
      const result = await kernel.keys.rotate({
        key: String(reference),
        tenantId: options.tenant,
        reason: options.reason ?? "cli",
        actor: {actorId: "cli", tenantId: options.tenant, correlationId: `cli-${Date.now()}`},
      })
      return {
        code: 0,
        message: `Clé ${result.key.alias} portée à la version ${result.version.version}.`,
        data: result,
      }
    } catch (error) {
      return failure(error)
    }
  }

  async export(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      const entries = await kernel.audit.list({
        tenantId: options.tenant,
        actorId: options.actor,
        action: options.action,
        resourceId: options.resource,
        limit: options.limit ? Number(options.limit) : undefined,
      })
      if (options.out) {
        const target = path.resolve(this.workdir, String(options.out))
        fs.mkdirSync(path.dirname(target), {recursive: true})
        fs.writeFileSync(target, `${JSON.stringify(entries, null, 2)}\n`, "utf-8")
        return {code: 0, message: `Preuves exportées vers ${target}.`, data: {file: target, count: entries.length}}
      }
      return {code: 0, message: `${entries.length} preuve(s).`, data: entries}
    } catch (error) {
      return failure(error)
    }
  }

  async generate(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const plan = planPersistence({
        orm: (options.orm ?? "generic") as Orm,
        dialect: (options.dialect ?? "postgres") as Dialect,
        directory: options.out,
        tablePrefix: options.prefix ?? "",
      })
      if (!options.dryRun) writePersistence(plan, this.workdir)
      return {
        code: 0,
        message: options.dryRun
          ? `Plan ${plan.orm}/${plan.dialect} prêt pour ${plan.directory}.`
          : `Plan ${plan.orm}/${plan.dialect} écrit dans ${plan.directory}.`,
        data: {
          orm: plan.orm,
          dialect: plan.dialect,
          directory: plan.directory,
          entities: plan.entities.map(entity => entity.entity),
          files: options.dryRun ? [] : Object.keys(plan.files),
        },
      }
    } catch (error) {
      return failure(error)
    }
  }
}
