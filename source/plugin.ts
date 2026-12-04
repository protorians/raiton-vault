import "reflect-metadata"
import fs from "node:fs"
import path from "node:path"
import {pathToFileURL} from "node:url"
import {Plugin} from "raiton/framework"
import {Application, RaitonConfig} from "raiton/core"
import type {PluginScope} from "raiton/core"
import type {KmsProvider, VaultAdapter, VaultConfigInput, VaultHealthReport} from "./types.ts"
import {MemoryVaultAdapter} from "./adapters/memory.ts"
import {LocalKmsProvider} from "./adapters/local-kms.ts"
import {VaultKernel, VaultRuntime} from "./kernel.ts"
import {CONTRACT_VERSION, loadProjectConfig, resolveVaultConfig} from "./config.ts"
import {VAULT_EVENTS} from "./events.ts"
import {VAULT_ERRORS, VaultError} from "./errors.ts"

let providedAdapter: VaultAdapter | (() => VaultAdapter) | null = null
let providedKms: KmsProvider | (() => KmsProvider) | null = null
let lastKernel: VaultKernel | null = null

export function setVaultAdapter(adapter: VaultAdapter | (() => VaultAdapter) | null): void {
  providedAdapter = adapter
}

export function getVaultAdapter(): VaultAdapter {
  if (!providedAdapter) return new MemoryVaultAdapter()
  return typeof providedAdapter === "function" ? providedAdapter() : providedAdapter
}

export function setVaultKms(kms: KmsProvider | (() => KmsProvider) | null): void {
  providedKms = kms
}

export function getVaultKms(): KmsProvider {
  if (!providedKms) return new LocalKmsProvider()
  return typeof providedKms === "function" ? providedKms() : providedKms
}

export function getVaultKernel(): VaultKernel | null {
  return lastKernel
}

async function moduleConfig(project: Record<string, any>): Promise<VaultConfigInput> {
  const vault = project.vault ?? {}
  const nested = vault.module ?? project.vaultModule ?? {}
  const adapter = vault.adapter
  if (adapter && typeof adapter === "object" && typeof adapter.transaction === "function") {
    providedAdapter = adapter as VaultAdapter
  }
  const fileConfig = await loadProjectConfig(process.cwd())
  return {...fileConfig, ...nested} as VaultConfigInput
}

async function generatedAdapter(config: ReturnType<typeof resolveVaultConfig>, project: Record<string, any>): Promise<VaultAdapter | undefined> {
  if (providedAdapter) return undefined
  const orm = config.persistence.orm
  if (!orm) return undefined
  const candidates = [
    path.join("source", "vault", "persistence", String(orm), "adapter.ts"),
    path.join(config.persistence.directory, "vault", "persistence", String(orm), "adapter.ts"),
    path.join(config.persistence.directory, "adapter.ts"),
  ]
  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue
    try {
      const module = await import(pathToFileURL(path.resolve(candidate)).href)
      const factoryName = Object.keys(module).find(key => /^create.*VaultAdapter$/.test(key))
      const token = (typeof project.orm === "string" ? project.orm : project.orm?.token) ?? orm
      const provider = Application.container.get(token) as any
      const db = provider?.db ?? provider?.client ?? provider?.connection ?? provider
      if (module.default && typeof module.default.transaction === "function") return module.default as VaultAdapter
      if (factoryName && typeof module[factoryName] === "function") {
        if (!db) throw new Error(`Le provider ORM "${token}" est introuvable dans le conteneur.`)
        const adapter = module[factoryName](db)
        if (adapter && typeof adapter.transaction === "function") return adapter as VaultAdapter
      }
      throw new Error(`Le fichier ${candidate} n'expose pas de fabrique d'adaptateur.`)
    } catch (error: any) {
      throw new VaultError(VAULT_ERRORS.ADAPTER_INCOMPLETE, {
        file: candidate,
        message: error?.message ?? String(error),
        hint: "Générez le kit ORM Raiton et vérifiez le token du provider.",
      })
    }
  }
  return undefined
}

/** Idempotent module plugin: configures the kernel and publishes lifecycle events. */
@Plugin({name: "raiton-vault"})
export class VaultPlugin {
  async setup(scope: PluginScope): Promise<void> {
    const project = RaitonConfig.toObject() as Record<string, any>
    const input = await moduleConfig(project)
    const config = resolveVaultConfig(input)

    const configuredAdapter = await generatedAdapter(config, project)
    const adapter = configuredAdapter ?? getVaultAdapter()
    const kms = getVaultKms()
    const kernel = new VaultKernel(config, {adapter, kms}).validate()
    lastKernel = kernel
    VaultRuntime.use(kernel)

    scope.addHook("onStart", async () => {
      await kernel.logEvent("VaultStarted", {
        capabilities: config.capabilities,
        adapter: kernel.adapter.name,
        kms: kernel.kms.name,
        contractVersion: CONTRACT_VERSION,
      }, {})
    })

    if (typeof (scope as any).use === "function") {
      ;(scope as any).use(async ({context, next}: any) => {
        context.state.vaultModule = {
          name: "@raiton/vault",
          capabilities: config.capabilities,
          adapter: kernel.adapter.name,
          kms: kernel.kms.name,
        }
        return next()
      })
    }
  }
}

export async function vaultHealth(kernel: VaultKernel | null = VaultRuntime.current): Promise<VaultHealthReport> {
  if (!kernel) {
    return {
      status: "unhealthy",
      mode: "single",
      adapter: "none",
      kms: "none",
      capabilities: [],
      contractVersion: CONTRACT_VERSION,
      migrations: {applied: 0, pending: ["kernel"]},
      keys: {total: 0, active: 0},
      checks: [{
        name: "kernel",
        status: "fail",
        message: "Kernel non configuré",
        remediation: "Montez VaultPlugin ou appelez VaultRuntime.use(kernel).",
      }],
    }
  }
  return kernel.health()
}

export {VAULT_EVENTS}
