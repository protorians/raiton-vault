import {randomUUID} from "node:crypto"
import {CONTRACT_VERSION, resolveVaultConfig} from "./config.ts"
import type {
  CapabilityId,
  KmsProvider,
  VaultAdapter,
  VaultCheck,
  VaultConfig,
  VaultConfigInput,
  VaultEventContext,
  VaultHealthReport,
} from "./types.ts"
import {VAULT_ERRORS, VaultError} from "./errors.ts"
import {AuditService} from "./services/audit.ts"
import {KeyService, type VaultEventSink} from "./services/keys.ts"
import {EnvelopeService} from "./services/envelope.ts"
import {PqcService} from "./services/pqc.ts"

export type VaultListener = (
  name: string,
  payload: Record<string, unknown>,
  context?: VaultEventContext,
) => void | Promise<void>

export interface VaultKernelOptions {
  adapter: VaultAdapter
  kms: KmsProvider
  now?: () => number
  emit?: VaultEventSink
}

/** Process-wide runtime used by CQRS handlers, controllers and the CLI. */
export class VaultRuntime {
  private static currentKernel: VaultKernel | null = null

  static use(kernel: VaultKernel | null): void {
    VaultRuntime.currentKernel = kernel
  }

  static get current(): VaultKernel | null {
    return VaultRuntime.currentKernel
  }

  static require(): VaultKernel {
    if (!VaultRuntime.currentKernel) {
      throw new VaultError(VAULT_ERRORS.ADAPTER_MISSING, {
        hint: "Configurez VaultPlugin ou appelez VaultRuntime.use(kernel).",
      })
    }
    return VaultRuntime.currentKernel
  }

  static reset(): void {
    VaultRuntime.currentKernel = null
  }
}

export class VaultKernel {
  readonly config: VaultConfig
  readonly adapter: VaultAdapter
  readonly kms: KmsProvider
  readonly audit: AuditService
  readonly keys: KeyService
  readonly envelope: EnvelopeService
  readonly pqc: PqcService

  private readonly now: () => number
  private readonly listeners = new Map<string, Set<VaultListener>>()
  private readonly sink?: VaultEventSink

  constructor(config: VaultConfig, options: VaultKernelOptions) {
    this.config = config
    this.adapter = options.adapter
    this.kms = options.kms
    this.now = options.now ?? (() => Date.now())
    this.sink = options.emit
    this.audit = new AuditService(this.adapter, config.audit, this.now)
    this.keys = new KeyService(this.adapter, this.kms, config, this.audit, {
      now: this.now,
      emit: (name, payload, context) => this.emit(name, payload, context),
    })
    this.envelope = new EnvelopeService(this.keys, this.kms, config, {now: this.now})
    this.pqc = new PqcService(this.keys, this.kms, config, {
      now: this.now,
      emit: (name, payload, context) => this.emit(name, payload, context),
    })
  }

  validate(): this {
    const supported = new Set(this.adapter.capabilities.map(capability => String(capability)))
    for (const capability of this.config.capabilities) {
      if (capability === "foundation") continue
      if (!supported.has(capability)) {
        throw new VaultError(VAULT_ERRORS.ADAPTER_INCOMPLETE, {
          adapter: this.adapter.name,
          capability,
          supported: [...supported],
        })
      }
    }
    if (this.config.capabilities.includes("envelope")) {
      for (const capability of ["generate", "encrypt", "decrypt"] as const) {
        if (!this.kms.capabilities.includes(capability)) {
          throw new VaultError(VAULT_ERRORS.ADAPTER_INCOMPLETE, {
            adapter: this.kms.name,
            capability,
            hint: "Le KMS doit supporter la génération et l'enveloppe.",
          })
        }
      }
    }
    if (this.config.capabilities.includes("pqc") && !this.kms.capabilities.includes("pqc")) {
      throw new VaultError(VAULT_ERRORS.ADAPTER_INCOMPLETE, {
        adapter: this.kms.name,
        capability: "pqc",
        hint: "Le KMS doit supporter les opérations post-quantiques ou la capacité pqc doit être désactivée.",
      })
    }
    if (this.config.capabilities.includes("audit") && !this.config.audit.enabled) {
      throw new VaultError(VAULT_ERRORS.CONFIG_INVALID, {
        field: "audit.enabled",
        hint: "La capacité audit exige l'audit activé (fail-closed).",
      })
    }
    return this
  }

  on(name: string, listener: VaultListener): () => void {
    const listeners = this.listeners.get(name) ?? new Set<VaultListener>()
    listeners.add(listener)
    this.listeners.set(name, listeners)
    return () => listeners.delete(listener)
  }

  async emit(name: string, payload: Record<string, unknown>, context?: VaultEventContext): Promise<void> {
    const envelope = {
      eventId: randomUUID(),
      occurredAt: new Date(this.now()).toISOString(),
      tenantId: context?.tenantId,
      actorId: context?.actorId,
      correlationId: context?.correlationId,
      ...payload,
    }
    for (const listener of this.listeners.get(name) ?? []) {
      await listener(name, envelope, context)
    }
    if (this.sink) await this.sink(name, envelope, context)
  }

  async logEvent(name: string, payload: Record<string, unknown>, context: VaultEventContext = {}): Promise<void> {
    await this.emit(name, payload, context)
  }

  async health(): Promise<VaultHealthReport> {
    const checks: VaultCheck[] = []
    const keys = await this.adapter.listKeys()
    const active = keys.filter(key => key.status === "active")

    checks.push({
      name: "adapter",
      status: this.adapter.name ? "pass" : "fail",
      message: `Adaptateur ${this.adapter.name}`,
      remediation: this.adapter.name ? undefined : "Configurez un adaptateur de persistance.",
    })

    const requiredKms = new Set<KmsProvider["capabilities"][number]>(["generate"])
    if (this.config.capabilities.includes("envelope")) {
      for (const capability of ["encrypt", "decrypt"] as const) requiredKms.add(capability)
    }
    if (this.config.capabilities.includes("pqc")) {
      for (const capability of ["encrypt", "decrypt", "sign", "verify", "pqc"] as const) {
        requiredKms.add(capability)
      }
    }
    const missing = [...requiredKms].filter(capability => !this.kms.capabilities.includes(capability))
    checks.push({
      name: "kms",
      status: missing.length === 0 ? "pass" : "fail",
      message: missing.length === 0
        ? `KMS ${this.kms.name}`
        : `KMS ${this.kms.name} incomplet : ${missing.join(", ")}`,
      remediation: missing.length === 0 ? undefined : "Fournissez un KMS supportant les opérations requises.",
    })

    if (this.config.capabilities.includes("pqc")) {
      let pqcError: string | undefined
      if (!this.kms.capabilities.includes("pqc")) {
        pqcError = `KMS ${this.kms.name} sans support post-quantique`
      } else if (this.kms.ready) {
        try {
          await this.kms.ready()
        } catch {
          pqcError = "Dépendance post-quantique indisponible"
        }
      }
      checks.push({
        name: "pqc",
        status: pqcError ? "fail" : "pass",
        message: pqcError
          ? `PQC indisponible : ${pqcError}`
          : `PQC ${this.config.pqc.defaultScheme} / ${this.config.pqc.defaultSignature}`,
        remediation: pqcError
          ? "Installez @noble/post-quantum ou désactivez la capacité pqc."
          : undefined,
      })
    }

    checks.push({
      name: "audit",
      status: this.config.audit.enabled ? "pass" : "fail",
      message: this.config.audit.enabled ? "Audit actif" : "Audit désactivé",
      remediation: this.config.audit.enabled ? undefined : "Activez audit.enabled pour respecter le fail-closed.",
    })

    const pending: string[] = []
    checks.push({
      name: "migrations",
      status: pending.length === 0 ? "pass" : "warn",
      message: pending.length === 0 ? "Aucune migration en attente" : `${pending.length} migration(s) en attente`,
      remediation: pending.length === 0 ? undefined : "Exécutez `raiton vault init` pour générer le plan.",
    })

    const status = checks.some(check => check.status === "fail")
      ? "unhealthy"
      : checks.some(check => check.status === "warn")
        ? "degraded"
        : "healthy"

    return {
      status,
      mode: this.config.mode,
      adapter: this.adapter.name,
      kms: this.kms.name,
      capabilities: [...this.config.capabilities],
      contractVersion: CONTRACT_VERSION,
      migrations: {applied: 0, pending},
      keys: {total: keys.length, active: active.length},
      checks,
    }
  }
}

export interface CreateVaultKernelOptions {
  adapter?: VaultAdapter
  kms?: KmsProvider
  now?: () => number
  emit?: VaultEventSink
  allowUnimplemented?: boolean
}

export function createVaultKernel(input: VaultConfigInput = {}, options: CreateVaultKernelOptions = {}): VaultKernel {
  const config = resolveVaultConfig(input, {allowUnimplemented: options.allowUnimplemented})
  const adapter = options.adapter
  if (!adapter) {
    throw new VaultError(VAULT_ERRORS.ADAPTER_MISSING, {
      hint: "Passez MemoryVaultAdapter ou un adaptateur ORM généré.",
    })
  }
  if (!options.kms) {
    throw new VaultError(VAULT_ERRORS.KMS_UNAVAILABLE, {
      hint: "Passez LocalKmsProvider ou un adaptateur KMS cloud/HSM.",
    })
  }
  return new VaultKernel(config, {
    adapter,
    kms: options.kms,
    now: options.now,
    emit: options.emit,
  }).validate()
}

export function capabilityEnabled(kernel: VaultKernel, capability: CapabilityId): boolean {
  return kernel.config.capabilities.includes(capability)
}
