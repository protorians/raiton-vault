import "reflect-metadata"
import {LocalKmsProvider} from "../source/adapters/local-kms.ts"
import {MemoryVaultAdapter} from "../source/adapters/memory.ts"
import {createVaultKernel, VaultRuntime, type VaultKernel} from "../source/kernel.ts"
import {
  IMPLEMENTED_CAPABILITIES,
  type KmsProvider,
  type VaultAdapter,
  type VaultConfigInput,
} from "../source/types.ts"

export function config(input: VaultConfigInput = {}): VaultConfigInput {
  return {
    mode: "single",
    capabilities: [...IMPLEMENTED_CAPABILITIES],
    ...input,
  }
}

export interface KernelHarness {
  kernel: VaultKernel
  adapter: MemoryVaultAdapter
  kms: LocalKmsProvider
}

export function makeKernel(
  input: VaultConfigInput = {},
  options: {adapter?: VaultAdapter; kms?: KmsProvider; now?: () => number} = {},
): KernelHarness {
  const adapter = options.adapter instanceof MemoryVaultAdapter ? options.adapter : new MemoryVaultAdapter()
  const kms = options.kms instanceof LocalKmsProvider ? options.kms : new LocalKmsProvider()
  const kernel = createVaultKernel(config(input), {
    adapter: options.adapter ?? adapter,
    kms: options.kms ?? kms,
    now: options.now,
  })
  VaultRuntime.use(kernel)
  return {kernel, adapter, kms}
}

export function clean(): void {
  VaultRuntime.reset()
}
