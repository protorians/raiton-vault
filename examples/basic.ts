import {
  LocalKmsProvider,
  MemoryVaultAdapter,
  createVaultKernel,
  VaultRuntime,
} from "../source/index.ts"

/**
 * Minimal end-to-end example.
 *
 * Run with: bun examples/basic.ts
 */
async function main(): Promise<void> {
  const kernel = createVaultKernel(
    {capabilities: ["keys", "kms", "envelope", "audit"]},
    {adapter: new MemoryVaultAdapter(), kms: new LocalKmsProvider()},
  )
  VaultRuntime.use(kernel)

  const {key, version} = await kernel.keys.generate({
    alias: "customer-pii",
    tenantId: "acme",
    actor: {actorId: "example"},
  })
  console.log(`key ${key.alias} v${version.version} (${key.algorithm})`)

  const envelope = await kernel.envelope.encrypt({
    plaintext: "jean.dupont@example.com",
    key: "customer-pii",
    tenantId: "acme",
    actor: {actorId: "example", tenantId: "acme"},
  })
  console.log(`ciphertext: ${envelope.ciphertext.slice(0, 32)}…`)

  const plaintext = await kernel.envelope.decrypt({
    envelope,
    tenantId: "acme",
    actor: {actorId: "example", tenantId: "acme"},
  })
  console.log(`plaintext: ${plaintext}`)

  const rotated = await kernel.keys.rotate({
    key: "customer-pii",
    tenantId: "acme",
    actor: {actorId: "example", tenantId: "acme"},
  })
  console.log(`rotated to v${rotated.version.version}`)

  const audit = await kernel.audit.list({tenantId: "acme"})
  console.log(`audit entries: ${audit.length}`)

  const health = await kernel.health()
  console.log(`health: ${health.status}`)
}

main().catch(error => {
  console.error(error)
  process.exitCode = 1
})
