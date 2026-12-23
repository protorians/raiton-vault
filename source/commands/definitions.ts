import {RaitonCommand} from "raiton/core"
import type {Command} from "commander"
import {VaultCliService, type CliResult} from "../cli/service.ts"

function emit(result: CliResult, options: Record<string, any> = {}): void {
  if (result.data !== undefined) {
    if (options.json || options.ci) {
      const payload = Array.isArray(result.data)
        ? {code: result.code, data: result.data}
        : {code: result.code, ...((result.data && typeof result.data === "object") ? result.data as object : {result: result.data})}
      process.stdout.write(JSON.stringify(payload) + "\n")
    } else if (result.message) {
      process.stdout.write(`${result.message}\n`)
    } else if (typeof result.data === "string") {
      process.stdout.write(`${result.data}\n`)
    } else {
      process.stdout.write(JSON.stringify(result.data, null, 2) + "\n")
    }
  } else if (result.message) {
    if (options.json || options.ci) process.stdout.write(JSON.stringify({code: result.code, message: result.message}) + "\n")
    else process.stdout.write(`${result.message}\n`)
  }
  process.exitCode = result.code
}

export abstract class VaultDomainCommand extends RaitonCommand {
  protected readonly service: VaultCliService

  constructor(cli: Command, workdir: string, appdir = "") {
    super(cli, workdir, appdir)
    this.service = new VaultCliService(workdir)
  }

  protected get vaultParent(): Command {
    const existing = this.cli.commands.find(command => command.name() === "vault")
    if (existing) return existing
    return this.cli
      .command("vault")
      .description("Coffre-fort cryptographique (@raiton/vault)")
  }

  protected define(parent: Command, name: string, description: string, configure: (command: Command) => void): Command {
    const existing = parent.commands.find(command => command.name() === name)
    if (existing) {
      // The Raiton harvester registers a generic `vault doctor` and `vault keys`
      // before module commands. The module owns its domain commands: replace the
      // colliding entry while keeping idempotence on hot reload.
      if ((existing as any).__raitonVaultCommand) return existing
      const index = parent.commands.indexOf(existing)
      if (index >= 0) (parent.commands as Command[]).splice(index, 1)
    }
    const command = parent.command(name).description(description)
    ;(command as any).__raitonVaultCommand = true
    configure(command)
    return command
  }

  protected options(command: any): Record<string, any> {
    if (command && typeof command.opts === "function") return command.opts()
    return command && typeof command === "object" ? command : {}
  }

  protected async done(result: CliResult | Promise<CliResult>, options: Record<string, any> = {}): Promise<void> {
    emit(await result, options)
  }
}

export default class VaultCommand extends VaultDomainCommand {
  readonly name = "vault"
  readonly description = "Coffre-fort cryptographique (@raiton/vault)"
  readonly version = "0.1.0-beta.2"

  register(): void {
    const vault = this.vaultParent

    this.define(vault, "init", "Initialise @raiton/vault dans une application Raiton", command => {
      command
        .option("--preset <preset>", "local, team, regulated", "local")
        .option("--capabilities <liste>", "Capacités séparées par des virgules")
        .option("--mode <mode>", "single, multi", "single")
        .option("--adapter <nom>", "Adaptateur (memory)")
        .option("--orm <orm>", "prisma, drizzle, typeorm, kysely, sequelize, generic")
        .option("--dialect <dialect>", "postgres, mysql, sqlite", "postgres")
        .option("--directory <dir>", "Répertoire de persistance", "source/database")
        .option("--dry-run", "Aucune écriture")
        .option("--yes", "Mode non interactif")
        .option("--force", "Remplace la configuration existante")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.init(this.options(cmd)), this.options(cmd)))
    })

    this.define(vault, "doctor", "Diagnostique la configuration, le KMS et les clés", command => {
      command.option("--json", "Sortie JSON").option("--ci", "Sortie CI")
        .action((cmd: Command) => this.done(this.service.doctor(this.options(cmd)), this.options(cmd)))
    })

    this.define(vault, "capabilities", "Liste les capacités et leur disponibilité", command => {
      command.option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.capabilities(this.options(cmd)), this.options(cmd)))
    })

    this.define(vault, "inspect", "Inspecte les clés, versions et usages", command => {
      command
        .option("--alias <alias>", "Alias de clé")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.inspect(this.options(cmd)), this.options(cmd)))
    })

    this.define(vault, "keys", "Liste les clés et versions du coffre", command => {
      command
        .option("--alias <alias>", "Alias de clé")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.inspect(this.options(cmd)), this.options(cmd)))
    })

    this.define(vault, "rotate", "Fait tourner une clé avec preuve d'audit", command => {
      command.argument("<key>", "Alias ou identifiant de clé")
        .option("--tenant <id>", "Tenant")
        .option("--reason <reason>", "Motif de rotation")
        .option("--json", "Sortie JSON")
        .action((key: string, cmd: Command) => this.done(this.service.rotate({...this.options(cmd), key}), this.options(cmd)))
    })

    this.define(vault, "export", "Exporte les preuves d'audit", command => {
      command
        .option("--tenant <id>", "Tenant")
        .option("--actor <id>", "Acteur")
        .option("--action <action>", "Action auditée")
        .option("--resource <id>", "Ressource")
        .option("--limit <nombre>", "Nombre maximal d'entrées")
        .option("--out <fichier>", "Fichier de sortie JSON")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.export(this.options(cmd)), this.options(cmd)))
    })

    const pqc = this.define(vault, "pqc", "Opérations post-quantiques ML-KEM, ML-DSA et hybride", () => {})
    this.define(pqc, "health", "Vérifie la disponibilité post-quantique", command => {
      command.option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.pqcHealth(this.options(cmd)), this.options(cmd)))
    })
    this.define(pqc, "keygen", "Génère une clé post-quantique KEM ou signature", command => {
      command.argument("<alias>", "Alias de clé")
        .option("--usage <usage>", "kem, signature", "kem")
        .option("--algorithm <algorithme>", "Algorithme PQC")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((alias: string, cmd: Command) => this.done(this.service.pqcKeygen({...this.options(cmd), alias}), this.options(cmd)))
    })
    this.define(pqc, "encrypt", "Chiffre une valeur avec une clé post-quantique", command => {
      command.argument("<key>", "Alias ou identifiant de clé")
        .argument("<plaintext>", "Valeur à chiffrer")
        .option("--scheme <scheme>", "hybrid-x25519-ml-kem-768, ml-kem-768, ml-kem-1024")
        .option("--aad <aad>", "Contexte authentifié")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((key: string, plaintext: string, cmd: Command) => this.done(
          this.service.pqcEncrypt({...this.options(cmd), key, plaintext}),
          this.options(cmd),
        ))
    })
    this.define(pqc, "decrypt", "Déchiffre une enveloppe post-quantique", command => {
      command
        .option("--envelope <json>", "Enveloppe JSON")
        .option("--file <fichier>", "Fichier d'enveloppe JSON")
        .option("--aad <aad>", "Contexte authentifié")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.pqcDecrypt(this.options(cmd)), this.options(cmd)))
    })
    this.define(pqc, "sign", "Signe une valeur avec une clé post-quantique", command => {
      command.argument("<key>", "Alias ou identifiant de clé")
        .argument("<data>", "Valeur à signer")
        .option("--algorithm <algorithme>", "Algorithme de signature PQC")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((key: string, data: string, cmd: Command) => this.done(
          this.service.pqcSign({...this.options(cmd), key, data}),
          this.options(cmd),
        ))
    })
    this.define(pqc, "verify", "Vérifie une signature post-quantique", command => {
      command.argument("<data>", "Valeur signée")
        .option("--signature <json>", "Signature JSON")
        .option("--file <fichier>", "Fichier de signature JSON")
        .option("--key <key>", "Alias ou identifiant de clé")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((data: string, cmd: Command) => this.done(
          this.service.pqcVerify({...this.options(cmd), data}),
          this.options(cmd),
        ))
    })
    this.define(pqc, "public-key", "Exporte la clé publique post-quantique", command => {
      command.argument("<key>", "Alias ou identifiant de clé")
        .option("--version <version>", "Version de clé")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((key: string, cmd: Command) => this.done(
          this.service.pqcPublicKey({...this.options(cmd), key}),
          this.options(cmd),
        ))
    })

    this.define(vault, "generate", "Génère le schéma SQL et le squelette d'adaptateur", command => {
      command
        .option("--orm <orm>", "prisma, drizzle, typeorm, kysely, sequelize, generic", "generic")
        .option("--dialect <dialect>", "postgres, mysql, sqlite", "postgres")
        .option("--out <dir>", "Répertoire de sortie", "source/database")
        .option("--prefix <prefix>", "Préfixe des tables", "")
        .option("--dry-run", "Aucune écriture")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.generate(this.options(cmd)), this.options(cmd)))
    })

    vault.action((cmd: Command) => this.done(this.service.doctor(this.options(cmd)), this.options(cmd)))
  }
}
