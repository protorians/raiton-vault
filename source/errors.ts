/**
 * Stable public error catalogue.
 *
 * Codes never vary with the existence of a key, a tenant or a secret, and are
 * safe to expose to an API client. The HTTP status is aligned with the Raiton
 * error catalogue.
 */
export interface VaultErrorDefinition {
  code: string
  status: number
  message: string
  docsUrl?: string
}

const DOCS = "https://github.com/protorians/raiton-vault/blob/main/docs/errors.md"

function define(code: string, status: number, message: string): VaultErrorDefinition {
  return {code, status, message, docsUrl: `${DOCS}#${code.toLowerCase()}`}
}

export const VAULT_ERRORS = {
  CONFIG_INVALID: define("VAULT_CONFIG_INVALID", 500, "La configuration du coffre est invalide."),
  CONTRACT_INCOMPATIBLE: define("VAULT_CONTRACT_INCOMPATIBLE", 500, "Le contrat du module est incompatible avec cette version du runtime."),
  CAPABILITY_UNKNOWN: define("VAULT_CAPABILITY_UNKNOWN", 500, "La capacité demandée est inconnue."),
  CAPABILITY_DEPENDENCY: define("VAULT_CAPABILITY_DEPENDENCY", 500, "Une dépendance de capacité est manquante."),
  CAPABILITY_NOT_IMPLEMENTED: define("VAULT_CAPABILITY_NOT_IMPLEMENTED", 501, "Cette capacité n'est pas encore implémentée."),
  CAPABILITY_DISABLED: define("VAULT_CAPABILITY_DISABLED", 403, "Cette capacité est désactivée."),
  SECRET_MISSING: define("VAULT_SECRET_MISSING", 500, "Un secret requis est absent de l'environnement."),
  ADAPTER_MISSING: define("VAULT_ADAPTER_MISSING", 500, "Aucun adaptateur de persistance n'est configuré."),
  ADAPTER_INCOMPLETE: define("VAULT_ADAPTER_INCOMPLETE", 500, "L'adaptateur de persistance est incomplet."),
  KMS_UNAVAILABLE: define("VAULT_KMS_UNAVAILABLE", 503, "Le KMS est indisponible."),
  KMS_UNSUPPORTED: define("VAULT_KMS_UNSUPPORTED", 501, "Le KMS ne supporte pas l'opération demandée."),
  KEY_NOT_FOUND: define("VAULT_KEY_NOT_FOUND", 404, "Clé introuvable."),
  KEY_ALIAS_CONFLICT: define("VAULT_KEY_ALIAS_CONFLICT", 409, "Cet alias de clé est déjà utilisé."),
  KEY_DESTROYED: define("VAULT_KEY_DESTROYED", 410, "Cette clé a été détruite."),
  KEY_RETIRED: define("VAULT_KEY_RETIRED", 410, "Cette clé a été retirée."),
  KEY_VERSION_NOT_FOUND: define("VAULT_KEY_VERSION_NOT_FOUND", 404, "Version de clé introuvable."),
  KEY_VERSION_MISMATCH: define("VAULT_KEY_VERSION_MISMATCH", 409, "La version de clé ne correspond pas à l'enveloppe."),
  KEY_USAGE_INVALID: define("VAULT_KEY_USAGE_INVALID", 422, "Cette clé ne permet pas cet usage."),
  PQC_DEPENDENCY_MISSING: define("VAULT_PQC_DEPENDENCY_MISSING", 501, "La dépendance post-quantique est absente."),
  PQC_ENVELOPE_INVALID: define("VAULT_PQC_ENVELOPE_INVALID", 400, "L'enveloppe post-quantique est invalide."),
  PQC_HYBRID_REQUIRED: define("VAULT_PQC_HYBRID_REQUIRED", 422, "Le mode hybride post-quantique est requis."),
  PQC_ALGORITHM_MISMATCH: define("VAULT_PQC_ALGORITHM_MISMATCH", 422, "L'algorithme de la clé ne correspond pas à l'opération post-quantique."),
  PQC_PAYLOAD_TOO_LARGE: define("VAULT_PQC_PAYLOAD_TOO_LARGE", 413, "La charge utile dépasse la taille maximale post-quantique."),
  PQC_OPERATION_FAILED: define("VAULT_PQC_OPERATION_FAILED", 500, "L'opération post-quantique a échoué."),
  ROTATION_FAILED: define("VAULT_ROTATION_FAILED", 500, "La rotation de clé a échoué."),
  ENCRYPT_FAILED: define("VAULT_ENCRYPT_FAILED", 500, "Le chiffrement a échoué."),
  DECRYPT_FAILED: define("VAULT_DECRYPT_FAILED", 500, "Le déchiffrement a échoué."),
  SIGNATURE_INVALID: define("VAULT_SIGNATURE_INVALID", 401, "La signature est invalide."),
  TENANT_REQUIRED: define("VAULT_TENANT_REQUIRED", 403, "Un tenant est requis."),
  TENANT_FORBIDDEN: define("VAULT_TENANT_FORBIDDEN", 403, "Accès refusé."),
  PERMISSION_DENIED: define("VAULT_PERMISSION_DENIED", 403, "Permission refusée."),
  AUDIT_DISABLED: define("VAULT_AUDIT_DISABLED", 409, "L'audit est désactivé."),
  BUDGET_EXCEEDED: define("VAULT_BUDGET_EXCEEDED", 429, "Le quota ou le budget est dépassé."),
} as const

export type VaultErrorCode = (typeof VAULT_ERRORS)[keyof typeof VAULT_ERRORS]["code"]

export interface VaultErrorDetails {
  [key: string]: unknown
}

export class VaultError extends Error {
  readonly code: string
  readonly status: number
  readonly details: VaultErrorDetails
  readonly docsUrl?: string

  constructor(definition: VaultErrorDefinition, details: VaultErrorDetails = {}) {
    const hint = details.hint ? ` ${String(details.hint)}` : ""
    super(`${definition.message}${hint}`)
    this.name = "VaultError"
    this.code = definition.code
    this.status = definition.status
    this.details = details
    this.docsUrl = definition.docsUrl
  }

  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      code: this.code,
      status: this.status,
      message: this.message,
      details: this.details,
      docsUrl: this.docsUrl,
    }
  }
}

export function isVaultError(error: unknown): error is VaultError {
  return error instanceof VaultError
}

export function toVaultError(error: unknown): VaultError {
  if (isVaultError(error)) return error
  const message = error instanceof Error ? error.message : String(error)
  return new VaultError(VAULT_ERRORS.CONFIG_INVALID, {message})
}
