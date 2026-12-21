/**
 * Canonical persistence model of @raiton/vault.
 *
 * The core never imports an ORM. Generated adapters map these entities to the
 * host project's database through the VaultAdapter contract.
 */

export type ColumnType = "uuid" | "text" | "integer" | "real" | "json" | "timestamp" | "boolean"

export interface ColumnDefinition {
  name: string
  type: ColumnType
  nullable?: boolean
  primary?: boolean
  indexed?: boolean
  unique?: boolean
}

export interface EntityDefinition {
  entity: string
  table: string
  description: string
  columns: ColumnDefinition[]
  indexes?: string[][]
}

const base: ColumnDefinition[] = [
  {name: "id", type: "uuid", primary: true},
  {name: "created_at", type: "timestamp"},
  {name: "updated_at", type: "timestamp"},
]

const tenant: ColumnDefinition = {name: "tenant_id", type: "text", nullable: true, indexed: true}

export const CANONICAL_ENTITIES: EntityDefinition[] = [
  {
    entity: "VaultKey",
    table: "vault_keys",
    description: "Clé logique : alias, usage, algorithme, politique de rotation et statut.",
    columns: [
      ...base,
      {name: "alias", type: "text", indexed: true},
      {name: "usage", type: "text", indexed: true},
      {name: "algorithm", type: "text"},
      {name: "status", type: "text", indexed: true},
      {name: "current_version", type: "integer"},
      {name: "rotation", type: "json"},
      {name: "owner_id", type: "text", nullable: true, indexed: true},
      tenant,
      {name: "metadata", type: "json", nullable: true},
    ],
    indexes: [["alias", "tenant_id"]],
  },
  {
    entity: "KeyVersion",
    table: "vault_key_versions",
    description: "Version immuable d'une clé, matériel référencé et cycle de vie.",
    columns: [
      ...base,
      {name: "key_id", type: "uuid", indexed: true},
      {name: "version", type: "integer"},
      {name: "material_ref", type: "text"},
      {name: "algorithm", type: "text"},
      {name: "public_key", type: "text", nullable: true},
      {name: "status", type: "text", indexed: true},
      {name: "activated_at", type: "timestamp", nullable: true},
      {name: "deprecated_at", type: "timestamp", nullable: true},
      {name: "destroyed_at", type: "timestamp", nullable: true},
    ],
    indexes: [["key_id", "version"]],
  },
  {
    entity: "AuditEntry",
    table: "vault_audit",
    description: "Trace d'usage, d'accès, de rotation et de destruction attribuable.",
    columns: [
      {name: "id", type: "uuid", primary: true},
      {name: "occurred_at", type: "timestamp", indexed: true},
      {name: "action", type: "text", indexed: true},
      {name: "outcome", type: "text", indexed: true},
      {name: "resource_type", type: "text"},
      {name: "resource_id", type: "text", indexed: true},
      {name: "key_id", type: "text", nullable: true, indexed: true},
      {name: "key_version", type: "integer", nullable: true},
      tenant,
      {name: "actor_id", type: "text", nullable: true, indexed: true},
      {name: "correlation_id", type: "text", nullable: true, indexed: true},
      {name: "context", type: "json", nullable: true},
    ],
    indexes: [["tenant_id", "occurred_at"]],
  },
]
