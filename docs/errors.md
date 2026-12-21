# Error catalogue — @raiton/vault

Every public error carries a stable code, a coherent HTTP status and a documented remediation. Codes never vary with the existence of a key, a secret or a tenant: a refusal must not reveal the resource.

| Code | Status | Message |
|---|---|---|
| `VAULT_CONFIG_INVALID` | 500 | The vault configuration is invalid. |
| `VAULT_CONTRACT_INCOMPATIBLE` | 500 | The module contract is incompatible with this runtime version. |
| `VAULT_CAPABILITY_UNKNOWN` | 500 | The requested capability is unknown. |
| `VAULT_CAPABILITY_DEPENDENCY` | 500 | A capability dependency is missing. |
| `VAULT_CAPABILITY_NOT_IMPLEMENTED` | 501 | This capability is not implemented yet. |
| `VAULT_CAPABILITY_DISABLED` | 403 | This capability is disabled. |
| `VAULT_SECRET_MISSING` | 500 | A required secret is missing from the environment. |
| `VAULT_ADAPTER_MISSING` | 500 | No persistence adapter is configured. |
| `VAULT_ADAPTER_INCOMPLETE` | 500 | The persistence adapter is incomplete. |
| `VAULT_KMS_UNAVAILABLE` | 503 | The KMS is unavailable. |
| `VAULT_KMS_UNSUPPORTED` | 501 | The KMS does not support the requested operation. |
| `VAULT_KEY_NOT_FOUND` | 404 | Key not found. |
| `VAULT_KEY_ALIAS_CONFLICT` | 409 | This key alias is already in use. |
| `VAULT_KEY_DESTROYED` | 410 | This key has been destroyed. |
| `VAULT_KEY_RETIRED` | 410 | This key has been retired. |
| `VAULT_KEY_VERSION_NOT_FOUND` | 404 | Key version not found. |
| `VAULT_KEY_VERSION_MISMATCH` | 409 | The key version does not match the envelope. |
| `VAULT_KEY_USAGE_INVALID` | 422 | This key does not allow the requested usage. |
| `VAULT_PQC_DEPENDENCY_MISSING` | 501 | The post-quantum dependency is missing. |
| `VAULT_PQC_ENVELOPE_INVALID` | 400 | The post-quantum envelope is invalid. |
| `VAULT_PQC_HYBRID_REQUIRED` | 422 | Post-quantum hybrid mode is required. |
| `VAULT_PQC_ALGORITHM_MISMATCH` | 422 | The key algorithm does not match the post-quantum operation. |
| `VAULT_PQC_PAYLOAD_TOO_LARGE` | 413 | The payload exceeds the post-quantum maximum size. |
| `VAULT_PQC_OPERATION_FAILED` | 500 | The post-quantum operation failed. |
| `VAULT_ROTATION_FAILED` | 500 | Key rotation failed. |
| `VAULT_ENCRYPT_FAILED` | 500 | Encryption failed. |
| `VAULT_DECRYPT_FAILED` | 500 | Decryption failed. |
| `VAULT_SIGNATURE_INVALID` | 401 | The signature is invalid. |
| `VAULT_TENANT_REQUIRED` | 403 | A tenant is required. |
| `VAULT_TENANT_FORBIDDEN` | 403 | Access denied. |
| `VAULT_PERMISSION_DENIED` | 403 | Permission denied. |
| `VAULT_AUDIT_DISABLED` | 409 | Audit is disabled. |
| `VAULT_BUDGET_EXCEEDED` | 429 | The quota or budget is exceeded. |

## VAULT_CONFIG_INVALID

Missing configuration, out-of-range value, unknown capability or unresolved dependency. Fix `raiton-vault.config.json`, then run `raiton vault doctor --json`.

## VAULT_CAPABILITY_NOT_IMPLEMENTED

The capability is declared in the specification but not shipped in this revision. Enable only the capabilities reported by `raiton vault capabilities`.

## VAULT_ADAPTER_INCOMPLETE

The adapter does not declare every active capability. Generate the ORM adapter (`raiton vault generate`) or use `MemoryVaultAdapter` during development.

## VAULT_KMS_UNAVAILABLE

Key material is missing, the KMS is unreachable or a key was destroyed. No data is returned in clear text. Check the provider and the key cache.

## VAULT_KEY_USAGE_INVALID

The key exists but its usage (`encrypt`, `sign`, etc.) does not allow the requested operation. Generate a dedicated key for the expected usage.

## VAULT_DECRYPT_FAILED

The envelope is corrupted, the AAD does not match or the key material is unavailable. The refusal is audited and never reveals the value.

## VAULT_PQC_DEPENDENCY_MISSING

The `pqc` capability is enabled but the optional `@noble/post-quantum` dependency is not installed. Install it (`bun add @noble/post-quantum`) or disable the `pqc` capability; no operation is simulated.

## VAULT_PQC_HYBRID_REQUIRED

`pqc.enforceHybrid` is enabled and a pure ML-KEM scheme or envelope was requested. Use `hybrid-x25519-ml-kem-768` or disable `enforceHybrid` for a documented migration window.

## VAULT_PQC_ALGORITHM_MISMATCH

The key algorithm does not match the scheme (KEM) or signature algorithm. Generate a dedicated key for the expected algorithm and usage.

## VAULT_PQC_ENVELOPE_INVALID

The post-quantum envelope is malformed, has an unsupported version or scheme, or exceeds `pqc.maxPayloadBytes`. Reject it without attempting decryption.
