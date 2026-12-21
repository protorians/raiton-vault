# Catalogue d'erreurs — @raiton/vault

Chaque erreur publique porte un code stable, un statut HTTP cohérent et un message en français par défaut. Les codes ne varient jamais selon l'existence d'une clé, d'un secret ou d'un tenant : un refus ne doit pas révéler la ressource.

| Code | Statut | Message |
|---|---|---|
| `VAULT_CONFIG_INVALID` | 500 | La configuration du coffre est invalide. |
| `VAULT_CONTRACT_INCOMPATIBLE` | 500 | Le contrat du module est incompatible avec cette version du runtime. |
| `VAULT_CAPABILITY_UNKNOWN` | 500 | La capacité demandée est inconnue. |
| `VAULT_CAPABILITY_DEPENDENCY` | 500 | Une dépendance de capacité est manquante. |
| `VAULT_CAPABILITY_NOT_IMPLEMENTED` | 501 | Cette capacité n'est pas encore implémentée. |
| `VAULT_CAPABILITY_DISABLED` | 403 | Cette capacité est désactivée. |
| `VAULT_SECRET_MISSING` | 500 | Un secret requis est absent de l'environnement. |
| `VAULT_ADAPTER_MISSING` | 500 | Aucun adaptateur de persistance n'est configuré. |
| `VAULT_ADAPTER_INCOMPLETE` | 500 | L'adaptateur de persistance est incomplet. |
| `VAULT_KMS_UNAVAILABLE` | 503 | Le KMS est indisponible. |
| `VAULT_KMS_UNSUPPORTED` | 501 | Le KMS ne supporte pas l'opération demandée. |
| `VAULT_KEY_NOT_FOUND` | 404 | Clé introuvable. |
| `VAULT_KEY_ALIAS_CONFLICT` | 409 | Cet alias de clé est déjà utilisé. |
| `VAULT_KEY_DESTROYED` | 410 | Cette clé a été détruite. |
| `VAULT_KEY_RETIRED` | 410 | Cette clé a été retirée. |
| `VAULT_KEY_VERSION_NOT_FOUND` | 404 | Version de clé introuvable. |
| `VAULT_KEY_VERSION_MISMATCH` | 409 | La version de clé ne correspond pas à l'enveloppe. |
| `VAULT_KEY_USAGE_INVALID` | 422 | Cette clé ne permet pas cet usage. |
| `VAULT_PQC_DEPENDENCY_MISSING` | 501 | La dépendance post-quantique est absente. |
| `VAULT_PQC_ENVELOPE_INVALID` | 400 | L'enveloppe post-quantique est invalide. |
| `VAULT_PQC_HYBRID_REQUIRED` | 422 | Le mode hybride post-quantique est requis. |
| `VAULT_PQC_ALGORITHM_MISMATCH` | 422 | L'algorithme de la clé ne correspond pas à l'opération post-quantique. |
| `VAULT_PQC_PAYLOAD_TOO_LARGE` | 413 | La charge utile dépasse la taille maximale post-quantique. |
| `VAULT_PQC_OPERATION_FAILED` | 500 | L'opération post-quantique a échoué. |
| `VAULT_ROTATION_FAILED` | 500 | La rotation de clé a échoué. |
| `VAULT_ENCRYPT_FAILED` | 500 | Le chiffrement a échoué. |
| `VAULT_DECRYPT_FAILED` | 500 | Le déchiffrement a échoué. |
| `VAULT_SIGNATURE_INVALID` | 401 | La signature est invalide. |
| `VAULT_TENANT_REQUIRED` | 403 | Un tenant est requis. |
| `VAULT_TENANT_FORBIDDEN` | 403 | Accès refusé. |
| `VAULT_PERMISSION_DENIED` | 403 | Permission refusée. |
| `VAULT_AUDIT_DISABLED` | 409 | L'audit est désactivé. |
| `VAULT_BUDGET_EXCEEDED` | 429 | Le quota ou le budget est dépassé. |

## VAULT_CONFIG_INVALID

Configuration absente, valeur hors bornes, capacité inconnue ou dépendance manquante. Corrigez `raiton-vault.config.json` puis exécutez `raiton vault doctor --json`.

## VAULT_CAPABILITY_NOT_IMPLEMENTED

La capacité est déclarée dans la spec mais n'est pas encore livrée dans cette révision. N'activez que les capacités listées par `raiton vault capabilities`.

## VAULT_ADAPTER_INCOMPLETE

L'adaptateur ne déclare pas toutes les capacités actives. Générez l'adaptateur ORM (`raiton vault generate`) ou utilisez `MemoryVaultAdapter` en développement.

## VAULT_KMS_UNAVAILABLE

Le matériel de clé est absent, le KMS est injoignable ou une clé a été détruite. Aucune donnée n'est retournée en clair. Vérifiez le provider et le cache de clés.

## VAULT_KEY_USAGE_INVALID

La clé existe mais son usage (`encrypt`, `sign`, etc.) ne permet pas l'opération demandée. Générez une clé dédiée à l'usage attendu.

## VAULT_DECRYPT_FAILED

L'enveloppe est corrompue, l'AAD ne correspond pas ou le matériel de clé est indisponible. Le refus est audité et ne révèle jamais la valeur.

## VAULT_PQC_DEPENDENCY_MISSING

La capacité `pqc` est active mais la dépendance optionnelle `@noble/post-quantum` n'est pas installée. Installez-la (`bun add @noble/post-quantum`) ou désactivez la capacité `pqc` ; aucune opération n'est simulée.

## VAULT_PQC_HYBRID_REQUIRED

`pqc.enforceHybrid` est actif et un schéma ML-KEM pur ou une enveloppe non hybride a été demandé. Utilisez `hybrid-x25519-ml-kem-768` ou désactivez `enforceHybrid` pendant une fenêtre de migration documentée.

## VAULT_PQC_ALGORITHM_MISMATCH

L'algorithme de la clé ne correspond pas au schéma (KEM) ou à l'algorithme de signature. Générez une clé dédiée pour l'algorithme et l'usage attendus.

## VAULT_PQC_ENVELOPE_INVALID

L'enveloppe post-quantique est malformée, utilise une version ou un schéma non supporté, ou dépasse `pqc.maxPayloadBytes`. Refusez-la sans tenter de la déchiffrer.
