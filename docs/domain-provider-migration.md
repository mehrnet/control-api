# Shared domain providers: staged migration

## Phase 1 (implemented, not enabled in production)

`ProviderRegistry` owns additive tables for plaintext provider credentials,
many-to-many panel connections, discovered domains and legacy import markers.
The existing panel DNS columns and all DNS/certificate consumers are unchanged.
The API explicitly reports `routing_integration: legacy`: new connections are
inventory connections, **not yet authoritative for automated DNS writes**.

No encryption key is required. Tokens are stored as plain text by explicit product
choice, so database files and backups must be treated as secrets. Normal list and
create responses omit tokens. An authenticated, explicit reveal request returns
the token with `Cache-Control: no-store`; the Domains UI can use this for a
masked-by-default visibility toggle. That UI is still pending.

Endpoints beneath the existing authenticated API prefix:

- GET/POST `/domain-providers`: list/create named Cloudflare connections.
- POST `/domain-providers/migrate-legacy`: `{}` previews, `{"apply":true}` imports.
- GET `/domain-providers/{id}/domains`: cached accessible domain inventory.
- POST `/domain-providers/{id}/discover`: read-only upstream discovery.
- POST `/domain-providers/{id}/reveal-token`: reveal to an authenticated account session.
- PUT `/domain-providers/{id}/panels/{panel}`: `{"connected":true|false}`.

Import runs in one transaction, deduplicates exact provider/account/token tuples,
and never merges different permission-scoped tokens merely because their account
IDs match. Import markers prevent an intentional unlink from being re-created on
the next import. Restarting does not automatically run import or discovery.
Discovery failure retains last known inventory. Missing domains are marked absent,
not deleted. Secret values and credential hashes are excluded from API responses.

## Next phases (required before switching live DNS ownership)

1. Introduce explicit per-domain write ownership and panel-domain links; reject
   ambiguous overlapping credentials. Do not infer write authorization from discovery.
2. Resolve CNAME chains across connected providers; pin each mutation and rollback
   snapshot to its exact provider + zone + record identity.
3. Migrate preview, manage/unmanage, diversity reconcile, O3 zone DNS and certificate
   issuance/renewal together. Preserve original hostname/port and current DNS targets.
4. Add provider tabs and expandable domain record tables to the Domains UI using
   the existing design language. Show read-only versus managed ownership clearly.
5. Add credential rotation and guarded detach/delete, audit logging, dependency
   previews and record CRUD. Never allow reconciliation to silently undo a manual edit.
6. Enable on a backed-up production database, compare old/new resolution without
   writes, then cut over one provider with rollback available. Remove legacy secret
   copies only after renewal and unmanage paths are proven.

Server provider inventory/provisioning is a separate later stage. No servers are
purchased, rebooted, enrolled or assigned customer traffic by this migration.

## Verification

`tests/test_providers.py` covers plaintext storage, response redaction, import idempotency,
legacy preservation, many-to-many links, distinct token scopes and failed discovery.
`ops/scripts/audit_provider_migration.py` exercises the import using a temporary copy
of production panel metadata; it never writes production DB.

Rollback for phase 1 is deploying the previous application: additive tables may
remain, and the unchanged legacy DNS paths continue to operate.
