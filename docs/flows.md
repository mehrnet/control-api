# MehrControl Flows

Flows are account-owned automation documents. They connect modules already
available to an account; they do not grant access to a panel, provider,
server, notification destination, or Radar subscription.

The first production slice intentionally runs in **dry-run mode**. It stores
versioned definitions, validates their module/connection references, publishes
reviewed definitions, and records deterministic execution plans. It does not
call an external adapter or mutate infrastructure yet.

## Definition v1

```json
{
  "name": "Confirm a panel outage",
  "description": "Read the latest Radar checks before notifying an operator.",
  "trigger": {"module": "core", "operation": "manual", "config": {}},
  "steps": [
    {
      "id": "latest_checks",
      "module": "radar",
      "operation": "checks.latest",
      "connection_id": "radar:panel-id",
      "depends_on": [],
      "config": {"samples": 3}
    }
  ]
}
```

Step IDs are stable references. Dependencies must point to earlier steps,
which makes every accepted definition an acyclic ordered graph. A connection
ID is accepted only when the account catalog exposes it for the selected
module.

Conditions use the `core.compare` operation with a structured, non-executable
expression. Its `config.left.ref` points at an earlier step output and its
operator is one of `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `contains`, `in`, or
`exists`. A later step can use `"when":{"step":"condition_id","equals":true}`.
User-authored Python or JavaScript is never evaluated by the controller.

## API

- `GET /app/api/v1/flow-modules` returns the caller's module and connection catalog.
- `GET|POST /app/api/v1/flows` lists or creates account-owned definitions.
- `GET|PUT /app/api/v1/flows/{flow_id}` reads or versions a definition.
- `POST /app/api/v1/flows/validate` validates without storing.
- `POST /app/api/v1/flows/{flow_id}/status` publishes or disables a flow.
- `POST /app/api/v1/flows/{flow_id}/dry-run` records a mutation-free plan.
- `GET /app/api/v1/flows/{flow_id}/runs` returns recent plans.

Read endpoints require `flows`; authoring and dry runs require `flows:admin`.
Root accounts implicitly have every module. Scoped accounts see only assigned
panel adapters and the DNS/notification connections linked to those panels.
Module visibility still requires that module's read scope. Mutating operations
are omitted from the catalog unless the account also has the corresponding
admin scope (for example, `panels:admin` or `domains:admin`); `flows:admin`
only permits authoring and never grants infrastructure mutation authority.
Compute and managed-server connections remain root-only until those resource
types have explicit account ownership.

## Live execution gate

An adapter operation is not eligible for live execution until its contract
declares an idempotency strategy, deadline, retry classification, lease scope,
permission scope, dry-run renderer, and compensating/rollback behavior. O³
will use these same contracts; it will not receive a private execution path.
