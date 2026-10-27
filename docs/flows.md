# MehrControl Flows

Flows are account-owned automation documents. They connect modules already
available to an account; they do not grant access to a panel, provider,
server, notification destination, or Radar subscription.

Flows store versioned definitions, validate module and connection references,
publish reviewed definitions, and record deterministic dry-run plans. Published
flows may also be submitted to the controller's durable leased queue.

Execution is deliberately incremental. Runtime bindings cover retained panel
reads, direct account-scoped Radar reads, coalesced scans, panel mutations,
provider-scoped DNS and compute reads, managed-server agent status, and
evidence-gated node recovery.
Operations without a trusted runtime binding fail closed. Every run is pinned
to its submitted flow version, revalidates current account permissions before
execution, and persists individual step state so a leased retry can resume
after completed steps.

Flow waits are durable. `core.delay` persists an absolute wake time and releases
the worker lease instead of sleeping in a worker. Mutating Flow steps accept a
resource-scoped child job, persist its stable work key, and resume only after
that child reaches a terminal queue state. Retrying a parent run therefore does
not repeat an accepted panel, DNS, or server mutation.

Account-visible runtime bindings currently include:

- retained panel inventory/resource reads, coalesced scans, and adapter-authorized
  resource mutations;
- direct Radar latest/window/probe-status reads;
- account-scoped operation list/detail reads;
- DNS record list/upsert/delete through provider and zone leases;
- compute inventory plus leased power, native-IPv4 rotation, and floating-IPv4
  allocation mutations;
- managed-server reconciliation requests;
- secret-free notification destination reads and queued Telegram messages.

Published definitions may use `core.schedule` with `every_seconds` (30 seconds
through 30 days) and an optional `offset_seconds`. The scheduler derives a
stable key from the pinned flow version and UTC interval slot, so duplicate
ticks or leadership transfers cannot create two runs. `core.event` selects a
lowercase event name. Producers submit an account-scoped event with an
`Idempotency-Key`; repeated delivery returns the original run instead of
executing it again. Runs whose first queue insertion failed retain the same ID
and may safely retry only that insertion.

The same registry is also the migration boundary for controller-owned work.
The following legacy queue kinds no longer have individual branches in the
application composition root:

- `panel.scan`
- `panel.fingerprint`
- `panel.inventory`
- `panel.node-audit`
- `panel.xui-client-audit`
- `panel.action`
- `panel.version-bump`
- `panel.node-repair`
- `panel.node-verify`
- `host.manage`
- `certificate.issue`
- `cleanup.orphans`
- `provider.dns`
- `zone.dns`
- `route.dns`
- `zone.ip-change`
- `zone.classify`
- `agent.release`
- `zone.reconcile`
- `zone.role-transition`
- `zone.drain`
- `zone.retire`
- `scope.change`
- `scope.finalize`

Retained jobs created by an older release remain compatible: the executor maps
their stable job kind to the corresponding typed operation before execution.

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
- `POST /app/api/v1/flows/{flow_id}/run` queues a published flow.
- `GET /app/api/v1/flows/{flow_id}/runs` returns recent plans and executions.
- `GET /app/api/v1/flows/{flow_id}/runs/{run_id}` returns persisted step state.
- `POST /app/api/v1/flow-events/{event_name}` emits an account-scoped event;
  callers must provide an `Idempotency-Key` header.

Read endpoints require `flows`; authoring and dry runs require `flows:admin`.
Root accounts implicitly have every module. Scoped accounts see only assigned
panel adapters and the DNS/notification connections linked to those panels.
Module visibility still requires that module's read scope. Mutating operations
are omitted from the catalog unless the account also has the corresponding
admin scope (for example, `panels:admin` or `domains:admin`); `flows:admin`
only permits authoring and never grants infrastructure mutation authority.
Compute and managed-server connections remain root-only until those resource
types have explicit account ownership.

## Observation-only production mode

`O3_OBSERVATION_ONLY=1` freezes control-plane mutations while retaining agent
telemetry, metering, access-log compilation, and read-only panel inventory and
usage collection. Fingerprint polling, inline node audits, and scan-triggered
convergence are disabled. Reconciliation jobs outside `panel.scan` are recorded
as suppressed dry runs; DNS, provider, panel, server, routing, certificate,
versioning, and O³ scope writes are not executed.
Authenticated API reads, Flow validation, and Flow dry runs remain available,
while control-plane write endpoints return HTTP 423.

## Live execution gate

An adapter operation is not eligible for live execution until its contract
declares an idempotency strategy, deadline, retry classification, lease scope,
permission scope, dry-run renderer, and compensating/rollback behavior. O³
will use these same contracts; it will not receive a private execution path.
