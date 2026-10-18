# Edge promotion policy

O3 retains every proposed routing change as a durable promotion decision before
changing agents, DNS, or panel hosts. The default mode is `dry-run`.

## Modes

- `dry-run`: build the candidate, evaluate cached readiness evidence, retain the
  exact assignment diff, and notify operators. No production mutation occurs.
- `approval-required`: retain the candidate until a root operator approves it.
- `guarded`: automatically stage and promote candidates that satisfy policy.

The mode can be set with `O3_EDGE_PROMOTION_MODE` at first startup or changed at
runtime from the root Admin page. The runtime selection is stored in the shared
database and survives controller and worker restarts.

## Readiness evidence

Each candidate records agent/telemetry freshness, local runtime health,
independent authoritative customer-path observations, physical-node panel
registrations, and candidate-plan acknowledgement. Telegram reports include the
source and candidate plan IDs, affected panels and zones, the readiness summary,
failed gates, and the proposed edge/backend change for each affected assignment.

## Human overrides

A root operator may force promotion and provide a reason. Transactional staging
and verification still run, but policy gates can be skipped. O3 retains the
result as an operator-owned override:

- A locked override is never superseded automatically.
- An unlocked override can only be superseded automatically after independent,
  authoritative probes confirm failure of one of its protected edges.
- Unrelated inventory, maintenance, and route-health jobs cannot replace it.

Monitoring continues after an override and retains outcome transitions as
`monitoring`, `fixed`, `issue-persists`, or `broke`. Notifications are emitted
when that outcome changes, rather than for every probe sample. The root operator
can release an override from the Admin page to return ownership to normal policy.
