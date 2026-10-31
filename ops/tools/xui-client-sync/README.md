# O3 3x-ui client synchronizer

This sidecar projects every client membership on a local 3x-ui source inbound to
the matching O3-managed native node inbounds. It is deliberately independent of
the controller inventory and route reconciliation queues.

The PostgreSQL trigger writes a small transactional outbox event whenever a
source membership changes. The sidecar collapses bursts to the final desired
state and invokes 3x-ui's official `bulkAttach` or `bulkDetach` API. It never
writes worker memberships directly, so 3x-ui remains responsible for updating
its database and live Xray nodes.

Matching worker inbounds must use the O3 native-node convention
`n<node-id>-<source-tag>`, belong to an enabled node whose name begins with
`o3-`, and be excluded from subscriptions. A quiet-period-gated, 30-minute audit repairs any drift
caused by downtime or out-of-band changes.

## Configuration

- `O3_XUI_DATABASE_URL`: PostgreSQL connection URL (required)
- `O3_XUI_PANEL_URL`: 3x-ui base URL including its web base path (required)
- `O3_XUI_API_TOKEN`: dedicated 3x-ui API token with client permissions (required)
- `O3_XUI_BATCH_SIZE`: outbox read batch size (default `500`)
- `O3_XUI_POLL_INTERVAL`: safety-net outbox interval (default `30s`); PostgreSQL notifications wake normal syncs immediately
- `O3_XUI_AUDIT_INTERVAL`: full membership drift audit (default `30m`)
- `O3_XUI_AUDIT_QUIET_WINDOW`: defer a full drift audit after recent client membership activity (default `90s`)
- `O3_XUI_RETRY_ATTEMPTS`: bounded retries after verify-before-retry handling of an uncertain bulk response (default `2`)
- `O3_XUI_REQUEST_TIMEOUT`: panel API timeout (default `20s`)
- `O3_XUI_LISTEN`: health listener (default `:9810`)
- `O3_XUI_INSECURE_TLS`: disable certificate verification (default `false`)

Only one synchronizer may own a database at a time. A PostgreSQL advisory lock
prevents overlapping deployments from processing the same events. Failed events
remain durable and retry with bounded exponential backoff.

`/healthz` exposes queue depth, event/audit timing, audit deferrals, and the
last native 3x-ui bulk-call duration. These fields are designed for controller
telemetry and make creation-path pressure visible without logging client data.

## Bounded native API delivery

`bulkAttach`/`bulkDetach` calls target **one worker inbound at a time**. Before
each attempt, indexed PostgreSQL reads select only memberships that differ from
the desired state. After every response (including HTTP success), memberships
are verified again. Failed requests may already have committed partially; retries
send only outstanding changes. Item-level `obj.errors` are treated as API errors.
Worker memberships are still written exclusively through the official panel API.

- `O3_XUI_API_BATCH_SIZE`: clients per target request (default `25`, range `1..100`;
  Kovira production uses `10`). Independent from the outbox read limit.
- `O3_XUI_API_SPACING`: minimum gap after a normal API response (default `1s`).
- `O3_XUI_SLOW_THRESHOLD`: latency that activates backpressure (default `5s`).
- `O3_XUI_SLOW_COOLDOWN`: quiet period after a slow or failed API call (default `30s`).

Cooldown waits respect cancellation and apply to subsequent batches and retries.
The durable outbox is not acknowledged until its requested memberships converge.
Successful partial chunks are filtered out after a restart; no additional retry
queue is necessary. Pending work continues after a successful full outbox batch
without waiting for safety-net polling. A running background HTTP handler may
outlive a timed-out client response, so membership verification plus cooldown
reduces duplicate pressure; it cannot fence or cancel work inside stock 3x-ui.

Additional `/healthz` fields: `api_batch_size`, `next_api_at_ms`,
`cooldown_deferrals`, `slow_api_calls`, and `skipped_memberships`.

Validate with `go test -race ./...` and `go vet ./...`. Build a static binary with
`CGO_ENABLED=0 go build -trimpath -o o3-xui-client-sync .`. Back up the existing
binary and environment, stop only `client-sync`, atomically replace the binary,
and recreate only that service using `--no-deps --pull never`. The panel and its
Xray workers must remain running. Retain the previous binary/env for rollback.

This addresses amplification from our integration. It does not change stock
3x-ui's internal writer queue or guarantee seller creation latency.
