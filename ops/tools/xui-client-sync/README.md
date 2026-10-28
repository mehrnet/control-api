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
`o3-`, and be excluded from subscriptions. A five-minute audit repairs any drift
caused by downtime or out-of-band changes.

## Configuration

- `O3_XUI_DATABASE_URL`: PostgreSQL connection URL (required)
- `O3_XUI_PANEL_URL`: 3x-ui base URL including its web base path (required)
- `O3_XUI_API_TOKEN`: dedicated 3x-ui API token with client permissions (required)
- `O3_XUI_BATCH_SIZE`: API/outbox batch size (default `500`)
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
