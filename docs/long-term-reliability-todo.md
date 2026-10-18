# Long-term reliability work

## Separate controller-host failure domain

The controller still runs on one host. Forwarding on already-configured edges
continues during controller failure, but the API, orchestration, telemetry
ingestion, and UI do not. This is intentionally deferred while the durable
queue, promotion, and recovery foundations are completed.

The eventual design is a second controller host, shared PostgreSQL, a
load-balanced web tier, and active/standby worker leadership exercised by the
same deployment and recovery drills.
