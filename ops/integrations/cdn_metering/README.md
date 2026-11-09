# CDN receiver accounting

The HTTP multiplexer forwards many customer paths behind one management-only
public port. The original public-port meters cannot see these private listener
connections. This collector adds one billable receiver meter per panel/path on
each server and feeds the existing raw, five-minute, lifetime and billing pipeline.

## Boundary and safety

- Measure only nginx's private TCP connections to the configured worker IP/port,
  inside the nginx network namespace. Output is customer upload; input is download.
- Direct (DE/FI/CH) and NL/FR/US/UK listeners are independent. DNS aliases sharing
  a listener are not separate meters. Neither public port 18080 nor worker egress
  nor relayed copies are billed a second time.
- These are **IP wire bytes**, including TCP and HTTP overhead, consistent with
  the old kernel counters; they are not plaintext Xray payload bytes.
- Counter rules accept traffic and never change routing, nginx, Xray or panels.
  Installation is additive and atomic; collection never flushes counters.
- Validate the live mounted nginx map and actual Docker addresses. Refuse duplicate
  receivers and a desired route that already meters the same receiver as an edge.
- Stable IDs include panel, path, receiver IP and port. Namespace/table generations
  distinguish resets. The first sample establishes a zero-charge baseline. Retries
  do not rebill old cumulative counters. No estimate of previously missed usage is
  inserted into customers' balances.
- Host flock prevents overlapping timers; PostgreSQL transaction leases serialize
  ingestion and reject out-of-order snapshots. Existing anomaly guards quarantine
  implausible deltas. Worker health records coverage, failures and quarantines.

## Production installation

Copy `receiver.py`, `collect.py` and `publish.py` into
`/opt/o3-controller/cdn-metering/` on the controller. Install the two systemd units
in `/etc/systemd/system/`, then daemon-reload and enable `o3-cdn-metering.timer`.
The launcher resolves the active blue/green web slot on every run; no Docker image
or agent binary replacement is needed. All enabled connections are discovered;
servers without CDN ingress are reported as skipped.

Canary: `python3 /opt/o3-controller/cdn-metering/publish.py SERVER_ID`.
Every normal cycle collects all six servers concurrently, then waits 30 seconds.
The existing per-minute customer reconciliation and bot snapshot timers consume
these canonical deltas without a second accounting implementation.

Inspect `journalctl -u o3-cdn-metering.service`, the controller worker-health entry
`cdn-receiver-metering`, and `/opt/o3-controller/cdn-metering/status.json`.
A healthy current fleet has 35 receiver counters per server, 210 overall. Idle
listeners keep a baseline even when they have no positive raw/live sample.

To stop collection, disable the timer and stop its service. Counter rules are
passive and can remain installed; leaving them preserves continuity on resumption.
Removing the namespace table or recreating ingress establishes new baselines and
can lose uncollected bytes. A controller outage preserves cumulative kernel counts
until namespace destruction/reboot; collection resumes with the next delta.
Traffic before initial installation cannot be recovered from these new meters.

This is a narrowly scoped production compatibility collector for the existing
controller. It intentionally reuses `Store.ingest_traffic`; it must not be paired
with a future agent meter for the same receiver. Retire one source with an audited
cutover before enabling another.

## Validation

`python3 -m unittest discover -s ops/integrations/cdn_metering -p 'test_*.py'`

`python3 -m pytest -q tests/test_cdn_metering.py tests/test_traffic_metering.py`

The integration test covers independent legacy/CDN epochs, excluding outbound
hops, retry idempotency, and reset baselines through the actual canonical store.
