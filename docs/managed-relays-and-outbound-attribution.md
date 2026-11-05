# Managed ingress relays and outbound evidence

Ingress relays are registered servers with role `relay`, fixed role selection and
`edge_enabled=false`. They do not enter the automatic edge placement pool.
`managed_relay_dependencies` records explicit relay → physical backend IDs.
Only a root operator may configure this relationship using
`PUT /api/v1/servers/{server_id}/relay-dependencies` with `backend_ids`.
The backend's explicitly configured user-facing IPv4 must already match the relay.
A backend cannot belong to two managed ingress relays.

Compilation reads the current route plan and receiver-applied backend routes.
Only assigned customer ports are forwarded; management ports and unassigned warm
ports are excluded. Missing receiver routes or conflicting port ownership reject
compilation before apply. Backend acknowledgement queues dependent relay
reconciliation. Existing assignment ownership remains on the physical server;
API topology projects the actual ingress relay and physical hop separately.
Relay interface traffic is operational telemetry, not an additional billing meter.

Canary upgrades must preserve the agent generation, forwarding rules and listener
health. Keep a private binary/environment backup and a controller update hold
until the candidate is published as a normal agent release. An agent restart does
not require restarting customer containers. Never use a customer relay as a canary
for a new Xray core.

## nftables and inventory retry portability

Agent schema verification consumes numeric `nft -j` expressions, so the mask 63
is equivalent to the textual presentation `0x3f`. Missing protocol rules fail;
empty port sets are valid for an idle server. Panel retry backoff uses portable
SQL `CASE`, avoiding PostgreSQL's incompatible scalar `min()` call.

## Outbound attribution boundary

Normal Xray access logs contain the authenticated user and destination, **not**
the outbound socket or public NAT port. Client source ports and ingress relay
ports must never be presented as Xray egress ports.

The opt-in direct/freedom audit hook emits `O3_SOCKET` JSON after a successful authenticated
TCP outbound dial or per-destination UDP write. It records the actual local/remote socket, user email,
inbound tag, process identity and Xray session ID. It does not inspect payloads
or emit credentials. `ops/tools/xray-socket-audit/build.py` builds a pinned,
version-matched core; `XRAY_O3_SOCKET_AUDIT=1` enables its hook. Unsupported
versions fail build admission. Keep the original core for rollback.

`o3-conntrack-raw` streams kernel NEW/UPDATE/DESTROY metadata into a private,
bounded JSONL file. The agent tails it only when `O3_CONNTRACK_RAW_PATH` is set.
Install `conntrack` and the supplied systemd unit explicitly on the canary first.
The helper performs no interpretation, policy decisions or user attribution.
The existing durable gzip spool, byte-preserving controller archive and ordered
background parser carry both sources. The helper keeps at most two 32 MiB files;
spool pressure, rotation and kernel ENOBUFS can cause gaps, which must be monitored.
This is evidence collection, not a guarantee that every connection is captured.

The controller joins the complete local/remote socket tuple in the same server boot
within two seconds. Multiple NAT identities, duplicate socket claims or missing
records remain unresolved. Correlated results include the public IP/port and
kernel conntrack ID. Root-only endpoints:

- `GET /api/v1/admin/access-evidence` includes per-record attribution.
- `GET /api/v1/admin/access-evidence/outbound` accepts `public_ip`, `public_port`,
  `start_ms`, `end_ms` and an optional bounded `limit`. Searches are audited.

A captured match is connection evidence, not evidence of BitTorrent or a
particular downloaded work. Historic uninstrumented traffic cannot be recovered.
UDP wildcard sockets are resolved only against their captured namespace interface
addresses and a unique kernel tuple. Encrypted multi-hop egress and external provider
NAT still require instrumentation at the actual egress; they cannot be inferred
from an ingress relay or destination alone. Do not claim fleet-wide attribution
until the TCP/UDP NAT canaries and each version-matched rollout have passed.

## Stock panel scan recovery

A missing O3 projection endpoint on a stock PasarGuard panel now falls back to
its scoped native core API. Each response is limited to 32 MiB and immediately
projected through the same client/secret allowlist. Only sanitized topology is
cached for at most 60 seconds for fingerprints; explicit inventory scans fetch
fresh data. Authentication failures, server errors, incomplete projections and
oversized responses still fail rather than publishing empty inventory.
Terminal scan jobs no longer leave their older inventory head permanently in
`fetching`; active jobs and independently started newer scans remain protected.
Relay probes use a smaller concurrency and a remote-network timeout budget;
physical servers retain their existing local-listener probe behavior.

## UDP capture and staged activation

The version-matched hook now records successful authenticated UDP writes at their
actual destination, after upstream resolution and final policy checks. It records
one metadata sample per writer/destination per 15 seconds, with at most 256
bookkeeping entries per writer. Payload bytes are never recorded. A wildcard bind
also records the socket namespace's interface addresses; the controller requires
exactly one matching kernel tuple among those addresses. No unique match means
no verified attribution. A UDP evidence sample proves the sampled datagram path,
not every packet of a long-lived association.

`stage_worker_socket_audit.py` checks each worker's running core version against
immutable, content-addressed artifacts. `apply_worker_socket_audit.py` requires
an explicit O3 registration, a healthy receiver and exact baseline equivalence;
it changes one container at a time under the existing server writer lease.
Listener convergence is checked after replacement, and a failed candidate is
rolled back. DNS and route assignments are unchanged. The rollback snapshot
retains the original core mount and all original settings privately.

Capture survives desired-state rebuilds for selected workers. Root-owned
`outbound_socket_audit_profiles` may explicitly approve image profiles per server
for replacements/new workers only after that server's canary and rollout pass.
Do not approve a server-wide profile while only testing a single worker.


## Evidence retention and rebuilding

The access and NAT indexes share one admission budget and evict oldest records
across both tables. A new NAT row must not be preferentially discarded to retain
older access rows. Raw gzip files remain unchanged when indexes are compacted.
`python -m ops.scripts.reindex_socket_evidence --server ID --minutes 15` verifies
archive digests and idempotently restores only socket/NAT evidence, within bounded
file/time limits. It does not move ingest cursors or replay connection/billing
counters. Missing evidence beyond the configured archive/index budgets is never
presented as proof that a user was inactive.

The derived NAT index now stores a connection lifetime, not every kernel state
transition. Events within an archived batch are compacted by exact tuple and
conntrack identity; subsequent updates extend that lifetime. A NEW after closure
creates a separate generation, and overlapping generations remain ambiguous.
Public-port searches can therefore locate the authenticated socket during an
observed established lifetime as well as at connection creation. Unseen intervals
or absent user records still cannot be inferred. This compaction never changes
the archived gzip, delivery sequence, or billing counters.

Kernel lifetime persistence uses bounded batches: one indexed fetch for the
batch's flow keys, then pipelined inserts/updates in the same transaction as the
ingest cursor and evidence budget. The single-record replay path delegates to
the same implementation. This avoids a database round trip for every state
event while retaining atomic quota rejection and idempotent replay.

Authenticated access rows also use a single pipelined insert per batch, sharing
one allowlisted row encoder with single-record callers. Raw replay processes at
most four independent PostgreSQL streams concurrently. The archive's process lock
covers selection through completion, and only the oldest pending batch per stream
is selected; a failure therefore still blocks later records for that stream.
SQLite replay remains serial. Cursor advancement, evidence admission and usage
aggregates remain in their original per-stream transaction.
Each selected stream may replay a bounded serial window (eight batches in the
background worker, 64 total selected batches). Failure stops that window at its
first failed batch. Selection ranks by sequence before receipt time, so retries
or reordered uploads cannot bypass an earlier batch. PostgreSQL NAT lookups
explicitly include `flow_key<>''`, making their partial index eligible even for
large parameter lists; without it PostgreSQL may scan the full evidence table.
CPU-heavy checksum verification, gzip decoding and raw parsing run in at most two
spawned parser processes on PostgreSQL deployments. They receive archive paths
and digests, return only stream identity and parsed records, and never open
application databases. The parent retains the archive lock, per-stream ordering,
transactions, quota and failure/retry decisions. Broken parser pools are recreated
on the next replay; no cursor or archive acknowledgement is advanced on failure.
Repeated kernel IP validation uses a cardinality- and key-length-bounded cache;
canonicalization and public-address checks retain the same strict validation.
PostgreSQL retention/quota cleanup claims candidates with `FOR UPDATE SKIP LOCKED`.
Rows currently being updated by ingestion remain for a later bounded pass, avoiding
cleanup/ingestion lock cycles without discarding raw batches or weakening quota
admission. `python -m ops.scripts.verify_evidence_cleanup` exercises two concurrent
connections in a new isolated schema, checks locked-row preservation and quota
consistency, then removes that schema. It never deletes production evidence.

## Native supervisor compatibility

Container environment flags and Docker output alone do not establish capture:
Marzban can replace the core environment, and native supervisors can discard core
stderr. File-sink profiles (`sink_version: 1`) explicitly bind each worker's private
`/var/lib/o3-agent/socket-raw/<container>` to `/run/o3-socket-audit`. The audited core
uses that mount as its opt-in signal and writes wrapped original metadata directly
to `events.jsonl`, retaining at most two 32 MiB generations. Capture I/O failures
must never stop proxy service. No payloads, UUIDs or private keys are recorded.

The agent advertises `xray-private-socket-source-v1`, registers a separate durable
cursor (`<container>:socket-audit`) while retaining the actual panel/container
identity, and forwards original file records through the same gzip spool/archive.
An unread retained inode is drained before its replacement, even across batches.
More rotations than the retained generations can still cause gaps during prolonged
capture outages. The controller never treats missing evidence as proof of no use.

Activation requires that agent capability and checks actual source discovery after
listener convergence. Old approved profiles do not implicitly acquire file mounts.
Explicit sink profiles and mounts survive desired-state rebuilds without spreading
to unrelated workers. Peer-pattern review accepts socket-only metadata when native
access output is unavailable; it uses the larger individual source count rather
than adding duplicate access/socket copies. These remain review leads, not proof
of content or an automatic suspension policy.

Core metadata emission uses a bounded, nonblocking queue (4,096 records, each at
most 8 KiB). A slow/full log filesystem cannot hold a proxy dial behind capture
writes or rotation fsync. Queue/write loss is reported as `O3_CAPTURE_GAP` records
when the sink recovers; controller Admin evidence status reports retained gap
records and dropped-sample lower bounds. Gaps are never counted as user traffic
or peer-port activity. Unflushed metadata can still be lost if a core process dies.
The file sink and its error path are tested with a stripped environment, discarded
and closed stderr, I/O failure, rotation, and queue overflow on both pinned cores.
Explicitly staged worker artifacts take precedence over broad approved image
profiles during background rebuilds. Only the operator's `replace_existing`
activation path can change that pin; approving defaults cannot silently downgrade
or spread a partial upgrade. Rollback restores the preceding complete manifest.
Raw upload catch-up is sequential and bounded to four successful batches or
250 ms per upload tick. A failed/non-progressing request stops that burst, leaving
unacknowledged files intact. Quiet sources and legacy structured mode retain their
single-upload behavior. This removes the old two-batches/second catch-up ceiling
without concurrent requests, sequence reordering or collection starvation.

### Operational verification and lifecycle safety

The native-worker canary uses an existing Netping user and unchanged VMess
inbound. Tiny authenticated HTTP and DNS requests must produce TCP and UDP socket
records in the worker's private file, arrive through the normal agent gzip
archive with matching digests, and reverse-resolve uniquely from their public
IP/port through the controller. Manually inserting a canary archive does not
satisfy this gate. Missing or ambiguous kernel/socket evidence remains unresolved.
Ordinary access records do not consume the bounded socket-claim search window;
only actual socket-open claims for the destination port are considered.

A capture-discovery failure pauses activation without rolling back or restarting
an otherwise healthy worker. Service/listener convergence failures still restore
the preceding desired state. Parallel maintenance batches must use different
servers and different panels; a failure stops new admissions after existing work
finishes. Normal server writer leases and consecutive listener checks still apply.

Pre-auth attempt counters use `(client address, public destination port)` in both
initial creation and in-place updates. The schema gate rejects legacy three-field
attempt sets. Migration replaces only the observational `o3_edge` table; forwarding
and billing tables are separate. Opt-in `O3_TEST_NFT_NETNS=1` kernel tests exercise
counter-preserving updates and legacy migration inside disposable network
namespaces, retaining an unrelated forwarding sentinel table.

Managed ingress dependencies are included in server lifecycle checks even when
the stored placement points directly to physical backends. A relay serving those
assignments cannot be retired or deleted as if it had no customer routes.

Raw controller archives are not automatically deleted. The default compressed
archive budget is 8 GiB (`O3_RAW_ACCESS_MAX_BYTES`); exhaustion rejects admission
without ACK so agents retain unacknowledged batches. This is bounded buffering,
not unlimited retention: local spool and rotated source capacity remain finite.
Choose an explicit retention/storage policy before the controller budget fills.

Logging-only activations persist the verified receiver generation/hash, retaining
the previous panel-registration acknowledgement. This prevents a successful
maintenance generation from appearing as unacknowledged orchestration drift.
A registration subprocess that exits nonzero releases only its own exact
server/generation/operation claims through claim-token and epoch checks. Those
claims become failed/unverified, never committed. Live work and uncertain timeout
outcomes retain their fences. Claim tokens from child stdout are not copied into
the operation error summary.
