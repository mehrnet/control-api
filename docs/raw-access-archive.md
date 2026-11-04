# Raw access delivery

The controller retains each authenticated gzip upload byte for byte in
`data/access-raw/*.json.gz` before returning an archive acknowledgement.
`catalog.sqlite3` holds receipt/checksum/replay state; it is not the access index.
Files are fsynced, renamed atomically, and the directory and receipt transaction
are made durable before acknowledgement. A crash between file publication and
receipt commit is recovered by the agent's retry. Conflicting sequence replays
are rejected rather than overwriting evidence.

A separate controller worker replays archived batches into the existing access
index. Only the controller interprets Docker/Xray access text. Unmatched Docker
lines remain in the archive. Per-stream ordering, a process-shared file lock,
and the transactional index sequence cursor prevent concurrent or duplicate
replay. A failed batch blocks later batches for that stream and remains retained.
The root-only `/api/v1/admin/access-raw/status` endpoint reports queue depth,
compressed size and failures.

Updated agents receive `raw_records: true` and send version-2 batches containing
original Docker JSON lines with container/panel metadata. Legacy version-1
queued uploads remain accepted and archived, but cannot recover text that old
agents already discarded. Existing edge-counter telemetry is preserved.

Unacknowledged raw agent batches are not evicted by age/priority or collection
disable. Collection pauses at its spool budget. Docker log rotation during a
longer outage can still lose unread source data: this is not unlimited storage.
The archive defaults to an 8 GiB hard admission budget, configurable with
`O3_RAW_ACCESS_MAX_BYTES`. Full/unavailable archives return 503, leaving agent
batches queued. No automatic archive deletion is implemented; monitor capacity
and archive externally before removing anything. Backups must include both the
archive directory and its catalog. These are access-session records, not proof
of the public outbound socket tuple or BitTorrent content.

Rollout: deploy receiver/worker first while retaining published old agent
binaries; upgrade one server without customer assignments and verify raw receipt,
replay and Xray listeners before authorizing the remaining agent rollout.
