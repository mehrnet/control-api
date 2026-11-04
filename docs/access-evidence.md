# Authenticated connection evidence

The controller preserves authenticated Xray access events in
`access_session_evidence`, independently of hourly aggregation. An evidence
write and its ingest acknowledgement commit together. An unavailable evidence
store causes the durable agent spool to retry, rather than silently advancing
the cursor. Events are deduplicated by server, instance, boot and sequence.
Only explicitly allowed metadata fields are saved; no credentials or payloads.

## Evidence boundaries

`source_ip:source_port` is the incoming client's endpoint. `destination` can
be a hostname rather than a resolved address. `translated_source_port` describes
sampled relay forwarding when provided; it is **not** an authenticated Xray
public outbound socket mapping. Every archived access event explicitly reports
`outbound_public_tuple_verified: false`. These records cannot establish a torrent
infohash or identify a complained-of download conclusively.

Complete public egress attribution still needs agent-side instrumentation that
joins authenticated Xray sessions to actual outbound sockets and subsequent
SNAT translations, including UDP, IPv6, multiplexing, port reuse and multi-hop
paths. Do not infer this join from timestamps or destination ports alone.

## Configuration and bounded retention

The existing root access-log settings API accepts:

- `evidence_enabled`: default true.
- `evidence_retention_hours`: default 72, range 1–168.
- `evidence_max_rows`: default 1,000,000, range 1,000–10,000,000.

The row budget is an incremental maintenance target, not a strict byte quota
or a guaranteed 72-hour history. The compiler removes at most 1,000 expired
rows and 1,000 over-budget rows per pass. Under sustained load, operators must
monitor database growth and provision adequate capacity; the row ceiling can
be temporarily exceeded while cleanup catches up. Quota/expiry deletion counts
are present in access-log compiler health details. Existing aggregates retain
their separate retention settings.

## Root investigation APIs

All paths are relative to the configured API prefix:

- `GET /api/v1/admin/access-evidence?zone_id=...&start_ms=...&end_ms=...`
  searches at most 24 hours, with optional `panel_id`, `user_key` and `limit`
  (1–500). `truncated=true` requires narrowing the query. Evidence reads are
  audited. No timestamp-only pagination that could silently skip tied events.
- `GET /api/v1/admin/access-evidence/peer-patterns` reports heuristic leads.
- `GET /api/v1/admin/access-evidence/alerts` shows recent alerts and delivery
  failures, including missing notification destinations.

Every approximately 10 minutes (the compiler quota interval), the detector
looks for 200 or more authenticated accepted events within 15 minutes to
ports 6881–6999, 51413, 6969 or 1337. These are review hints, not proof of
BitTorrent. It does not suspend accounts. Numeric log keys are explicitly
identified as log IDs; investigators must resolve them through the panel API.

Alerts are stored durably, deduplicated per server/panel/user/hour and sent
through existing system notification destinations with event type
`access.abuse.suspected`. Destinations must subscribe to that event or the
wildcard. Their templates should include `{message}`. Missing/failed delivery
stays pending and retries hourly; successful deliveries are recorded. Delivery
is at-least-once: a crash after Telegram accepts a message but before the
controller commits can cause a repeated message. Per-alert claims prevent
concurrent compiler replicas from normally sending the same alert.

## Rollout

This is an additive controller migration; agents and panel containers need no
restart for authenticated evidence collection. Test SQLite and PostgreSQL
semantics, then stage the controller deployment and monitor ingest latency,
spool pressure, evidence growth and compiler health before fleet promotion.
No production deployment or automatic suspension is implied by this document.
