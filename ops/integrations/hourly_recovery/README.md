# Recover missing hourly CDN accounting

This is an operator-run compatibility repair for the old controller, not another
live meter. It captures and seals native panel API evidence, computes conservative
hourly corrections, and sends them through the existing canonical traffic store
and bonus-first customer reconciliation. It does not change panels or agents.

## Scope and evidence

The earliest `panel.bcdn-inbound.add` audit event defines each panel's boundary.
On the current fleet these are November 8, 2026, 09:06–09:08 UTC. Only matching
CDN worker container registrations on CDN ingress servers are eligible. Ownership
uses `(panel_id, remote_node_id, zone_id)`, never display names. Other workers,
master-panel traffic, tunnel workers and non-O3 nodes are excluded.

PasarGuard exposes `/api/node/usage` with native hourly/minute records. Marzban
exposes `/api/nodes/usage`; its inclusive end bound requires querying through the
last millisecond before the next hour to avoid counting boundary rows twice.
Its native `NodeUsage` table is hourly: the incomplete introductory hour cannot
be reconstructed from that endpoint. PasarGuard's introductory partial hour is
queried at minute resolution beginning after the audited introduction. The first
partial minute is omitted rather than estimated. No later partial/open hour is
imported.

Production source inspection verified that both panel families record unmultiplied
Xray **outbound payload** statistics in these node history tables; user quota
coefficients are applied elsewhere. Do not divide or multiply this history by
customer quota ratios. Current routes use local workers and kernel country exits;
these exits do not add a second panel node to the path.

Each response, API window, stable ownership mapping and introduction event is
retained privately as JSON. SHA-256 seals it. The plan includes missing-source
errors; errors block application. Existing applied evidence directories cannot
be overwritten by a new plan.

KOVIRA's native PostgreSQL schema has cumulative inbound/client/node counters,
but no hourly traffic history table. It is explicitly excluded from historical
hourly recovery; cumulative totals cannot justify invented hourly allocations.
Its current CDN traffic remains covered by the live receiver meters.

## Conservative accounting

For each panel/server/hour, calculate the positive difference between source
payload bytes and **all already recorded edge wire bytes**. Since wire bytes have
additional overhead, this is a lower-bound recovery, not a reconstruction of
unobserved overhead. Never reduce previously billed traffic.

Sampling boundaries can move bytes between adjacent hours. Cap the sum of hourly
corrections by the positive source-minus-recorded difference for the **whole
window on that panel/server**. This prevents an hourly surplus elsewhere in the
window from being billed again. Allocate that conservative budget chronologically
only to hours with a measured shortfall.

A unique `(panel_id, zone_id, hour_ms)` receipt makes application idempotent.
Changed evidence for an applied receipt requires explicit review. A new plan
skips applied hours, and includes their corrections in its recorded-byte baseline.
Application rejects a changed canonical hour instead of blindly adding a stale
plan. PostgreSQL leases serialize repair writers. The canonical panel row is
locked while applying corrections so its latest live timestamp cannot regress.

The existing ingestion path writes raw, rollup, meter and panel totals atomically
with the recovery receipt. `recovered-panel-hour` identifies historical points:
these are **hourly measurements**, not 12 invented five-minute samples. They are
stored at the end of their actual hour with a one-hour sample interval; consumers
must not interpret them as instantaneous five-minute peaks. The hourly receipt
table and raw samples preserve the actual evidence granularity. No packet counts
are invented. Only the total shortfall is recoverable: its RX/TX partition is an
accounting allocation using the native payload ratio, not independently measured
missing wire traffic per direction. The original directional evidence remains in
the recovery receipt. Existing financial reconciliation charges the incremental bytes
once at $1.25/decimal TB. Repeated repair runs may reconcile new *live* usage but
never add the historical correction a second time.

## Run and inspect

Install `model.py`, `plan.py`, `apply.py` together in the active controller container.
Set `RECOVERY_ROOT` to a new private directory under `/app/data/` and run `plan.py`.
Review `plan.json` and the source artifacts. Run `apply.py netping` for the
non-customer canary, then `apply.py` for all supported panels. Rerunning `apply.py`
against the same directory must report zero additional historical bytes.

`before-apply.json` retains original canonical totals, wallet/checkpoint snapshots
and earlier recovery receipts. The database keeps per-hour source counters,
recorded bytes, correction amounts, node IDs and source hashes. Audit events and
worker health `cdn-hourly-recovery` retain the affected scope. Application reports
are persisted next to the evidence. Do not restore the entire old database to
undo a repair; concurrent real usage must be preserved.

The initial repair covers closed hours before the new CDN meters were enabled.
Use a fresh evidence directory once the cutover hour closes to recover its
unmetered portion; existing corrections are excluded automatically. Continuous
30-second receiver accounting and per-minute financial reconciliation remain the
normal production path.

Tests: `PYTHONPATH=legacy python3 -m unittest discover -s ops/integrations/hourly_recovery -p 'test_*.py'`.
