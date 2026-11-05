"""Durable authenticated Xray evidence; never imply an outbound NAT identity."""
from __future__ import annotations

import json
import hashlib
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS access_session_evidence (
 zone_id TEXT NOT NULL, instance_id TEXT NOT NULL, boot_id TEXT NOT NULL,
 sequence BIGINT NOT NULL, observed_at_ms BIGINT NOT NULL,
 received_at_ms BIGINT NOT NULL, panel_id TEXT NOT NULL, user_key TEXT NOT NULL,
 container_name TEXT NOT NULL, destination_port INTEGER NOT NULL,
 outcome TEXT NOT NULL, event_json TEXT NOT NULL,
 PRIMARY KEY(zone_id,instance_id,boot_id,sequence)
);
CREATE INDEX IF NOT EXISTS access_evidence_time ON access_session_evidence(observed_at_ms);
CREATE INDEX IF NOT EXISTS access_evidence_user ON access_session_evidence(panel_id,user_key,observed_at_ms);
CREATE INDEX IF NOT EXISTS access_evidence_server ON access_session_evidence(zone_id,observed_at_ms);
CREATE INDEX IF NOT EXISTS access_evidence_socket ON access_session_evidence(zone_id,observed_at_ms) WHERE outcome='xray_socket_open';
CREATE INDEX IF NOT EXISTS access_evidence_gap ON access_session_evidence(observed_at_ms) WHERE outcome='xray_capture_gap';
CREATE TABLE IF NOT EXISTS access_abuse_alerts (
 alert_id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, panel_id TEXT NOT NULL,
 user_key TEXT NOT NULL, observed_at_ms BIGINT NOT NULL, payload_json TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
 next_attempt_ms BIGINT NOT NULL DEFAULT 0, last_error TEXT,
 claim_until_ms BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS access_abuse_alerts_pending
 ON access_abuse_alerts(status,next_attempt_ms);
CREATE TABLE IF NOT EXISTS access_evidence_budget (
 budget_id TEXT PRIMARY KEY, retained_rows BIGINT NOT NULL
);
INSERT INTO access_evidence_budget(budget_id,retained_rows)
 SELECT 'global',count(*) FROM access_session_evidence WHERE 1=1
 ON CONFLICT(budget_id) DO NOTHING;


"""


class EvidenceCapacityError(RuntimeError):
    """Backpressure preserves unacknowledged evidence in the agent spool."""


def reserve(db: Any, inserted: int, maximum: int) -> None:
    if inserted and not db.execute(
        """UPDATE access_evidence_budget SET retained_rows=retained_rows+?
           WHERE budget_id='global' AND retained_rows+?<=?""",
        (inserted, inserted, maximum),
    ).rowcount:
        raise EvidenceCapacityError('Authenticated evidence row budget reached; retry after retention cleanup')


def initialize(db: Any) -> None:
    from .outbound_attribution import initialize as initialize_outbound
    initialize_outbound(db)
    for statement in SCHEMA.split(';'):
        if statement.strip():
            db.execute(statement)


def persist(db: Any, zone_id: str, instance_id: str, boot_id: str,
            event: dict[str, Any], received_at_ms: int) -> int:
    """Run inside the ingest cursor transaction: failure must prevent ACK."""
    if event.get('kind') == 'conntrack_nat':
        from .outbound_attribution import persist as persist_nat
        return persist_nat(db, zone_id, instance_id, boot_id, event)
    return persist_batch(db, zone_id, instance_id, boot_id, [event], received_at_ms)


def persist_batch(db: Any, zone_id: str, instance_id: str, boot_id: str,
                  events: list[dict[str, Any]], received_at_ms: int) -> int:
    """Pipeline authenticated evidence writes; cursor and quota remain atomic."""
    if len(events) > 2000:
        raise ValueError('access evidence batch exceeds admission limit')
    rows = [_evidence_row(zone_id, instance_id, boot_id, event, received_at_ms)
            for event in events if (event.get('user_key') or event.get('kind')=='xray_capture_gap') and event.get('kind') != 'conntrack_nat']
    if not rows:
        return 0
    return db.executemany(
        """INSERT INTO access_session_evidence
        (zone_id,instance_id,boot_id,sequence,observed_at_ms,received_at_ms,
         panel_id,user_key,container_name,destination_port,outcome,event_json)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING""", rows,
    ).rowcount


def _evidence_row(zone_id, instance_id, boot_id, event, received_at_ms):
    # Explicit allowlist: no credentials or unbounded caller-provided objects.
    fields = ('observed_at_ms', 'panel_id', 'container_name', 'user_key',
              'inbound_tag', 'source_ip', 'source_port', 'public_port',
              'translated_source_port', 'destination', 'destination_port',
              'network', 'outcome', 'count', 'outbound_tag', 'kind', 'local_ip', 'local_port',
              'session_id', 'process_started', 'pid', 'local_addresses')
    clean = {key: event[key] for key in fields if key in event}
    for key, value in list(clean.items()):
        if isinstance(value, str):
            clean[key] = value[:255]
    clean['evidence_kind'] = 'authenticated_xray_access'
    clean['outbound_public_tuple_verified'] = False
    return (zone_id, instance_id, boot_id, int(event['sequence']),
            int(event['observed_at_ms']), received_at_ms,
            str(clean.get('panel_id') or ''), str(clean.get('user_key') or ''),
            str(clean.get('container_name') or ''), int(clean.get('destination_port') or 0),
            str(clean.get('outcome') or 'accepted'), json.dumps(clean, separators=(',', ':')))


def search(db: Any, *, zone_id: str, start_ms: int, end_ms: int,
           panel_id: str | None = None, user_key: str | None = None,
           limit: int = 100, after_ms: int | None = None) -> dict[str, Any]:
    if not zone_id or not 0 <= start_ms < end_ms or end_ms - start_ms > 86_400_000:
        raise ValueError('zone_id and a time window of at most 24 hours are required')
    if not 1 <= limit <= 500:
        raise ValueError('limit must be between 1 and 500')
    clauses = ['zone_id=?', 'observed_at_ms>=?', 'observed_at_ms<?']
    args: list[Any] = [zone_id, start_ms, end_ms]
    for column, value in [('panel_id', panel_id), ('user_key', user_key)]:
        if value is not None:
            clauses.append(column + '=?')
            args.append(value)
    if after_ms is not None:
        raise ValueError('timestamp-only pagination is unsafe; narrow the time window instead')
    rows = db.execute(
        'SELECT * FROM access_session_evidence WHERE ' + ' AND '.join(clauses)
        + ' ORDER BY observed_at_ms,instance_id,boot_id,sequence LIMIT ?',
        (*args, limit + 1),
    ).fetchall()
    items = []
    for row in rows[:limit]:
        record = dict(row)
        record['event'] = json.loads(record.pop('event_json'))
        from .outbound_attribution import correlate
        record['outbound_attribution'] = correlate(db, record)
        record['event']['outbound_public_tuple_verified'] = record['outbound_attribution']['verified']
        items.append(record)
    return {'records': items, 'truncated': len(rows) > limit,
            'outbound_public_tuple_available': any(r['outbound_attribution']['verified'] for r in items),
            'warning': 'Client source ports and relay NAT ports are not public Xray egress ports.'}


def prune(db: Any, *, now_ms: int, retention_hours: int, max_rows: int,
          check_quota: bool, skip_locked: bool = False) -> dict[str, int]:
    # Cleanup must not wait on an ingest transaction whose final quota update
    # can depend on us. Locked evidence remains eligible for the next pass.
    claim = ' FOR UPDATE SKIP LOCKED' if skip_locked else ''
    def remove(clause: str, args: tuple) -> int:
        return db.execute(
            """DELETE FROM access_session_evidence WHERE
            (zone_id,instance_id,boot_id,sequence) IN
            (SELECT zone_id,instance_id,boot_id,sequence FROM access_session_evidence
             WHERE """ + clause + ' ORDER BY observed_at_ms LIMIT 5000' + claim + ')', args,
        ).rowcount
    removed = remove('observed_at_ms<?', (now_ms - retention_hours * 3_600_000,))
    quota_removed = 0
    nat_removed = db.execute("""DELETE FROM outbound_nat_evidence WHERE (zone_id,instance_id,boot_id,sequence) IN
        (SELECT zone_id,instance_id,boot_id,sequence FROM outbound_nat_evidence WHERE observed_at_ms<? LIMIT 5000""" + claim + ')',
        (now_ms-retention_hours*3_600_000,)).rowcount
    removed += nat_removed
    if check_quota:
        budget = db.execute("SELECT retained_rows FROM access_evidence_budget WHERE budget_id='global'").fetchone()
        excess=max(0,int(budget[0] if budget else 0)-removed-max(1,int(max_rows*0.9)))
        # Both indexes share the budget. Evict chronologically across them;
        # prioritizing NAT removal would immediately erase new socket joins.
        for _ in range(40):
            if not excess:break
            batch=min(excess,5000)
            boundary=db.execute("""SELECT observed_at_ms FROM (
                SELECT observed_at_ms FROM (SELECT observed_at_ms FROM access_session_evidence
                    ORDER BY observed_at_ms LIMIT ?) AS access_candidates
                UNION ALL
                SELECT observed_at_ms FROM (SELECT observed_at_ms FROM outbound_nat_evidence
                    ORDER BY observed_at_ms LIMIT ?) AS nat_candidates
                ) AS candidates ORDER BY observed_at_ms LIMIT 1 OFFSET ?""",(batch,batch,batch-1)).fetchone()
            if not boundary:break
            freed=0
            for table in ('access_session_evidence','outbound_nat_evidence'):
                if freed>=batch:break
                count=db.execute('DELETE FROM '+table+""" WHERE (zone_id,instance_id,boot_id,sequence) IN
                    (SELECT zone_id,instance_id,boot_id,sequence FROM """+table+"""
                     WHERE observed_at_ms<=? ORDER BY observed_at_ms LIMIT ?""" + claim + ')',
                    (int(boundary[0]),batch-freed)).rowcount
                freed+=count
            if not freed:break
            quota_removed+=freed;excess-=freed
    if removed or quota_removed:
        db.execute("UPDATE access_evidence_budget SET retained_rows=CASE WHEN retained_rows>=? THEN retained_rows-? ELSE 0 END "
                   "WHERE budget_id='global'", (removed + quota_removed, removed + quota_removed))
    return {'evidence_expired_rows': int(removed),
            'evidence_quota_removed_rows': int(quota_removed)}


def detect_peer_patterns(db: Any, *, now_ms: int) -> list[dict[str, Any]]:
    """Heuristic leads for review, never protocol proof or automatic suspension."""
    rows = db.execute("""WITH evidence AS (
        SELECT zone_id,panel_id,user_key,
            SUM(CASE WHEN outcome='accepted' THEN 1 ELSE 0 END) AS access_events,
            SUM(CASE WHEN outcome='xray_socket_open' THEN 1 ELSE 0 END) AS socket_events
        FROM access_session_evidence WHERE observed_at_ms>=? AND user_key<>''
          AND outcome IN ('accepted','xray_socket_open')
          AND (destination_port BETWEEN 6881 AND 6999
               OR destination_port IN (51413,6969,1337))
        GROUP BY zone_id,panel_id,user_key), counts AS (
        SELECT *,CASE WHEN socket_events>access_events THEN socket_events ELSE access_events END AS events
        FROM evidence)
        SELECT *,CASE WHEN socket_events>=access_events THEN 'authenticated_outbound_socket'
                     ELSE 'authenticated_xray_access' END AS evidence_source
        FROM counts WHERE events>=200 ORDER BY events DESC LIMIT 50""",
        (now_ms-900_000,)).fetchall()

    return [{'zone_id': r['zone_id'], 'panel_id': r['panel_id'],
             'user_key': r['user_key'], 'events': int(r['events']), 'evidence_source': r['evidence_source'],
             'window_start_ms': now_ms - 900_000, 'window_end_ms': now_ms,
             'classification': 'peer_port_pattern', 'confirmed_bittorrent': False,
             'automatic_suspension': False} for r in rows]


def queue_alerts(db: Any, *, now_ms: int) -> int:
    added = 0
    for candidate in detect_peer_patterns(db, now_ms=now_ms):
        key = ':'.join(str(candidate[k]) for k in ('zone_id', 'panel_id', 'user_key'))
        key += ':' + str(now_ms // 3_600_000)
        alert_id = hashlib.sha256(key.encode()).hexdigest()
        added += db.execute(
            """INSERT INTO access_abuse_alerts
            (alert_id,zone_id,panel_id,user_key,observed_at_ms,payload_json)
            VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING""",
            (alert_id, candidate['zone_id'], candidate['panel_id'], candidate['user_key'],
             now_ms, json.dumps(candidate)),
        ).rowcount
    return int(added)


def deliver_alerts(store: Any, notifier: Any, *, now_ms: int) -> int:
    """Bound delivery retries; only one worker claims each pending alert."""
    with store.connect() as db:
        candidates = db.execute(
            """SELECT * FROM access_abuse_alerts WHERE status='pending'
               AND next_attempt_ms<=? AND claim_until_ms<=?
               ORDER BY observed_at_ms LIMIT 5""", (now_ms, now_ms),
        ).fetchall()
    delivered = 0
    for row in candidates:
        with store.connect() as db:
            claimed = db.execute(
                """UPDATE access_abuse_alerts SET claim_until_ms=?,attempts=attempts+1
                   WHERE alert_id=? AND status='pending' AND claim_until_ms<=?""",
                (now_ms + 300_000, row['alert_id'], now_ms),
            ).rowcount
        if not claimed:
            continue
        payload = json.loads(row['payload_json'])
        from .access_alert_context import enrich
        payload.update(alert_id=row['alert_id'], severity='warning')
        payload = enrich(store, payload)
        error = None
        try:
            result = notifier.publish_system('access.abuse.suspected', payload)
            logs = result.get('deliveries') or []
            if not logs or any(log.get('status') != 'success' for log in logs):
                error = 'No successful complete notification delivery; check system destinations'
        except Exception as exc:
            error = type(exc).__name__
        with store.connect() as db:
            db.execute(
                """UPDATE access_abuse_alerts SET status=?,next_attempt_ms=?,
                   last_error=?,claim_until_ms=0 WHERE alert_id=? AND claim_until_ms=?""",
                ('pending' if error else 'delivered', now_ms + 3_600_000,
                 error, row['alert_id'], now_ms + 300_000),
            )
        delivered += int(error is None)
    return delivered


def status(db: Any) -> dict[str, Any]:
    oldest = db.execute('SELECT observed_at_ms FROM access_session_evidence '
                        'ORDER BY observed_at_ms LIMIT 1').fetchone()
    newest = db.execute('SELECT observed_at_ms FROM access_session_evidence '
                        'ORDER BY observed_at_ms DESC LIMIT 1').fetchone()
    pending = db.execute("SELECT count(*) FROM access_abuse_alerts WHERE status='pending'").fetchone()
    budget = db.execute("SELECT retained_rows FROM access_evidence_budget WHERE budget_id='global'").fetchone()
    captured = db.execute("SELECT EXISTS(SELECT 1 FROM access_session_evidence WHERE outcome='xray_socket_open') AND EXISTS(SELECT 1 FROM outbound_nat_evidence)").fetchone()[0]
    gaps=db.execute("SELECT event_json,observed_at_ms FROM access_session_evidence WHERE outcome='xray_capture_gap' ORDER BY observed_at_ms DESC LIMIT 1001").fetchall()
    dropped=sum(int(json.loads(row['event_json']).get('count') or 0) for row in gaps[:1000])
    return {'retained_rows': int(budget[0]) if budget else None,
            'retained_capture_gaps':min(len(gaps),1000),'retained_dropped_socket_samples_at_least':dropped,
            'last_capture_gap_ms':int(gaps[0]['observed_at_ms']) if gaps else None,
            'capture_gap_history_truncated':len(gaps)>1000, 'oldest_event_ms': int(oldest[0]) if oldest else None,
            'newest_event_ms': int(newest[0]) if newest else None,
            'pending_alerts': int(pending[0]),
            'authenticated_access_durable': True,
            'public_egress_correlation_available': bool(captured),
            'public_egress_protocols': ['tcp','udp'], 'capture_coverage_guaranteed': False,
            'retention_guaranteed': False}
