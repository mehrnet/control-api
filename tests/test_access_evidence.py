import json
import sqlite3

import pytest

from o3_controller.store import Store
from o3_controller import access_evidence as evidence


def event(sequence=1, timestamp=1_800_000_000_000):
    return {'sequence': sequence, 'observed_at_ms': timestamp,
            'panel_id': 'panel-a', 'container_name': 'worker', 'user_key': '42',
            'source_ip': '192.0.2.2', 'source_port': 49152,
            'destination': '198.51.100.8', 'destination_port': 51413,
            'network': 'tcp', 'outcome': 'accepted', 'api_token': 'never-store'}


def test_authenticated_tuple_survives_replay_and_aggregate_compaction(tmp_path):
    s = Store(tmp_path / 'test.db')
    e = event()
    for _ in range(2):
        s.ingest_access_log_batch('server', 'instance', 'boot', [e], 1, 1,
                                  e['observed_at_ms'] + 100)
    with s.connect() as db:
        result = evidence.search(db, zone_id='server', start_ms=e['observed_at_ms'],
                                 end_ms=e['observed_at_ms'] + 1)
        assert len(result['records']) == 1
        captured = result['records'][0]['event']
        assert captured['source_port'] == 49152
        assert captured['user_key'] == '42'
        assert 'api_token' not in captured
        assert captured['outbound_public_tuple_verified'] is False
        db.execute('DELETE FROM access_log_minute')
        assert db.execute('SELECT count(*) FROM access_session_evidence').fetchone()[0] == 1


def test_evidence_failure_rolls_back_cursor_and_aggregates(tmp_path, monkeypatch):
    s = Store(tmp_path / 'test.db')
    def fail(*args):
        raise sqlite3.OperationalError('disk full')
    monkeypatch.setattr(evidence, 'persist_batch', fail)
    with pytest.raises(sqlite3.OperationalError):
        s.ingest_access_log_batch('server', 'instance', 'boot', [event()], 1, 1, 100)
    with s.connect() as db:
        assert db.execute('SELECT count(*) FROM access_log_ingest_cursors').fetchone()[0] == 0
        assert db.execute('SELECT count(*) FROM access_log_minute').fetchone()[0] == 0


def test_retention_and_quota_are_explicit_and_incremental(tmp_path):
    s = Store(tmp_path / 'test.db')
    with s.connect() as db:
        for seq in range(1, 5):
            evidence.persist(db, 'server', 'instance', 'boot', event(seq, seq * 3_600_000), 1)
        evidence.reserve(db, 4, 1000)  # The production ingest transaction reserves inserted evidence.
        report = evidence.prune(db, now_ms=5 * 3_600_000, retention_hours=3,
                                max_rows=2, check_quota=True)
        assert report == {'evidence_expired_rows': 1, 'evidence_quota_removed_rows': 2}
        assert db.execute('SELECT count(*) FROM access_session_evidence').fetchone()[0] == 1


def test_search_scopes_server_user_and_time(tmp_path):
    s = Store(tmp_path / 'test.db')
    with s.connect() as db:
        for zone in ['a', 'b']:
            evidence.persist(db, zone, 'instance', 'boot', event(), 1)
        r = evidence.search(db, zone_id='a', start_ms=1_800_000_000_000,
                            end_ms=1_800_000_000_001, panel_id='panel-a', user_key='42')
        assert len(r['records']) == 1
        assert r['records'][0]['zone_id'] == 'a'
        with pytest.raises(ValueError):
            evidence.search(db, zone_id='a', start_ms=0, end_ms=86_400_001)


def test_peer_detection_is_heuristic_and_deduplicated(tmp_path):
    s = Store(tmp_path / 'test.db')
    with s.connect() as db:
        for seq in range(1, 201):
            e = event(seq)
            evidence.persist(db, 'server', 'instance', 'boot', e, 1)
            evidence.persist(db, 'server', 'instance', 'boot', e, 1)
        candidates = evidence.detect_peer_patterns(db, now_ms=1_800_000_000_001)
        assert candidates[0]['events'] == 200
        assert candidates[0]['confirmed_bittorrent'] is False
        assert candidates[0]['automatic_suspension'] is False


def test_alerts_survive_restart_and_no_destination_does_not_ack(tmp_path):
    s = Store(tmp_path / 'test.db')
    now = 1_800_000_000_001
    with s.connect() as db:
        for seq in range(1, 201):
            evidence.persist(db, 'server', 'instance', 'boot', event(seq), now)
        assert evidence.queue_alerts(db, now_ms=now) == 1
        assert evidence.queue_alerts(db, now_ms=now + 1000) == 0
    class Notifier:
        def publish_system(self, event_type, payload):
            assert event_type == 'access.abuse.suspected'
            assert payload['confirmed_bittorrent'] is False
            return {'deliveries': []}
    assert evidence.deliver_alerts(s, Notifier(), now_ms=now) == 0
    with s.connect() as db:
        row = db.execute('SELECT * FROM access_abuse_alerts').fetchone()
        assert row['status'] == 'pending'
        assert row['attempts'] == 1
        assert row['last_error']
    class Successful:
        def publish_system(self, *args):
            return {'deliveries': [{'status': 'success'}]}
    restarted = Store(tmp_path / 'test.db')
    assert evidence.deliver_alerts(restarted, Successful(), now_ms=now + 3_600_001) == 1
    assert evidence.deliver_alerts(restarted, Successful(), now_ms=now + 3_600_002) == 0


def test_disabled_evidence_does_not_prevent_existing_access_accounting(tmp_path):
    s = Store(tmp_path / 'test.db')
    s.save_access_log_settings({'evidence_enabled': False})
    result = s.ingest_access_log_batch('server', 'instance', 'boot', [event()], 1, 1, 100)
    assert result['ack_sequence'] == 1
    with s.connect() as db:
        assert db.execute('SELECT count(*) FROM access_session_evidence').fetchone()[0] == 0
        assert db.execute('SELECT sum(connection_count) FROM access_log_hourly_dest').fetchone()[0] == 1


def test_raw_evidence_retention_is_not_guaranteed_by_aggregate_settings(tmp_path):
    s = Store(tmp_path / 'test.db')
    settings = s.save_access_log_settings({'evidence_retention_hours': 168,
                                          'evidence_max_rows': 2000})
    assert settings['evidence_retention_hours'] == 168
    with s.connect() as db:
        current = evidence.status(db)
        assert current['public_egress_correlation_available'] is False
        assert current['retention_guaranteed'] is False
    for data in [{'evidence_retention_hours': 169}, {'evidence_max_rows': 999}]:
        with pytest.raises(ValueError):
            s.save_access_log_settings(data)


def test_investigation_endpoints_reject_unauthenticated_requests(tmp_path):
    from fastapi.testclient import TestClient
    from o3_controller.app import create_app
    from o3_controller.config import Settings
    config = Settings(root_uuid='00000000-0000-4000-8000-000000000777',
                      database_path=tmp_path / 'api.db', scan_interval_seconds=0,
                      panels=(), public_url='https://example.test', controller_cidrs='127.0.0.1/32',
                      account_id='account1', account_secret='A' * 43)
    client = TestClient(create_app(config))
    prefix = '/' + config.root_uuid + '/api/v1/admin/access-evidence'
    for path in ['', '/status', '/alerts', '/peer-patterns', '/outbound']:
        response = client.get(prefix + path,
                              params={'zone_id': 's', 'start_ms': 1, 'end_ms': 2, 'public_ip':'8.8.8.8', 'public_port':443})
        assert response.status_code in (401, 403)


def test_hard_evidence_budget_rolls_back_batch_and_allows_retry_after_cleanup(tmp_path):
    s = Store(tmp_path / 'test.db')
    s.save_access_log_settings({'evidence_max_rows': 1000})
    now = event()['observed_at_ms']
    first = [event(seq) for seq in range(1, 1001)]
    s.ingest_access_log_batch('s', 'i', 'b', first, 1, 1000, now)
    with pytest.raises(evidence.EvidenceCapacityError):
        s.ingest_access_log_batch('s', 'i', 'b', [event(1001)], 1001, 1001, now)
    with s.connect() as db:
        assert db.execute('SELECT last_sequence FROM access_log_ingest_cursors').fetchone()[0] == 1000
        assert db.execute('SELECT retained_rows FROM access_evidence_budget').fetchone()[0] == 1000
        assert db.execute('SELECT count(*) FROM access_session_evidence').fetchone()[0] == 1000
        evidence.prune(db, now_ms=now, retention_hours=72, max_rows=1000, check_quota=True)
    s.ingest_access_log_batch('s', 'i', 'b', [event(1001)], 1001, 1001, now)
    with s.connect() as db:
        assert db.execute('SELECT last_sequence FROM access_log_ingest_cursors').fetchone()[0] == 1001
        assert db.execute('SELECT retained_rows FROM access_evidence_budget').fetchone()[0] <= 1000


def test_batch_evidence_pipelines_once_and_replay_preserves_row_budget(tmp_path):
    s = Store(tmp_path / 'batch.db')
    class CountingDB:
        def __init__(self, db):
            self.db = db
            self.calls = 0
        def executemany(self, sql, rows):
            self.calls += 1
            return self.db.executemany(sql, rows)
    events = [event(sequence) for sequence in range(1, 1001)]
    with s.connect() as db:
        counted = CountingDB(db)
        assert evidence.persist_batch(counted, 's', 'i', 'b', events, 1) == 1000
        assert counted.calls == 1
        assert evidence.persist_batch(counted, 's', 'i', 'b', events, 1) == 0
        assert counted.calls == 2
        assert db.execute('SELECT count(*) FROM access_session_evidence').fetchone()[0] == 1000
        payload = db.execute('SELECT event_json FROM access_session_evidence LIMIT 1').fetchone()[0]
        assert 'never-store' not in payload


def test_peer_review_uses_socket_metadata_when_native_access_output_is_absent(tmp_path):
    s = Store(tmp_path / 'socket-only.db')
    rows = [{**event(seq), 'kind':'xray_socket_open', 'outcome':'xray_socket_open'} for seq in range(1, 211)]
    with s.connect() as db:
        evidence.persist_batch(db, 'server', 'i', 'b', rows, 1)
        candidate = evidence.detect_peer_patterns(db, now_ms=1_800_000_000_001)[0]
        assert candidate['events'] == 210
        assert candidate['evidence_source'] == 'authenticated_outbound_socket'
        assert candidate['automatic_suspension'] is False


def test_peer_review_never_sums_access_and_socket_copies_of_the_same_activity(tmp_path):
    s = Store(tmp_path / 'duplicate-source.db')
    with s.connect() as db:
        evidence.persist_batch(db, 'server', 'i', 'b', [event(seq) for seq in range(1,151)], 1)
        evidence.persist_batch(db, 'server', 'i', 'b', [{**event(seq), 'kind':'xray_socket_open', 'outcome':'xray_socket_open'} for seq in range(151,301)], 1)
        assert evidence.detect_peer_patterns(db, now_ms=1_800_000_000_001) == []
