import gzip
import json
from unittest.mock import Mock

import pytest

from o3_controller.raw_access import RawArchive, decode
from o3_controller.raw_access_parser import parse_records


def batch(first=1, text=None):
    payload = dict(version=2, node_id='n', instance_id='i', boot_id='b',
                   first_sequence=first, last_sequence=first,
                   events=[dict(sequence=first, observed_at_ms=1234, panel_id='p',
                                container_name='x', raw_docker=json.dumps(dict(log=text or 'noise')))])
    return payload, gzip.compress(json.dumps(payload).encode())


def test_archive_exact_bytes_duplicate_and_conflict(tmp_path):
    archive = RawArchive(tmp_path)
    payload, body = batch()
    assert archive.accept(body, payload)['ack_sequence'] == 1
    assert next(tmp_path.glob('*.gz')).read_bytes() == body
    assert archive.accept(body, payload)['duplicate']
    with pytest.raises(ValueError, match='conflicting'):
        archive.accept(gzip.compress(json.dumps(payload).encode(), mtime=1), payload)


def test_background_replay_and_empty_records(tmp_path):
    archive = RawArchive(tmp_path)
    payload, body = batch()
    archive.accept(body, payload)
    store = Mock()
    assert archive.process(store) == 1
    assert archive.process(store) == 0
    assert store.ingest_access_log_batch.call_args.args[3] == []
    assert store.ingest_access_log_batch.call_args.kwargs == {'allow_empty': True}


def test_failure_preserves_archive_and_blocks_later_stream_batch(tmp_path):
    archive = RawArchive(tmp_path)
    for number in (1, 2):
        payload, body = batch(number)
        archive.accept(body, payload)
    store = Mock()
    store.ingest_access_log_batch.side_effect = RuntimeError('database unavailable')
    assert archive.process(store) == 0
    assert store.ingest_access_log_batch.call_count == 1
    assert len(list(tmp_path.glob('*.gz'))) == 2
    store.ingest_access_log_batch.side_effect = None
    assert archive.process(store) == 1
    assert archive.process(store) == 1


def test_parser_real_email_ipv6_and_protocol_prefix():
    payload, _ = batch(text='from tcp:[2001:db8::1]:1234 accepted tcp:example.org:443 [in >> out] email: 33536.real_user')
    event = parse_records(payload)[0]
    assert event['user_key'] == '33536.real_user'
    assert event['source_ip'] == '2001:db8::1'
    assert event['source_port'] == 1234
    assert event['inbound_tag'] == 'in'


def test_capacity_does_not_ack_or_create_archive(tmp_path, monkeypatch):
    archive = RawArchive(tmp_path)
    monkeypatch.setenv('O3_RAW_ACCESS_MAX_BYTES', '1')
    payload, body = batch()
    with pytest.raises(OSError):
        archive.accept(body, payload)
    assert not list(tmp_path.glob('*.gz'))


def test_expansion_is_bounded():
    with pytest.raises(ValueError, match='too large'):
        decode(gzip.compress(b' ' * (16 * 1024 * 1024 + 1)))


def test_derived_capacity_reclaims_index_without_losing_raw(tmp_path, monkeypatch):
    from o3_controller.access_evidence import EvidenceCapacityError
    archive = RawArchive(tmp_path)
    payload, body = batch()
    archive.accept(body, payload)
    store = Mock()
    store.ingest_access_log_batch.side_effect = EvidenceCapacityError('full')
    store.access_log_settings.return_value = dict(evidence_retention_hours=72, evidence_max_rows=1000)
    reclaim = Mock()
    monkeypatch.setattr('o3_controller.access_evidence.prune', reclaim)
    store.connect.return_value.__enter__ = Mock(return_value=Mock())
    store.connect.return_value.__exit__ = Mock(return_value=False)
    assert archive.process(store) == 0
    assert reclaim.call_count == 1
    assert archive.status()['pending'] == 1
    assert next(tmp_path.glob('*.gz')).read_bytes() == body


def test_parallel_replay_preserves_stream_order_and_global_exclusion(tmp_path):
    from threading import Barrier, Lock
    archive = RawArchive(tmp_path)
    for node in ('one', 'two'):
        for seq in (1, 2):
            payload, _ = batch(seq)
            payload['node_id'] = node
            archive.accept(gzip.compress(json.dumps(payload).encode()), payload)
    barrier, mutex = Barrier(2), Lock()
    seen = []
    class Store:
        is_postgres = True
        def ingest_access_log_batch(self, node, instance, boot, events, first, last, received, **kw):
            assert archive.process(self) == 0
            barrier.wait(timeout=5)
            with mutex:
                seen.append((node, first))
    store = Store()
    assert archive.process(store) == 2
    assert sorted(seen) == [('one', 1), ('two', 1)]
    assert archive.status()['pending'] == 2
    assert archive.process(store) == 2
    assert sorted(seen) == [('one', 1), ('one', 2), ('two', 1), ('two', 2)]
    assert archive.status()['pending'] == 0


def test_stream_windows_preserve_sequence_even_with_reordered_receipts(tmp_path):
    archive = RawArchive(tmp_path)
    for seq in (3, 2, 1):
        payload, body = batch(seq)
        archive.accept(body, payload)
    store = Mock(is_postgres=False)
    assert archive.process(store, limit=2, per_stream=8) == 2
    assert [call.args[4] for call in store.ingest_access_log_batch.call_args_list] == [1, 2]
    assert archive.process(store, limit=64, per_stream=8) == 1
    assert store.ingest_access_log_batch.call_args.args[4] == 3


def test_window_failure_never_advances_later_batches(tmp_path):
    archive = RawArchive(tmp_path)
    for seq in (1, 2, 3):
        payload, body = batch(seq)
        archive.accept(body, payload)
    store = Mock(is_postgres=False)
    store.ingest_access_log_batch.side_effect = [None, RuntimeError('offline')]
    assert archive.process(store, limit=64, per_stream=8) == 1
    assert store.ingest_access_log_batch.call_count == 2
    assert archive.status()['pending'] == 2
    store.ingest_access_log_batch.side_effect = None
    assert archive.process(store, limit=64, per_stream=8) == 2


def test_isolated_parser_rejects_corrupt_original_archive(tmp_path):
    from o3_controller.raw_access import _parsed_archive
    import hashlib
    payload, body = batch(text='from tcp:192.0.2.1:1234 accepted tcp:example.org:443 email: test')
    path = tmp_path / 'original.gz'
    path.write_bytes(body)
    identity, events = _parsed_archive(str(path), hashlib.sha256(body).hexdigest(), True)
    assert identity['node_id'] == 'n'
    assert events[0]['user_key'] == 'test'
    assert path.read_bytes() == body
    with pytest.raises(ValueError, match='checksum'):
        _parsed_archive(str(path), 'invalid-digest', True)


def test_broken_parser_pool_preserves_batch_and_resets_for_retry(tmp_path, monkeypatch):
    import o3_controller.raw_access as module
    from concurrent.futures.process import BrokenProcessPool
    archive = RawArchive(tmp_path)
    payload, body = batch()
    archive.accept(body, payload)
    pool = Mock()
    pool.submit.side_effect = BrokenProcessPool('parser exited')
    monkeypatch.setattr(module, '_PARSE_POOL', pool)
    store = Mock(is_postgres=True)
    assert archive.process(store) == 0
    assert module._PARSE_POOL is None
    assert archive.status()['pending'] == 1
    store.ingest_access_log_batch.assert_not_called()
    pool.shutdown.assert_called_once_with(wait=False, cancel_futures=True)


def test_native_capture_gap_is_visible_without_counting_it_as_user_activity(tmp_path):
    from o3_controller.store import Store
    from o3_controller import access_evidence
    text='O3_CAPTURE_GAP '+json.dumps(dict(version=1,kind='xray_capture_gap',count=7,observed_at_ms=1234,pid=1,process_started=1000))
    payload, _ = batch(text=text)
    events=parse_records(payload)
    assert len(events)==1 and events[0]['count']==7
    store=Store(tmp_path/'state.db')
    store.ingest_access_log_batch('n','i','b',events,1,1,1235)
    with store.connect() as db:
        report=access_evidence.status(db)
        assert report['retained_capture_gaps']==1
        assert report['retained_dropped_socket_samples_at_least']==7
        assert report['capture_coverage_guaranteed'] is False
        assert db.execute('SELECT count(*) FROM access_log_minute').fetchone()[0]==0
        assert access_evidence.detect_peer_patterns(db,now_ms=1235)==[]
