import pytest

from o3_controller.zone_dns import ZoneDNSManager, ZoneDNSError
from test_zone_dns import configured_store, register_zone


class RecordSets:
    def __init__(self):
        self.values = {}
        self.serial = 0
        self.fail = False

    def list_zones(self):
        return [{'id': 'cf', 'name': 'w4r.app'}]

    def records(self, zone, name):
        return [dict(r) for r in self.values.values() if r['name'] == name]

    def update_or_create_record(self, zone, record_id, value):
        if self.fail:
            raise RuntimeError('provider rejected write')
        created = record_id is None
        if created:
            matches = self.records(zone, value['name'])
            if len(matches) > 1:
                raise RuntimeError('ambiguous recovery')
            if matches:
                record_id = matches[0]['id']
                created = False
            else:
                return self.create_record(zone, value), True
        result = {'id': record_id, **value}
        self.values[record_id] = result
        return result, created

    def create_record(self, zone, value):
        self.serial += 1
        record_id = str(self.serial)
        if self.fail:
            raise RuntimeError('provider rejected write')
        result = {'id': record_id, **value}
        self.values[record_id] = result
        return result

    def delete_record(self, zone, record_id):
        self.values.pop(record_id, None)


def setup(tmp_path):
    store = configured_store(tmp_path)
    zone = register_zone(store, {'zone_id': 'sv1', 'role': 'physical',
                                'address': '192.0.2.1', 'api_url': 'http://192.0.2.1:30000'})
    cf = RecordSets()
    manager = ZoneDNSManager(store, client_factory=lambda *_: cf)
    manager.sync(zone)
    return store, zone, cf, manager


def test_multiple_addresses_survive_sync_and_bulk_then_remove(tmp_path):
    store, zone, cf, manager = setup(tmp_path)
    original_id = next(iter(cf.values))
    store.save_controller_setting('server_inbound_ipv4_addresses', {'sv1': ['192.0.2.1', '192.0.2.2']})
    rows = manager.sync(zone)
    assert len(rows) == 2
    assert original_id in cf.values
    result = manager.sync_many([zone], [])
    assert not result['failures'] and len(result['records']) == 2
    assert len(cf.values) == 2
    store.save_controller_setting('server_inbound_ipv4_addresses', {})
    result = manager.sync_many([zone], [])
    assert not result['failures'] and len(cf.values) == 1
    assert original_id in cf.values


def test_delete_removes_every_record_in_pool(tmp_path):
    store, zone, cf, manager = setup(tmp_path)
    store.save_controller_setting('server_inbound_ipv4_addresses', {'sv1': ['192.0.2.1', '192.0.2.2']})
    manager.sync(zone)
    assert manager.delete('sv1') == 2
    assert not cf.values and not store.zone_dns_records('sv1')


@pytest.mark.parametrize('value', [[], ['192.0.2.2'], ['192.0.2.1', '::1'], '192.0.2.1'])
def test_invalid_pool_never_changes_dns(tmp_path, value):
    store, zone, cf, manager = setup(tmp_path)
    before = dict(cf.values)
    store.save_controller_setting('server_inbound_ipv4_addresses', {'sv1': value})
    with pytest.raises(ZoneDNSError):
        manager.sync(zone)
    assert cf.values == before


def test_failed_add_retains_existing_record_and_tracking(tmp_path):
    store, zone, cf, manager = setup(tmp_path)
    before = dict(cf.values)
    tracking = store.zone_dns_records('sv1')
    store.save_controller_setting('server_inbound_ipv4_addresses', {'sv1': ['192.0.2.1', '192.0.2.2']})
    cf.fail = True
    with pytest.raises(ZoneDNSError):
        manager.sync(zone)
    assert cf.values == before
    assert [(r['record_id'], r['content']) for r in store.zone_dns_records('sv1')] == [
        (r['record_id'], r['content']) for r in tracking]


def test_existing_single_record_schema_is_migrated_without_data_loss(tmp_path):
    import sqlite3
    from o3_controller.zone_dns_schema import migrate_record_identity
    db = sqlite3.connect(tmp_path / 'old.sqlite3')
    db.execute('''CREATE TABLE o3_zone_dns_records (
        zone_id TEXT NOT NULL,fqdn TEXT NOT NULL,cloudflare_zone_id TEXT NOT NULL,
        record_id TEXT NOT NULL,record_type TEXT NOT NULL,content TEXT NOT NULL,
        created_at TEXT NOT NULL,updated_at TEXT NOT NULL,PRIMARY KEY(zone_id,fqdn))''')
    row = ('sv1', 'n-test.o3.w4r.app', 'cf', 'first', 'A', '192.0.2.1', 'now', 'now')
    db.execute('INSERT INTO o3_zone_dns_records VALUES (?,?,?,?,?,?,?,?)', row)
    migrate_record_identity(db, postgres=False)
    migrate_record_identity(db, postgres=False)
    db.execute('INSERT INTO o3_zone_dns_records VALUES (?,?,?,?,?,?,?,?)',
               (*row[:3], 'second', 'A', '192.0.2.2', 'now', 'now'))
    assert db.execute('SELECT count(*) FROM o3_zone_dns_records').fetchone()[0] == 2
    db.close()
