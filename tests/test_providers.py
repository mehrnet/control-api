import json

import pytest

from o3_controller.config import PanelConfig
from o3_controller.providers import ProviderRegistry
from o3_controller.store import Store


@pytest.fixture
def registry(tmp_path):
    store = Store(tmp_path / 'test.sqlite3')
    store.sync_panels(tuple(PanelConfig(id=i,name=i,base_url='http://localhost') for i in ('a','b')))
    with store.connect() as db:
        db.execute("UPDATE panel_registry SET dns_provider='cloudflare',dns_account_id='account',dns_api_token='private-token'")
    return ProviderRegistry(store)


def test_dry_run_and_idempotent_plaintext_migration(registry):
    before = registry.store.panel_dns_connection('a')
    assert registry.migrate_legacy()['unique_credentials'] == 1
    assert registry.list() == []
    assert registry.migrate_legacy(apply=True)['panels'] == ['a','b']
    providers = registry.list()
    assert len(providers) == 1
    assert providers[0]['panel_ids'] == ['a','b']
    assert 'private-token' not in json.dumps(providers)
    with registry.store.connect() as db:
        token = db.execute('SELECT api_token FROM domain_providers').fetchone()[0]
    assert token == 'private-token'
    assert registry.token(providers[0]['id']) == token
    assert registry.migrate_legacy(apply=True)['panels'] == []
    assert registry.store.panel_dns_connection('a') == before


def test_multi_account_links_and_unlink_does_not_reimport(registry):
    registry.migrate_legacy(apply=True)
    original = registry.list()[0]['id']
    new = registry.create({'name':'Second','account_id':'other','api_token':'another'})
    registry.link('a',new['id'])
    assert sum('a' in p['panel_ids'] for p in registry.list()) == 2
    registry.link('a',original,connected=False)
    registry.migrate_legacy(apply=True)
    assert 'a' not in next(p for p in registry.list() if p['id']==original)['panel_ids']


def test_different_tokens_same_account_are_not_silently_merged(registry):
    registry.migrate_legacy(apply=True)
    registry.create({'name':'Different scope','account_id':'account','api_token':'different'})
    assert len(registry.list()) == 2


def test_no_encryption_key_required(registry, monkeypatch):
    monkeypatch.delenv('O3_PROVIDER_ENCRYPTION_KEY', raising=False)
    registry.migrate_legacy(apply=True)
    assert registry.token(registry.list()[0]['id']) == 'private-token'


def test_discovery_is_read_only_and_failure_preserves_inventory(registry):
    registry.migrate_legacy(apply=True)
    pid = registry.list()[0]['id']
    class Client:
        def __init__(self, account, token):
            assert account == 'account' and token == 'private-token'
        def list_zones(self):
            return [{'id':'z','name':'EXAMPLE.COM.','status':'active'}]
    registry.client_factory = Client
    assert registry.discover(pid)[0]['name'] == 'example.com'
    class Broken(Client):
        def list_zones(self):
            raise RuntimeError('offline')
    registry.client_factory = Broken
    with pytest.raises(RuntimeError):
        registry.discover(pid)
    assert registry.domains(pid)[0]['present'] == 1


def test_invalid_links_fail(registry):
    with pytest.raises(ValueError):
        registry.link('a','missing')


def test_update_preserves_blank_token_and_rejects_account_move(registry):
    registry.migrate_legacy(apply=True)
    pid = registry.list()[0]['id']
    assert registry.update(pid, {'name':'Main','api_token':''})['name'] == 'Main'
    assert registry.token(pid) == 'private-token'
    registry.update(pid, {'api_token':'replacement'})
    assert registry.token(pid) == 'replacement'
    assert 'replacement' not in json.dumps(registry.list())
    with pytest.raises(ValueError, match='different account'):
        registry.update(pid, {'account_id':'different'})


def test_domain_proxy_is_redacted_revealable_and_clearable(registry):
    provider = registry.create({
        'name': 'Proxied', 'account_id': 'account-2', 'api_token': 'token-2',
        'proxy_url': 'socks5h://user:secret@proxy.example:1080',
    })
    assert provider['proxy_configured'] is True
    assert provider['proxy_hint'] == 'SOCKS5H · proxy.example:1080'
    assert 'secret' not in json.dumps(provider)
    assert registry.secrets(provider['id'])['proxy_url'].endswith('@proxy.example:1080')
    assert registry.update(provider['id'], {'proxy_url': ''})['proxy_configured'] is True
    cleared = registry.update(provider['id'], {'clear_proxy': True})
    assert cleared['proxy_configured'] is False
    assert registry.secrets(provider['id'])['proxy_url'] == ''


def test_records_require_discovered_zone_in_selected_account(registry):
    registry.migrate_legacy(apply=True)
    pid = registry.list()[0]['id']
    class Client:
        def __init__(self, account, token):
            assert account == 'account'
        def list_zones(self):
            return [{'id':'zone','name':'example.com','status':'active'}]
        def list_records(self, zone):
            assert zone == 'zone'
            return [{'id':'record','type':'A','name':'example.com','content':'192.0.2.1'}]
    registry.client_factory = Client
    with pytest.raises(ValueError):
        registry.records(pid,'foreign-zone')
    registry.discover(pid)
    assert registry.records(pid,'zone')[0]['type'] == 'A'


def test_record_crud_is_scoped_and_validated(registry):
    registry.migrate_legacy(apply=True)
    pid = registry.list()[0]['id']
    calls = []
    class Client:
        def __init__(self, account, token):
            assert account == 'account'
        def list_zones(self):
            return [{'id':'zone','name':'example.com','status':'active'}]
        def create_record(self, zone, value):
            calls.append(('create',zone,value))
            return {'id':'record',**value}
        def update_record(self, zone, record, value):
            calls.append(('update',zone,record,value))
            return {'id':record,**value}
        def delete_record(self, zone, record):
            calls.append(('delete',zone,record))
    registry.client_factory = Client
    registry.discover(pid)
    created = registry.create_record(pid,'zone',{
        'type':'a','name':'WWW.EXAMPLE.COM.','content':'192.0.2.5','ttl':'300','ignored':'nope'
    })
    assert created['name'] == 'www.example.com'
    registry.update_record(pid,'zone','record',{'content':'192.0.2.6','proxied':False})
    registry.delete_record(pid,'zone','record')
    assert calls == [
        ('create','zone',{'type':'A','name':'www.example.com','content':'192.0.2.5','ttl':300}),
        ('update','zone','record',{'content':'192.0.2.6','proxied':False}),
        ('delete','zone','record'),
    ]
    with pytest.raises(ValueError, match='TTL'):
        registry.create_record(pid,'zone',{'type':'A','name':'x.example.com','content':'192.0.2.1','ttl':2})
    with pytest.raises(ValueError, match='Unsupported'):
        registry.create_record(pid,'zone',{'type':'BOGUS','name':'x.example.com','content':'value'})
    with pytest.raises(ValueError, match='sync first'):
        registry.delete_record(pid,'another-zone','record')


def test_provider_delete_cascades_local_links_without_touching_legacy_credentials(registry):
    registry.migrate_legacy(apply=True)
    provider = registry.list()[0]
    registry.delete(provider['id'])
    assert registry.list() == []
    # Removing the provider does not mutate the panel's legacy credentials and
    # permits a deliberate re-import later.
    assert registry.store.panel_dns_connection('a')['dns_api_token'] == 'private-token'
    assert registry.migrate_legacy(apply=True)['panels'] == ['a','b']
