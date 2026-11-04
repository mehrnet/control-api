from types import SimpleNamespace
from unittest.mock import Mock

from o3_controller import access_alert_context as context


def test_resolves_exact_panel_id_and_includes_both_addresses(monkeypatch):
    store = Mock()
    store.panel_config.return_value = SimpleNamespace(name='Fardad')
    store.zone_connection.return_value = dict(address='89.167.44.187', advertised_ipv4='95.217.29.6', node_alias='imyv')
    client = Mock()
    client.request_json.return_value = dict(id=38582, username='1951513055_53a7')
    monkeypatch.setattr(context, 'panel_client', lambda _:client)
    result = context.enrich(store, dict(zone_id='node-702d70dc', panel_id='fardad', user_key='38582', events=536))
    assert result['username'] == '1951513055_53a7'
    assert '89.167.44.187' in result['message'] and '95.217.29.6' in result['message']
    assert '1951513055_53a7' in result['message'] and '38582' in result['message']
    client.request_json.assert_called_once_with('/api/user/by-id/38582')


def test_wrong_id_never_adopts_unrelated_username(monkeypatch):
    store = Mock();client=Mock()
    client.request_json.return_value = dict(id=7, username='someone_else')
    monkeypatch.setattr(context, 'panel_client', lambda _:client)
    assert context.resolve_user(store,'p','38582')['identity_status']=='unresolved'


def test_literal_marzban_email_is_verified_by_username(monkeypatch):
    store=Mock();client=Mock()
    client.request_json.return_value = dict(username='AmirX')
    monkeypatch.setattr(context,'panel_client',lambda _:client)
    result=context.resolve_user(store,'aex','2957.AmirX')
    assert result['username']=='AmirX'
    client.request_json.assert_called_once_with('/api/user/AmirX')
