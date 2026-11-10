import base64
import copy
import pytest
from o3_controller.bcdn_ingress import inbound, render, compile_state, is_ingress_inbound


def test_requested_transport_defaults():
    result = inbound(48004, '/p/l03swy/')
    assert result['tag'] == 'bcdn-direct'
    assert result['settings'] == {'clients': [], 'decryption': 'none'}
    assert 'sniffing' not in result
    assert result['streamSettings']['security'] == 'none'
    settings = result['streamSettings']['xhttpSettings']
    assert 'host' not in settings
    assert settings['mode'] == 'packet-up'
    assert settings['uplinkHTTPMethod'] == 'GET'
    assert settings['xPaddingBytes'] == '50-250'


def test_static_streaming_routes_preserve_uri_and_do_not_retry_sessions():
    config = render([{'path': '/p/f74q3c/', 'ipv4': '172.31.0.4', 'port': 48002}])
    assert 'location ^~ /p/f74q3c/' in config
    assert 'upstream o3_172_31_0_4_48002 {' in config
    assert 'server 172.31.0.4:48002;' in config
    assert 'proxy_pass http://o3_172_31_0_4_48002;' in config
    for directive in ['keepalive 16;', 'keepalive_requests 1000;', 'keepalive_timeout 60s;']:
        assert directive in config
    assert config.index('upstream ') < config.index('  server {')
    for directive in ['proxy_buffering off', 'proxy_request_buffering off',
                      'proxy_cache off', 'proxy_next_upstream off']:
        assert directive in config
    assert 'rewrite' not in config and 'resolver' not in config


@pytest.mark.parametrize('path', ['/p/fardad;/', '/p/x/../', '/p/ab cd/', '/evil'])
def test_invalid_paths_rejected(path):
    with pytest.raises(ValueError):
        inbound(48000, path)


def test_reject_duplicate_routes_and_public_backend():
    row = {'path': '/p/f74q3c/', 'ipv4': '172.31.0.4', 'port': 48002}
    with pytest.raises(ValueError):
        render([row, row])
    with pytest.raises(ValueError):
        render([{**row, 'ipv4': '8.8.8.8'}])


def test_compiler_preserves_existing_workloads():
    state = {'containers': [{'name': 'worker', 'ipv4': '172.31.0.4'}],
             'materials': [], 'routes': [], 'retire_containers': []}
    before = copy.deepcopy(state)
    config = {'enabled': True, 'image': 'nginx:stable-alpine@sha256:' + 'a'*64,
              'routes': [{'container': 'worker', 'path': '/p/f74q3c/', 'port': 48002}]}
    compile_state(state, config, '172.31.0.249')
    assert state['containers'][0] == before['containers'][0]
    assert len(state['containers']) == 2
    assert state['containers'][1]['mounts'][0]['target'] == '/var/lib/o3-node'
    assert all(m['mode'] in (0o600, 0o644) for m in state['materials'])
    route = state['routes'][0]
    assert route['public_port'] == 18080 and route['destination_port'] == 8080
    assert route['scope'] == 'management'
    text = base64.b64decode(state['materials'][0]['content_base64']).decode()
    assert '172.31.0.4:48002' in text
    assert is_ingress_inbound(inbound(48002, '/p/f74q3c/'))


def test_native_ingress_inbound_recognized_without_subscription_host():
    import json
    row = {'remark': 'bcdn-direct', 'protocol': 'vless',
           'streamSettings': json.dumps(inbound(48008, '/p/ztxjb0/')['streamSettings'])}
    assert is_ingress_inbound(row)
    assert not is_ingress_inbound({**row, 'remark': 'other'})
    assert not is_ingress_inbound({**row, 'protocol': 'vmess'})


def test_country_paths_are_distinct_and_preserve_direct_listener():
    from o3_controller.bcdn_ingress import country_route
    direct = {'path': '/p/abcd12/', 'port': 48004, 'ipv4': '172.31.0.13'}
    rows = [country_route(direct, country) for country in ['us', 'fr', 'nl', 'uk']]
    assert [r['port'] for r in rows] == [48104, 48204, 48304, 48404]
    text = render([direct, *rows])
    for row in rows:
        assert 'location ^~ ' + row['path'] in text
        assert is_ingress_inbound(inbound(row['port'], row['path']))
    assert 'location ^~ /p/abcd12/' in text
    for path in ['/p/abcd12/xx/', '/p/abcd12/us/fr/', '/p/abcd12/../']:
        with pytest.raises(ValueError):
            inbound(48104, path)


def test_country_core_preserves_api_security_and_is_idempotent():
    from o3_controller.bcdn_country import configure
    core = {'inbounds': [inbound(48004, '/p/abcd12/')],
            'outbounds': [{'tag': 'direct', 'protocol': 'freedom'},
                          {'tag': 'blocked', 'protocol': 'blackhole'}],
            'routing': {'rules': [
                {'inboundTag': ['API_INBOUND'], 'outboundTag': 'API'},
                {'ip': ['geoip:private'], 'outboundTag': 'blocked'},
                {'network': 'tcp,udp', 'outboundTag': 'blocked'}]}}
    before = copy.deepcopy(core)
    route = {'path': '/p/abcd12/', 'port': 48004}
    result = configure(core, route, 4)
    assert core == before and configure(result, route, 4) == result
    assert result['routing']['rules'][:2] == core['routing']['rules'][:2]
    assert result['routing']['rules'][-1] == core['routing']['rules'][-1]
    assert [o['sendThrough'] for o in result['outbounds'][2:]] == ['10.204.1.4', '10.204.2.4', '10.204.3.4', '10.204.4.4']
    result['outbounds'][-1]['sendThrough'] = '0.0.0.0'
    with pytest.raises(ValueError):
        configure(result, route, 4)


def test_native_country_identity_survives_blank_subscription_remark():
    row = inbound(48108, '/p/ztxjb0/us/')
    row.update(tag='n96-in-48108-tcp', remark='')
    assert is_ingress_inbound(row)
    assert not is_ingress_inbound({**row, 'port': 48208})
    changed = copy.deepcopy(row)
    changed['streamSettings']['xhttpSettings']['path'] = '/p/ztxjb0/fr/'
    assert not is_ingress_inbound(changed)


def test_native_uk_country_identity_and_port():
    row = inbound(48408, '/p/ztxjb0/uk/')
    row.update(tag='n96-in-48408-tcp', remark='')
    assert is_ingress_inbound(row)
    assert not is_ingress_inbound({**row, 'port': 48208})
