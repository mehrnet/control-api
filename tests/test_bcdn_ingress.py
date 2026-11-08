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
    assert 'proxy_pass http://172.31.0.4:48002;' in config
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
