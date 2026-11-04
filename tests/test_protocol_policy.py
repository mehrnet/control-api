import importlib.util
from pathlib import Path

path = Path(__file__).parents[1] / 'legacy/o3-agent/tools/protocol_policy.py'
spec = importlib.util.spec_from_file_location('protocol_policy', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_rebuild_preserves_installed_policy_without_changing_database():
    old = {'image': 'node:v1', 'name': 'o3-p1',
           'environment': {'O3_PROTOCOL_POLICY': 'bittorrent-v1'},
           'mounts': [{'source': '/var/lib/o3/bin/xray-policy-v1', 'target': '/usr/local/bin/xray'},
                      {'source': '/var/lib/o3/bin/xray-real', 'target': module.REAL_PATH}]}
    containers = [{'name': 'o3-p2', 'image': 'node:v1', 'mounts': []},
                  {'name': 'o3-xui-postgres', 'image': 'postgres', 'mounts': []}]
    module.preserve_protocol_policy(containers, {'containers': [old]})
    assert containers[0]['mounts'] == old['mounts']
    assert containers[1]['mounts'] == []
    containers[0]['mounts'][0]['source'] = 'changed'
    assert old['mounts'][0]['source'].endswith('xray-policy-v1')


def test_new_image_requires_restaging_real_xray():
    import pytest
    with pytest.raises(ValueError, match='new worker image'):
        module.preserve_protocol_policy([{'name': 'o3-p2', 'image': 'node:v2'}],
            {'containers': [{'name': 'o3-p1', 'image': 'node:v1',
                             'environment': {'O3_PROTOCOL_POLICY': 'bittorrent-v1'}}]})


def test_partial_rollout_does_not_replace_unselected_existing_workers():
    old={'image':'node:v1','name':'o3-p1',
         'environment':{'O3_PROTOCOL_POLICY':'bittorrent-v2'},
         'mounts':[{'source':'/bin/xray-policy-v2','target':'/usr/local/bin/xray'},
                   {'source':'/bin/original','target':module.REAL_PATH}]}
    prior={'containers':[old,{'image':'node:v1','name':'o3-p2'}]}
    items=[{'image':'node:v1','name':'o3-p1'},{'image':'node:v1','name':'o3-p2'}]
    module.preserve_protocol_policy(items,prior)
    assert items[0]['environment']['O3_PROTOCOL_POLICY']=='bittorrent-v2'
    assert 'environment' not in items[1]
