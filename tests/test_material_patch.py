import copy

import pytest

from o3_controller.material_patch import restrict


def test_file_patch_keeps_running_specs_routes_authority_and_other_materials():
    before = {'generation': 17, 'plan_id': 9, 'containers': [
        {'name': 'ingress', 'image': 'pinned'}, {'name': 'customer', 'image': 'keep'}],
        'routes': [{'public_port': 18080}], 'retire_containers': [],
        'materials': [{'container': 'ingress', 'path': 'nginx.conf', 'content': 'old'},
                      {'container': 'customer', 'path': 'key', 'content': 'secret'}]}
    candidate = copy.deepcopy(before)
    candidate['plan_id'] = 10
    candidate['routes'] = [{'public_port': 12345}]
    candidate['containers'][1]['image'] = 'unrelated-change'
    candidate['materials'][0]['content'] = 'new'
    candidate['materials'][1]['content'] = 'unrelated-change'
    result = restrict(before, candidate, ('ingress',))
    expected = copy.deepcopy(before)
    expected['materials'][0]['content'] = 'new'
    assert result == expected
    assert before['materials'][0]['content'] == 'old'


@pytest.mark.parametrize('mutation', ['image', 'missing-file', 'duplicate-file', 'unknown-container'])
def test_patch_rejects_container_and_file_ownership_changes(mutation):
    previous = {'containers': [{'name': 'ingress', 'image': 'pinned'}],
                'materials': [{'container': 'ingress', 'path': 'nginx.conf'}]}
    candidate = copy.deepcopy(previous)
    names = ('ingress',)
    if mutation == 'image':
        candidate['containers'][0]['image'] = 'changed'
    elif mutation == 'missing-file':
        candidate['materials'] = []
    elif mutation == 'duplicate-file':
        candidate['materials'] *= 2
    else:
        names = ('unknown',)
    with pytest.raises(ValueError):
        restrict(previous, candidate, names)
