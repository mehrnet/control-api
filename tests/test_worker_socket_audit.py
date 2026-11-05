from copy import deepcopy
import pytest
from o3_controller.worker_socket_audit import apply_profiles,REAL_PATH
from o3_controller.worker_protocol_policy import preserve_protocol_policy


def worker(name='o3-p1-panel'):
    return dict(name=name,image='sha256:image',environment={'O3_PROTOCOL_POLICY':'bittorrent-v2','O3_PROTOCOL_POLICY_IMAGE_REF':'panel:image'},
                mounts=[dict(source='/var/lib/o3/bin/xray-policy-v2',target='/usr/local/bin/xray'),dict(source='/var/lib/o3/bin/original',target=REAL_PATH)])


def profile():
    return {'version':'26.3.27','source':'/var/lib/o3/bin/audit-'+64*'a','sha256':64*'a'}


def test_audit_is_content_addressed_explicit_and_preserved_without_spreading():
    first=worker();other=worker('o3-p2-panel');original=deepcopy(first)
    assert apply_profiles([first],{'sha256:image':profile()})==[first['name']]
    assert first['environment']['O3_SOCKET_AUDIT_ORIGINAL']=='/var/lib/o3/bin/original'
    assert other['mounts'][1]['source']=='/var/lib/o3/bin/original'
    new=[dict(name=first['name'],image='panel:image'),dict(name=other['name'],image='panel:image')]
    preserve_protocol_policy(new,{'containers':[first,other]})
    assert new[0]['environment']['XRAY_O3_SOCKET_AUDIT']=='1'
    assert new[0]['mounts'][1]['source']==profile()['source']
    assert 'XRAY_O3_SOCKET_AUDIT' not in new[1]['environment']
    assert new[1]['mounts']==original['mounts']


def test_invalid_profiles_and_unowned_workers_are_not_admitted():
    for change in [{'version':'latest'},{'source':'/tmp/audit'},{'sha256':'invalid'}]:
        with pytest.raises(ValueError):apply_profiles([worker()],{'sha256:image':{**profile(),**change}})
    row=worker('private-tenant');assert apply_profiles([row],{'sha256:image':profile()})==[]
    row=worker();row['environment']={}
    with pytest.raises(ValueError,match='launcher'):apply_profiles([row],{'sha256:image':profile()})


def test_private_file_sink_is_explicit_and_survives_desired_rebuilds():
    first=worker();other=worker('o3-p2-panel')
    apply_profiles([first],{'sha256:image':{**profile(),'sink_version':1}})
    sink=next(m for m in first['mounts'] if m['target']=='/run/o3-socket-audit')
    assert sink=={'source':'/var/lib/o3-agent/socket-raw/'+first['name'],'target':'/run/o3-socket-audit','read_only':False}
    new=[dict(name=first['name'],image='panel:image'),dict(name=other['name'],image='panel:image')]
    preserve_protocol_policy(new,{'containers':[first,other]})
    assert new[0]['environment']['O3_SOCKET_AUDIT_SINK']=='raw-v1'
    assert sink in new[0]['mounts']
    assert not any(m['target']=='/run/o3-socket-audit' for m in new[1]['mounts'])
    apply_profiles([first],{'sha256:image':{**profile(),'sink_version':1}})
    assert sum(m['target']=='/run/o3-socket-audit' for m in first['mounts'])==1


def test_legacy_profile_does_not_implicitly_activate_private_sink():
    first=worker();apply_profiles([first],{'sha256:image':profile()})
    assert not any(m['target']=='/run/o3-socket-audit' for m in first['mounts'])
    with pytest.raises(ValueError,match='sink version'):
        apply_profiles([worker()],{'sha256:image':{**profile(),'sink_version':2}})
    with pytest.raises(ValueError,match='worker name'):
        apply_profiles([worker('o3-p/../other')],{'sha256:image':{**profile(),'sink_version':1}})


def test_background_defaults_cannot_downgrade_an_explicit_partial_upgrade():
    old=profile();new={**old,'sha256':64*'b','source':'/var/lib/o3/bin/audit-'+64*'b','sink_version':1}
    first=worker();apply_profiles([first],{'sha256:image':old})
    apply_profiles([first],{'sha256:image':new},replace_existing=True)
    expected=deepcopy(first)
    assert apply_profiles([first],{'sha256:image':old})==[]
    assert first==expected
    apply_profiles([first],{'sha256:image':old},replace_existing=True)
    assert first['environment']['O3_SOCKET_AUDIT_SHA256']==old['sha256']
    assert 'O3_SOCKET_AUDIT_SINK' not in first['environment']
    assert not any(m['target']=='/run/o3-socket-audit' for m in first['mounts'])
