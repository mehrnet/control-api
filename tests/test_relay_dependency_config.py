import pytest
from o3_controller.store import Store
from o3_controller.relay_dependencies import configure, dependencies


def test_dependencies_require_explicit_human_ingress_and_unique_owner(tmp_path):
    s=Store(tmp_path/'store.sqlite')
    for zid,role,address,advertised in [('r','relay','192.0.2.1',None),('r2','relay','192.0.2.1',None),('b','physical','192.0.2.2','192.0.2.1')]:
        s.upsert_zone({'id':zid,'name':zid,'role':role,'address':address,'advertised_ipv4':advertised,'api_url':'http://'+address+':63003','api_token':'test','edge_enabled':False})
    assert configure(s,'r',['b'])==['b']
    assert dependencies(s)=={'r':['b']}
    with pytest.raises(ValueError,match='another'):
        configure(s,'r2',['b'])
    with pytest.raises(ValueError,match='physical'):
        configure(s,'r',['r2'])
