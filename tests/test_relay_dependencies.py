from unittest.mock import Mock
import pytest
from o3_controller.relay_dependencies import compile_routes, project_assignments


def store():
    s = Mock()
    s.controller_setting.return_value = {'relay': ['backend']}
    s.zone_connection.side_effect = lambda key: {'zone_id':key, 'role':'relay' if key=='relay' else 'physical', 'address':'192.0.2.10'}
    return s


def test_only_current_assignments_compile_and_no_management_routes():
    s=store()
    assignments=[{'physical_zone':'backend','panel_id':'p','public_port':31001},
                 {'physical_zone':'other','panel_id':'p','public_port':31002}]
    observed=lambda _: [{'panel_id':'p','public_port':31001,'protocol':'both'},
                        {'panel_id':'p','public_port':62001,'protocol':'both'}]
    result=compile_routes(s,'relay',assignments,observed)
    assert len(result)==2 and {r['protocol'] for r in result}=={'tcp','udp'}
    assert all(r['destination_ip']=='192.0.2.10' and r['public_port']==31001 for r in result)
    assert all(not r['edge_accounted'] for r in result)  # Backend remains the sole billing meter.
    assert compile_routes(s,'relay',[],observed)==[]


def test_missing_receiver_port_blocks_compilation():
    with pytest.raises(ValueError,match='acknowledged'):
        compile_routes(store(),'relay',[{'physical_zone':'backend','panel_id':'p','public_port':31001}],lambda _:[])


def test_topology_adds_real_ingress_without_rewriting_stored_placement():
    row={'physical_zone':'backend','relay_zone':'backend','panel_id':'p'}
    projected=project_assignments(store(),[row])[0]
    assert row=={'physical_zone':'backend','relay_zone':'backend','panel_id':'p'}
    assert projected['edge_zone']=='relay'
    assert [r['zone_id'] for r in projected['route_hops']]==['relay','backend']


def test_unconfigured_relay_uses_legacy_compiler():
    assert compile_routes(store(),'other',[],lambda _:[]) is None


def test_preview_stages_additions_without_removing_or_retargeting_active_ports():
    import sqlite3
    from o3_controller.relay_dependencies import planned_assignments
    db=sqlite3.connect(':memory:'); db.row_factory=sqlite3.Row
    db.execute('CREATE TABLE route_plans(id INTEGER,status TEXT)')
    db.execute('CREATE TABLE route_assignments(plan_id INTEGER,physical_zone TEXT,public_port INTEGER)')
    with pytest.raises(ValueError,match='active route plan'):
        planned_assignments(db,['a','b'])
    db.executemany('INSERT INTO route_plans VALUES (?,?)',[(1,'active'),(2,'preview')])
    db.executemany('INSERT INTO route_assignments VALUES (?,?,?)',[(1,'a',31001),(1,'a',31002),(2,'b',31001),(2,'b',31003)])
    plan,rows=planned_assignments(db,['a','b'])
    assert plan==2  # Acknowledge the staged revision without replacing active bindings.
    assert {(r['physical_zone'],r['public_port']) for r in rows}=={('a',31001),('a',31002),('b',31003)}
