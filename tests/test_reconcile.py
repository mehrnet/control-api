from pathlib import Path
from types import SimpleNamespace

import copy
import json

from o3_controller import reconcile
from o3_controller.reconcile import (
    _node_connect_ipv4, _physical_build_command, desired_state_fingerprint,
    refresh_node_registrations, retire_node_registrations, suspend_zone_runtime,
    verify_node_registrations,
    verify_zone_current,
)


def test_node_connection_uses_literal_api_ipv4():
    assert _node_connect_ipv4({"api_url": "http://203.0.113.17:30000"}) == "203.0.113.17"


def test_node_connection_prefers_observed_primary_over_advertised_edge_ipv4():
    assert _node_connect_ipv4({
        "advertised_ipv4": "198.51.100.8",
        "observed_ipv4": "198.51.100.9",
        "api_url": "https://node.example.test:30000",
        "address": "n-abcd.o3.w4r.app",
    }) == "198.51.100.9"


def test_node_connection_never_resolves_dns():
    try:
        _node_connect_ipv4({
            "api_url": "https://node.example.test:30000",
            "address": "n-abcd.o3.w4r.app",
        })
    except RuntimeError as exc:
        assert "literal IPv4" in str(exc)
    else:
        raise AssertionError("DNS-only panel node address was accepted")


def test_panel_node_name_contains_o3_alias_and_direct_address(tmp_path):
    settings = SimpleNamespace(database_path=tmp_path / "o3.sqlite3")
    command = _physical_build_command(settings, None, {
        "zone_id": "SV10", "node_number": 0, "name": "CCX23 FSN1",
        "address": "n-abcd.o3.w4r.app", "api_url": "http://203.0.113.17:30000",
    }, Path(tmp_path / "desired"))
    assert command[command.index("--node-name") + 1] == "o3-sv10-203.0.113.17"
    assert command[command.index("--node-address") + 1] == "203.0.113.17"


def test_registration_refresh_uses_canonical_desired_state_material(tmp_path, monkeypatch):
    settings = SimpleNamespace(database_path=tmp_path / "o3.sqlite3")

    class Store:
        def zone_connection(self, zone_id):
            assert zone_id == "sv1"
            return {
                "zone_id": zone_id, "role": "physical", "node_number": 1,
                "address": "n-sv1.o3.w4r.app", "observed_ipv4": "203.0.113.17",
                "api_url": "http://203.0.113.17:63003", "api_token": "token",
            }

    calls = []

    def fake_run(command, timeout=900):
        calls.append(command)
        if "build_physical_state.py" in " ".join(map(str, command)):
            output = Path(command[command.index("--output") + 1])
            output.mkdir(parents=True, exist_ok=True)
            (output / "registrations.json").write_text(json.dumps([{
                "panel_id": "panel", "container": "o3-panel",
                "body": {"name": "o3-sv1-203.0.113.17", "port": 60001},
                "management_ports": [],
            }]))
            return "{}"
        assert Path(command[command.index("--registrations") + 1]) == (
            tmp_path / "desired" / "sv1" / "registrations.json"
        )
        return json.dumps([{
            "panel_id": "panel", "container": "o3-panel", "status": "existing",
            "node_id": "7", "panel_stable": True,
        }])

    monkeypatch.setattr(reconcile, "_run", fake_run)
    monkeypatch.setattr(reconcile, "_agent_request", lambda *args, **kwargs: {
        "generation": 7, "plan_id": 9,
    })

    refresh_node_registrations(
        settings, Store(), "sv1", panel_id="panel", defer_verification=True,
    )

    build = calls[0]
    assert Path(build[build.index("--output") + 1]) == tmp_path / "desired" / "sv1"


def test_deferred_registration_verification_is_short_and_commits_after_gate(
        tmp_path, monkeypatch):
    settings = SimpleNamespace(database_path=tmp_path / "o3.sqlite3")

    class Store:
        def zone_connection(self, zone_id):
            assert zone_id == "sv1"
            return {"zone_id": zone_id, "role": "physical"}

    waits = []
    commits = []
    monkeypatch.setattr(
        reconcile, "_wait_for_agent_convergence",
        lambda zone, generation, plan_id, timeout=150: waits.append(
            (zone["zone_id"], generation, plan_id, timeout)
        ) or {"data_plane_health": True},
    )
    monkeypatch.setattr(
        reconcile, "_commit_registration_gate",
        lambda store, zone_id, path, results, operation_id=None: commits.append(
            (zone_id, json.loads(path.read_text()), results, operation_id)
        ),
    )
    result = verify_node_registrations(
        settings, Store(), "sv1", expected_generation=12, expected_plan_id=7,
        operation_id="op-1", items=[{
            "panel_id": "p", "container": "p-c1", "status": "updated",
            "node_id": "9", "panel_stable": True,
            "mutation": {"mutation_key": "p:sv1:p-c1"},
            "body": {"name": "O3 sv1", "port": 61001},
            "management_ports": [],
        }],
    )

    assert waits == [("sv1", 12, 7, 5)]
    assert commits[0][0] == "sv1"
    assert commits[0][1][0]["body"]["port"] == 61001
    assert commits[0][3] == "op-1"
    assert result == {"zone_id": "sv1", "registrations": 1, "status": "verified"}


def test_failed_deferred_registration_verification_releases_mutation_lease(
        tmp_path, monkeypatch):
    settings = SimpleNamespace(database_path=tmp_path / "o3.sqlite3")

    class Store:
        def zone_connection(self, _zone_id):
            return {"zone_id": "sv1", "role": "physical"}

        def transition_panel_node_mutation(self, *args, **kwargs):
            released.append((args, kwargs))
            return True

    released = []
    monkeypatch.setattr(
        reconcile, "_wait_for_agent_convergence",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("listener missing")),
    )

    try:
        verify_node_registrations(
            settings, Store(), "sv1", expected_generation=12, expected_plan_id=7,
            items=[{
                "panel_id": "p", "container": "p-c1",
                "mutation": {"mutation_key": "p:sv1:p-c1", "claim_token": "token",
                             "lease_epoch": 4},
                "body": {"name": "O3 sv1", "port": 61001},
            }],
        )
    except RuntimeError as exc:
        assert str(exc) == "listener missing"
    else:
        raise AssertionError("verification failure was swallowed")

    assert released == [
        (("p:sv1:p-c1", "token", 4, "failed"), {
            "status": "failed", "error": "listener missing", "release": True,
        }),
    ]


def test_desired_fingerprint_ignores_generation_and_list_order():
    first = {
        "version": 1, "generation": 1, "node_id": "sv1", "role": "relay",
        "network": {"name": "", "subnet": ""},
        "routes": [
            {"public_port": 31002, "protocol": "tcp"},
            {"public_port": 31001, "protocol": "udp"},
        ],
    }
    second = {
        **first, "generation": 999,
        "routes": list(reversed(copy.deepcopy(first["routes"]))),
    }
    assert desired_state_fingerprint(first) == desired_state_fingerprint(second)
    second["routes"][0]["destination_port"] = 8443
    assert desired_state_fingerprint(first) != desired_state_fingerprint(second)


def test_verify_zone_current_only_probes_runtime(monkeypatch):
    class Store:
        def latest_route_plan_id(self):
            return 7

        def zone_reconcile_inputs_current(self, zone_id, plan_id):
            assert (zone_id, plan_id) == ("sv1", 7)
            return True

        def zone_reconciliation_state(self, zone_id):
            return {
                "generation": 123, "desired_hash": "desired",
                "agent_hash": "agent-hash", "registration_hash": "registrations",
            }

        def latest_inventory_scan_id(self):
            return 11

        def mark_zone_plan_current(self, *args, **kwargs):
            self.marked = (args, kwargs)

    store = Store()
    requests = []

    def fake_request(zone, path, method="GET", value=None, **kwargs):
        requests.append((method, path))
        return {
            "node_id": "sv1", "apply_enabled": True, "reconciling": False,
            "last_error": "", "meter_error": "", "runtime_verified": True,
            "runtime_healthy": True, "generation": 123, "state_hash": "agent-hash",
            "plan_id": 7,
            "routes": 9, "containers": 3,
            "capabilities": ["runtime-aware-noop-v1"],
        }

    monkeypatch.setattr(reconcile, "_agent_request", fake_request)
    result = verify_zone_current(store, {
        "zone_id": "sv1", "role": "physical", "api_url": "http://192.0.2.1:30000",
    })

    assert result == {
        "zone_id": "sv1", "role": "server", "generation": 123,
        "routes": 9, "containers": 3, "status": "verified-clean",
        "agent_action": "verified", "registration_action": "skipped",
    }
    assert requests == [("GET", "/v1/status?verify_runtime=1")]
    assert store.marked[1]["source_scan_id"] == 11


def test_verify_zone_current_probes_then_requires_reconcile_for_dirty_inputs(monkeypatch):
    class Store:
        def latest_route_plan_id(self):
            return 7

        def zone_reconcile_inputs_current(self, zone_id, plan_id):
            return False

        def zone_reconciliation_state(self, zone_id):
            return None

    calls = []
    monkeypatch.setattr(reconcile, "_agent_request", lambda *args, **kwargs: calls.append(
        (args, kwargs)
    ) or {})
    assert verify_zone_current(Store(), {"zone_id": "sv1", "role": "physical"}) is None
    assert len(calls) == 1


def test_verify_zone_current_reports_unreachable_without_full_reconcile(monkeypatch):
    class Store:
        def latest_route_plan_id(self):
            return 7

        def zone_reconcile_inputs_current(self, zone_id, plan_id):
            return False

        def zone_reconciliation_state(self, zone_id):
            return None

    def unavailable(*args, **kwargs):
        raise TimeoutError("timed out")

    monkeypatch.setattr(reconcile, "_agent_request", unavailable)
    result = verify_zone_current(Store(), {"zone_id": "sv1", "role": "physical"})
    assert result["status"] == "unreachable"
    assert result["agent_action"] == "skipped"


def test_verified_unchanged_zone_skips_put_poll_and_registration(tmp_path, monkeypatch):
    desired = {
        "version": 1, "generation": 1, "node_id": "sv1", "role": "physical",
        "network": {"name": "o3-data", "subnet": "172.31.0.0/24"},
        "containers": [], "materials": [], "routes": [],
    }
    registrations = [{"panel_id": "p", "container": "p-default", "node_name": "O3"}]
    desired_hash = desired_state_fingerprint(desired)
    from o3_controller.reconcile import registration_fingerprint
    state_dir = tmp_path / "desired" / "sv1"
    state_dir.mkdir(parents=True)
    (state_dir / "registrations.json").write_text(json.dumps(registrations))
    registration_hash = registration_fingerprint("physical", state_dir / "registrations.json")

    class Store:
        def zone_connection(self, zone_id):
            return {"zone_id": "sv1", "role": "physical", "node_number": 1,
                    "address": "n-test.o3.w4r.app", "api_url": "http://192.0.2.1:30000",
                    "api_token": "token"}

        def zone_reconciliation_state(self, zone_id):
            return {"plan_id": 7, "generation": 123, "desired_hash": desired_hash,
                    "agent_hash": "agent-hash", "registration_hash": registration_hash}

        def latest_route_plan_id(self):
            return 7

        def latest_inventory_scan_id(self):
            return 11

        def mark_zone_plan_current(self, *args, **kwargs):
            self.marked = (args, kwargs)

        def release_container_allocations(self, *args):
            pass

    store = Store()
    settings = SimpleNamespace(database_path=tmp_path / "o3.sqlite3")
    calls = []

    def fake_run(command, timeout=900):
        calls.append(("run", command))
        output = Path(command[command.index("--output") + 1])
        output.mkdir(parents=True, exist_ok=True)
        (output / "desired.json").write_text(json.dumps(desired))
        (output / "registrations.json").write_text(json.dumps(registrations))
        return "{}"

    def fake_request(zone, path, method="GET", value=None, **kwargs):
        calls.append((method, path))
        assert method == "GET"
        return {"node_id": "sv1", "apply_enabled": True, "reconciling": False,
                "last_error": "", "meter_error": "", "runtime_verified": True,
                "runtime_healthy": True, "generation": 123, "state_hash": "agent-hash",
                "capabilities": ["runtime-aware-noop-v1"]}

    monkeypatch.setattr(reconcile, "_run", fake_run)
    monkeypatch.setattr(reconcile, "_agent_request", fake_request)
    result = reconcile.reconcile_zone(settings, store, "sv1")

    assert result["agent_action"] == "verified"
    assert result["registration_action"] == "skipped"
    assert not any(method == "PUT" for method, _ in calls if method != "run")
    assert store.marked[1]["desired_hash"] == desired_hash


def test_suspend_zone_runtime_removes_routes_and_containers_atomically(tmp_path, monkeypatch):
    class Store:
        def zone_connection(self, zone_id):
            assert zone_id == "sv2"
            return {
                "zone_id": "sv2", "role": "physical",
                "api_url": "http://192.0.2.2:63003", "api_token": "secret",
            }

        def active_route_plan_id(self):
            return 44

        def save_route_plan_config_snapshot(self, plan_id, zone_id, desired):
            self.snapshot = (plan_id, zone_id, desired)

    store = Store()
    settings = SimpleNamespace(database_path=tmp_path / "o3.sqlite3")
    requests = []

    def fake_request(zone, path, method="GET", value=None, **kwargs):
        requests.append((method, path, value))
        if method == "PUT":
            assert value["role"] == "relay"
            assert value["routes"] == []
            assert value["containers"] == []
            return {"status": "accepted"}
        if len(requests) == 1:
            return {
                "generation": 9,
                "capabilities": ["route-plan-revision-v1"],
            }
        return {
            "generation": requests[1][2]["generation"],
            "plan_id": 44,
            "routes": 0,
            "containers": 0,
            "runtime_verified": True,
            "data_plane_health": True,
            "service_health": True,
            "routing_map_health": True,
            "capabilities": ["route-plan-revision-v1"],
        }

    monkeypatch.setattr(reconcile, "_agent_request", fake_request)
    result = suspend_zone_runtime(settings, store, "sv2")

    assert result["routes"] == 0
    assert result["containers"] == 0
    desired = json.loads((tmp_path / "desired" / "sv2" / "desired.json").read_text())
    assert desired["role"] == "relay"
    assert desired["routes"] == []
    assert store.snapshot[:2] == (44, "sv2")


def test_retire_node_registrations_runs_controller_side_cleanup(tmp_path, monkeypatch):
    class Store:
        def zone_record(self, zone_id):
            assert zone_id == "sv2"
            return {"zone_id": zone_id}

    settings = SimpleNamespace(database_path=tmp_path / "o3.sqlite3")
    commands = []

    def fake_run(command, timeout=900):
        commands.append(command)
        return json.dumps([{
            "panel_id": "kovira", "container": "o3-kovira-xui",
            "status": "retired", "node_id": "17", "inbounds_removed": [31],
        }])

    monkeypatch.setattr(reconcile, "_run", fake_run)
    result = retire_node_registrations(settings, Store(), "sv2")

    assert result["registrations"] == 1
    assert commands[0][-2:] == ["sv2", "--retire-all"]


def test_idle_relay_zero_listener_count_can_converge(monkeypatch):
    from o3_controller import reconcile
    status=dict(generation=42,plan_id=7,runtime_verified=True,data_plane_health=True,
                data_plane_complete=True,data_plane_completed=0,data_plane_expected=0,
                service_health=True,routing_map_health=True,last_error='',
                capabilities=['route-plan-revision-v1','complete-data-plane-verification-v1'])
    calls=[]
    def observed(*args,**kwargs):
        calls.append(1)
        return status
    monkeypatch.setattr(reconcile,'_agent_request',observed)
    monkeypatch.setattr(reconcile.time,'sleep',lambda _:None)
    assert reconcile._wait_for_agent_convergence({'zone_id':'relay'},42,7,timeout=1)==status
    assert len(calls)==2


def test_material_only_reconcile_preserves_routes_registrations_and_plan(tmp_path, monkeypatch):
    import copy
    previous = {'version': 1, 'node_id': 'sv1', 'role': 'physical', 'generation': 1,
                'plan_id': 7, 'containers': [{'name': 'ingress'}, {'name': 'customer'}],
                'routes': [{'public_port': 18080}], 'retire_containers': [],
                'materials': [{'container': 'ingress', 'path': 'nginx.conf', 'content_base64': 'b2xk'},
                              {'container': 'customer', 'path': 'key', 'content_base64': 'a2VlcA=='}]}
    candidate = copy.deepcopy(previous)
    candidate['plan_id'] = 99
    candidate['routes'] = []
    candidate['containers'][1]['image'] = 'unrelated'
    candidate['materials'][0]['content_base64'] = 'bmV3'
    state_dir = tmp_path / 'desired' / 'sv1'
    state_dir.mkdir(parents=True)
    (state_dir / 'desired.json').write_text(json.dumps(previous))
    (state_dir / 'registrations.json').write_text('[]')
    applied = []

    class Store:
        def zone_connection(self, _):
            return {'zone_id': 'sv1', 'role': 'physical', 'node_number': 1,
                    'address': '192.0.2.1'}

        def archive_rendered_route_config(self, *_):
            pass

        def ensure_native_xui_zone_membership(self, _):
            raise AssertionError('unrelated membership mutation')

        def zone_reconciliation_state(self, _):
            return {'generation': 1, 'plan_id': 7}

        def mark_zone_plan_current(self, zone_id, plan_id, generation, **kwargs):
            assert plan_id == 7 and generation > 1
            assert kwargs['source_scan_id'] is None
            assert kwargs['registration_hash'] is None

    def build(_):
        (state_dir / 'desired.json').write_text(json.dumps(candidate))
        (state_dir / 'registrations.json').write_text('[{"unrelated":true}]')

    def apply(_, desired, __):
        applied.append(copy.deepcopy(desired))
        return {'status': 'applied-after-busy'}, {'generation': desired['generation']}

    monkeypatch.setattr(reconcile, '_run', build)
    monkeypatch.setattr(reconcile, '_agent_request', lambda *a, **k: {
        'generation': 1, 'capabilities': ['route-plan-revision-v1']})
    monkeypatch.setattr(reconcile, '_apply_agent_state', apply)
    monkeypatch.setattr(reconcile, '_wait_for_agent_convergence', lambda _, generation, plan: {
        'generation': generation, 'state_hash': 'verified'})
    settings = SimpleNamespace(database_path=tmp_path / 'o3.sqlite3')
    result = reconcile.reconcile_zone(settings, Store(), 'sv1', register_nodes=False,
                                      material_containers=('ingress',))
    assert applied[0]['containers'] == previous['containers']
    assert applied[0]['routes'] == previous['routes']
    assert applied[0]['plan_id'] == 7
    assert applied[0]['materials'][0]['content_base64'] == 'bmV3'
    assert (state_dir / 'registrations.json').read_text() == '[]'
    assert result['registration_action'] == 'skipped'
