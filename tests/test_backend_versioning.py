import json

from o3_controller.backend_versioning import BackendVersionService
from o3_controller.store import Store, utc_now


def seed(store: Store) -> None:
    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO panel_registry
               (panel_id,panel_number,o3_slot,o3_enabled,o3_state,name,base_url,
                verify_tls,timeout_seconds,enabled,deleted,created_at,updated_at)
               VALUES ('p',1,1,1,'enabled','Panel','https://panel.test',1,15,1,0,?,?)""",
            (now, now),
        )
        db.execute("INSERT INTO scans(id,started_at,status) VALUES (1,?,'ok')", (now,))
        db.execute(
            """INSERT INTO inbounds
               (scan_id,panel_id,core_id,core_name,tag,listen,port,protocol,network,security,payload)
               VALUES (1,'p','core','Core','de','0.0.0.0',8443,'vless','tcp','reality',?)""",
            (json.dumps({"streamSettings": {"network": "tcp", "security": "reality"}}),),
        )
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,node_alias,name,role,role_mode,provision_state,address,
                api_url,api_token,enabled,identity_state,observed_ipv4,created_at,updated_at)
               VALUES ('sv1',1,'abcd','Server','physical','fixed','ready','1.1.1.1',
                       'http://1.1.1.1:30000','token',1,'verified','1.1.1.1',?,?)""",
            (now, now),
        )
        db.execute(
            "INSERT INTO probe_runs(id,started_at,status,samples,timeout_ms) VALUES (1,?,'ok',1,1000)",
            (now,),
        )
        db.execute(
            "INSERT INTO route_plans(id,probe_run_id,scan_id,created_at,status,summary) VALUES (1,1,1,?,'ok','{}')",
            (now,),
        )
        db.execute(
            """INSERT INTO route_assignments
               (plan_id,panel_id,host_id,remark,addresses,inbound_tag,core_id,inbound_number,
                relay_zone,route_host,physical_zone,public_port,destination_type,path_mode,score)
               VALUES (1,'p','h','DE','[]','de','core',1,'sv1','route.test','sv1',31101,
                       'physical','direct',1)"""
        )


def test_backend_revision_baselines_then_debounces_and_announces(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed(store)
    events = []

    class Notifier:
        def publish(self, panel_id, event_type, payload):
            events.append((panel_id, event_type, payload))

    service = BackendVersionService(store, notifier=Notifier(), debounce_seconds=120)
    assert service.observe_all()["results"][0]["status"] == "baseline"
    assert events == []

    with store.connect() as db:
        db.execute("UPDATE o3_zones SET observed_ipv4='2.2.2.2' WHERE zone_id='sv1'")
    assert service.observe_all()["results"][0]["status"] == "pending"
    state = store.backend_version_state("p")
    assert state["last_version"] == "v1.0"
    assert service.process_due(now_ms=state["due_at_ms"] - 1)["processed"] == 0
    result = service.process_due(now_ms=state["due_at_ms"])
    assert result["results"][0]["version"] == "v1.1"
    assert events[0][0:2] == ("p", "backend.provision.updated")
    assert events[0][2]["revision_kind"] == "Backend/Xray provision"
    assert events[0][2]["changes"] == ["Updated server endpoints"]


def test_backend_revision_ignores_agent_identity_and_dns_reconcile_metadata(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed(store)
    service = BackendVersionService(store, debounce_seconds=0)
    assert service.observe_all()["results"][0]["status"] == "baseline"

    with store.connect() as db:
        db.execute(
            """UPDATE o3_zones SET machine_id_hash='replacement-machine',
               instance_id='replacement-process',node_alias='renamed',enabled=0
               WHERE zone_id='sv1'"""
        )
    store.save_managed_host("p", "h", 1, {}, {}, [{
        "current_target": "old.test", "desired_target": "route.test",
        "managed_record_id": "record-1", "status": "pending",
    }])
    assert service.observe_all()["results"][0]["status"] == "idle"

    with store.connect() as db:
        db.execute(
            """UPDATE managed_hosts SET dns_snapshots=?,status='managed'
               WHERE panel_id='p' AND host_id='h'""",
            (json.dumps([{
                "current_target": "route.test", "desired_target": "route.test",
                "managed_record_id": "record-2", "status": "ready",
            }]),),
        )
    assert service.observe_all()["results"][0]["status"] == "idle"
    assert service.process_due()["processed"] == 0


def test_backend_revision_schema_change_is_silently_rebaselined(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed(store)
    service = BackendVersionService(store, debounce_seconds=0)
    service.observe_all()
    with store.connect() as db:
        state = db.execute(
            "SELECT applied_snapshot FROM panel_backend_version_state WHERE panel_id='p'"
        ).fetchone()
        old = json.loads(state[0])
        old["schema"] = 2
        encoded = json.dumps(old, sort_keys=True, separators=(",", ":"))
        db.execute(
            """UPDATE panel_backend_version_state SET applied_snapshot=?,observed_snapshot=?,
               applied_fingerprint='old',observed_fingerprint='old' WHERE panel_id='p'""",
            (encoded, encoded),
        )
    assert service.observe_all()["results"][0]["status"] == "rebaseline"
    assert service.process_due()["processed"] == 0


def test_backend_revision_ignores_panels_without_effective_routes(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO panel_registry
               (panel_id,panel_number,o3_slot,o3_enabled,o3_state,name,base_url,
                verify_tls,timeout_seconds,enabled,deleted,created_at,updated_at)
               VALUES ('p',1,1,1,'enabled','Panel','https://panel.test',1,15,1,0,?,?)""",
            (now, now),
        )
    service = BackendVersionService(store)
    assert service.observe_all() == {"observed": 0, "results": []}


def test_external_transport_change_does_not_bump_backend_revision(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed(store)
    with store.connect() as db:
        db.execute(
            "UPDATE panel_registry SET panel_type='xui',external_target='1.1.1.1' WHERE panel_id='p'"
        )
        db.execute(
            """UPDATE route_assignments SET destination_type='external',
               destination_address='1.1.1.1',destination_port=8443 WHERE panel_id='p'"""
        )
    service = BackendVersionService(store, debounce_seconds=0)
    assert service.observe_all()["results"][0]["status"] == "baseline"
    with store.connect() as db:
        payload = json.dumps({
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": {"serverNames": ["changed.test"]}},
            "transport_revision": "new-key",
        })
        db.execute(
            "UPDATE inbounds SET payload=? WHERE panel_id='p' AND tag='de'", (payload,)
        )
    assert service.observe_all()["results"][0]["status"] == "idle"
    assert service.process_due()["processed"] == 0


def test_external_forward_destination_change_bumps_backend_revision(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed(store)
    with store.connect() as db:
        db.execute(
            "UPDATE panel_registry SET panel_type='xui',external_target='1.1.1.1' WHERE panel_id='p'"
        )
        db.execute(
            """UPDATE route_assignments SET destination_type='external',
               destination_address='1.1.1.1',destination_port=8443 WHERE panel_id='p'"""
        )
    service = BackendVersionService(store, debounce_seconds=0)
    service.observe_all()
    with store.connect() as db:
        db.execute(
            "UPDATE route_assignments SET destination_port=9443 WHERE panel_id='p'"
        )
    assert service.observe_all()["results"][0]["status"] == "pending"
