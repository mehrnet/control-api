from o3_controller.app import create_app
from o3_controller.store import Store
from test_account_auth import settings, request


def test_preinitialized_replica_skips_schema_writes_and_serves_health(tmp_path, monkeypatch):
    config=settings(tmp_path)
    create_app(config)
    monkeypatch.setenv('O3_INITIALIZE_SCHEMA','0')
    def forbidden(*args,**kwargs):
        raise AssertionError('replica attempted startup schema mutation')
    monkeypatch.setattr(Store,'init',forbidden)
    monkeypatch.setattr(Store,'init_hop',forbidden)
    app=create_app(config)
    response=request(app,'GET','/livez')
    assert response[0]==200
