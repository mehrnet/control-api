"""Operator rollout context: preserve credentials in controller-only backups."""
import json
import socket
from pathlib import Path
from dataclasses import replace
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client

config = load_settings()
store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
root = Path('/app/data/bcdn-uk-publication-20261109')
root.mkdir(mode=0o700, exist_ok=True)
original_lookup = socket.getaddrinfo
socket.getaddrinfo = lambda h,p,family=0,type=0,proto=0,flags=0: original_lookup(h,p,socket.AF_INET,type,proto,flags)
ZONES = ['node-336f98ac','node-a39c8476','node-a39c8482','node-702d70dc','node-229145eb','node-0b5be3f9']
PANELS = [('aex','live',1),('premium','live',5),('netping','live',4),('fardad','1',2),('n9ne','1',3),('sanly','62',7)]


def client(pid):
    return panel_client(replace(store.panel_config(pid), timeout_seconds=180))


def backup(name, value):
    path = root / (name + '.json')
    if not path.exists():
        path.write_text(json.dumps(value, ensure_ascii=False))
        path.chmod(0o600)


def route(pid):
    return next(r for r in store.controller_setting('bcdn_ingress')['routes']
                if r['panel_id']==pid and r['path'].count('/')==3)


def audit(action, pid, details):
    store.record_audit_event(actor_id='root', actor_role='root', action='panel.uk.'+action,
        resource_type='panel', resource_id=pid,
        reason='Operator requested UK immediately before FR; preserve existing host labels and routes', details=details)
