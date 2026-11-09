#!/usr/bin/env python3
"""Resolve the active slot and load the deployed prospective-tariff overlay."""
import json
from pathlib import Path
import subprocess

state=json.loads(Path('/opt/o3-controller/data/deployment-state.json').read_text())
slot=state['active_slot']
if slot not in ('blue','green'):raise RuntimeError('unknown active slot')
container='o3-web-'+slot
root=Path('/opt/o3-controller/customer-tariffs')
subprocess.run(['docker','exec',container,'mkdir','-p','/opt/o3-tariffs'],check=True)
for name in ('customer_tariffs.py','customer_reconciliation.py'):
    subprocess.run(['docker','cp',str(root/name),container+':/opt/o3-tariffs/'+name],check=True)
code="""import o3_controller,runpy
o3_controller.__path__.insert(0,'/opt/o3-tariffs')
runpy.run_path('/app/source/ops/scripts/reconcile_customer_usage.py',run_name='__main__')
"""
subprocess.run(['docker','exec',container,'python','-c',code],check=True,timeout=110)
