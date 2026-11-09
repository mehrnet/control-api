#!/usr/bin/env python3
"""Resolve the active API slot; push read-only data over restricted SSH."""
import json
import subprocess
from pathlib import Path

state = json.loads(Path('/opt/o3-controller/data/deployment-state.json').read_text())
slot = state['active_slot']
if slot not in ('blue', 'green'):
    raise RuntimeError('invalid deployment slot')
source = Path('/opt/o3-controller/panelowners/export.py').read_bytes()
result = subprocess.run(['docker', 'exec', '-i', 'o3-web-' + slot, 'python', '-'],
                        input=source, capture_output=True, check=True, timeout=40)
# Validate before touching the receiver. Keep the last good snapshot on failure.
json.loads(result.stdout)
subprocess.run(['ssh', '-i', '/root/.ssh/panelowners-stats', '-o', 'BatchMode=yes',
                '-o', 'UserKnownHostsFile=/root/.ssh/panelowners-known-host',
                '-o', 'ConnectTimeout=10', 'root@195.234.126.201'],
               input=result.stdout, check=True, timeout=20)
