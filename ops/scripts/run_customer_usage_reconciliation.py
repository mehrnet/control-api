#!/usr/bin/env python3
"""Host timer launcher: resolve active blue/green slot on every invocation."""
import json
import subprocess
from pathlib import Path

state = json.loads(Path('/opt/o3-controller/data/deployment-state.json').read_text())
slot = state['active_slot']
if slot not in ('blue', 'green'):
    raise RuntimeError('unknown active deployment slot')
subprocess.run(['docker', 'exec', 'o3-web-' + slot, 'python',
                '/app/source/ops/scripts/reconcile_customer_usage.py'], check=True, timeout=110)
