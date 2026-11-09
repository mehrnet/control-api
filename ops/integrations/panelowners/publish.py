#!/usr/bin/env python3
"""Resolve the active API slot; write read-only data locally."""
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
# Atomically retain the last good snapshot on the same host as the bot.
import os
import tempfile
value = json.loads(result.stdout)
if not isinstance(value.get('customers'), list):
    raise ValueError('invalid customer snapshot')
path = Path('/var/lib/panel-telegram-bot/owner-stats.json')
fd, temporary = tempfile.mkstemp(dir=path.parent)
try:
    with os.fdopen(fd, 'wb') as output:
        output.write(result.stdout)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
