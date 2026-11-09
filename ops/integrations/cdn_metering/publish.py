#!/usr/bin/env python3
"""Active-slot launcher; retain explicit coverage status and last failure."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys

with open('/run/o3-cdn-metering.lock', 'w') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    state = json.loads(Path('/opt/o3-controller/data/deployment-state.json').read_text())
    slot = state['active_slot']
    if slot not in ('blue', 'green'):
        raise ValueError('invalid active slot')
    root = Path('/opt/o3-controller/cdn-metering')
    container = 'o3-web-' + slot
    subprocess.run(['docker', 'exec', container, 'mkdir', '-p', '/opt/o3-metering'], check=True)
    subprocess.run(['docker', 'cp', str(root / 'receiver.py'), container + ':/opt/o3-metering/receiver.py'], check=True)
    result = subprocess.run(['docker', 'exec', '-i', container, 'python', '-', *sys.argv[1:]],
                            input=(root / 'collect.py').read_bytes(), capture_output=True, timeout=100)
    print(result.stdout.decode(), end='')
    if result.stderr:
        print(result.stderr.decode(), file=sys.stderr)
    if result.stdout:
        value = json.loads(result.stdout)
        target = root / 'status.json'
        temporary = root / 'status.tmp'
        temporary.write_text(json.dumps(value))
        os.replace(temporary, target)
    raise SystemExit(result.returncode)
