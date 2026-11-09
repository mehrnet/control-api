#!/usr/bin/env python3
"""Forced SSH command: accept only an atomic dashboard snapshot, max 1 MiB."""
import json
import os
import sys
import tempfile
from pathlib import Path

path = Path('/var/lib/panel-telegram-bot/owner-stats.json')
data = sys.stdin.buffer.read(1024 * 1024 + 1)
if len(data) > 1024 * 1024:
    raise SystemExit('snapshot too large')
value = json.loads(data)
if not isinstance(value.get('customers'), list) or not isinstance(value.get('generated_ms'), int):
    raise SystemExit('invalid snapshot')
fd, name = tempfile.mkstemp(dir=path.parent)
try:
    with os.fdopen(fd, 'wb') as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    os.replace(name, path)
finally:
    if os.path.exists(name):
        os.unlink(name)
