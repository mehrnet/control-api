#!/usr/bin/env python3
"""Run existing panel backup helpers hourly under one durable, shared admission lock."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

HELPERS = {
    'aex': '/opt/panels/aex/scripts/backup_to_telegram.sh',
    'fardad': '/usr/local/sbin/fardad-marzban-master-backup',
    'n9ne': '/usr/local/sbin/n9ne-pasarguard-master-backup',
    'premium': '/usr/local/sbin/premium-marzban-master-backup',
    'aedark-tun': '/usr/local/sbin/aedark-tun-marzyar-master-backup',
    'sanly': '/usr/local/sbin/sanly-pasarguard-master-backup',
    'sanly-iramyusho': '/usr/local/sbin/sanly-iramyusho-pasarguard-master-backup',
    'kovira': '/usr/local/sbin/kovira-xui-master-backup',
}


def log(event: str, panel: str, **details: object) -> None:
    print(json.dumps({'at': datetime.now(timezone.utc).isoformat(), 'event': event,
                      'panel': panel, **details}), flush=True)


def save(path: Path, value: dict) -> None:
    fd, temporary = tempfile.mkstemp(prefix='.backup-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def run_backup(panel: str, helper: str, state_dir: Path, lock_path: Path, *,
               clock=lambda: datetime.now(timezone.utc), execute=subprocess.run,
               lock_wait: float = 3000) -> int:
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(fd, 'w') as lock:
        deadline = time.monotonic() + lock_wait
        announced = False
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not announced:
                    log('waiting_for_global_lock', panel)
                    announced = True
                if time.monotonic() >= deadline:
                    log('lock_timeout', panel)
                    return 1
                time.sleep(min(1, max(0, deadline - time.monotonic())))
        # Evaluate the actual hour after waiting; queued work cannot duplicate a send.
        now = clock()
        hour = now.astimezone(ZoneInfo('Asia/Tehran')).strftime('%Y%m%d%H%z')
        path = state_dir / (panel + '.json')
        previous = json.loads(path.read_text()) if path.exists() else {}
        if previous.get('last_started_hour') == hour:
            log('already_attempted_this_hour', panel, hour=hour)
            return 0
        state = {'panel': panel, 'last_started_hour': hour,
                 'started_at': now.isoformat(), 'status': 'running'}
        save(path, state)
        log('started', panel, helper=helper)
        try:
            result = execute(['/usr/bin/timeout', '--signal=TERM', '--kill-after=30s',
                              '30m', helper], check=False)
            code = result.returncode
        except OSError as error:
            code = 1
            state['error'] = str(error)
        state.update(status='completed' if code == 0 else 'failed', exit_code=code,
                     finished_at=clock().isoformat())
        save(path, state)
        log(state['status'], panel, exit_code=code)
        return 0 if code == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('panel', choices=HELPERS)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    helper = HELPERS[args.panel]
    if not os.access(helper, os.X_OK):
        parser.error('backup helper is missing or not executable: ' + helper)
    if args.check:
        log('configuration_valid', args.panel, helper=helper)
        return 0
    return run_backup(args.panel, helper, Path('/var/lib/mehrcontrol/panel-backups'),
                      Path('/run/lock/panels-master-backup.lock'))


if __name__ == '__main__':
    raise SystemExit(main())
