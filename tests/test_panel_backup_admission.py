import fcntl
import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

source = Path(__file__).parents[1] / 'ops/scripts/run_panel_backup.py'
spec = importlib.util.spec_from_file_location('panel_backup', source)
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)


def test_same_hour_deduplicates_success_and_failure(tmp_path):
    now = datetime(2026, 10, 31, 16, tzinfo=timezone.utc)
    for code in (0, 1):
        calls = []
        state = tmp_path / str(code)
        execute = lambda *a, **k: (calls.append(a) or SimpleNamespace(returncode=code))
        for _ in range(2):
            backup.run_backup('aex', '/fake/helper', state, tmp_path / 'lock',
                              clock=lambda: now, execute=execute)
        assert len(calls) == 1
        backup.run_backup('aex', '/fake/helper', state, tmp_path / 'lock',
                          clock=lambda: now + timedelta(hours=1), execute=execute)
        assert len(calls) == 2


def test_global_lock_excludes_other_panels(tmp_path):
    calls = []
    with (tmp_path / 'lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = backup.run_backup('sanly', '/fake/helper', tmp_path / 'state',
                                   tmp_path / 'lock', lock_wait=0,
                                   execute=lambda *a, **k: calls.append(a))
    assert result == 1
    assert calls == []
    assert not (tmp_path / 'state/sanly.json').exists()


def test_lock_covers_entire_helper_and_releases_afterwards(tmp_path):
    def execute(*args, **kwargs):
        assert backup.run_backup('sanly', '/fake/helper', tmp_path / 'state',
                                 tmp_path / 'lock', lock_wait=0) == 1
        return SimpleNamespace(returncode=0)
    assert backup.run_backup('aex', '/fake/helper', tmp_path / 'state',
                             tmp_path / 'lock', execute=execute) == 0
    assert not (tmp_path / 'state/sanly.json').exists()
    assert backup.run_backup('sanly', '/fake/helper', tmp_path / 'state',
                             tmp_path / 'lock', execute=lambda *a, **k: SimpleNamespace(returncode=0)) == 0


def test_hourly_guard_uses_tehran_calendar_hour(tmp_path):
    calls = []
    execute = lambda *a, **k: (calls.append(a) or SimpleNamespace(returncode=0))
    for hour, minute in [(15, 45), (16, 5), (16, 35)]:
        now = datetime(2026, 10, 31, hour, minute, tzinfo=timezone.utc)
        backup.run_backup('aex', '/fake/helper', tmp_path / 'state', tmp_path / 'lock',
                          execute=execute, clock=lambda: now)
    assert len(calls) == 2
