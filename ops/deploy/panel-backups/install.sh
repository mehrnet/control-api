#!/usr/bin/env bash
# Install on the shared panel master. Does not stop a panel or an active backup.
set -euo pipefail
umask 077
source_dir=$(cd -- "$(dirname -- "$0")" && pwd)
runner="$source_dir/../../scripts/run_panel_backup.py"
[[ $EUID -eq 0 ]] || { echo 'Run as root' >&2; exit 1; }
[[ -f "$runner" ]] || { echo 'Missing backup runner' >&2; exit 1; }
backup_dir="/root/panel-backup-schedule-$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$backup_dir"
for file in /etc/systemd/system/{panels-master-backup,fardad-marzban-master-backup}.{timer,service} /usr/local/sbin/panels-master-backup; do
    [[ ! -f "$file" ]] || cp -a --parents "$file" "$backup_dir/"
done
systemctl disable --now panels-master-backup.timer fardad-marzban-master-backup.timer
# Existing unified work drains under its original inode and existing shared lock.
install -m 0755 "$runner" /usr/local/sbin/run-panel-backup
install -m 0755 "$source_dir/panels-master-backup" /usr/local/sbin/panels-master-backup.new
mv -f /usr/local/sbin/panels-master-backup.new /usr/local/sbin/panels-master-backup
install -m 0644 "$source_dir/panel-backup@.service" "$source_dir/panel-backups.slice" /etc/systemd/system/
install -m 0644 "$source_dir"/panel-backup-*.timer /etc/systemd/system/
install -d -m 0755 /etc/systemd/system/fardad-marzban-master-backup.service.d
cat > /etc/systemd/system/fardad-marzban-master-backup.service.d/hourly-admission.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/local/sbin/run-panel-backup fardad
Slice=panel-backups.slice
TimeoutStartSec=90min
UNIT
# Disabled compatibility timers are hourly too, so an old enable command cannot restore 5-minute work.
python3 - <<'PY'
from pathlib import Path
for name, minute in [('panels-master-backup', 0), ('fardad-marzban-master-backup', 10)]:
    p = Path('/etc/systemd/system') / (name + '.timer')
    s = p.read_text().replace('every five minutes', 'hourly (compatibility timer; normally disabled)')
    s = s.replace('OnCalendar=*:0/5', f'OnCalendar=*-*-* *:{minute:02d}:00 Asia/Tehran')
    s = s.replace('Persistent=true', 'Persistent=false')
    p.write_text(s)
PY
# Avoid extra sends during cutover while the preexisting unified run drains.
python3 - <<'PY'
import json, os
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo
root = Path('/var/lib/mehrcontrol/panel-backups')
root.mkdir(parents=True, exist_ok=True, mode=0o700)
hour = datetime.now(ZoneInfo('Asia/Tehran')).strftime('%Y%m%d%H%z')
for panel in ['aex','fardad','n9ne','premium','aedark-tun','sanly','sanly-iramyusho','kovira']:
    p = root / (panel + '.json')
    if p.exists():
        continue
    fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump({'panel':panel,'last_started_hour':hour,'status':'cutover_guard',
                   'reason':'Existing unified run allowed to finish; hourly jobs begin next hour'}, f)
PY
systemd-analyze verify /etc/systemd/system/panel-backup@.service /etc/systemd/system/panel-backups.slice /etc/systemd/system/panel-backup-*.timer
systemctl daemon-reload
systemctl enable --now panel-backup-{aex,fardad,n9ne,premium,aedark-tun,sanly,sanly-iramyusho,kovira}.timer
for panel in aex fardad n9ne premium aedark-tun sanly sanly-iramyusho kovira; do
    /usr/local/sbin/run-panel-backup "$panel" --check
done
printf 'Previous schedule saved at %s\n' "$backup_dir"
systemctl list-timers 'panel-backup-*' --all --no-pager
