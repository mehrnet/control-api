#!/usr/bin/env python3
"""Bounded host evidence; no command arguments, SQL text, or credentials."""
import json
import logging
import logging.handlers
import os
import signal
import subprocess
import time
from pathlib import Path

ROOT = Path('/var/log/host-evidence')
ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
log = logging.getLogger('evidence')
log.setLevel(logging.INFO)
handler = logging.handlers.RotatingFileHandler(ROOT / 'samples.jsonl', maxBytes=4*1024*1024, backupCount=3)
log.addHandler(handler)
running = True

def stop(*_):
    global running
    running = False

signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)

def command(args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=3)
        return p.stdout.strip() if p.returncode == 0 else {'error': 'command_failed', 'code': p.returncode}
    except subprocess.TimeoutExpired:
        return {'error': 'timeout'}

def snapshot():
    disks = {}
    for line in Path('/proc/diskstats').read_text().splitlines():
        fields = line.split()
        if fields[2].startswith(('sd', 'vd', 'nvme')):
            disks[fields[2]] = list(map(int, fields[3:]))
    processes = {}
    for directory in Path('/proc').iterdir():
        if not directory.name.isdigit():
            continue
        try:
            counters = dict(line.split(':', 1) for line in (directory/'io').read_text().splitlines())
            processes[directory.name] = {
                'name': (directory/'comm').read_text().strip(),
                'read': int(counters['read_bytes']), 'write': int(counters['write_bytes']),
                'cgroup': (directory/'cgroup').read_text().strip(),
            }
        except (OSError, ValueError, KeyError):
            pass
    return {'time': time.monotonic(), 'cpu': list(map(int, Path('/proc/stat').read_text().splitlines()[0].split()[1:9])), 'disks': disks, 'processes': processes}

previous = snapshot()
cycle = 0
while running:
    time.sleep(5)
    current = snapshot()
    elapsed = current['time'] - previous['time']
    delta = [b-a for a,b in zip(previous['cpu'], current['cpu'])]
    total = max(1, sum(delta))
    result = {'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'interval_s': round(elapsed,2),
              'cpu_pct': dict(zip(('user','nice','system','idle','iowait','irq','softirq','steal'), (round(x*100/total,2) for x in delta))),
              'pressure': {kind: Path('/proc/pressure/'+kind).read_text().strip() for kind in ('cpu','io','memory')},
              'load': os.getloadavg(), 'disks': {}, 'top_io': []}
    for name, values in current['disks'].items():
        if name not in previous['disks']:
            continue
        d = [b-a for a,b in zip(previous['disks'][name], values)]
        result['disks'][name] = {'read_bytes_s': round(d[2]*512/elapsed), 'write_bytes_s': round(d[6]*512/elapsed),
            'read_latency_ms': round(d[3]/max(1,d[0]),2), 'write_latency_ms': round(d[7]/max(1,d[4]),2),
            'inflight': values[8], 'busy_pct': round(d[9]/elapsed/10,2), 'queue_depth': round(d[10]/elapsed/1000,2),
            'discards': d[11] if len(d)>11 else 0}
    for pid, values in current['processes'].items():
        old = previous['processes'].get(pid)
        if old and values['name'] == old['name']:
            rd,wr = values['read']-old['read'],values['write']-old['write']
            if rd+wr>0:
                result['top_io'].append({'pid': pid,'name':values['name'],'cgroup':values['cgroup'],'read_bytes':rd,'write_bytes':wr})
    result['top_io'] = sorted(result['top_io'],key=lambda p:p['read_bytes']+p['write_bytes'],reverse=True)[:10]
    if cycle % 3 == 0:
        result['database_waits'] = command(['docker','exec','kovira-xui-postgres-1','psql','-U','xui','-d','xui','-At','-c',"SELECT json_build_object('pid',pid,'state',state,'wait_type',wait_event_type,'wait',wait_event,'age_s',extract(epoch from clock_timestamp()-query_start),'blockers',pg_blocking_pids(pid)) FROM pg_stat_activity WHERE datname='xui' AND state<>'idle' AND pid<>pg_backend_pid()"])
        result['memory'] = Path('/proc/meminfo').read_text()
        result['vm'] = {k:int(v) for k,v in (line.split() for line in Path('/proc/vmstat').read_text().splitlines()) if k in ('pswpin','pswpout','pgmajfault','oom_kill')}
    if cycle % 12 == 0:
        result['containers'] = command(['docker','ps','--no-trunc','--format','{{.ID}} {{.Names}} {{.Status}}'])
        result['backups'] = command(['systemctl','list-units','panel-backup@*','--no-pager','--no-legend'])
    log.info(json.dumps(result,separators=(',',':')))
    previous = current
    cycle += 1
