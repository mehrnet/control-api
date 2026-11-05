#!/usr/bin/env python3
"""Build a version-matched, opt-in audit core without changing upstream policy."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PINS = {'26.3.27': 'v1.260327.0', '26.10.10': 'v1.260327.1-0.20261010092107-701af60772cd'}
p = argparse.ArgumentParser()
p.add_argument('--version', choices=PINS, required=True)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
module = 'github.com/xtls/xray-core@' + PINS[a.version]
metadata = json.loads(subprocess.check_output(['go', 'mod', 'download', '-json', module], text=True))
if metadata.get('Error') or not metadata.get('Sum'):
    raise SystemExit('verified Go module download required')
with tempfile.TemporaryDirectory(prefix='o3-xray-audit-') as temporary:
    root = Path(temporary) / 'core'
    shutil.copytree(metadata['Dir'], root)
    for file in root.rglob('*'):
        file.chmod(0o755 if file.is_dir() else 0o644)
    freedom = root / 'proxy/freedom/freedom.go'
    source = freedom.read_text()
    anchor = 'errors.LogInfo(ctx, "connection opened to ", destination, ", local endpoint ", conn.LocalAddr(), ", remote endpoint ", conn.RemoteAddr())'
    if source.count(anchor) != 1:
        raise SystemExit('upstream dial hook changed; refusing an unreviewed build')
    source=source.replace(anchor, anchor + '\n\to3AuditSocket(ctx, conn)')
    # Version-checked insertion points: preserve upstream packet resolution/policy.
    patches=[
        ('writer = NewPacketWriter(conn, h,', 'writer = NewPacketWriter(ctx, conn, h,'),
        ('func NewPacketWriter(conn net.Conn,', 'func NewPacketWriter(ctx context.Context, conn net.Conn,'),
        ('type PacketWriter struct {', 'type PacketWriter struct {\n o3Audit *o3DatagramAudit'),
        ('return &PacketWriter{','return &PacketWriter{\n o3Audit:o3NewDatagramAudit(ctx),'),
        ('n, err = w.PacketConnWrapper.WriteTo(b.Bytes(), destAddr)', 'n, err = w.PacketConnWrapper.WriteTo(b.Bytes(), destAddr)\n w.o3Audit.sent(w.PacketConnWrapper.LocalAddr(),destAddr,err)'),
        ('n, err = w.PacketConnWrapper.Write(b.Bytes())','n, err = w.PacketConnWrapper.Write(b.Bytes())\n w.o3Audit.sent(w.PacketConnWrapper.LocalAddr(),w.PacketConnWrapper.RemoteAddr(),err)'),
    ]
    for before,after in patches:
        if source.count(before)!=1: raise SystemExit('upstream UDP hook changed: '+before)
        source=source.replace(before,after)
    freedom.write_text(source)
    shutil.copyfile(Path(__file__).with_name('audit.go'), root / 'proxy/freedom/o3_audit.go')
    shutil.copyfile(Path(__file__).with_name('udp.go'), root / 'proxy/freedom/o3_udp_audit.go')
    for name in ('sink.go','queue.go','sink_test.go'):
        shutil.copyfile(Path(__file__).with_name(name), root / ('proxy/freedom/o3_'+name))
    subprocess.run(['go', 'test', '-race', './proxy/freedom'], cwd=root, check=True)
    subprocess.run(['go', 'build', '-buildvcs=false', '-trimpath', '-ldflags=-s -w', '-o', str(a.output.resolve()), './main'], cwd=root, check=True, env={**os.environ, 'CGO_ENABLED':'0', 'GOOS':'linux', 'GOARCH':'amd64'})
print(json.dumps({'version': a.version, 'module': module, 'module_sum': metadata['Sum'], 'audit': 'opt-in authenticated TCP and per-destination UDP'}))
