"""Execute on a server through Bedrock; report only processes, ports and idle policy."""
import json
import os
from pathlib import Path
import subprocess


def main(names):
    result = {}
    for name in names:
        info = json.loads(subprocess.check_output(['docker', 'inspect', name], text=True))[0]
        pid = info['State']['Pid']
        top = subprocess.check_output(['docker', 'top', name, '-eo', 'pid,args'], text=True)
        xray = []
        runtime_policies = []
        for line in top.splitlines()[1:]:
            process = int(line.split()[0])
            try:
                executable = os.readlink(f'/proc/{process}/exe')
            except OSError:
                continue
            if 'xray' not in Path(executable).name.lower():
                continue
            xray.append(process)
            if '/proc/self/fd/3' in line:
                core=json.loads(Path(f'/proc/{process}/fd/3').read_text())
                runtime_policies.append({k:v.get('connIdle') for k,v in core.get('policy',{}).get('levels',{}).items()})
        output = subprocess.check_output(['nsenter', '-t', str(pid), '-n', 'ss', '-lntH'], text=True)
        ports = sorted({int(line.split()[3].rsplit(':', 1)[1]) for line in output.splitlines()})
        entry = {'running': bool(info['State']['Running']), 'xray_pids': xray, 'ports': ports, 'runtime_policies': runtime_policies}
        if name.endswith('-xui'):
            raw = subprocess.check_output(['docker', 'exec', name, 'cat', '/app/bin/config.json'], text=True)
            core = json.loads(raw)
            entry['policy'] = {k: v.get('connIdle') for k,v in core.get('policy', {}).get('levels', {}).items()}
        result[name] = entry
    print(json.dumps(result))
