"""Send generated panel-scoped subscription manifests to the panel master."""
import fcntl
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(os.environ.get('O3_SHARED_NODE_CONFIG_DIR', '/opt/o3-deploy/raw-retention-rollout/data/desired/shared-node-fleet'))
STATE = Path(os.environ.get('O3_SHARED_NODE_STATE_DIR', '/var/lib/o3-shared-node-fleet'))
PANELS = ('aex', 'fardad', 'kovira-lite', 'n9ne', 'netping', 'netping-hybrid', 'sanly')


def main():
    os.umask(0o077)
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (STATE / 'manifest-publish.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        manifests = {panel: json.loads((ROOT / 'subscriptions' / (panel + '.json')).read_text())
                     for panel in PANELS}
        result = subprocess.run([
            'ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'ConnectTimeout=5', '-o', 'IdentitiesOnly=yes', '-i',
            str(STATE / 'manifest-ssh-key'), os.environ['O3_MANIFEST_HOST'],
            'o3-shared-manifests',
        ], input=json.dumps(manifests, ensure_ascii=False), text=True, capture_output=True,
            timeout=90, check=True)
        response = json.loads(result.stdout)
        if set(response.get('panels', [])) != set(PANELS):
            raise ValueError('manifest receiver acknowledged unexpected panels')
        print('shared subscription manifests checked:', len(PANELS),
              'updated:', len(response.get('updated', [])), flush=True)


if __name__ == '__main__':
    main()
