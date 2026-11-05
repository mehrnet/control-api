"""Opt-in, version-matched socket audit profiles for explicitly managed workers."""
from pathlib import PurePosixPath

KEY='outbound_socket_audit_profiles'
REAL_PATH='/usr/local/lib/o3/xray-real'
VERSIONS={'26.3.27','26.10.10'}


def apply_profiles(containers, profiles):
    changed=[]
    for item in containers:
        if not item['name'].startswith('o3-p'): continue
        profile=profiles.get(item['image'])
        if profile is None: continue
        if item.get('environment',{}).get('O3_PROTOCOL_POLICY')!='bittorrent-v2':
            raise ValueError('socket audit requires the retained O3 protocol launcher')
        version=profile.get('version');source=str(profile.get('source') or '')
        path=PurePosixPath(source)
        if version not in VERSIONS or not path.is_absolute() or '..' in path.parts or str(path.parent)!='/var/lib/o3/bin':
            raise ValueError('invalid socket audit profile')
        if len(str(profile.get('sha256') or ''))!=64 or any(c not in '0123456789abcdef' for c in profile['sha256']):
            raise ValueError('socket audit artifact checksum required')
        if not source.endswith(profile['sha256']):
            raise ValueError('socket audit artifacts must use immutable content-addressed paths')
        mounts=item.get('mounts',[])
        if sum(m['target']==REAL_PATH for m in mounts)!=1:
            raise ValueError('expected exactly one original core mount')
        original=next(m for m in mounts if m['target']==REAL_PATH)
        if not item.get('environment',{}).get('O3_SOCKET_AUDIT_ORIGINAL'):
            item.setdefault('environment',{})['O3_SOCKET_AUDIT_ORIGINAL']=original['source']
        item['mounts']=[{**m,'source':source} if m['target']==REAL_PATH else m for m in mounts]
        item['environment'].update(XRAY_O3_SOCKET_AUDIT='1',O3_SOCKET_AUDIT_VERSION=version,
                                   O3_SOCKET_AUDIT_SHA256=profile['sha256'])
        changed.append(item['name'])
    return changed
