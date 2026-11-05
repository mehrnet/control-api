"""Opt-in, version-matched socket audit profiles for explicitly managed workers."""
from pathlib import PurePosixPath

KEY='outbound_socket_audit_profiles'
REAL_PATH='/usr/local/lib/o3/xray-real'
SINK_TARGET='/run/o3-socket-audit'
SINK_ROOT='/var/lib/o3-agent/socket-raw'
VERSIONS={'26.3.27','26.10.10'}


def apply_profiles(containers, profiles, *, replace_existing=False):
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
        sink_version=profile.get('sink_version')
        if sink_version is not None and (type(sink_version) is not int or sink_version!=1):
            raise ValueError('unsupported socket audit sink version')
        mounts=item.get('mounts',[])
        if sum(m['target']==REAL_PATH for m in mounts)!=1:
            raise ValueError('expected exactly one original core mount')
        original=next(m for m in mounts if m['target']==REAL_PATH)
        if not replace_existing and item.get('environment',{}).get('O3_SOCKET_AUDIT_SHA256'):
            # An explicitly staged worker wins over a broad default profile.
            # Otherwise a background rebuild could downgrade a partial rollout.
            continue
        if not item.get('environment',{}).get('O3_SOCKET_AUDIT_ORIGINAL'):
            item.setdefault('environment',{})['O3_SOCKET_AUDIT_ORIGINAL']=original['source']
        item['mounts']=[{**m,'source':source} if m['target']==REAL_PATH else m for m in mounts]
        item['environment'].update(XRAY_O3_SOCKET_AUDIT='1',O3_SOCKET_AUDIT_VERSION=version,
                                   O3_SOCKET_AUDIT_SHA256=profile['sha256'])
        if sink_version == 1:
            if PurePosixPath(item['name']).name != item['name']:
                raise ValueError('unsafe socket audit worker name')
            item['mounts']=[m for m in item['mounts'] if m['target']!=SINK_TARGET]+[
                {'source':SINK_ROOT+'/'+item['name'],'target':SINK_TARGET,'read_only':False}]
            item['environment']['O3_SOCKET_AUDIT_SINK']='raw-v1'
        else:
            item['mounts']=[m for m in item['mounts'] if m['target']!=SINK_TARGET]
            item['environment'].pop('O3_SOCKET_AUDIT_SINK',None)
        changed.append(item['name'])
    return changed
