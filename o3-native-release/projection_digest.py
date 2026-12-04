"""Canonical digest of a panel's projected users and inbound permissions."""

import hashlib
import json
import uuid

from state import NAME


def digest(users, sources):
    if not isinstance(users, list) or not isinstance(sources, dict) or len(users) > 100_000:
        raise ValueError('invalid native projection')
    rows = {}
    for user in users:
        if not isinstance(user, dict) or set(user) != {'user_id', 'uuid', 'inbounds'}:
            raise ValueError('invalid native projection user')
        identity = user['user_id']
        if not isinstance(identity, str) or not NAME.fullmatch(identity) or identity in rows:
            raise ValueError('invalid native projection identity')
        try:
            credential = str(uuid.UUID(user['uuid']))
        except (ValueError, TypeError, AttributeError):
            raise ValueError('invalid native projection credential') from None
        def tags(value):
            if (not isinstance(value, list) or not value or len(value) > 1024 or
                    any(not isinstance(tag, str) or not tag or len(tag) > 256 or '\0' in tag for tag in value) or
                    len(set(value)) != len(value)):
                raise ValueError('invalid native projection permissions')
            return sorted(value)
        rows[identity] = [identity, credential, tags(user['inbounds']), tags(sources.get(identity))]
    if set(rows) != set(sources):
        raise ValueError('native projection source permissions differ')
    payload = json.dumps([rows[key] for key in sorted(rows)], ensure_ascii=True,
                         separators=(',', ':')).encode('ascii')
    return {'sha256': hashlib.sha256(payload).hexdigest(), 'users': len(rows)}
