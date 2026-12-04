"""Translate PasarGuard node snapshots and incremental users to shared state.

This is a backend only: a separately authenticated PasarGuard transport and an
exclusive writer cutover are required before it can serve production panels.
"""

import uuid
from marzyar_backend import MarzyarBackend

def user_stats(service, usage, panel, request):
    if request.type not in (service.UsersStat, service.UserStat):
        return service.StatResponse()
    user = request.name if request.type == service.UserStat else ''
    if request.type == service.UserStat and not user.isdecimal():
        raise ValueError('invalid user ID')
    pattern = f'user>>>{user}>>>' if user else 'user>>>'
    values = usage.read(panel, reset=request.reset, pattern=pattern)
    return service.StatResponse(stats=[service.Stat(name=identity, type='user', link=direction, value=value)
                                      for identity, direction, value in values])

def system_stats_fields(service, stats):
    result = {}
    for field in service.BackendStatsResponse.DESCRIPTOR.fields:
        key = ''.join(part.upper() if part == 'gc' else part.capitalize()
                      for part in field.name.split('_'))
        if key not in stats or type(stats[key]) is not int or stats[key] < 0:
            raise RuntimeError('invalid shared Xray system statistics')
        result[field.name] = stats[key]
    return result


class PasarGuardBackend(MarzyarBackend):
    def backend_stats(self, panel):
        # This is read-only and reflects the common Xray process. It never
        # resets user counters used by the controller.
        return self.core_stats(panel)

    def _project(self, panel, user):
        if not user.email.isdecimal():
            raise ValueError('PasarGuard node email must be a numeric user ID')
        user_id = self._identity(panel, user.email)
        mapping = self.mappings[panel]
        sources = sorted({tag for tag in user.inbounds if tag in mapping})
        if not sources:
            return user_id, None, []
        vless = user.proxies.vless
        if not vless.id or vless.flow:
            raise ValueError('selected VLESS user requires a UUID and no flow')
        try:
            credential = str(uuid.UUID(vless.id))
        except (ValueError, TypeError, AttributeError):
            raise ValueError('invalid VLESS UUID') from None
        return user_id, {'user_id': user_id, 'uuid': credential,
                         'inbounds': self._target_tags(panel, sources)}, sources

    def start_users(self, panel, config, users, excluded=()):
        # Serialize snapshot projection with incremental SyncUsers calls.
        with self.locks[panel], self._native_panel_mutation(panel):
            self._start_users_locked(panel, config, users, excluded)

    def _start_users_locked(self, panel, config, users, excluded):
        if not isinstance(config, dict) or not isinstance(config.get('inbounds'), list):
            raise ValueError('invalid node config')
        source_tags = {item.get('tag') for item in config['inbounds'] if isinstance(item, dict)}
        if not set(self.mappings[panel]) <= source_tags or set(self.mappings[panel]) & set(excluded):
            raise ValueError('shared inbound mapping is absent or excluded')
        projected, permissions = {}, {}
        for user in users:
            user_id, value, sources = self._project(panel, user)
            if user_id in projected:
                raise ValueError('duplicate user in authoritative snapshot')
            projected[user_id] = value
            if value is not None:
                permissions[user_id] = sources
        if panel in self.guard:
            self._guard_lifecycle(panel)
            projected, permissions = {}, {}
            self._guarded_replace_locked(panel, {}, {}, True)
        else:
            self._replace_locked(panel, {key: value for key, value in projected.items() if value is not None},
                                 permissions, True)

    def sync_users(self, panel, incoming):
        # PasarGuard uses SyncUsers for incremental updates as well as a full
        # refresh. Omitted users must not be interpreted as deletions.
        projected = {}
        for user in incoming:
            user_id, value, sources = self._project(panel, user)
            if user_id in projected:
                raise ValueError('duplicate user in update batch')
            projected[user_id] = (value, sources)
        with self.locks[panel], self._native_panel_mutation(panel):
            if not self.active[panel]:
                raise RuntimeError('native panel has not started')
            users, permissions = self._current(panel)
            if panel in self.guard:
                before = set(users)
                changed = {key for key, (value, sources) in projected.items()
                           if value is None or users.get(key) != value or
                           sorted(permissions.get(key, [])) != sorted(sources)}
                self._invalidate(panel, changed, users, permissions)
                if set(users) != before:
                    self._guarded_replace_locked(panel, users, permissions, True)
                return
            before, previous_permissions = dict(users), dict(permissions)
            for key, (value, sources) in projected.items():
                if value is None:
                    users.pop(key, None)
                    permissions.pop(key, None)
                else:
                    users[key] = value
                    permissions[key] = sources
            if users != before or permissions != previous_permissions:
                self._replace_locked(panel, users, permissions, True)
