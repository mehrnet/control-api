"""Shared DNS provider inventory, deliberately separate from routing ownership.

Legacy credentials remain authoritative until consumers are migrated. Discovery
never grants DNS write ownership and never modifies upstream resources.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from .dns import CloudflareClient, normalize_name
from .proxy import proxy_hint, proxy_value
from .public_ids import allocate_public_id, ensure_public_ids
from .store import Store, utc_now


class ProviderRegistry:
    _record_types = {"A", "AAAA", "CAA", "CNAME", "HTTPS", "MX", "NS", "SRV", "SVCB", "TXT", "URI"}
    _record_fields = {"type", "name", "content", "ttl", "proxied", "comment", "tags", "priority", "data", "settings"}
    def __init__(self, store: Store, client_factory=CloudflareClient):
        self.store = store
        self.client_factory = client_factory
        with store.connect() as db:
            columns = {r['name'] for r in db.execute('PRAGMA table_info(domain_providers)')}
            if 'token_ciphertext' in columns:
                # The encrypted prototype was never deployed. Upgrade empty
                # development tables, but never mistake ciphertext for a token.
                if db.execute('SELECT 1 FROM domain_providers LIMIT 1').fetchone():
                    raise ValueError('Encrypted prototype data requires explicit export before plaintext migration')
                db.execute('ALTER TABLE domain_providers RENAME COLUMN token_ciphertext TO api_token')
            db.executescript('''
                CREATE TABLE IF NOT EXISTS domain_providers (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL,
                    account_id TEXT NOT NULL, api_token TEXT NOT NULL,
                    proxy_url TEXT NOT NULL DEFAULT '',
                    credential_digest TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    last_synced_at TEXT
                );
                CREATE TABLE IF NOT EXISTS panel_domain_providers (
                    panel_id TEXT NOT NULL, provider_id TEXT NOT NULL,
                    PRIMARY KEY(panel_id, provider_id)
                );
                CREATE TABLE IF NOT EXISTS provider_domains (
                    provider_id TEXT NOT NULL, zone_id TEXT NOT NULL,
                    name TEXT NOT NULL, status TEXT NOT NULL,
                    present INTEGER NOT NULL DEFAULT 1, discovered_at TEXT NOT NULL,
                    PRIMARY KEY(provider_id, zone_id)
                );
                CREATE TABLE IF NOT EXISTS provider_legacy_imports (
                    panel_id TEXT PRIMARY KEY, provider_id TEXT NOT NULL,
                    imported_at TEXT NOT NULL
                );
            ''')
            columns = {r['name'] for r in db.execute('PRAGMA table_info(domain_providers)')}
            if 'proxy_url' not in columns:
                db.execute("ALTER TABLE domain_providers ADD COLUMN proxy_url TEXT NOT NULL DEFAULT ''")
            ensure_public_ids(db, 'domain_providers', 'id')

    def token(self, provider_id: str) -> str:
        with self.store.connect() as db:
            row = db.execute('SELECT api_token FROM domain_providers WHERE id=?', (provider_id,)).fetchone()
        if not row:
            raise ValueError('Provider not found')
        return str(row['api_token'])

    def secrets(self, provider_id: str) -> dict[str, str]:
        with self.store.connect() as db:
            row = db.execute(
                'SELECT api_token,proxy_url FROM domain_providers WHERE id=?', (provider_id,)
            ).fetchone()
        if not row:
            raise ValueError('Provider not found')
        return {'api_token': str(row['api_token']), 'proxy_url': str(row['proxy_url'] or '')}

    @staticmethod
    def identity(kind: str, account: str, token: str) -> str:
        return hashlib.sha256(json.dumps([kind, account, token]).encode()).hexdigest()

    def list(self) -> list[dict[str, Any]]:
        with self.store.connect() as db:
            rows = db.execute('''SELECT id,short_id,name,type,account_id,proxy_url,created_at,updated_at,last_synced_at
                                 FROM domain_providers ORDER BY name,id''').fetchall()
            links = (db.execute('SELECT panel_id,provider_id FROM panel_domain_providers ORDER BY panel_id').fetchall()
                     if self.store._has_table('panel_domain_providers') else [])
        result = []
        for row in rows:
            value = dict(row)
            raw_proxy = value.pop('proxy_url', '')
            value.update({'token_configured': True, 'proxy_configured': bool(raw_proxy),
                          'proxy_hint': proxy_hint(raw_proxy),
                          'panel_ids': [link['panel_id'] for link in links if link['provider_id'] == row['id']]})
            result.append(value)
        return result

    def create(self, data: dict[str, Any]) -> dict[str, Any]:
        kind = str(data.get('type') or 'cloudflare')
        name = str(data.get('name') or '').strip()
        account = str(data.get('account_id') or '').strip()
        token = str(data.get('api_token') or '').strip()
        configured_proxy = proxy_value(data)
        if kind != 'cloudflare' or not name or not account or not token:
            raise ValueError('A name, Cloudflare account ID and API token are required')
        if max(map(len, (name, account, token))) > 4096:
            raise ValueError('Provider field is too long')
        digest = self.identity(kind, account, token)
        with self.store.connect() as db:
            old = db.execute('SELECT id FROM domain_providers WHERE credential_digest=?', (digest,)).fetchone()
            pid = old['id'] if old else uuid.uuid4().hex
            now = utc_now()
            db.execute('''INSERT OR IGNORE INTO domain_providers
                (id,short_id,name,type,account_id,api_token,proxy_url,credential_digest,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?)''', (pid,allocate_public_id(db, 'domain_providers'),name,kind,account,token,configured_proxy,digest,now,now))
        return next(row for row in self.list() if row['id'] == pid)

    def link(self, panel_id: str, provider_id: str, *, connected: bool = True) -> None:
        with self.store.connect() as db:
            if not db.execute('SELECT 1 FROM domain_providers WHERE id=?', (provider_id,)).fetchone():
                raise ValueError('Provider not found')
            if not db.execute('SELECT 1 FROM panel_registry WHERE panel_id=? AND deleted=0', (panel_id,)).fetchone():
                raise ValueError('Panel not found')
            if connected:
                db.execute('INSERT OR IGNORE INTO panel_domain_providers VALUES (?,?)', (panel_id, provider_id))
            else:
                db.execute('DELETE FROM panel_domain_providers WHERE panel_id=? AND provider_id=?', (panel_id, provider_id))

    def update(self, provider_id: str, data: dict[str, Any]) -> dict[str, Any]:
        with self.store.connect() as db:
            old = db.execute('SELECT * FROM domain_providers WHERE id=?', (provider_id,)).fetchone()
            if not old:
                raise ValueError('Provider not found')
            if 'account_id' in data and data['account_id'] != old['account_id']:
                raise ValueError('Create a separate connection for a different account')
            name = str(data.get('name', old['name'])).strip()
            token = str(data.get('api_token') or '').strip() or old['api_token']
            configured_proxy = proxy_value(data, old['proxy_url'])
            if not name or max(len(name),len(token)) > 4096:
                raise ValueError('Invalid provider name or token')
            digest = self.identity(old['type'],old['account_id'],token)
            if db.execute('SELECT 1 FROM domain_providers WHERE credential_digest=? AND id<>?', (digest,provider_id)).fetchone():
                raise ValueError('These credentials already belong to another connection')
            db.execute('UPDATE domain_providers SET name=?,api_token=?,proxy_url=?,credential_digest=?,updated_at=? WHERE id=?',
                       (name,token,configured_proxy,digest,utc_now(),provider_id))
        return next(p for p in self.list() if p['id']==provider_id)

    def delete(self, provider_id: str) -> None:
        """Forget a provider connection without changing anything at Cloudflare."""
        with self.store.connect() as db:
            if not db.execute('SELECT 1 FROM domain_providers WHERE id=?', (provider_id,)).fetchone():
                raise ValueError('Provider not found')
            if self.store._has_table('panel_domain_providers'):
                db.execute('DELETE FROM panel_domain_providers WHERE provider_id=?', (provider_id,))
            db.execute('DELETE FROM provider_domains WHERE provider_id=?', (provider_id,))
            db.execute('DELETE FROM provider_legacy_imports WHERE provider_id=?', (provider_id,))
            db.execute('DELETE FROM domain_providers WHERE id=?', (provider_id,))

    def _client_for_zone(self, provider_id: str, zone_id: str) -> CloudflareClient:
        with self.store.connect() as db:
            provider = db.execute('SELECT * FROM domain_providers WHERE id=?', (provider_id,)).fetchone()
            zone = db.execute('SELECT 1 FROM provider_domains WHERE provider_id=? AND zone_id=? AND present=1',
                              (provider_id,zone_id)).fetchone()
        if not provider or not zone:
            raise ValueError('Domain not found in this provider inventory; sync first')
        if provider['proxy_url']:
            return self.client_factory(
                provider['account_id'], provider['api_token'], proxy_url=provider['proxy_url']
            )
        return self.client_factory(provider['account_id'], provider['api_token'])

    @classmethod
    def _record_value(cls, data: dict[str, Any], *, partial: bool = False) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise ValueError('DNS record must be an object')
        value = {key: data[key] for key in cls._record_fields if key in data}
        if not partial and not all(str(value.get(key) or '').strip() for key in ('type','name','content')):
            raise ValueError('DNS record type, name and content are required')
        if 'type' in value:
            value['type'] = str(value['type']).strip().upper()
            if value['type'] not in cls._record_types:
                raise ValueError('Unsupported DNS record type')
        if 'name' in value:
            value['name'] = normalize_name(str(value['name']))
            if not value['name'] or len(value['name']) > 253:
                raise ValueError('Invalid DNS record name')
        if 'content' in value:
            value['content'] = str(value['content']).strip()
            if not value['content'] or len(value['content']) > 65535:
                raise ValueError('Invalid DNS record content')
        if 'ttl' in value:
            try:
                value['ttl'] = int(value['ttl'])
            except (TypeError, ValueError) as exc:
                raise ValueError('DNS TTL must be an integer') from exc
            if value['ttl'] != 1 and not 60 <= value['ttl'] <= 86400:
                raise ValueError('DNS TTL must be automatic (1) or between 60 and 86400 seconds')
        if 'proxied' in value and not isinstance(value['proxied'], bool):
            raise ValueError('proxied must be a boolean')
        if partial and not value:
            raise ValueError('No supported DNS record fields were provided')
        return value

    @classmethod
    def validate_record(cls, data: dict[str, Any], *, partial: bool = False) -> dict[str, Any]:
        """Validate and normalize record intent without contacting a provider."""
        return cls._record_value(data, partial=partial)

    def records(self, provider_id: str, zone_id: str) -> list[dict[str, Any]]:
        return self._client_for_zone(provider_id, zone_id).list_records(zone_id)

    def create_record(self, provider_id: str, zone_id: str, data: dict[str, Any]) -> dict[str, Any]:
        return self._client_for_zone(provider_id, zone_id).create_record(
            zone_id, self._record_value(data)
        )

    def update_record(self, provider_id: str, zone_id: str, record_id: str,
                      data: dict[str, Any]) -> dict[str, Any]:
        if not record_id:
            raise ValueError('DNS record ID is required')
        return self._client_for_zone(provider_id, zone_id).update_record(
            zone_id, record_id, self._record_value(data, partial=True)
        )

    def delete_record(self, provider_id: str, zone_id: str, record_id: str) -> None:
        if not record_id:
            raise ValueError('DNS record ID is required')
        self._client_for_zone(provider_id, zone_id).delete_record(zone_id, record_id)

    def migrate_legacy(self, *, apply: bool = False) -> dict[str, Any]:
        with self.store.connect() as db:
            rows = db.execute('''SELECT panel_id,dns_provider,dns_account_id,dns_api_token
                FROM panel_registry WHERE deleted=0 AND dns_provider='cloudflare'
                AND coalesce(dns_account_id,'')<>'' AND coalesce(dns_api_token,'')<>''
                AND panel_id NOT IN (SELECT panel_id FROM provider_legacy_imports)
                ORDER BY panel_id''').fetchall()
        identities = {self.identity(r['dns_provider'],r['dns_account_id'],r['dns_api_token']) for r in rows}
        if apply:
            # One transaction: neither partial imports nor broken panel links
            # can survive a failed migration. Do not mutate legacy columns.
            with self.store.connect() as db:
                for row in rows:
                    digest = self.identity(row['dns_provider'],row['dns_account_id'],row['dns_api_token'])
                    old = db.execute('SELECT id FROM domain_providers WHERE credential_digest=?', (digest,)).fetchone()
                    pid = old['id'] if old else uuid.uuid4().hex
                    now = utc_now()
                    db.execute('''INSERT OR IGNORE INTO domain_providers
                        (id,short_id,name,type,account_id,api_token,proxy_url,credential_digest,created_at,updated_at)
                        VALUES (?,?,?,?,?,?,?,?,?,?)''', (pid, allocate_public_id(db, 'domain_providers'), 'Cloudflare · '+row['panel_id'], 'cloudflare',
                        row['dns_account_id'], row['dns_api_token'],'',digest,now,now))
                    if self.store._has_table('panel_domain_providers'):
                        db.execute('INSERT OR IGNORE INTO panel_domain_providers VALUES (?,?)', (row['panel_id'],pid))
                    db.execute('INSERT OR IGNORE INTO provider_legacy_imports VALUES (?,?,?)', (row['panel_id'],pid,now))
        return {'applied':apply, 'panels': [r['panel_id'] for r in rows],
                'unique_credentials':len(identities), 'routing_changed':False, 'dns_changed':False}

    def domains(self, provider_id: str) -> list[dict[str, Any]]:
        with self.store.connect() as db:
            return [dict(row) for row in db.execute('''SELECT zone_id,name,status,present,discovered_at
                FROM provider_domains WHERE provider_id=? ORDER BY name''', (provider_id,))]

    def discover(self, provider_id: str) -> list[dict[str, Any]]:
        with self.store.connect() as db:
            row = db.execute('SELECT * FROM domain_providers WHERE id=?', (provider_id,)).fetchone()
        if not row:
            raise ValueError('Provider not found')
        token = row['api_token']
        client = (
            self.client_factory(row['account_id'], token, proxy_url=row['proxy_url'])
            if row['proxy_url'] else self.client_factory(row['account_id'], token)
        )
        zones = client.list_zones()
        normalized = [(str(zone['id']),normalize_name(zone['name']),str(zone.get('status') or 'unknown')) for zone in zones]
        now = utc_now()
        # A failed upstream request leaves the previous inventory untouched.
        with self.store.connect() as db:
            db.execute('UPDATE provider_domains SET present=0 WHERE provider_id=?', (provider_id,))
            for zid,name,status in normalized:
                db.execute('''INSERT INTO provider_domains VALUES (?,?,?,?,1,?)
                    ON CONFLICT(provider_id,zone_id) DO UPDATE SET
                    name=excluded.name,status=excluded.status,present=1,discovered_at=excluded.discovered_at''',
                    (provider_id,zid,name,status,now))
            db.execute('UPDATE domain_providers SET last_synced_at=? WHERE id=?', (now,provider_id))
        return self.domains(provider_id)
