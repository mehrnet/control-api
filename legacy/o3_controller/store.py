from __future__ import annotations

import json
import logging
import hashlib
import ipaddress
import re
import secrets
import sqlite3
import time
import os
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from contextlib import nullcontext

from .config import PanelConfig
from .egress import normalize_egress, resolve_bindings
from .topology import DEFAULT_CELL_ID, DEFAULT_CLUSTER_ID
from .postgres_compat import PostgresConnection, create_pool
from .zone_policy import edge_eligible
from . import access_evidence, host_inventory


RECONCILIATION_LANES = ("edge", "node", "recovery", "panel", "maintenance")

PROBE_VANTAGE_STALE_MS = 5 * 60 * 1000
# Compatibility windows apply only to reporters that predate cycle sequence,
# boot identity, and monotonic uptime. Contract-v3 reporters never use them.
LEGACY_PROBE_PATH_EVIDENCE_CONTIGUITY_MS = 15 * 60 * 1000
LEGACY_PROBE_SUBSCRIPTION_STALE_MS = 15 * 60 * 1000


def next_probe_vantage_notification_ms(outage_started_at_ms: int,
                                       notified_at_ms: int) -> int:
    """Return the next reminder boundary for an unresolved probe outage."""
    hour = 60 * 60 * 1000
    age = max(0, int(notified_at_ms) - int(outage_started_at_ms))
    if age < 3 * hour:
        return int(outage_started_at_ms) + 3 * hour
    if age < 24 * hour:
        return int(outage_started_at_ms) + (age // hour + 1) * hour
    if age < 7 * 24 * hour:
        return int(outage_started_at_ms) + (age // (12 * hour) + 1) * 12 * hour
    return int(outage_started_at_ms) + (age // (24 * hour) + 1) * 24 * hour

RECONCILIATION_JOB_MIGRATIONS = {
    "lane": "TEXT NOT NULL DEFAULT 'maintenance'",
    "depends_on_json": "TEXT NOT NULL DEFAULT '[]'",
    "checkpoint_json": "TEXT NOT NULL DEFAULT '{}'",
    "phase": "TEXT",
    "lease_expires_at_ms": "BIGINT",
    "cancelled_at": "TEXT",
    "claim_token": "TEXT",
    "claim_owner": "TEXT",
    "lease_epoch": "INTEGER NOT NULL DEFAULT 0",
    "last_lease_renewed_at_ms": "BIGINT",
    "exclusion_key": "TEXT",
}

CONTROLLER_OPERATION_MIGRATIONS = {
    "actor_id": "TEXT",
    "actor_role": "TEXT",
    "reason": "TEXT",
}


class LostJobLease(RuntimeError):
    """Raised when a worker attempts to publish after losing its job lease."""


def reconciliation_lane(kind: str) -> str:
    """Return the isolated execution lane for durable reconciliation work."""
    value = str(kind or "")
    if value in {
        "routing.health", "routing.rollback", "routing.replan", "routing.replace",
        "routing.promote", "routing.plan", "routing.rollback-drill",
        "provider.dns", "zone.dns", "route.dns",
    }:
        return "edge"
    if value in {
        "zone.ip-change", "agent.release", "zone.reconcile", "zone.audit", "zone.drain",
        "zone.retire", "zone.delete", "zone.classify", "zone.role-transition",
        "server.command",
        "server.file-write",
    }:
        return "node"
    if value in {"panel.node-repair", "panel.node-verify"}:
        return "recovery"
    if value in {
        "panel.scan", "panel.fingerprint", "panel.inventory", "panel.action",
        "panel.version-bump", "host.manage", "scope.change", "scope.finalize",
        "panel.node-audit", "versions.process-due", "backend-versions.observe",
        "backend-versions.process-due",
    }:
        return "panel"
    return "maintenance"


PANEL_REGISTRY_MIGRATIONS = {
    "panel_type": "TEXT NOT NULL DEFAULT 'managed'",
    "external_target": "TEXT",
    "external_slot": "INTEGER",
    "xui_node_mode": "TEXT NOT NULL DEFAULT 'external'",
    "xui_node_zone_ids": "TEXT",
    "managed_core_ids": "TEXT",
    "o3_slot": "INTEGER",
    "o3_enabled": "INTEGER NOT NULL DEFAULT 1",
    "o3_state": "TEXT NOT NULL DEFAULT 'enabled'",
    "version_host_id": "TEXT",
    "o3_cell_id": "TEXT NOT NULL DEFAULT 'cell-1'",
    "o3_cluster_id": "TEXT NOT NULL DEFAULT 'C'",
    "o3_cluster_slot": "INTEGER",
    "proxy_url": "TEXT",
    "monitored_subscription_url": "TEXT",
}

DEFAULT_CONTROL_ACCOUNT_CAPABILITIES = (
    "panels", "operations", "flows", "flows:admin",
)
CONTROL_ACCOUNT_MIGRATIONS = {
    "capabilities_json": "TEXT NOT NULL DEFAULT '[\"panels\",\"operations\",\"flows\",\"flows:admin\"]'",
}
from .proxy import proxy_hint, proxy_value
from .public_ids import allocate_public_id, ensure_public_ids


SECRET_FIELDS = {
    "apikey",
    "api_key",
    "api_token",
    "bot_token",
    "password",
    "pass",
    "privatekey",
    "private_key",
    "secret",
    "serverca",
    "server_ca",
    "token",
    "access_token",
    "bedrock_secret",
}


_MANAGED_IDENTITY_PREFIX = re.compile(r"^\d+\.(.+)$")


def display_user_key(value: str) -> str:
    """Return the panel-actionable username while retaining raw identity elsewhere.

    Marzban and PasarGuard node logs prefix the configured username with the
    internal numeric user id (``1234.alice``). Numeric-only usernames are
    valid and must remain unchanged.
    """
    raw = str(value or "").strip()
    match = _MANAGED_IDENTITY_PREFIX.match(raw)
    return match.group(1) if match else raw


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: "<redacted>" if key.lower() in SECRET_FIELDS else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str):
        # Logs, operation payloads and audit details may carry credentials in
        # URL userinfo or common secret query parameters even when the parent
        # key itself is innocuous (for example ``endpoint`` or ``detail``).
        value = re.sub(
            r"(?i)([a-z][a-z0-9+.-]*://)([^/@\s:]+):([^/@\s]+)@",
            r"\1<redacted>:<redacted>@", value,
        )
        value = re.sub(
            r"(?i)([?&](?:token|api[_-]?key|secret|password)=)[^&#\s]+",
            r"\1<redacted>", value,
        )
    return value


def compact_panel_snapshot(result: dict[str, Any], panel_number: int) -> dict[str, Any]:
    """Keep scan metadata once; resources live in their normalized tables."""
    return {
        "panel_number": panel_number,
        "adapter": result.get("adapter"),
        "panel": redact(result.get("panel") or {}),
        "panel_probe": redact(result.get("panel_probe") or {}),
        "errors": list(result.get("errors") or []),
        "counts": {
            "nodes": len(result.get("nodes") or []),
            "cores": len(result.get("cores") or []),
            "hosts": len(result.get("hosts") or []),
        },
    }


def compact_inbound(inbound: dict[str, Any], panel_number: int, inbound_number: int) -> dict[str, Any]:
    """Persist only routing topology; never retain users/clients or credentials."""
    stream = inbound.get("streamSettings")
    if not isinstance(stream, dict):
        stream = {}
    result = {
        "client_fields_version": 1,
        "panel_number": panel_number,
        "inbound_number": f"{inbound_number:02d}",
        "tag": inbound.get("tag"),
        "listen": inbound.get("listen"),
        "port": inbound.get("port"),
        "protocol": inbound.get("protocol"),
        "streamSettings": {
            "network": stream.get("network"),
            "security": stream.get("security"),
        },
    }
    if inbound.get("_xui_inbound_id") is not None:
        result["source_inbound_id"] = inbound.get("_xui_inbound_id")
        # 3x-ui uses the inbound remark as user-facing subscription text.
        # Keep it for target selection, but inbound_client_fingerprint()
        # intentionally excludes it so a version bump cannot trigger itself.
        result["source_remark"] = inbound.get("remark") or ""
    # Lifecycle fields are evidence. Retaining them prevents a confirmed
    # disablement from looking like a new transition on every later scan.
    for field in ("is_disabled", "isDisabled", "disabled", "enabled", "status"):
        if field in inbound:
            result[field] = inbound.get(field)
    # Retain only fields that can alter a generated client configuration. Full
    # core payloads, clients, certificates and credentials never enter O3.
    selected_stream_fields = {
        "tlsSettings": ("serverName", "alpn", "allowInsecure", "fingerprint"),
        "realitySettings": (
            "dest", "serverNames", "shortIds", "publicKey", "fingerprint", "spiderX",
        ),
        "wsSettings": ("path", "headers"),
        "grpcSettings": ("serviceName", "multiMode", "authority"),
        "xhttpSettings": ("path", "host", "mode"),
        "httpSettings": ("path", "host"),
        "tcpSettings": ("header",),
    }
    for section, fields in selected_stream_fields.items():
        source = stream.get(section)
        if not isinstance(source, dict):
            continue
        selected = {field: source[field] for field in fields if field in source}
        if section == "realitySettings" and source.get("privateKey"):
            # A one-way revision detects key rotation without retaining the
            # transport credential or placing it under streamSettings.
            result["transport_revision"] = hashlib.sha256(
                str(source["privateKey"]).encode()
            ).hexdigest()[:16]
        if selected:
            result["streamSettings"][section] = selected
    # Shadowsocks selects its L4 transports in settings.network rather than
    # streamSettings.network.  Keep this one non-secret topology field while
    # continuing to discard clients, passwords and every other setting.
    settings = inbound.get("settings")
    if str(inbound.get("protocol") or "").lower() == "shadowsocks" and isinstance(settings, dict):
        network = settings.get("network")
        if isinstance(network, str) and network.strip():
            result["settings"] = {"network": network.strip().lower()}
    return result


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


_ULID_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _new_ulid() -> str:
    """Create a sortable 26-character ULID without an external dependency."""
    value = (int(time.time() * 1000) << 80) | secrets.randbits(80)
    chars = []
    for _ in range(26):
        chars.append(_ULID_ALPHABET[value & 31])
        value >>= 5
    return "".join(reversed(chars))


def _new_base62_secret(length: int) -> str:
    return "".join(secrets.choice(_BASE62_ALPHABET) for _ in range(length))


VOLATILE_FIELDS = {
    "uplink", "downlink", "lifetime_uplink", "lifetime_downlink",
    "used_traffic", "lifetime_used_traffic", "total_users", "usage",
}


def comparable_payload(raw: str | None) -> str:
    if not raw:
        return ""
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return raw
    def clean(item: Any) -> Any:
        if isinstance(item, dict):
            return {key: clean(value) for key, value in sorted(item.items()) if key not in VOLATILE_FIELDS}
        if isinstance(item, list):
            return [clean(value) for value in item]
        return item
    return json.dumps(clean(value), sort_keys=True, separators=(",", ":"))


HOST_CLIENT_FIELDS = {
    "address", "port", "sni", "host", "path", "security", "alpn", "fingerprint",
    "allowinsecure", "allow_insecure", "mux_enable", "fragment_setting", "noise_setting",
    "random_user_agent", "use_sni_as_host", "is_disabled", "isDisabled", "inbound_tag",
}


def _decoded_payload(raw: str | None) -> dict[str, Any]:
    try:
        value = json.loads(raw or "{}")
        return value if isinstance(value, dict) else {}
    except json.JSONDecodeError:
        return {}


def host_client_fingerprint(row: sqlite3.Row) -> str:
    payload = _decoded_payload(row["payload"])
    value = {
        "address": row["address"], "port": row["port"],
        "inbound_tag": row["inbound_tag"],
    }
    for key in HOST_CLIENT_FIELDS:
        if key in payload and key not in value:
            value[key] = payload[key]
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def inbound_client_fingerprint(row: sqlite3.Row) -> str:
    payload = _decoded_payload(row["payload"])
    # Tag/core names and listen address are controller/backend metadata. Port,
    # protocol and transport/security settings affect generated subscriptions.
    value = {
        "port": row["port"], "protocol": row["protocol"],
        "network": row["network"], "security": row["security"],
        "streamSettings": payload.get("streamSettings") or {},
        "settings": payload.get("settings") or {},
        "transport_revision": payload.get("transport_revision"),
    }
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class Store:
    def __init__(self, path: Path, *, expected_traffic_interval_ms: int = 30_000,
                 traffic_max_bytes_per_second: int = 12_500_000_000,
                 traffic_max_packets_per_second: int = 20_000_000,
                 database_url: str = "", initialize_schema: bool = True):
        self.path = path
        self.hop_path = path.with_name(f"{path.stem}-hop{path.suffix}")
        self.database_url = database_url.strip()
        self.is_postgres = self.database_url.startswith(("postgres://", "postgresql://"))
        self._postgres_pool = create_pool(self.database_url) if self.is_postgres else None
        self.expected_traffic_interval_ms = max(1, int(expected_traffic_interval_ms))
        self.traffic_max_bytes_per_second = max(1, int(traffic_max_bytes_per_second))
        self.traffic_max_packets_per_second = max(1, int(traffic_max_packets_per_second))
        self._last_inventory_profile_flush = 0.0
        self._access_partition_day: int | None = None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if initialize_schema:
            self.init()
            if not self.is_postgres:
                self.init_hop()
            # Capture route payloads already rendered on disk before a future
            # reconciliation can replace them. Blue/green replicas may start at
            # once; content hashes and the unique constraint make this idempotent.
            self.archive_rendered_route_configs()

    def connect(self, *, autocommit: bool = False) -> sqlite3.Connection:
        if self.is_postgres:
            return PostgresConnection(  # type: ignore[arg-type,return-value]
                self._postgres_pool, autocommit=autocommit,
            )
        connection = sqlite3.connect(
            self.path, isolation_level=None if autocommit else "",
        )
        connection.row_factory = sqlite3.Row
        # Agents retry durable uploads. A short wait preserves API/event-loop
        # capacity when a maintenance writer is busy; a 30s wait allowed a
        # burst of heartbeats to exhaust every request worker.
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA synchronous=NORMAL")
        connection.execute("PRAGMA wal_autocheckpoint=2000")
        return connection

    def connect_hop(self) -> sqlite3.Connection:
        if self.is_postgres:
            return self.connect()
        connection = sqlite3.connect(self.hop_path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA synchronous=NORMAL")
        connection.execute("PRAGMA wal_autocheckpoint=1000")
        return connection

    def _serialize_schema_init(self, db: Any) -> None:
        """Prevent blue/green replicas from deadlocking on additive DDL.

        PostgreSQL releases this transaction-scoped advisory lock on commit,
        rollback, connection loss, or process exit. SQLite keeps its existing
        single-writer behavior and does not need an extra lock.
        """
        if self.is_postgres:
            db.execute("SELECT pg_advisory_xact_lock(hashtext('o3-schema-init'))")

    @staticmethod
    def _postgres_column_exists(db: Any, table: str, column: str) -> bool:
        return bool(db.execute(
            """SELECT 1 FROM information_schema.columns
               WHERE table_schema=current_schema()
                 AND table_name=? AND column_name=?""",
            (table, column),
        ).fetchone())

    @staticmethod
    def _access_dest_partition_name(day_number: int) -> str:
        return f"access_log_hourly_dest_v2_p{day_number}"

    def _ensure_access_dest_partitions(self, db: Any, *, now_ms: int | None = None) -> None:
        """Keep bounded daily partitions ready before access events arrive.

        The legacy destination table remains readable during the online
        cutover. New PostgreSQL writes enter this partitioned table, allowing
        complete expired days to be dropped without a multi-million-row
        DELETE or a table rewrite.
        """
        if not self.is_postgres:
            return
        day_ms = 86_400_000
        current_day = int(now_ms if now_ms is not None else time.time() * 1000) // day_ms
        if self._access_partition_day == current_day:
            return
        parent_exists = db.execute(
            """SELECT 1 FROM pg_class relation
               JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace
               WHERE namespace.nspname=current_schema()
                 AND relation.relname='access_log_hourly_dest_v2'
                 AND relation.relkind='p'"""
        ).fetchone()
        if not parent_exists:
            db.execute(
                """CREATE TABLE access_log_hourly_dest_v2 (
                   hour_ms BIGINT NOT NULL,
                   zone_id TEXT NOT NULL,
                   panel_id TEXT NOT NULL,
                   container_name TEXT NOT NULL,
                   user_key TEXT NOT NULL,
                   inbound_tag TEXT NOT NULL,
                   source_ip TEXT NOT NULL,
                   destination TEXT NOT NULL,
                   destination_network TEXT NOT NULL,
                   destination_port INTEGER NOT NULL,
                   network TEXT NOT NULL,
                   outcome TEXT NOT NULL,
                   connection_count BIGINT NOT NULL,
                   first_seen_ms BIGINT NOT NULL,
                   last_seen_ms BIGINT NOT NULL,
                   PRIMARY KEY (
                     hour_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                     source_ip,destination,destination_network,destination_port,
                     network,outcome
                   )
                   ) PARTITION BY RANGE (hour_ms)"""
            )
        existing_partitions = {
            str(row[0]) for row in db.execute(
                """SELECT child.relname
                   FROM pg_inherits inheritance
                   JOIN pg_class parent ON parent.oid=inheritance.inhparent
                   JOIN pg_class child ON child.oid=inheritance.inhrelid
                   WHERE parent.relname='access_log_hourly_dest_v2'"""
            ).fetchall()
        }
        # Create yesterday for clock-skewed uploads and one week ahead. Older
        # retained partitions were created while they were current; recreating
        # expired empty partitions on every process restart defeats metadata-
        # only retention and needlessly takes DDL locks.
        for day_number in range(current_day - 1, current_day + 8):
            lower = day_number * day_ms
            upper = lower + day_ms
            name = self._access_dest_partition_name(day_number)
            if name in existing_partitions:
                continue
            db.execute(
                f"CREATE TABLE {name} PARTITION OF "
                "access_log_hourly_dest_v2 "
                f"FOR VALUES FROM ({lower}) TO ({upper})"
            )
        indexes = {
            str(row[0]) for row in db.execute(
                """SELECT indexname FROM pg_indexes
                   WHERE schemaname=current_schema()
                     AND tablename='access_log_hourly_dest_v2'"""
            ).fetchall()
        }
        if "access_log_hourly_dest_v2_by_time" not in indexes:
            db.execute(
                """CREATE INDEX access_log_hourly_dest_v2_by_time
                   ON access_log_hourly_dest_v2(hour_ms)"""
            )
        if "access_log_hourly_dest_v2_by_panel_time" not in indexes:
            db.execute(
                """CREATE INDEX access_log_hourly_dest_v2_by_panel_time
                   ON access_log_hourly_dest_v2(panel_id,hour_ms,first_seen_ms)"""
            )
        self._access_partition_day = current_day

    def _drop_expired_access_dest_partitions(self, db: Any, cutoff_ms: int) -> int:
        if not self.is_postgres:
            return 0
        day_ms = 86_400_000
        rows = db.execute(
            """SELECT child.relname
               FROM pg_inherits inheritance
               JOIN pg_class parent ON parent.oid=inheritance.inhparent
               JOIN pg_class child ON child.oid=inheritance.inhrelid
               WHERE parent.relname='access_log_hourly_dest_v2'"""
        ).fetchall()
        dropped = 0
        for row in rows:
            name = str(row[0])
            match = re.fullmatch(r"access_log_hourly_dest_v2_p(-?\d+)", name)
            if not match:
                continue
            if (int(match.group(1)) + 1) * day_ms <= int(cutoff_ms):
                db.execute(f"DROP TABLE IF EXISTS {name}")
                dropped += 1
        return dropped

    def _access_dest_table(self) -> str:
        return "access_log_hourly_dest_v2" if self.is_postgres else "access_log_hourly_dest"

    def _access_dest_sources(self) -> str:
        """Return the authoritative destination-history source."""
        if not self.is_postgres:
            return "access_log_hourly_dest"
        return "access_log_hourly_dest_v2"

    def database_storage(self) -> dict[str, Any]:
        """Return backend-aware storage accounting for health and overview APIs."""
        if self.is_postgres:
            with self.connect() as db:
                row = db.execute(
                    """SELECT pg_database_size(current_database()) AS database_bytes,
                              stats.dead_tuples,stats.live_tuples
                       FROM (SELECT coalesce(sum(n_dead_tup),0) AS dead_tuples,
                                    coalesce(sum(n_live_tup),0) AS live_tuples
                             FROM pg_stat_user_tables) AS stats"""
                ).fetchone()
            return {
                "engine": "postgresql",
                "database_bytes": int(row["database_bytes"] or 0),
                "wal_bytes": 0,
                "reclaimable_bytes": 0,
                "free_page_ratio": 0,
                "dead_tuples": int(row["dead_tuples"] or 0),
                "live_tuples": int(row["live_tuples"] or 0),
            }
        wal = Path(str(self.path) + "-wal")
        with self.connect() as db:
            page_size = int(db.execute("PRAGMA page_size").fetchone()[0])
            page_count = int(db.execute("PRAGMA page_count").fetchone()[0])
            free_pages = int(db.execute("PRAGMA freelist_count").fetchone()[0])
        return {
            "engine": "sqlite",
            "database_bytes": self.path.stat().st_size if self.path.exists() else 0,
            "wal_bytes": wal.stat().st_size if wal.exists() else 0,
            "reclaimable_bytes": free_pages * page_size,
            "free_page_ratio": round(free_pages / page_count, 4) if page_count else 0,
        }

    def init_hop(self) -> None:
        """Initialize the disposable hop-correlation store.

        PostgreSQL keeps this high-churn, ten-minute buffer in the authoritative
        database. Legacy SQLite deployments retain the separate file so tuple
        ingestion cannot own the main database's single writer.
        """
        with self.connect_hop() as db:
            self._serialize_schema_init(db)
            db.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA journal_size_limit=33554432;
                PRAGMA wal_autocheckpoint=1000;
                CREATE TABLE IF NOT EXISTS access_log_hop_5s (
                    bucket_ms INTEGER NOT NULL, zone_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL, container_name TEXT NOT NULL,
                    user_key TEXT NOT NULL, inbound_tag TEXT NOT NULL,
                    source_ip TEXT NOT NULL, source_port INTEGER NOT NULL,
                    public_port INTEGER NOT NULL,
                    translated_source_port INTEGER NOT NULL,
                    destination TEXT NOT NULL, destination_port INTEGER NOT NULL,
                    network TEXT NOT NULL, outcome TEXT NOT NULL,
                    connection_count INTEGER NOT NULL, first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    PRIMARY KEY (
                        bucket_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                        source_ip,source_port,public_port,translated_source_port,
                        destination,destination_port,network,outcome
                    )
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS access_log_hop_5s_by_time
                    ON access_log_hop_5s(bucket_ms);
                CREATE INDEX IF NOT EXISTS access_log_hop_5s_by_panel_time
                    ON access_log_hop_5s(panel_id,bucket_ms);
                CREATE INDEX IF NOT EXISTS access_log_hop_5s_by_translation
                    ON access_log_hop_5s(
                        zone_id,panel_id,inbound_tag,network,
                        translated_source_port,bucket_ms
                    ) WHERE outcome='nat_mapping';
                CREATE INDEX IF NOT EXISTS access_log_hop_5s_by_backend_zone_tuple
                    ON access_log_hop_5s(
                        zone_id,panel_id,source_ip,source_port,inbound_tag,network,bucket_ms
                    ) WHERE outcome='accepted' AND user_key<>'';
                """
            )
            db.execute("DROP INDEX IF EXISTS access_log_hop_5s_by_backend_tuple")

    def init(self) -> None:
        if self.is_postgres:
            with self.connect() as db:
                self._serialize_schema_init(db)
                from .zone_dns_schema import migrate_record_identity
                migrate_record_identity(db, postgres=True)
                missing = [table for table in ("scans", "panel_registry", "o3_zones") if not db.execute(
                    "SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=?",
                    (table,),
                ).fetchone()]
                if missing:
                    raise RuntimeError(
                        "PostgreSQL O3 schema is incomplete: " + ", ".join(missing)
                    )
                host_inventory.initialize(db, postgres=True)
                ensure_public_ids(db, "panel_registry", "panel_id")
                # Introspect before DDL. PostgreSQL takes ACCESS EXCLUSIVE even
                # for ALTER ... IF NOT EXISTS; repeatedly issuing no-op ALTERs
                # during blue/green startup can deadlock with a live replica's
                # normal multi-table transaction.
                if not self._postgres_column_exists(
                    db, "zone_telemetry_samples", "uptime_seconds"
                ):
                    db.execute(
                        "ALTER TABLE zone_telemetry_samples "
                        "ADD COLUMN uptime_seconds DOUBLE PRECISION"
                    )
                if not self._postgres_column_exists(
                    db, "o3_zones", "edge_enabled"
                ):
                    db.execute(
                        "ALTER TABLE o3_zones "
                        "ADD COLUMN edge_enabled INTEGER NOT NULL DEFAULT 1"
                    )
                # Audit rows are used by root settings, reconciliation and
                # secret-reveal endpoints.  Early PostgreSQL cutovers carried
                # the SQLite table but missed this additive migration, which
                # turned an otherwise successful administrative action into a
                # 500 only when it attempted its audit write.
                db.execute(
                    """CREATE TABLE IF NOT EXISTS controller_audit_events (
                           id BIGSERIAL PRIMARY KEY,
                           actor_id TEXT NOT NULL,
                           actor_role TEXT NOT NULL,
                           action TEXT NOT NULL,
                           resource_type TEXT NOT NULL,
                           resource_id TEXT NOT NULL,
                           reason TEXT,
                           details_json TEXT NOT NULL DEFAULT '{}',
                           created_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS controller_audit_events_recent
                       ON controller_audit_events(created_at DESC,id DESC)"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS controller_audit_events_resource
                       ON controller_audit_events(resource_type,resource_id,created_at DESC)"""
                )
                # PostgreSQL is authoritative after cutover, but Store.init()
                # historically only validated its bootstrap tables. Keep
                # additive online migrations here so a blue/green promotion
                # cannot start code before its schema exists.
                db.execute(
                    """CREATE TABLE IF NOT EXISTS managed_endpoint_leases (
                           panel_id TEXT NOT NULL,
                           host_id TEXT NOT NULL,
                           public_names TEXT NOT NULL,
                           public_port INTEGER NOT NULL,
                           rendered_fingerprint TEXT,
                           created_at TEXT NOT NULL,
                           updated_at TEXT NOT NULL,
                           PRIMARY KEY (panel_id,host_id)
                       )"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS managed_host_intents (
                           panel_id TEXT NOT NULL,
                           host_id TEXT NOT NULL,
                           desired_managed INTEGER NOT NULL,
                           state TEXT NOT NULL,
                           generation INTEGER NOT NULL DEFAULT 1,
                           applied_generation INTEGER NOT NULL DEFAULT 0,
                           requested_by TEXT,
                           request_reason TEXT,
                           idempotency_key TEXT,
                           operation_id TEXT,
                           source_scan_id BIGINT,
                           last_error TEXT,
                           requested_at TEXT NOT NULL,
                           started_at TEXT,
                           finished_at TEXT,
                           updated_at TEXT NOT NULL,
                           PRIMARY KEY(panel_id,host_id)
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS managed_host_intents_state
                       ON managed_host_intents(state,updated_at)"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS managed_host_intents_panel_state
                       ON managed_host_intents(panel_id,state)"""
                )
                now = utc_now()
                db.execute(
                    """INSERT INTO managed_host_intents
                       (panel_id,host_id,desired_managed,state,generation,
                        applied_generation,requested_by,request_reason,
                        requested_at,finished_at,updated_at)
                       SELECT panel_id,host_id,1,'applied',1,1,'migration',
                              'backfilled from applied managed host',created_at,
                              updated_at,updated_at FROM managed_hosts WHERE 1=1
                       ON CONFLICT(panel_id,host_id) DO NOTHING"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS control_accounts (
                           account_id TEXT PRIMARY KEY,
                           name TEXT NOT NULL,
                           role TEXT NOT NULL DEFAULT 'operator',
                           secret_hash TEXT NOT NULL,
                           capabilities_json TEXT NOT NULL DEFAULT '["panels","operations","flows","flows:admin"]',
                           enabled INTEGER NOT NULL DEFAULT 1,
                           created_at TEXT NOT NULL,
                           updated_at TEXT NOT NULL,
                           last_login_at TEXT
                       )"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS control_account_panels (
                           account_id TEXT NOT NULL,
                           panel_id TEXT NOT NULL,
                           access_level TEXT NOT NULL DEFAULT 'write',
                           created_at TEXT NOT NULL,
                           PRIMARY KEY(account_id,panel_id)
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS control_account_panels_by_panel
                       ON control_account_panels(panel_id,account_id)"""
                )
                for column, declaration in CONTROL_ACCOUNT_MIGRATIONS.items():
                    if not self._postgres_column_exists(db, "control_accounts", column):
                        db.execute(
                            f"ALTER TABLE control_accounts ADD COLUMN {column} {declaration}"
                        )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS operational_counters (
                           counter_key TEXT PRIMARY KEY,
                           value_json TEXT NOT NULL,
                           updated_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS operational_profiles (
                           profile_key TEXT PRIMARY KEY,
                           sample_count BIGINT NOT NULL DEFAULT 0,
                           total_duration_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
                           max_duration_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
                           last_duration_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
                           last_payload_bytes BIGINT NOT NULL DEFAULT 0,
                           max_payload_bytes BIGINT NOT NULL DEFAULT 0,
                           details_json TEXT NOT NULL DEFAULT '{}',
                           updated_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS panel_inventory_heads (
                           panel_id TEXT PRIMARY KEY,
                           desired_generation BIGINT NOT NULL DEFAULT 0,
                           observed_generation BIGINT NOT NULL DEFAULT 0,
                           published_generation BIGINT NOT NULL DEFAULT 0,
                           state TEXT NOT NULL DEFAULT 'idle',
                           content_hash TEXT,
                           routing_hash TEXT,
                           last_requested_at TEXT,
                           last_started_at TEXT,
                           last_good_at TEXT,
                           last_failed_at TEXT,
                           next_due_at_ms BIGINT,
                           consecutive_failures INTEGER NOT NULL DEFAULT 0,
                           last_error TEXT,
                           source_scan_id BIGINT,
                           updated_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS panel_inventory_heads_due
                       ON panel_inventory_heads(state,next_due_at_ms)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS panel_inventory_incidents (
                           incident_key TEXT PRIMARY KEY,
                           panel_id TEXT NOT NULL,
                           event_type TEXT NOT NULL,
                           entity_type TEXT NOT NULL,
                           entity_id TEXT NOT NULL,
                           state TEXT NOT NULL,
                           severity TEXT NOT NULL,
                           candidate_hash TEXT NOT NULL,
                           consecutive_observations INTEGER NOT NULL DEFAULT 0,
                           required_observations INTEGER NOT NULL DEFAULT 1,
                           first_observed_at_ms BIGINT NOT NULL,
                           last_observed_at_ms BIGINT NOT NULL,
                           confirmed_at_ms BIGINT,
                           resolved_at_ms BIGINT,
                           summary TEXT NOT NULL,
                           evidence_json TEXT NOT NULL DEFAULT '{}',
                           updated_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS panel_inventory_incidents_panel
                       ON panel_inventory_incidents(panel_id,state,last_observed_at_ms DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS panel_evidence_events (
                           id BIGSERIAL PRIMARY KEY,
                           incident_key TEXT,
                           panel_id TEXT NOT NULL,
                           event_type TEXT NOT NULL,
                           entity_type TEXT NOT NULL,
                           entity_id TEXT NOT NULL,
                           severity TEXT NOT NULL,
                           decision TEXT NOT NULL,
                           authoritative INTEGER NOT NULL DEFAULT 0,
                           summary TEXT NOT NULL,
                           evidence_json TEXT NOT NULL DEFAULT '{}',
                           observed_at_ms BIGINT NOT NULL,
                           created_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS panel_evidence_events_panel
                       ON panel_evidence_events(panel_id,observed_at_ms DESC,id DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS route_plan_snapshots (
                           plan_id INTEGER PRIMARY KEY,
                           snapshot_sha256 TEXT NOT NULL,
                           snapshot_json TEXT NOT NULL,
                           created_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS route_plan_config_snapshots (
                           id BIGSERIAL PRIMARY KEY,
                           plan_id INTEGER NOT NULL,
                           zone_id TEXT NOT NULL,
                           config_sha256 TEXT NOT NULL,
                           config_json TEXT NOT NULL,
                           captured_at TEXT NOT NULL,
                           UNIQUE(plan_id,zone_id,config_sha256)
                       )"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS edge_promotions (
                           zone_id TEXT PRIMARY KEY,
                           generation BIGINT NOT NULL DEFAULT 1,
                           state TEXT NOT NULL,
                           candidate_address TEXT,
                           active_address TEXT,
                           previous_address TEXT,
                           required_vantages INTEGER NOT NULL DEFAULT 2,
                           required_probe_rounds INTEGER NOT NULL DEFAULT 3,
                           successful_probe_rounds INTEGER NOT NULL DEFAULT 0,
                           failed_probe_rounds INTEGER NOT NULL DEFAULT 0,
                           soak_started_at_ms BIGINT,
                           soak_until_ms BIGINT,
                           evidence_expires_at_ms BIGINT,
                           promoted_at TEXT,
                           quarantined_at TEXT,
                           failure_reason TEXT,
                           operator_override INTEGER NOT NULL DEFAULT 0,
                           operation_id TEXT,
                           created_at TEXT NOT NULL,
                           updated_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS edge_promotions_state
                       ON edge_promotions(state,updated_at)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS panel_node_mutations (
                           mutation_key TEXT PRIMARY KEY,
                           panel_id TEXT NOT NULL, zone_id TEXT NOT NULL,
                           core_key TEXT NOT NULL, generation BIGINT NOT NULL,
                           idempotency_key TEXT NOT NULL, desired_hash TEXT NOT NULL,
                           status TEXT NOT NULL DEFAULT 'pending',
                           phase TEXT NOT NULL DEFAULT 'detected', operation_id TEXT,
                           remote_node_id TEXT, acknowledged_generation BIGINT,
                           acknowledged_hash TEXT,
                           verification_json TEXT NOT NULL DEFAULT '{}',
                           claim_token TEXT, claim_owner TEXT,
                           lease_epoch BIGINT NOT NULL DEFAULT 0,
                           lease_expires_at_ms BIGINT, error TEXT,
                           created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                           UNIQUE(panel_id,zone_id,core_key,idempotency_key)
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS panel_node_mutations_status
                       ON panel_node_mutations(status,lease_expires_at_ms,updated_at)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS edge_promotion_evidence (
                           id BIGSERIAL PRIMARY KEY,
                           zone_id TEXT NOT NULL,
                           generation BIGINT NOT NULL,
                           gate_name TEXT NOT NULL,
                           vantage_id TEXT,
                           probe_round BIGINT,
                           status TEXT NOT NULL,
                           latency_ms DOUBLE PRECISION,
                           details_json TEXT NOT NULL DEFAULT '{}',
                           observed_at_ms BIGINT NOT NULL,
                           expires_at_ms BIGINT
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS edge_promotion_evidence_zone
                       ON edge_promotion_evidence(zone_id,generation,observed_at_ms DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS edge_address_history (
                           zone_id TEXT NOT NULL,
                           address TEXT NOT NULL,
                           disposition TEXT NOT NULL,
                           reason TEXT,
                           first_seen_at TEXT NOT NULL,
                           last_seen_at TEXT NOT NULL,
                           PRIMARY KEY(zone_id,address)
                       )"""
                )
                for table, column, declaration in (
                    ("o3_zones", "lifecycle_state", "TEXT NOT NULL DEFAULT 'active'"),
                    ("o3_zones", "lifecycle_detail", "TEXT"),
                    ("o3_zones", "drain_started_at", "TEXT"),
                    ("o3_zones", "drained_at", "TEXT"),
                    ("o3_zones", "retire_started_at", "TEXT"),
                    ("o3_zones", "retired_at", "TEXT"),
                    ("o3_zones", "active_boot_id", "TEXT"),
                    ("o3_zones", "active_instance_id", "TEXT"),
                    ("o3_zones", "active_kernel_boot_id", "TEXT"),
                    ("o3_zones", "lease_generation", "INTEGER NOT NULL DEFAULT 0"),
                    ("o3_zones", "lease_acquired_at_ms", "BIGINT"),
                    ("o3_zones", "lease_last_seen_at_ms", "BIGINT"),
                    ("o3_zones", "lease_expires_at_ms", "BIGINT"),
                    ("o3_zones", "incarnation_state", "TEXT NOT NULL DEFAULT 'legacy'"),
                    ("o3_zones", "incarnation_detail", "TEXT"),
                    ("zone_reachability", "path_ok", "INTEGER"),
                    ("zone_reachability", "path_authoritative", "INTEGER NOT NULL DEFAULT 0"),
                    ("zone_reachability", "path_consecutive_successes", "INTEGER NOT NULL DEFAULT 0"),
                    ("zone_reachability", "path_consecutive_failures", "INTEGER NOT NULL DEFAULT 0"),
                    ("probe_vantages", "color", "TEXT NOT NULL DEFAULT ''"),
                ):
                    if not self._postgres_column_exists(db, table, column):
                        db.execute(
                            f"ALTER TABLE {table} ADD COLUMN {column} {declaration}"
                        )
                for column, declaration in PANEL_REGISTRY_MIGRATIONS.items():
                    if not self._postgres_column_exists(db, "panel_registry", column):
                        db.execute(
                            f"ALTER TABLE panel_registry ADD COLUMN {column} {declaration}"
                        )
                for column, declaration in RECONCILIATION_JOB_MIGRATIONS.items():
                    if not self._postgres_column_exists(
                        db, "reconciliation_jobs", column
                    ):
                        db.execute(
                            "ALTER TABLE reconciliation_jobs "
                            f"ADD COLUMN {column} {declaration}"
                        )
                for column, declaration in CONTROLLER_OPERATION_MIGRATIONS.items():
                    if not self._postgres_column_exists(db, "controller_operations", column):
                        db.execute(
                            "ALTER TABLE controller_operations "
                            f"ADD COLUMN {column} {declaration}"
                        )
                # Early PostgreSQL migrations added this millisecond epoch as
                # a 32-bit INTEGER. Current Unix milliseconds overflow it and
                # prevent every reconciliation lane from claiming work. The
                # conversion is idempotent and preserves any existing value.
                lease_type = db.execute(
                    """SELECT data_type FROM information_schema.columns
                       WHERE table_schema=current_schema()
                         AND table_name='reconciliation_jobs'
                         AND column_name='last_lease_renewed_at_ms'"""
                ).fetchone()
                if lease_type and str(lease_type["data_type"]) != "bigint":
                    db.execute(
                        """ALTER TABLE reconciliation_jobs
                           ALTER COLUMN last_lease_renewed_at_ms TYPE BIGINT
                           USING last_lease_renewed_at_ms::BIGINT"""
                    )
                probe_round_type = db.execute(
                    """SELECT data_type FROM information_schema.columns
                       WHERE table_schema=current_schema()
                         AND table_name='edge_promotion_evidence'
                         AND column_name='probe_round'"""
                ).fetchone()
                if (probe_round_type
                        and str(probe_round_type["data_type"]) != "bigint"):
                    db.execute(
                        """ALTER TABLE edge_promotion_evidence
                           ALTER COLUMN probe_round TYPE BIGINT
                           USING probe_round::BIGINT"""
                    )
                if not self._postgres_column_exists(
                    db, "controller_operations", "next_event_sequence"
                ):
                    db.execute(
                        "ALTER TABLE controller_operations ADD COLUMN "
                        "next_event_sequence BIGINT NOT NULL DEFAULT 1"
                    )
                db.execute(
                    """UPDATE controller_operations AS operation
                       SET next_event_sequence=greatest(
                         operation.next_event_sequence,
                         coalesce((SELECT max(event.sequence)
                                   FROM controller_operation_events AS event
                                   WHERE event.operation_id=operation.id),1)
                       )"""
                )
                db.execute(
                    """UPDATE reconciliation_jobs SET lane=CASE
                         WHEN kind IN ('routing.health','routing.rollback','routing.replan',
                                       'routing.replace','routing.promote','routing.plan','provider.dns',
                                       'zone.dns','route.dns')
                           THEN 'edge'
                         WHEN kind IN ('zone.ip-change','agent.release','zone.reconcile','zone.audit',
                                       'zone.drain','zone.retire')
                           THEN 'node'
                         WHEN kind='panel.node-repair'
                           THEN 'recovery'
                         WHEN kind IN ('panel.scan','panel.fingerprint','panel.inventory',
                                       'panel.action','host.manage','scope.change')
                           THEN 'panel'
                         ELSE 'maintenance' END
                       WHERE lane IS NULL OR lane='' OR lane NOT IN
                         ('edge','node','recovery','panel','maintenance')
                         OR (kind='panel.node-repair' AND lane<>'recovery')"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS reconciliation_jobs_lane_ready
                       ON reconciliation_jobs(
                         lane,status,available_at_ms,priority DESC,updated_at
                       )"""
                )
                db.execute(
                    """UPDATE reconciliation_jobs
                       SET exclusion_key=scope_type || ':' || scope_id
                       WHERE exclusion_key IS NULL OR exclusion_key=''"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS reconciliation_jobs_exclusion
                       ON reconciliation_jobs(exclusion_key,status,lease_expires_at_ms)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS o3_node_incarnations (
                           zone_id TEXT NOT NULL,
                           boot_id TEXT NOT NULL,
                           instance_id TEXT,
                           machine_id_hash TEXT,
                           kernel_boot_id TEXT,
                           source_ipv4 TEXT,
                           status TEXT NOT NULL,
                           lease_generation INTEGER NOT NULL DEFAULT 0,
                           first_seen_at_ms BIGINT NOT NULL,
                           last_seen_at_ms BIGINT NOT NULL,
                           rejected_at_ms BIGINT,
                           reject_count INTEGER NOT NULL DEFAULT 0,
                           last_error TEXT,
                           PRIMARY KEY(zone_id,boot_id)
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS o3_node_incarnations_by_zone_status
                       ON o3_node_incarnations(zone_id,status,last_seen_at_ms DESC)"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS o3_node_incarnations_by_seen
                       ON o3_node_incarnations(last_seen_at_ms DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS o3_node_incarnation_events (
                           id BIGSERIAL PRIMARY KEY,
                           zone_id TEXT NOT NULL,
                           boot_id TEXT,
                           active_boot_id TEXT,
                           event_type TEXT NOT NULL,
                           endpoint TEXT,
                           lease_generation INTEGER NOT NULL DEFAULT 0,
                           detail_json TEXT NOT NULL DEFAULT '{}',
                           created_at_ms BIGINT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS o3_node_incarnation_events_by_zone
                       ON o3_node_incarnation_events(zone_id,created_at_ms DESC,id DESC)"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS o3_node_incarnation_events_by_time
                       ON o3_node_incarnation_events(created_at_ms DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS probe_vantages (
                           vantage_id TEXT PRIMARY KEY,
                           name TEXT NOT NULL,
                           color TEXT NOT NULL DEFAULT '',
                           secret_hash TEXT NOT NULL,
                           primary_authority INTEGER NOT NULL DEFAULT 0,
                           enabled INTEGER NOT NULL DEFAULT 1,
                           created_at_ms BIGINT NOT NULL,
                           updated_at_ms BIGINT NOT NULL,
                           last_seen_at_ms BIGINT
                       )"""
                )
                db.execute(
                    """CREATE UNIQUE INDEX IF NOT EXISTS probe_vantages_one_primary
                       ON probe_vantages(primary_authority)
                       WHERE primary_authority=1"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS probe_vantage_incidents (
                           id TEXT PRIMARY KEY,
                           vantage_id TEXT NOT NULL,
                           state TEXT NOT NULL,
                           outage_started_at_ms BIGINT NOT NULL,
                           detected_at_ms BIGINT NOT NULL,
                           last_report_at_ms BIGINT,
                           last_notified_at_ms BIGINT,
                           next_notification_at_ms BIGINT NOT NULL,
                           notification_claimed_until_ms BIGINT,
                           reminder_count INTEGER NOT NULL DEFAULT 0,
                           resolved_at_ms BIGINT,
                           created_at TEXT NOT NULL,
                           updated_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE UNIQUE INDEX IF NOT EXISTS probe_vantage_one_active_incident
                       ON probe_vantage_incidents(vantage_id) WHERE state='active'"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS probe_vantage_incidents_recent
                       ON probe_vantage_incidents(updated_at DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS probe_vantage_incident_events (
                           id BIGSERIAL PRIMARY KEY,
                           incident_id TEXT NOT NULL,
                           event_type TEXT NOT NULL,
                           observed_at_ms BIGINT NOT NULL,
                           detail_json TEXT NOT NULL DEFAULT '{}',
                           created_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS probe_vantage_incident_events_recent
                       ON probe_vantage_incident_events(incident_id,observed_at_ms DESC,id DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS probe_vantage_reports (
                           id BIGSERIAL PRIMARY KEY,
                           vantage_id TEXT NOT NULL,
                           checked_at_ms BIGINT NOT NULL,
                           received_at_ms BIGINT NOT NULL,
                           state TEXT NOT NULL,
                           authoritative INTEGER NOT NULL DEFAULT 0,
                           suppressed_reason TEXT,
                           duration_ms DOUBLE PRECISION,
                           controller_latency_ms DOUBLE PRECISION,
                           payload_json TEXT NOT NULL,
                           UNIQUE(vantage_id,checked_at_ms)
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS probe_vantage_reports_by_time
                       ON probe_vantage_reports(checked_at_ms)"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS probe_vantage_reports_by_vantage
                       ON probe_vantage_reports(vantage_id,checked_at_ms DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS edge_reachability_incidents (
                           id TEXT PRIMARY KEY,
                           zone_id TEXT NOT NULL,
                           state TEXT NOT NULL,
                           active INTEGER NOT NULL DEFAULT 1,
                           affected_live INTEGER NOT NULL DEFAULT 0,
                           first_observed_at_ms BIGINT NOT NULL,
                           confirmed_at_ms BIGINT,
                           recovery_started_at_ms BIGINT,
                           resolved_at_ms BIGINT,
                           last_observed_at_ms BIGINT NOT NULL,
                           failure_observations INTEGER NOT NULL DEFAULT 0,
                           recovery_observations INTEGER NOT NULL DEFAULT 0,
                           vantage_ids_json TEXT NOT NULL DEFAULT '[]',
                           latest_evidence_json TEXT NOT NULL DEFAULT '{}',
                           next_event_sequence BIGINT NOT NULL DEFAULT 1,
                           created_at TEXT NOT NULL,
                           updated_at TEXT NOT NULL
                       )"""
                )
                db.execute(
                    """CREATE UNIQUE INDEX IF NOT EXISTS edge_incidents_one_active
                       ON edge_reachability_incidents(zone_id) WHERE active=1"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS edge_incidents_recent
                       ON edge_reachability_incidents(updated_at DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS edge_reachability_incident_events (
                           id BIGSERIAL PRIMARY KEY,
                           incident_id TEXT NOT NULL,
                           sequence BIGINT NOT NULL,
                           event_type TEXT NOT NULL,
                           state TEXT NOT NULL,
                           vantage_id TEXT,
                           observed_at_ms BIGINT NOT NULL,
                           evidence_json TEXT NOT NULL DEFAULT '{}',
                           created_at TEXT NOT NULL,
                           UNIQUE(incident_id,sequence)
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS edge_incident_events_recent
                       ON edge_reachability_incident_events(
                         incident_id,sequence
                       )"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS edge_promotion_decisions (
                           id TEXT PRIMARY KEY,
                           mode TEXT NOT NULL,
                           trigger TEXT NOT NULL,
                           status TEXT NOT NULL,
                           source_plan_id BIGINT,
                           candidate_plan_id BIGINT,
                           changed_assignments INTEGER NOT NULL DEFAULT 0,
                           affected_panels_json TEXT NOT NULL DEFAULT '[]',
                           affected_zones_json TEXT NOT NULL DEFAULT '[]',
                           gates_json TEXT NOT NULL DEFAULT '[]',
                           plan_json TEXT NOT NULL DEFAULT '{}',
                           rationale TEXT,
                           operation_id TEXT,
                           override_id TEXT,
                           created_at TEXT NOT NULL,
                           updated_at TEXT NOT NULL,
                           completed_at TEXT
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS edge_promotion_decisions_recent
                       ON edge_promotion_decisions(updated_at DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS operator_route_overrides (
                           id TEXT PRIMARY KEY,
                           decision_id TEXT,
                           plan_id BIGINT NOT NULL,
                           status TEXT NOT NULL,
                           locked INTEGER NOT NULL DEFAULT 0,
                           reason TEXT NOT NULL,
                           actor TEXT,
                           protected_zones_json TEXT NOT NULL DEFAULT '[]',
                           baseline_json TEXT NOT NULL DEFAULT '{}',
                           last_outcome TEXT,
                           last_outcome_json TEXT NOT NULL DEFAULT '{}',
                           expires_at_ms BIGINT,
                           created_at TEXT NOT NULL,
                           updated_at TEXT NOT NULL,
                           released_at TEXT
                       )"""
                )
                db.execute(
                    """CREATE UNIQUE INDEX IF NOT EXISTS one_active_route_override
                       ON operator_route_overrides(status) WHERE status='active'"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS operator_route_overrides_recent
                       ON operator_route_overrides(updated_at DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS probe_subscription_results (
                           report_id BIGINT NOT NULL,
                           vantage_id TEXT NOT NULL,
                           checked_at_ms BIGINT NOT NULL,
                           panel_id TEXT NOT NULL,
                           config_id TEXT NOT NULL,
                           remark TEXT,
                           protocol TEXT,
                           endpoint_host TEXT,
                           endpoint_port INTEGER,
                           backend_alias TEXT,
                           relay_zone TEXT,
                           physical_zone TEXT,
                           status TEXT NOT NULL,
                           cold_ttfb_ms DOUBLE PRECISION,
                           warm_ttfb_ms DOUBLE PRECISION,
                           target_url TEXT,
                           error TEXT,
                           payload_json TEXT NOT NULL,
                           PRIMARY KEY(report_id,panel_id,config_id)
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS probe_subscription_results_by_time
                       ON probe_subscription_results(checked_at_ms)"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS probe_subscription_results_by_panel
                       ON probe_subscription_results(panel_id,checked_at_ms DESC)"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS probe_subscription_latest (
                           vantage_id TEXT NOT NULL,
                           panel_id TEXT NOT NULL,
                           config_id TEXT NOT NULL,
                           checked_at_ms BIGINT NOT NULL,
                           payload_json TEXT NOT NULL,
                           PRIMARY KEY(vantage_id,panel_id,config_id)
                       )"""
                )
                db.execute(
                    """CREATE TABLE IF NOT EXISTS probe_subscription_rollups (
                           granularity TEXT NOT NULL,
                           bucket_ms BIGINT NOT NULL,
                           vantage_id TEXT NOT NULL,
                           panel_id TEXT NOT NULL,
                           config_id TEXT NOT NULL,
                           remark TEXT,
                           protocol TEXT,
                           endpoint_host TEXT,
                           endpoint_port INTEGER,
                           backend_alias TEXT,
                           relay_zone TEXT,
                           physical_zone TEXT,
                           sample_count BIGINT NOT NULL,
                           ok_count BIGINT NOT NULL,
                           failed_count BIGINT NOT NULL,
                           ignored_count BIGINT NOT NULL,
                           cold_count BIGINT NOT NULL,
                           cold_sum_ms DOUBLE PRECISION NOT NULL,
                           cold_min_ms DOUBLE PRECISION,
                           cold_max_ms DOUBLE PRECISION,
                           warm_count BIGINT NOT NULL,
                           warm_sum_ms DOUBLE PRECISION NOT NULL,
                           warm_min_ms DOUBLE PRECISION,
                           warm_max_ms DOUBLE PRECISION,
                           last_status TEXT,
                           last_checked_at_ms BIGINT NOT NULL,
                           PRIMARY KEY(granularity,bucket_ms,vantage_id,panel_id,config_id)
                       )"""
                )
                db.execute(
                    """CREATE INDEX IF NOT EXISTS probe_subscription_rollups_by_panel
                       ON probe_subscription_rollups(panel_id,granularity,bucket_ms DESC)"""
                )
                db.execute(
                    """UPDATE o3_zones SET lifecycle_state='retired',
                       retired_at=coalesce(retired_at,updated_at)
                       WHERE enabled=0 AND lifecycle_state='active'"""
                )
                active_plan = db.execute(
                    """SELECT id FROM route_plans
                       WHERE status='active' ORDER BY id DESC LIMIT 1"""
                ).fetchone()
                if active_plan is None:
                    latest_plan = db.execute(
                        """SELECT id FROM route_plans
                           WHERE status!='failed' ORDER BY id DESC LIMIT 1"""
                    ).fetchone()
                    if latest_plan is not None:
                        db.execute(
                            """UPDATE route_plans SET status='superseded'
                               WHERE id!=? AND status IN ('ok','preview')""",
                            (int(latest_plan[0]),),
                        )
                        db.execute(
                            "UPDATE route_plans SET status='active' WHERE id=?",
                            (int(latest_plan[0]),),
                        )
                for managed_row in db.execute(
                    """SELECT panel_id,host_id,managed_payload,dns_snapshots,
                              created_at,updated_at FROM managed_hosts"""
                ).fetchall():
                    try:
                        payload = json.loads(managed_row["managed_payload"] or "{}")
                        snapshots = json.loads(managed_row["dns_snapshots"] or "[]")
                        names = sorted({
                            str(row.get("public_name") or "").strip().rstrip(".").lower()
                            for row in snapshots
                            if str(row.get("public_name") or "").strip()
                        })
                        port = int(payload.get("port") or 0)
                    except (TypeError, ValueError, json.JSONDecodeError):
                        continue
                    if not names or not port:
                        continue
                    rendered = {
                        key: payload.get(key) for key in sorted(HOST_CLIENT_FIELDS)
                        if key in payload
                    }
                    rendered.update({"address": names, "port": port})
                    fingerprint = hashlib.sha256(json.dumps(
                        rendered, sort_keys=True, separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode()).hexdigest()
                    db.execute(
                        """INSERT INTO managed_endpoint_leases
                           (panel_id,host_id,public_names,public_port,
                            rendered_fingerprint,created_at,updated_at)
                           VALUES (?,?,?,?,?,?,?)
                           ON CONFLICT(panel_id,host_id) DO NOTHING""",
                        (managed_row["panel_id"], managed_row["host_id"],
                         json.dumps(names), port, fingerprint,
                         managed_row["created_at"], managed_row["updated_at"]),
                    )
                for plan_row in db.execute(
                    "SELECT id FROM route_plans ORDER BY id"
                ).fetchall():
                    self._ensure_route_plan_snapshot(db, int(plan_row["id"]))
            return
        with self.connect() as db:
            access_evidence.initialize(db)
            db.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA journal_size_limit=67108864;
                PRAGMA wal_autocheckpoint=2000;
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    status TEXT NOT NULL,
                    error TEXT
                );
                CREATE INDEX IF NOT EXISTS scans_by_started_at
                    ON scans(started_at,id);
                CREATE TABLE IF NOT EXISTS panel_snapshots (
                    scan_id INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    error TEXT,
                    PRIMARY KEY (scan_id, panel_id)
                );
                CREATE TABLE IF NOT EXISTS nodes (
                    scan_id INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    name TEXT,
                    address TEXT,
                    port INTEGER,
                    status TEXT,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (scan_id, panel_id, node_id)
                );
                CREATE TABLE IF NOT EXISTS inbounds (
                    scan_id INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    core_id TEXT NOT NULL,
                    core_name TEXT,
                    tag TEXT NOT NULL,
                    listen TEXT,
                    port INTEGER,
                    protocol TEXT,
                    network TEXT,
                    security TEXT,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (scan_id, panel_id, core_id, tag)
                );
                CREATE TABLE IF NOT EXISTS egress_outbounds (
                    scan_id INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    core_id TEXT NOT NULL,
                    outbound_tag TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    PRIMARY KEY (scan_id,panel_id,core_id,outbound_tag)
                );
                CREATE TABLE IF NOT EXISTS egress_targets (
                    scan_id INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    core_id TEXT NOT NULL,
                    outbound_tag TEXT NOT NULL,
                    target_index INTEGER NOT NULL,
                    address TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    network TEXT NOT NULL,
                    PRIMARY KEY (scan_id,panel_id,core_id,outbound_tag,target_index)
                );
                CREATE TABLE IF NOT EXISTS inbound_egress_bindings (
                    scan_id INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    core_id TEXT NOT NULL,
                    inbound_tag TEXT NOT NULL,
                    resolution TEXT NOT NULL,
                    primary_outbound_tag TEXT,
                    candidate_outbound_tags TEXT NOT NULL,
                    reason TEXT,
                    PRIMARY KEY (scan_id,panel_id,core_id,inbound_tag)
                );
                CREATE INDEX IF NOT EXISTS egress_outbounds_by_scan
                    ON egress_outbounds(scan_id,panel_id,core_id);
                CREATE INDEX IF NOT EXISTS egress_bindings_by_scan
                    ON inbound_egress_bindings(scan_id,panel_id,core_id,inbound_tag);
                CREATE TABLE IF NOT EXISTS hosts (
                    scan_id INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    host_id TEXT NOT NULL,
                    remark TEXT,
                    address TEXT,
                    port INTEGER,
                    inbound_tag TEXT,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (scan_id, panel_id, host_id)
                );
                CREATE TABLE IF NOT EXISTS panel_registry (
                    panel_id TEXT PRIMARY KEY,
                    short_id TEXT,
                    panel_number INTEGER NOT NULL UNIQUE,
                    o3_slot INTEGER UNIQUE,
                    o3_enabled INTEGER NOT NULL DEFAULT 1,
                    o3_state TEXT NOT NULL DEFAULT 'enabled',
                    name TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    username TEXT,
                    password TEXT,
                    api_token TEXT,
                    proxy_url TEXT,
                    dns_provider TEXT,
                    dns_account_id TEXT,
                    dns_api_token TEXT,
                    verify_tls INTEGER NOT NULL DEFAULT 1,
                    timeout_seconds REAL NOT NULL DEFAULT 15,
                    panel_type TEXT NOT NULL DEFAULT 'managed',
                    external_target TEXT,
                    external_slot INTEGER,
                    xui_node_mode TEXT NOT NULL DEFAULT 'external',
                    xui_node_zone_ids TEXT,
                    managed_core_ids TEXT,
                    version_host_id TEXT,
                    monitored_subscription_url TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    deleted INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS control_accounts (
                    account_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'operator',
                    secret_hash TEXT NOT NULL,
                    capabilities_json TEXT NOT NULL DEFAULT '["panels","operations","flows","flows:admin"]',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_login_at TEXT
                );
                CREATE TABLE IF NOT EXISTS control_account_panels (
                    account_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    access_level TEXT NOT NULL DEFAULT 'write',
                    created_at TEXT NOT NULL,
                    PRIMARY KEY(account_id,panel_id)
                );
                CREATE INDEX IF NOT EXISTS control_account_panels_by_panel
                    ON control_account_panels(panel_id,account_id);
                CREATE TABLE IF NOT EXISTS panel_inventory_heads (
                    panel_id TEXT PRIMARY KEY,
                    desired_generation INTEGER NOT NULL DEFAULT 0,
                    observed_generation INTEGER NOT NULL DEFAULT 0,
                    published_generation INTEGER NOT NULL DEFAULT 0,
                    state TEXT NOT NULL DEFAULT 'idle',
                    content_hash TEXT,
                    routing_hash TEXT,
                    last_requested_at TEXT,
                    last_started_at TEXT,
                    last_good_at TEXT,
                    last_failed_at TEXT,
                    next_due_at_ms INTEGER,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    source_scan_id INTEGER,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS panel_inventory_heads_due
                    ON panel_inventory_heads(state,next_due_at_ms);
                CREATE TABLE IF NOT EXISTS panel_inventory_incidents (
                    incident_key TEXT PRIMARY KEY,
                    panel_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    candidate_hash TEXT NOT NULL,
                    consecutive_observations INTEGER NOT NULL DEFAULT 0,
                    required_observations INTEGER NOT NULL DEFAULT 1,
                    first_observed_at_ms INTEGER NOT NULL,
                    last_observed_at_ms INTEGER NOT NULL,
                    confirmed_at_ms INTEGER,
                    resolved_at_ms INTEGER,
                    summary TEXT NOT NULL,
                    evidence_json TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS panel_inventory_incidents_panel
                    ON panel_inventory_incidents(panel_id,state,last_observed_at_ms DESC);
                CREATE TABLE IF NOT EXISTS panel_evidence_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_key TEXT,
                    panel_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    authoritative INTEGER NOT NULL DEFAULT 0,
                    summary TEXT NOT NULL,
                    evidence_json TEXT NOT NULL DEFAULT '{}',
                    observed_at_ms INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS panel_evidence_events_panel
                    ON panel_evidence_events(panel_id,observed_at_ms DESC,id DESC);
                CREATE TABLE IF NOT EXISTS o3_cells (
                    cell_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    priority INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS o3_clusters (
                    cell_id TEXT NOT NULL,
                    cluster_id TEXT NOT NULL CHECK(cluster_id IN ('A','B','C','D','E')),
                    port_digit INTEGER NOT NULL CHECK(port_digit BETWEEN 1 AND 5),
                    priority INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(cell_id,cluster_id),
                    UNIQUE(cell_id,port_digit),
                    UNIQUE(cell_id,priority)
                );
                CREATE TABLE IF NOT EXISTS inbound_registry (
                    panel_id TEXT NOT NULL,
                    core_id TEXT NOT NULL,
                    tag TEXT NOT NULL,
                    inbound_number INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (panel_id, core_id, tag),
                    UNIQUE (panel_id, inbound_number)
                );
                CREATE TABLE IF NOT EXISTS o3_core_settings (
                    panel_id TEXT NOT NULL,
                    core_id TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    state TEXT NOT NULL DEFAULT 'enabled',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (panel_id, core_id)
                );
                CREATE TABLE IF NOT EXISTS o3_inbound_settings (
                    panel_id TEXT NOT NULL,
                    core_id TEXT NOT NULL,
                    tag TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    state TEXT NOT NULL DEFAULT 'enabled',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (panel_id, core_id, tag)
                );
                CREATE TABLE IF NOT EXISTS o3_panel_node_registrations (
                    zone_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    container_name TEXT NOT NULL,
                    remote_node_id TEXT NOT NULL,
                    remote_name TEXT NOT NULL,
                    management_port INTEGER NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (zone_id, panel_id, container_name)
                );
                CREATE TABLE IF NOT EXISTS o3_management_port_allocations (
                    zone_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    container_name TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    port INTEGER NOT NULL CHECK(port BETWEEN 60000 AND 62999),
                    legacy_port INTEGER NOT NULL,
                    migration_state TEXT NOT NULL DEFAULT 'dual'
                        CHECK(migration_state IN ('dual','panel_updated','verified','new_only')),
                    switched_at TEXT,
                    verified_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(zone_id,panel_id,container_name,channel),
                    UNIQUE(zone_id,port)
                );
                CREATE INDEX IF NOT EXISTS o3_management_ports_by_state
                    ON o3_management_port_allocations(migration_state,zone_id,port);
                CREATE TABLE IF NOT EXISTS changes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    action TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    before_payload TEXT,
                    after_payload TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS panel_version_state (
                    panel_id TEXT PRIMARY KEY,
                    pending_since_ms INTEGER,
                    last_change_at_ms INTEGER,
                    due_at_ms INTEGER,
                    status TEXT NOT NULL DEFAULT 'idle',
                    reason TEXT,
                    trigger_scan_id INTEGER,
                    last_acknowledged_scan_id INTEGER,
                    last_bumped_at_ms INTEGER,
                    last_version TEXT,
                    last_error TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS panel_backend_version_state (
                    panel_id TEXT PRIMARY KEY,
                    observed_fingerprint TEXT,
                    applied_fingerprint TEXT,
                    observed_snapshot TEXT NOT NULL DEFAULT '{}',
                    applied_snapshot TEXT NOT NULL DEFAULT '{}',
                    pending_since_ms INTEGER,
                    last_change_at_ms INTEGER,
                    due_at_ms INTEGER,
                    status TEXT NOT NULL DEFAULT 'idle',
                    last_bumped_at_ms INTEGER,
                    last_version TEXT,
                    last_error TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS notification_destinations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    panel_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    label TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    secret TEXT NOT NULL,
                    template TEXT NOT NULL,
                    config_json TEXT NOT NULL DEFAULT '{}',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_test_status TEXT,
                    last_test_at TEXT,
                    last_delivery_status TEXT,
                    last_delivery_at TEXT,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS notification_destinations_by_event
                    ON notification_destinations(panel_id,event_type,enabled);
                CREATE TABLE IF NOT EXISTS notification_delivery_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    destination_id INTEGER,
                    panel_id TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error TEXT,
                    provider_message_id TEXT,
                    message_deleted INTEGER,
                    event_payload TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS notification_logs_by_panel
                    ON notification_delivery_logs(panel_id,id DESC);
                CREATE INDEX IF NOT EXISTS notification_logs_by_created_at
                    ON notification_delivery_logs(created_at,id);
                CREATE TABLE IF NOT EXISTS reconciliation_jobs (
                    work_key TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    lane TEXT NOT NULL DEFAULT 'maintenance',
                    scope_type TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    trigger TEXT NOT NULL,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    reasons_json TEXT NOT NULL DEFAULT '[]',
                    depends_on_json TEXT NOT NULL DEFAULT '[]',
                    checkpoint_json TEXT NOT NULL DEFAULT '{}',
                    phase TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    generation INTEGER NOT NULL DEFAULT 1,
                    claimed_generation INTEGER,
                    priority INTEGER NOT NULL DEFAULT 0,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 5,
                    available_at_ms INTEGER NOT NULL,
                    operation_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    claimed_at TEXT,
                    lease_expires_at_ms INTEGER,
                    claim_token TEXT,
                    claim_owner TEXT,
                    lease_epoch INTEGER NOT NULL DEFAULT 0,
                    last_lease_renewed_at_ms INTEGER,
                    exclusion_key TEXT,
                    cancelled_at TEXT,
                    finished_at TEXT,
                    error TEXT
                );
                CREATE INDEX IF NOT EXISTS reconciliation_jobs_ready
                    ON reconciliation_jobs(status,available_at_ms,priority DESC,updated_at);
                CREATE INDEX IF NOT EXISTS reconciliation_jobs_lane_ready
                    ON reconciliation_jobs(lane,status,available_at_ms,priority DESC,updated_at);
                CREATE INDEX IF NOT EXISTS reconciliation_jobs_scope
                    ON reconciliation_jobs(scope_type,scope_id,updated_at DESC);
                CREATE INDEX IF NOT EXISTS reconciliation_jobs_exclusion
                    ON reconciliation_jobs(exclusion_key,status,lease_expires_at_ms);
                CREATE INDEX IF NOT EXISTS reconciliation_jobs_retention
                    ON reconciliation_jobs(status,updated_at);
                CREATE TABLE IF NOT EXISTS panel_node_mutations (
                    mutation_key TEXT PRIMARY KEY,
                    panel_id TEXT NOT NULL, zone_id TEXT NOT NULL,
                    core_key TEXT NOT NULL, generation INTEGER NOT NULL,
                    idempotency_key TEXT NOT NULL, desired_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    phase TEXT NOT NULL DEFAULT 'detected', operation_id TEXT,
                    remote_node_id TEXT, acknowledged_generation INTEGER,
                    acknowledged_hash TEXT,
                    verification_json TEXT NOT NULL DEFAULT '{}',
                    claim_token TEXT, claim_owner TEXT,
                    lease_epoch INTEGER NOT NULL DEFAULT 0,
                    lease_expires_at_ms INTEGER, error TEXT,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    UNIQUE(panel_id,zone_id,core_key,idempotency_key)
                );
                CREATE INDEX IF NOT EXISTS panel_node_mutations_status
                    ON panel_node_mutations(status,lease_expires_at_ms,updated_at);
                CREATE TABLE IF NOT EXISTS controller_operations (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    trigger TEXT NOT NULL,
                    panel_id TEXT,
                    resource_id TEXT,
                    correlation_id TEXT NOT NULL,
                    parent_id TEXT,
                    actor_id TEXT,
                    actor_role TEXT,
                    reason TEXT,
                    status TEXT NOT NULL,
                    current_stage TEXT,
                    requested_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    updated_at TEXT NOT NULL,
                    duration_ms INTEGER,
                    error TEXT,
                    result_json TEXT NOT NULL DEFAULT '{}',
                    next_event_sequence INTEGER NOT NULL DEFAULT 1
                );
                CREATE INDEX IF NOT EXISTS controller_operations_recent
                    ON controller_operations(updated_at DESC);
                CREATE INDEX IF NOT EXISTS controller_operations_panel
                    ON controller_operations(panel_id,updated_at DESC);
                CREATE INDEX IF NOT EXISTS controller_operations_retention
                    ON controller_operations(status,requested_at);
                CREATE TABLE IF NOT EXISTS controller_operation_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    level TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    message TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    UNIQUE(operation_id,sequence),
                    FOREIGN KEY(operation_id) REFERENCES controller_operations(id)
                        ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS controller_operation_events_recent
                    ON controller_operation_events(operation_id,id);
                CREATE INDEX IF NOT EXISTS controller_operation_events_by_created_at
                    ON controller_operation_events(created_at,id);
                CREATE TABLE IF NOT EXISTS controller_audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor_id TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    reason TEXT,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS controller_audit_events_recent
                    ON controller_audit_events(created_at DESC,id DESC);
                CREATE INDEX IF NOT EXISTS controller_audit_events_resource
                    ON controller_audit_events(resource_type,resource_id,created_at DESC);
                CREATE TABLE IF NOT EXISTS managed_certificates (
                    panel_id TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    managed INTEGER NOT NULL DEFAULT 0,
                    include_apex INTEGER NOT NULL DEFAULT 1,
                    include_wildcard INTEGER NOT NULL DEFAULT 1,
                    cert_name TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'disabled',
                    generation INTEGER NOT NULL DEFAULT 0,
                    fullchain_path TEXT,
                    privkey_path TEXT,
                    fingerprint TEXT,
                    serial_number TEXT,
                    not_before TEXT,
                    not_after TEXT,
                    next_renewal_at TEXT,
                    last_attempt_at TEXT,
                    last_success_at TEXT,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (panel_id,domain),
                    UNIQUE (cert_name)
                );
                CREATE INDEX IF NOT EXISTS managed_certificates_due
                    ON managed_certificates(managed,status,next_renewal_at);
                CREATE TABLE IF NOT EXISTS certificate_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    panel_id TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    generation INTEGER,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS certificate_events_by_domain
                    ON certificate_events(panel_id,domain,id DESC);
                CREATE INDEX IF NOT EXISTS certificate_events_by_created_at
                    ON certificate_events(created_at,id);
                CREATE TABLE IF NOT EXISTS o3_zones (
                    zone_id TEXT PRIMARY KEY,
                    node_number INTEGER UNIQUE,
                    node_alias TEXT UNIQUE,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    role_mode TEXT NOT NULL DEFAULT 'fixed',
                    provision_state TEXT NOT NULL DEFAULT 'ready',
                    classification_reason TEXT,
                    address TEXT NOT NULL,
                    advertised_ipv4 TEXT,
                    api_url TEXT NOT NULL,
                    api_token TEXT NOT NULL,
                    bedrock_id TEXT,
                    bedrock_secret TEXT,
                    bedrock_last_seen_at TEXT,
                    bedrock_last_error TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    edge_enabled INTEGER NOT NULL DEFAULT 1,
                    machine_id_hash TEXT,
                    instance_id TEXT,
                    boot_id TEXT,
                    active_boot_id TEXT,
                    active_instance_id TEXT,
                    active_kernel_boot_id TEXT,
                    lease_generation INTEGER NOT NULL DEFAULT 0,
                    lease_acquired_at_ms INTEGER,
                    lease_last_seen_at_ms INTEGER,
                    lease_expires_at_ms INTEGER,
                    incarnation_state TEXT NOT NULL DEFAULT 'legacy',
                    incarnation_detail TEXT,
                    identity_state TEXT NOT NULL DEFAULT 'unseen',
                    observed_ipv4 TEXT,
                    last_heartbeat_at TEXT,
                    agent_version TEXT,
                    agent_update_state TEXT,
                    agent_update_error TEXT,
                    agent_version_observed_at TEXT,
                    last_identity_change_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS o3_zone_identity_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    zone_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    old_machine_id_hash TEXT,
                    new_machine_id_hash TEXT,
                    old_instance_id TEXT,
                    new_instance_id TEXT,
                    old_ipv4 TEXT,
                    new_ipv4 TEXT,
                    detail TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS o3_enrollment_grants (
                    token_hash TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    consumed_at_ms INTEGER,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS o3_zone_identity_events_by_zone
                    ON o3_zone_identity_events(zone_id,id DESC);
                CREATE TABLE IF NOT EXISTS o3_node_incarnations (
                    zone_id TEXT NOT NULL,
                    boot_id TEXT NOT NULL,
                    instance_id TEXT,
                    machine_id_hash TEXT,
                    kernel_boot_id TEXT,
                    source_ipv4 TEXT,
                    status TEXT NOT NULL,
                    lease_generation INTEGER NOT NULL DEFAULT 0,
                    first_seen_at_ms INTEGER NOT NULL,
                    last_seen_at_ms INTEGER NOT NULL,
                    rejected_at_ms INTEGER,
                    reject_count INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    PRIMARY KEY(zone_id,boot_id)
                );
                CREATE INDEX IF NOT EXISTS o3_node_incarnations_by_zone_status
                    ON o3_node_incarnations(zone_id,status,last_seen_at_ms DESC);
                CREATE INDEX IF NOT EXISTS o3_node_incarnations_by_seen
                    ON o3_node_incarnations(last_seen_at_ms DESC);
                CREATE TABLE IF NOT EXISTS o3_node_incarnation_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    zone_id TEXT NOT NULL,
                    boot_id TEXT,
                    active_boot_id TEXT,
                    event_type TEXT NOT NULL,
                    endpoint TEXT,
                    lease_generation INTEGER NOT NULL DEFAULT 0,
                    detail_json TEXT NOT NULL DEFAULT '{}',
                    created_at_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS o3_node_incarnation_events_by_zone
                    ON o3_node_incarnation_events(zone_id,created_at_ms DESC,id DESC);
                CREATE INDEX IF NOT EXISTS o3_node_incarnation_events_by_time
                    ON o3_node_incarnation_events(created_at_ms DESC);
                CREATE TABLE IF NOT EXISTS agent_release_rollouts (
                    release_id TEXT NOT NULL,
                    zone_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    transport TEXT,
                    desired_at TEXT NOT NULL,
                    accepted_at TEXT,
                    confirmed_at TEXT,
                    failed_at TEXT,
                    observed_version TEXT,
                    error TEXT,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(release_id,zone_id)
                );
                CREATE INDEX IF NOT EXISTS agent_release_rollouts_by_state
                    ON agent_release_rollouts(release_id,state,updated_at);
                CREATE TABLE IF NOT EXISTS o3_dns_config (
                    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id=1),
                    provider TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    api_token TEXT NOT NULL,
                    source_panel_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS o3_zone_dns_records (
                    zone_id TEXT NOT NULL,
                    fqdn TEXT NOT NULL,
                    cloudflare_zone_id TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(zone_id,record_id)
                );
                CREATE TABLE IF NOT EXISTS o3_route_bindings (
                    route_number INTEGER PRIMARY KEY CHECK(route_number BETWEEN 0 AND 9),
                    target_zone TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS probe_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    status TEXT NOT NULL,
                    samples INTEGER NOT NULL,
                    timeout_ms INTEGER NOT NULL,
                    error TEXT
                );
                CREATE TABLE IF NOT EXISTS probe_results (
                    run_id INTEGER NOT NULL,
                    source_zone TEXT NOT NULL,
                    target_zone TEXT NOT NULL,
                    sent INTEGER NOT NULL,
                    received INTEGER NOT NULL,
                    loss_pct REAL NOT NULL,
                    min_ms REAL,
                    average_ms REAL,
                    median_ms REAL,
                    p95_ms REAL,
                    max_ms REAL,
                    error TEXT,
                    PRIMARY KEY (run_id, source_zone, target_zone)
                );
                CREATE TABLE IF NOT EXISTS route_plans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    probe_run_id INTEGER NOT NULL,
                    scan_id INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    assignment_hash TEXT,
                    last_evaluated_scan_id INTEGER,
                    last_evaluated_probe_run_id INTEGER,
                    last_evaluated_at TEXT
                );
                CREATE TABLE IF NOT EXISTS route_assignments (
                    plan_id INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    host_id TEXT NOT NULL,
                    remark TEXT,
                    addresses TEXT NOT NULL,
                    inbound_tag TEXT NOT NULL,
                    core_id TEXT NOT NULL,
                    inbound_number INTEGER NOT NULL,
                    relay_zone TEXT NOT NULL,
                    route_host TEXT NOT NULL,
                    physical_zone TEXT NOT NULL,
                    public_port INTEGER NOT NULL,
                    destination_type TEXT NOT NULL DEFAULT 'physical',
                    destination_address TEXT,
                    destination_port INTEGER,
                    destination_slot INTEGER,
                    path_mode TEXT NOT NULL DEFAULT 'relay',
                    latency_ms REAL,
                    loss_pct REAL,
                    score REAL NOT NULL,
                    PRIMARY KEY (plan_id, panel_id, host_id)
                );
                CREATE TABLE IF NOT EXISTS route_plan_snapshots (
                    plan_id INTEGER PRIMARY KEY,
                    snapshot_sha256 TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS route_plan_config_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    plan_id INTEGER NOT NULL,
                    zone_id TEXT NOT NULL,
                    config_sha256 TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    UNIQUE(plan_id,zone_id,config_sha256)
                );
                CREATE TABLE IF NOT EXISTS edge_promotions (
                    zone_id TEXT PRIMARY KEY,
                    generation INTEGER NOT NULL DEFAULT 1,
                    state TEXT NOT NULL,
                    candidate_address TEXT,
                    active_address TEXT,
                    previous_address TEXT,
                    required_vantages INTEGER NOT NULL DEFAULT 2,
                    required_probe_rounds INTEGER NOT NULL DEFAULT 3,
                    successful_probe_rounds INTEGER NOT NULL DEFAULT 0,
                    failed_probe_rounds INTEGER NOT NULL DEFAULT 0,
                    soak_started_at_ms INTEGER,
                    soak_until_ms INTEGER,
                    evidence_expires_at_ms INTEGER,
                    promoted_at TEXT,
                    quarantined_at TEXT,
                    failure_reason TEXT,
                    operator_override INTEGER NOT NULL DEFAULT 0,
                    operation_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS edge_promotions_state
                    ON edge_promotions(state,updated_at);
                CREATE TABLE IF NOT EXISTS edge_promotion_evidence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    zone_id TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    gate_name TEXT NOT NULL,
                    vantage_id TEXT,
                           probe_round BIGINT,
                    status TEXT NOT NULL,
                    latency_ms REAL,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    observed_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER
                );
                CREATE INDEX IF NOT EXISTS edge_promotion_evidence_zone
                    ON edge_promotion_evidence(zone_id,generation,observed_at_ms DESC);
                CREATE TABLE IF NOT EXISTS edge_address_history (
                    zone_id TEXT NOT NULL,
                    address TEXT NOT NULL,
                    disposition TEXT NOT NULL,
                    reason TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    PRIMARY KEY(zone_id,address)
                );
                CREATE TABLE IF NOT EXISTS managed_hosts (
                    panel_id TEXT NOT NULL,
                    host_id TEXT NOT NULL,
                    plan_id INTEGER NOT NULL,
                    original_payload TEXT NOT NULL,
                    managed_payload TEXT NOT NULL,
                    dns_snapshots TEXT NOT NULL,
                    status TEXT NOT NULL,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (panel_id, host_id)
                );
                CREATE TABLE IF NOT EXISTS managed_endpoint_leases (
                    panel_id TEXT NOT NULL,
                    host_id TEXT NOT NULL,
                    public_names TEXT NOT NULL,
                    public_port INTEGER NOT NULL,
                    rendered_fingerprint TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (panel_id, host_id)
                );
                CREATE TABLE IF NOT EXISTS managed_host_intents (
                    panel_id TEXT NOT NULL,
                    host_id TEXT NOT NULL,
                    desired_managed INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    generation INTEGER NOT NULL DEFAULT 1,
                    applied_generation INTEGER NOT NULL DEFAULT 0,
                    requested_by TEXT,
                    request_reason TEXT,
                    idempotency_key TEXT,
                    operation_id TEXT,
                    source_scan_id INTEGER,
                    last_error TEXT,
                    requested_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(panel_id,host_id)
                );
                CREATE INDEX IF NOT EXISTS managed_host_intents_state
                    ON managed_host_intents(state,updated_at);
                CREATE INDEX IF NOT EXISTS managed_host_intents_panel_state
                    ON managed_host_intents(panel_id,state);
                CREATE TABLE IF NOT EXISTS panel_node_profiles (
                    panel_id TEXT NOT NULL,
                    profile_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    usage_coefficient REAL NOT NULL,
                    inbound_tags TEXT NOT NULL,
                    is_default INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (panel_id, profile_id),
                    FOREIGN KEY (panel_id) REFERENCES panel_registry(panel_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS one_default_node_profile_per_panel
                    ON panel_node_profiles(panel_id) WHERE is_default=1 AND enabled=1;
                CREATE TABLE IF NOT EXISTS zone_plan_state (
                    zone_id TEXT PRIMARY KEY,
                    plan_id INTEGER NOT NULL,
                    generation INTEGER,
                    desired_hash TEXT,
                    agent_hash TEXT,
                    registration_hash TEXT,
                    source_scan_id INTEGER,
                    last_verified_at TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS zone_telemetry_samples (
                    zone_id TEXT NOT NULL,
                    collected_at_ms INTEGER NOT NULL,
                    sampled_at_ms INTEGER,
                    online INTEGER NOT NULL,
                    cpu_percent REAL,
                    memory_used_bytes INTEGER,
                    memory_total_bytes INTEGER,
                    uptime_seconds REAL,
                    rx_bytes_total INTEGER,
                    tx_bytes_total INTEGER,
                    rx_bytes_per_second REAL,
                    tx_bytes_per_second REAL,
                    interface TEXT,
                    cpu_pressure_avg10 REAL,
                    load_per_cpu REAL,
                    retransmits_per_second REAL,
                    network_drops_per_second REAL,
                    softnet_drops_per_second REAL,
                    softnet_squeezed_per_second REAL,
                    listen_drops_per_second REAL,
                    conntrack_percent REAL,
                    warning_score INTEGER,
                    PRIMARY KEY (zone_id, collected_at_ms)
                );
                CREATE INDEX IF NOT EXISTS zone_telemetry_by_time
                    ON zone_telemetry_samples(collected_at_ms);
                CREATE TABLE IF NOT EXISTS zone_reachability (
                    vantage_id TEXT NOT NULL,
                    zone_id TEXT NOT NULL,
                    checked_at_ms INTEGER NOT NULL,
                    ssh_ok INTEGER NOT NULL,
                    agent_ok INTEGER NOT NULL,
                    latency_ms REAL,
                    error TEXT,
                    consecutive_successes INTEGER NOT NULL DEFAULT 0,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    icmp_ok INTEGER,
                    icmp_authoritative INTEGER NOT NULL DEFAULT 0,
                    packet_loss_pct REAL,
                    icmp_latency_ms REAL,
                    icmp_consecutive_successes INTEGER NOT NULL DEFAULT 0,
                    icmp_consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    path_ok INTEGER,
                    path_authoritative INTEGER NOT NULL DEFAULT 0,
                    path_consecutive_successes INTEGER NOT NULL DEFAULT 0,
                    path_consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(vantage_id,zone_id)
                );
                CREATE TABLE IF NOT EXISTS edge_reachability_incidents (
                    id TEXT PRIMARY KEY,
                    zone_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    affected_live INTEGER NOT NULL DEFAULT 0,
                    first_observed_at_ms INTEGER NOT NULL,
                    confirmed_at_ms INTEGER,
                    recovery_started_at_ms INTEGER,
                    resolved_at_ms INTEGER,
                    last_observed_at_ms INTEGER NOT NULL,
                    failure_observations INTEGER NOT NULL DEFAULT 0,
                    recovery_observations INTEGER NOT NULL DEFAULT 0,
                    vantage_ids_json TEXT NOT NULL DEFAULT '[]',
                    latest_evidence_json TEXT NOT NULL DEFAULT '{}',
                    next_event_sequence INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS edge_incidents_one_active
                    ON edge_reachability_incidents(zone_id) WHERE active=1;
                CREATE INDEX IF NOT EXISTS edge_incidents_recent
                    ON edge_reachability_incidents(updated_at DESC);
                CREATE TABLE IF NOT EXISTS edge_reachability_incident_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    state TEXT NOT NULL,
                    vantage_id TEXT,
                    observed_at_ms INTEGER NOT NULL,
                    evidence_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    UNIQUE(incident_id,sequence),
                    FOREIGN KEY(incident_id) REFERENCES edge_reachability_incidents(id)
                        ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS edge_incident_events_recent
                    ON edge_reachability_incident_events(incident_id,sequence);
                CREATE TABLE IF NOT EXISTS edge_promotion_decisions (
                    id TEXT PRIMARY KEY,
                    mode TEXT NOT NULL,
                    trigger TEXT NOT NULL,
                    status TEXT NOT NULL,
                    source_plan_id INTEGER,
                    candidate_plan_id INTEGER,
                    changed_assignments INTEGER NOT NULL DEFAULT 0,
                    affected_panels_json TEXT NOT NULL DEFAULT '[]',
                    affected_zones_json TEXT NOT NULL DEFAULT '[]',
                    gates_json TEXT NOT NULL DEFAULT '[]',
                    plan_json TEXT NOT NULL DEFAULT '{}',
                    rationale TEXT,
                    operation_id TEXT,
                    override_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    completed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS edge_promotion_decisions_recent
                    ON edge_promotion_decisions(updated_at DESC);
                CREATE TABLE IF NOT EXISTS operator_route_overrides (
                    id TEXT PRIMARY KEY,
                    decision_id TEXT,
                    plan_id INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    locked INTEGER NOT NULL DEFAULT 0,
                    reason TEXT NOT NULL,
                    actor TEXT,
                    protected_zones_json TEXT NOT NULL DEFAULT '[]',
                    baseline_json TEXT NOT NULL DEFAULT '{}',
                    last_outcome TEXT,
                    last_outcome_json TEXT NOT NULL DEFAULT '{}',
                    expires_at_ms INTEGER,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    released_at TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS one_active_route_override
                    ON operator_route_overrides(status) WHERE status='active';
                CREATE INDEX IF NOT EXISTS operator_route_overrides_recent
                    ON operator_route_overrides(updated_at DESC);
                CREATE TABLE IF NOT EXISTS probe_vantage_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vantage_id TEXT NOT NULL,
                    checked_at_ms INTEGER NOT NULL,
                    received_at_ms INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    authoritative INTEGER NOT NULL DEFAULT 0,
                    suppressed_reason TEXT,
                    duration_ms REAL,
                    controller_latency_ms REAL,
                    payload_json TEXT NOT NULL,
                    UNIQUE(vantage_id,checked_at_ms)
                );
                CREATE INDEX IF NOT EXISTS probe_vantage_reports_by_time
                    ON probe_vantage_reports(checked_at_ms);
                CREATE INDEX IF NOT EXISTS probe_vantage_reports_by_vantage
                    ON probe_vantage_reports(vantage_id,checked_at_ms DESC);
                CREATE TABLE IF NOT EXISTS probe_vantages (
                    vantage_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    color TEXT NOT NULL DEFAULT '',
                    secret_hash TEXT NOT NULL,
                    primary_authority INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    last_seen_at_ms INTEGER
                );
                CREATE UNIQUE INDEX IF NOT EXISTS probe_vantages_one_primary
                    ON probe_vantages(primary_authority)
                    WHERE primary_authority=1;
                CREATE TABLE IF NOT EXISTS probe_vantage_incidents (
                    id TEXT PRIMARY KEY,
                    vantage_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    outage_started_at_ms INTEGER NOT NULL,
                    detected_at_ms INTEGER NOT NULL,
                    last_report_at_ms INTEGER,
                    last_notified_at_ms INTEGER,
                    next_notification_at_ms INTEGER NOT NULL,
                    notification_claimed_until_ms INTEGER,
                    reminder_count INTEGER NOT NULL DEFAULT 0,
                    resolved_at_ms INTEGER,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS probe_vantage_one_active_incident
                    ON probe_vantage_incidents(vantage_id) WHERE state='active';
                CREATE INDEX IF NOT EXISTS probe_vantage_incidents_recent
                    ON probe_vantage_incidents(updated_at DESC);
                CREATE TABLE IF NOT EXISTS probe_vantage_incident_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    observed_at_ms INTEGER NOT NULL,
                    detail_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS probe_vantage_incident_events_recent
                    ON probe_vantage_incident_events(incident_id,observed_at_ms DESC,id DESC);
                CREATE TABLE IF NOT EXISTS probe_subscription_results (
                    report_id INTEGER NOT NULL,
                    vantage_id TEXT NOT NULL,
                    checked_at_ms INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    config_id TEXT NOT NULL,
                    remark TEXT,
                    protocol TEXT,
                    endpoint_host TEXT,
                    endpoint_port INTEGER,
                    backend_alias TEXT,
                    relay_zone TEXT,
                    physical_zone TEXT,
                    status TEXT NOT NULL,
                    cold_ttfb_ms REAL,
                    warm_ttfb_ms REAL,
                    target_url TEXT,
                    error TEXT,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY(report_id,panel_id,config_id)
                );
                CREATE INDEX IF NOT EXISTS probe_subscription_results_by_time
                    ON probe_subscription_results(checked_at_ms);
                CREATE INDEX IF NOT EXISTS probe_subscription_results_by_panel
                    ON probe_subscription_results(panel_id,checked_at_ms DESC);
                CREATE TABLE IF NOT EXISTS probe_subscription_latest (
                    vantage_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    config_id TEXT NOT NULL,
                    checked_at_ms INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY(vantage_id,panel_id,config_id)
                );
                CREATE TABLE IF NOT EXISTS probe_subscription_rollups (
                    granularity TEXT NOT NULL,
                    bucket_ms INTEGER NOT NULL,
                    vantage_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    config_id TEXT NOT NULL,
                    remark TEXT,
                    protocol TEXT,
                    endpoint_host TEXT,
                    endpoint_port INTEGER,
                    backend_alias TEXT,
                    relay_zone TEXT,
                    physical_zone TEXT,
                    sample_count INTEGER NOT NULL,
                    ok_count INTEGER NOT NULL,
                    failed_count INTEGER NOT NULL,
                    ignored_count INTEGER NOT NULL,
                    cold_count INTEGER NOT NULL,
                    cold_sum_ms REAL NOT NULL,
                    cold_min_ms REAL,
                    cold_max_ms REAL,
                    warm_count INTEGER NOT NULL,
                    warm_sum_ms REAL NOT NULL,
                    warm_min_ms REAL,
                    warm_max_ms REAL,
                    last_status TEXT,
                    last_checked_at_ms INTEGER NOT NULL,
                    PRIMARY KEY(granularity,bucket_ms,vantage_id,panel_id,config_id)
                );
                CREATE INDEX IF NOT EXISTS probe_subscription_rollups_by_panel
                    ON probe_subscription_rollups(panel_id,granularity,bucket_ms DESC);
                CREATE TABLE IF NOT EXISTS traffic_meter_state (
                    zone_id TEXT NOT NULL,
                    meter_id TEXT NOT NULL,
                    counter_epoch TEXT NOT NULL,
                    rx_bytes INTEGER NOT NULL,
                    tx_bytes INTEGER NOT NULL,
                    rx_packets INTEGER NOT NULL,
                    tx_packets INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    PRIMARY KEY (zone_id, meter_id)
                );
                CREATE TABLE IF NOT EXISTS controller_zone_current (
                    zone_id TEXT PRIMARY KEY,
                    collected_at_ms INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    observability_sampled_at_ms INTEGER,
                    observability_present INTEGER NOT NULL,
                    metering_present INTEGER NOT NULL,
                    metering_error TEXT,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_telemetry_ingest_cursors (
                    zone_id TEXT NOT NULL,
                    instance_id TEXT NOT NULL,
                    boot_id TEXT NOT NULL,
                    last_sequence INTEGER NOT NULL,
                    last_captured_at_ms INTEGER NOT NULL,
                    last_ingested_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (zone_id,instance_id,boot_id)
                );
                CREATE INDEX IF NOT EXISTS agent_telemetry_cursors_by_ingest
                    ON agent_telemetry_ingest_cursors(last_ingested_at_ms);
                CREATE TABLE IF NOT EXISTS traffic_meter_catalog (
                    zone_id TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    meter_id TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (zone_id, policy_hash, meter_id)
                );
                CREATE INDEX IF NOT EXISTS traffic_meter_catalog_by_policy
                    ON traffic_meter_catalog(zone_id, policy_hash);
                CREATE TABLE IF NOT EXISTS traffic_meter_raw (
                    zone_id TEXT NOT NULL,
                    meter_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    backend_id TEXT NOT NULL,
                    backend_ip TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    edge_accounted INTEGER NOT NULL,
                    public_port INTEGER,
                    inbound_id TEXT,
                    protocol TEXT,
                    core_id TEXT,
                    inbound_tag TEXT,
                    collected_at_ms INTEGER NOT NULL,
                    sample_interval_ms INTEGER NOT NULL,
                    rx_bytes INTEGER NOT NULL,
                    tx_bytes INTEGER NOT NULL,
                    rx_packets INTEGER NOT NULL,
                    tx_packets INTEGER NOT NULL,
                    PRIMARY KEY (zone_id, meter_id, collected_at_ms)
                );
                CREATE INDEX IF NOT EXISTS traffic_meter_raw_by_time
                    ON traffic_meter_raw(collected_at_ms);
                CREATE INDEX IF NOT EXISTS traffic_meter_raw_by_panel_time
                    ON traffic_meter_raw(panel_id,collected_at_ms);
                CREATE TABLE IF NOT EXISTS traffic_meter_anomalies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    zone_id TEXT NOT NULL,
                    meter_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    collected_at_ms INTEGER NOT NULL,
                    sample_interval_ms INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    rx_bytes INTEGER NOT NULL,
                    tx_bytes INTEGER NOT NULL,
                    rx_packets INTEGER NOT NULL,
                    tx_packets INTEGER NOT NULL,
                    rx_bytes_per_second REAL NOT NULL,
                    tx_bytes_per_second REAL NOT NULL,
                    rx_packets_per_second REAL NOT NULL,
                    tx_packets_per_second REAL NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS traffic_meter_anomalies_by_time
                    ON traffic_meter_anomalies(collected_at_ms);
                CREATE INDEX IF NOT EXISTS traffic_meter_anomalies_by_meter
                    ON traffic_meter_anomalies(zone_id,meter_id,collected_at_ms);
                CREATE TABLE IF NOT EXISTS traffic_meter_5m (
                    zone_id TEXT NOT NULL,
                    meter_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    backend_id TEXT NOT NULL,
                    backend_ip TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    edge_accounted INTEGER NOT NULL,
                    public_port INTEGER,
                    inbound_id TEXT,
                    protocol TEXT,
                    core_id TEXT,
                    inbound_tag TEXT,
                    bucket_ms INTEGER NOT NULL,
                    sample_interval_ms INTEGER NOT NULL,
                    rx_bytes INTEGER NOT NULL,
                    tx_bytes INTEGER NOT NULL,
                    rx_packets INTEGER NOT NULL,
                    tx_packets INTEGER NOT NULL,
                    sample_count INTEGER NOT NULL,
                    PRIMARY KEY (zone_id, meter_id, bucket_ms)
                );
                CREATE INDEX IF NOT EXISTS traffic_meter_5m_by_time
                    ON traffic_meter_5m(bucket_ms);
                CREATE INDEX IF NOT EXISTS traffic_meter_5m_by_panel_time
                    ON traffic_meter_5m(panel_id,bucket_ms);
                CREATE TABLE IF NOT EXISTS traffic_meter_totals (
                    zone_id TEXT NOT NULL,
                    meter_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    backend_id TEXT NOT NULL,
                    backend_ip TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    edge_accounted INTEGER NOT NULL,
                    public_port INTEGER,
                    inbound_id TEXT,
                    protocol TEXT,
                    core_id TEXT,
                    inbound_tag TEXT,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    rx_bytes INTEGER NOT NULL,
                    tx_bytes INTEGER NOT NULL,
                    rx_packets INTEGER NOT NULL,
                    tx_packets INTEGER NOT NULL,
                    PRIMARY KEY (zone_id, meter_id)
                );
                CREATE TABLE IF NOT EXISTS panel_traffic_totals (
                    panel_id TEXT PRIMARY KEY,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    rx_bytes INTEGER NOT NULL,
                    tx_bytes INTEGER NOT NULL,
                    rx_packets INTEGER NOT NULL,
                    tx_packets INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS panel_traffic_history (
                    panel_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    first_seen_ms INTEGER,
                    last_seen_ms INTEGER,
                    cutoff_ms INTEGER NOT NULL,
                    rx_bytes INTEGER NOT NULL,
                    tx_bytes INTEGER NOT NULL,
                    sample_count INTEGER NOT NULL,
                    imported_at TEXT NOT NULL,
                    metadata TEXT NOT NULL DEFAULT '{}',
                    PRIMARY KEY (panel_id, source)
                );
                CREATE TABLE IF NOT EXISTS worker_health (
                    worker TEXT PRIMARY KEY,
                    last_started_at TEXT,
                    last_success_at TEXT,
                    last_error_at TEXT,
                    last_error TEXT,
                    last_duration_ms INTEGER,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    details TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS controller_settings (
                    setting_key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS storage_table_stats (
                    database_name TEXT NOT NULL,
                    table_name TEXT NOT NULL,
                    row_count INTEGER NOT NULL DEFAULT 0,
                    row_count_estimated INTEGER NOT NULL DEFAULT 1,
                    oldest_value TEXT,
                    newest_value TEXT,
                    retention_deleted_total INTEGER NOT NULL DEFAULT 0,
                    retention_deleted_last INTEGER NOT NULL DEFAULT 0,
                    measured_at TEXT,
                    retention_at TEXT,
                    PRIMARY KEY (database_name,table_name)
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS access_log_ingest_cursors (
                    zone_id TEXT NOT NULL,
                    instance_id TEXT NOT NULL,
                    boot_id TEXT NOT NULL,
                    last_sequence INTEGER NOT NULL,
                    last_received_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (zone_id,instance_id,boot_id)
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS access_log_gaps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    zone_id TEXT NOT NULL,
                    instance_id TEXT NOT NULL,
                    boot_id TEXT NOT NULL,
                    first_missing_sequence INTEGER NOT NULL,
                    last_missing_sequence INTEGER NOT NULL,
                    observed_at_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS access_log_minute (
                    minute_ms INTEGER NOT NULL,
                    zone_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    container_name TEXT NOT NULL,
                    user_key TEXT NOT NULL,
                    inbound_tag TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    destination_network TEXT NOT NULL,
                    destination_port INTEGER NOT NULL,
                    network TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    connection_count INTEGER NOT NULL,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    PRIMARY KEY (
                        minute_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                        source_ip,destination,destination_network,destination_port,network,outcome
                    )
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS access_log_minute_by_time
                    ON access_log_minute(minute_ms);
                CREATE INDEX IF NOT EXISTS access_log_minute_by_user
                    ON access_log_minute(panel_id,user_key,minute_ms);
                CREATE INDEX IF NOT EXISTS access_log_minute_by_panel_time
                    ON access_log_minute(panel_id,minute_ms);
                CREATE TABLE IF NOT EXISTS access_log_hourly (
                    hour_ms INTEGER NOT NULL,
                    zone_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    user_key TEXT NOT NULL,
                    inbound_tag TEXT NOT NULL,
                    connection_count INTEGER NOT NULL,
                    unique_client_ips INTEGER NOT NULL,
                    unique_destinations INTEGER NOT NULL,
                    unique_destination_networks INTEGER NOT NULL,
                    accepted_count INTEGER NOT NULL,
                    rejected_count INTEGER NOT NULL,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    PRIMARY KEY (hour_ms,zone_id,panel_id,user_key,inbound_tag)
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS access_log_hourly_by_time
                    ON access_log_hourly(hour_ms);
                CREATE INDEX IF NOT EXISTS access_log_hourly_by_user
                    ON access_log_hourly(panel_id,user_key,hour_ms);
                CREATE TABLE IF NOT EXISTS access_log_hourly_dest (
                    hour_ms INTEGER NOT NULL,
                    zone_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    container_name TEXT NOT NULL,
                    user_key TEXT NOT NULL,
                    inbound_tag TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    destination_network TEXT NOT NULL,
                    destination_port INTEGER NOT NULL,
                    network TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    connection_count INTEGER NOT NULL,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    PRIMARY KEY (
                        hour_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                        source_ip,destination,destination_network,destination_port,network,outcome
                    )
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS access_log_hourly_dest_by_time
                    ON access_log_hourly_dest(hour_ms);
                CREATE INDEX IF NOT EXISTS access_log_hourly_dest_by_panel_time
                    ON access_log_hourly_dest(panel_id,hour_ms,first_seen_ms);
                CREATE TABLE IF NOT EXISTS access_log_panel_hourly (
                    hour_ms INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    connection_count INTEGER NOT NULL,
                    unknown_connections INTEGER NOT NULL,
                    edge_attempts INTEGER NOT NULL,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    PRIMARY KEY (hour_ms,panel_id)
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS access_log_panel_hourly_by_panel
                    ON access_log_panel_hourly(panel_id,hour_ms);
                CREATE TABLE IF NOT EXISTS access_log_panel_user_hourly (
                    hour_ms INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    user_key TEXT NOT NULL,
                    PRIMARY KEY (hour_ms,panel_id,user_key)
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS access_log_panel_user_hourly_by_panel
                    ON access_log_panel_user_hourly(panel_id,hour_ms);
                CREATE TABLE IF NOT EXISTS access_log_panel_source_hourly (
                    hour_ms INTEGER NOT NULL,
                    panel_id TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    PRIMARY KEY (hour_ms,panel_id,source_ip)
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS access_log_panel_source_hourly_by_panel
                    ON access_log_panel_source_hourly(panel_id,hour_ms);
                CREATE TABLE IF NOT EXISTS access_log_daily (
                    day_ms INTEGER NOT NULL,
                    zone_id TEXT NOT NULL,
                    panel_id TEXT NOT NULL,
                    user_key TEXT NOT NULL,
                    inbound_tag TEXT NOT NULL,
                    connection_count INTEGER NOT NULL,
                    accepted_count INTEGER NOT NULL,
                    rejected_count INTEGER NOT NULL,
                    peak_hour_client_ips INTEGER NOT NULL,
                    peak_hour_destinations INTEGER NOT NULL,
                    peak_hour_destination_networks INTEGER NOT NULL,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    PRIMARY KEY (day_ms,zone_id,panel_id,user_key,inbound_tag)
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS access_log_daily_by_time
                    ON access_log_daily(day_ms);
                CREATE TABLE IF NOT EXISTS operational_counters (
                    counter_key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS operational_profiles (
                    profile_key TEXT PRIMARY KEY,
                    sample_count INTEGER NOT NULL DEFAULT 0,
                    total_duration_ms REAL NOT NULL DEFAULT 0,
                    max_duration_ms REAL NOT NULL DEFAULT 0,
                    last_duration_ms REAL NOT NULL DEFAULT 0,
                    last_payload_bytes INTEGER NOT NULL DEFAULT 0,
                    max_payload_bytes INTEGER NOT NULL DEFAULT 0,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS changes_by_scan_kind
                    ON changes(scan_id,kind);
                CREATE INDEX IF NOT EXISTS changes_by_panel_scan_kind
                    ON changes(panel_id,scan_id,kind,id);
                CREATE INDEX IF NOT EXISTS changes_by_created_at
                    ON changes(created_at,id);
                CREATE INDEX IF NOT EXISTS hosts_by_panel_scan
                    ON hosts(panel_id,scan_id DESC);
                CREATE INDEX IF NOT EXISTS inbounds_by_panel_scan
                    ON inbounds(panel_id,scan_id DESC);
                CREATE INDEX IF NOT EXISTS traffic_meter_totals_by_panel_zone
                    ON traffic_meter_totals(panel_id,zone_id,backend_id);
                """
            )
            host_inventory.initialize(db, postgres=False)
            from .zone_dns_schema import migrate_record_identity
            migrate_record_identity(db, postgres=self.is_postgres)
            if not self.is_postgres:
                # Superseded by the panel/time index used by the only detail
                # query. Keeping both duplicates high-cardinality user keys.
                db.execute("DROP INDEX IF EXISTS access_log_hourly_dest_by_panel_user")
            zone_columns = {row[1]: row for row in db.execute("PRAGMA table_info(o3_zones)")}
            if zone_columns.get("node_number") and zone_columns["node_number"][3]:
                # Physical server nodes consume one of the ten routing digits.
                # Relays are intentionally unlimited and therefore store NULL.
                db.executescript(
                    """
                    ALTER TABLE o3_zones RENAME TO o3_zones_legacy;
                    CREATE TABLE o3_zones (
                        zone_id TEXT PRIMARY KEY,
                        node_number INTEGER UNIQUE,
                        node_alias TEXT UNIQUE,
                        name TEXT NOT NULL,
                        role TEXT NOT NULL,
                        address TEXT NOT NULL,
                        api_url TEXT NOT NULL,
                        api_token TEXT NOT NULL,
                        enabled INTEGER NOT NULL DEFAULT 1,
                        machine_id_hash TEXT,
                        instance_id TEXT,
                        boot_id TEXT,
                        identity_state TEXT NOT NULL DEFAULT 'unseen',
                        observed_ipv4 TEXT,
                        last_heartbeat_at TEXT,
                        last_identity_change_at TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    INSERT INTO o3_zones
                        (zone_id,node_number,name,role,address,api_url,api_token,enabled,created_at,updated_at)
                    SELECT zone_id,node_number,name,role,address,api_url,api_token,enabled,created_at,updated_at
                    FROM o3_zones_legacy;
                    DROP TABLE o3_zones_legacy;
                    """
                )
            zone_columns = {row[1]: row for row in db.execute("PRAGMA table_info(o3_zones)")}
            for column, declaration in {
                "node_alias": "TEXT", "machine_id_hash": "TEXT", "instance_id": "TEXT",
                "boot_id": "TEXT", "identity_state": "TEXT NOT NULL DEFAULT 'unseen'",
                "active_boot_id": "TEXT", "active_instance_id": "TEXT",
                "active_kernel_boot_id": "TEXT",
                "lease_generation": "INTEGER NOT NULL DEFAULT 0",
                "lease_acquired_at_ms": "INTEGER", "lease_last_seen_at_ms": "INTEGER",
                "lease_expires_at_ms": "INTEGER",
                "incarnation_state": "TEXT NOT NULL DEFAULT 'legacy'",
                "incarnation_detail": "TEXT",
                "observed_ipv4": "TEXT", "last_heartbeat_at": "TEXT",
                "agent_version": "TEXT", "agent_update_state": "TEXT",
                "agent_update_error": "TEXT", "agent_version_observed_at": "TEXT",
                "last_identity_change_at": "TEXT",
                "role_mode": "TEXT NOT NULL DEFAULT 'fixed'",
                "provision_state": "TEXT NOT NULL DEFAULT 'ready'",
                "classification_reason": "TEXT",
                "advertised_ipv4": "TEXT",
                "cell_id": "TEXT NOT NULL DEFAULT 'cell-1'",
                "bedrock_id": "TEXT",
                "bedrock_secret": "TEXT",
                "bedrock_last_seen_at": "TEXT",
                "bedrock_last_error": "TEXT",
                "edge_enabled": "INTEGER NOT NULL DEFAULT 1",
                "lifecycle_state": "TEXT NOT NULL DEFAULT 'active'",
                "lifecycle_detail": "TEXT",
                "drain_started_at": "TEXT",
                "drained_at": "TEXT",
                "retire_started_at": "TEXT",
                "retired_at": "TEXT",
            }.items():
                if column not in zone_columns:
                    db.execute(f"ALTER TABLE o3_zones ADD COLUMN {column} {declaration}")
            db.execute(
                """UPDATE o3_zones SET lifecycle_state='retired',
                   retired_at=coalesce(retired_at,updated_at)
                   WHERE enabled=0 AND lifecycle_state='active'"""
            )
            zone_plan_columns = {
                row[1] for row in db.execute("PRAGMA table_info(zone_plan_state)")
            }
            for column, declaration in {
                "desired_hash": "TEXT", "agent_hash": "TEXT",
                "registration_hash": "TEXT", "source_scan_id": "INTEGER",
                "last_verified_at": "TEXT",
            }.items():
                if column not in zone_plan_columns:
                    db.execute(f"ALTER TABLE zone_plan_state ADD COLUMN {column} {declaration}")
            route_plan_columns = {
                row[1] for row in db.execute("PRAGMA table_info(route_plans)")
            }
            for column, declaration in {
                "assignment_hash": "TEXT",
                "last_evaluated_scan_id": "INTEGER",
                "last_evaluated_probe_run_id": "INTEGER",
                "last_evaluated_at": "TEXT",
            }.items():
                if column not in route_plan_columns:
                    db.execute(f"ALTER TABLE route_plans ADD COLUMN {column} {declaration}")
            # Route plans are immutable history.  Exactly one successfully
            # promoted plan is active; newer preview plans may be staged
            # without changing what normal readers or subscriptions consume.
            active_plan = db.execute(
                "SELECT id FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if active_plan is None:
                latest_plan = db.execute(
                    "SELECT id FROM route_plans WHERE status!='failed' ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if latest_plan is not None:
                    db.execute(
                        "UPDATE route_plans SET status='superseded' WHERE id!=? AND status IN ('ok','preview')",
                        (int(latest_plan[0]),),
                    )
                    db.execute(
                        "UPDATE route_plans SET status='active' WHERE id=?",
                        (int(latest_plan[0]),),
                    )
            # Existing managed endpoints become leases during the online
            # migration.  The lease row intentionally survives un-management
            # so re-enabling a host cannot silently allocate a different port.
            for managed_row in db.execute(
                "SELECT panel_id,host_id,managed_payload,dns_snapshots,created_at,updated_at FROM managed_hosts"
            ).fetchall():
                try:
                    payload = json.loads(managed_row["managed_payload"] or "{}")
                    snapshots = json.loads(managed_row["dns_snapshots"] or "[]")
                    names = sorted({
                        str(row.get("public_name") or "").strip().rstrip(".").lower()
                        for row in snapshots if str(row.get("public_name") or "").strip()
                    })
                    port = int(payload.get("port") or 0)
                except (TypeError, ValueError, json.JSONDecodeError):
                    continue
                if not names or not port:
                    continue
                rendered = {
                    key: payload.get(key) for key in sorted(HOST_CLIENT_FIELDS)
                    if key in payload
                }
                rendered.update({"address": names, "port": port})
                fingerprint = hashlib.sha256(json.dumps(
                    rendered, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False,
                ).encode()).hexdigest()
                db.execute(
                    """INSERT INTO managed_endpoint_leases
                       (panel_id,host_id,public_names,public_port,rendered_fingerprint,
                        created_at,updated_at) VALUES (?,?,?,?,?,?,?)
                       ON CONFLICT(panel_id,host_id) DO NOTHING""",
                    (managed_row["panel_id"], managed_row["host_id"],
                     json.dumps(names), port, fingerprint,
                     managed_row["created_at"], managed_row["updated_at"]),
                )
            db.execute(
                """INSERT INTO managed_host_intents
                   (panel_id,host_id,desired_managed,state,generation,
                    applied_generation,requested_by,request_reason,
                    requested_at,finished_at,updated_at)
                   SELECT panel_id,host_id,1,'applied',1,1,'migration',
                          'backfilled from applied managed host',created_at,
                          updated_at,updated_at FROM managed_hosts WHERE 1=1
                   ON CONFLICT(panel_id,host_id) DO NOTHING"""
            )
            for plan_row in db.execute("SELECT id FROM route_plans ORDER BY id").fetchall():
                self._ensure_route_plan_snapshot(db, int(plan_row["id"]))
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_o3_node_alias ON o3_zones(node_alias)")
            reachability_columns = {
                row[1] for row in db.execute("PRAGMA table_info(zone_reachability)")
            }
            for column, declaration in {
                "icmp_ok": "INTEGER",
                "icmp_authoritative": "INTEGER NOT NULL DEFAULT 0",
                "packet_loss_pct": "REAL",
                "icmp_latency_ms": "REAL",
                "icmp_consecutive_successes": "INTEGER NOT NULL DEFAULT 0",
                "icmp_consecutive_failures": "INTEGER NOT NULL DEFAULT 0",
                "path_ok": "INTEGER",
                "path_authoritative": "INTEGER NOT NULL DEFAULT 0",
                "path_consecutive_successes": "INTEGER NOT NULL DEFAULT 0",
                "path_consecutive_failures": "INTEGER NOT NULL DEFAULT 0",
            }.items():
                if column not in reachability_columns:
                    db.execute(f"ALTER TABLE zone_reachability ADD COLUMN {column} {declaration}")
            alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
            for row in db.execute("SELECT zone_id FROM o3_zones WHERE node_alias IS NULL").fetchall():
                while True:
                    alias = "".join(secrets.choice(alphabet) for _ in range(4))
                    if not db.execute("SELECT 1 FROM o3_zones WHERE node_alias=?", (alias,)).fetchone():
                        db.execute("UPDATE o3_zones SET node_alias=? WHERE zone_id=?", (alias, row[0]))
                        break
            for row in db.execute(
                "SELECT zone_id FROM o3_zones WHERE bedrock_id IS NULL OR bedrock_secret IS NULL"
            ).fetchall():
                db.execute(
                    "UPDATE o3_zones SET bedrock_id=?,bedrock_secret=? WHERE zone_id=?",
                    (_new_ulid(), _new_base62_secret(54), row[0]),
                )
            for row in db.execute(
                "SELECT zone_id,payload_json FROM controller_zone_current"
            ).fetchall():
                payload = json.loads(row["payload_json"])
                if payload.pop("bedrock_secret", None) is not None:
                    db.execute(
                        "UPDATE controller_zone_current SET payload_json=? WHERE zone_id=?",
                        (json.dumps(payload, separators=(",", ":")), row["zone_id"]),
                    )
            panel_columns = {row[1] for row in db.execute("PRAGMA table_info(panel_registry)")}

            # Route-aware traffic metering was added after the initial aggregate
            # counters. Old totals remain valid; these nullable columns are
            # populated by upgraded agents for new per-route deltas.
            for table in ("traffic_meter_raw", "traffic_meter_5m", "traffic_meter_totals"):
                columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                for column, declaration in {
                    "public_port": "INTEGER", "inbound_id": "TEXT", "protocol": "TEXT",
                    "core_id": "TEXT", "inbound_tag": "TEXT",
                }.items():
                    if column not in columns:
                        db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")
            for table in ("traffic_meter_raw", "traffic_meter_5m"):
                columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                if "sample_interval_ms" not in columns:
                    db.execute(
                        f"ALTER TABLE {table} ADD COLUMN sample_interval_ms INTEGER"
                    )
            db.execute(
                "UPDATE traffic_meter_raw SET sample_interval_ms=? "
                "WHERE sample_interval_ms IS NULL OR sample_interval_ms<=0",
                (self.expected_traffic_interval_ms,),
            )
            db.execute(
                "UPDATE traffic_meter_5m SET sample_interval_ms="
                "max(1,coalesce(sample_count,1))*? "
                "WHERE sample_interval_ms IS NULL OR sample_interval_ms<=0",
                (self.expected_traffic_interval_ms,),
            )
            telemetry_columns = {row[1] for row in db.execute(
                "PRAGMA table_info(zone_telemetry_samples)"
            )}
            for column, declaration in {
                "uptime_seconds": "REAL",
                "cpu_pressure_avg10": "REAL", "load_per_cpu": "REAL",
                "retransmits_per_second": "REAL", "network_drops_per_second": "REAL",
                "softnet_drops_per_second": "REAL", "softnet_squeezed_per_second": "REAL",
                "listen_drops_per_second": "REAL", "conntrack_percent": "REAL",
                "warning_score": "INTEGER",
            }.items():
                if column not in telemetry_columns:
                    db.execute(
                        f"ALTER TABLE zone_telemetry_samples ADD COLUMN {column} {declaration}"
                    )
            probe_vantage_columns = {
                row[1] for row in db.execute("PRAGMA table_info(probe_vantages)")
            }
            if "color" not in probe_vantage_columns:
                db.execute(
                    "ALTER TABLE probe_vantages ADD COLUMN color TEXT NOT NULL DEFAULT ''"
                )
            for column in ("dns_provider", "dns_account_id", "dns_api_token"):
                if column not in panel_columns:
                    db.execute(f"ALTER TABLE panel_registry ADD COLUMN {column} TEXT")
            for column, declaration in PANEL_REGISTRY_MIGRATIONS.items():
                if column not in panel_columns:
                    db.execute(f"ALTER TABLE panel_registry ADD COLUMN {column} {declaration}")
            control_account_columns = {
                row[1] for row in db.execute("PRAGMA table_info(control_accounts)")
            }
            for column, declaration in CONTROL_ACCOUNT_MIGRATIONS.items():
                if column not in control_account_columns:
                    db.execute(
                        f"ALTER TABLE control_accounts ADD COLUMN {column} {declaration}"
                    )
            ensure_public_ids(db, "panel_registry", "panel_id")
            version_columns = {row[1] for row in db.execute(
                "PRAGMA table_info(panel_version_state)"
            )}
            if "last_acknowledged_scan_id" not in version_columns:
                db.execute(
                    "ALTER TABLE panel_version_state "
                    "ADD COLUMN last_acknowledged_scan_id INTEGER"
                )
            # Existing synchronized targets predate acknowledgement tracking.
            # Establish an inventory baseline only for idle targets so old
            # historical changes do not appear in their first announcement.
            db.execute(
                """UPDATE panel_version_state SET last_acknowledged_scan_id=(
                       SELECT max(id) FROM scans WHERE status IN ('ok','degraded')
                   ) WHERE last_acknowledged_scan_id IS NULL
                     AND last_version IS NOT NULL AND status='idle'"""
            )
            # Existing installations used panel_number as both the permanent
            # inventory identity and the routable O3 slot. Split those concepts
            # without changing a single live port during migration.
            db.execute(
                "UPDATE panel_registry SET o3_slot=panel_number "
                "WHERE o3_enabled=1 AND deleted=0 AND o3_slot IS NULL AND panel_number BETWEEN 0 AND 9"
            )
            now = utc_now()
            db.execute(
                """INSERT OR IGNORE INTO o3_cells
                   (cell_id,name,priority,enabled,created_at,updated_at)
                   VALUES ('cell-1','Cell 1',1,1,?,?)""", (now, now),
            )
            for cluster_id, digit, priority in (
                ("A", 1, 2), ("B", 2, 3), ("C", 3, 1), ("D", 4, 4), ("E", 5, 5),
            ):
                db.execute(
                    """INSERT OR IGNORE INTO o3_clusters
                       (cell_id,cluster_id,port_digit,priority,enabled,created_at,updated_at)
                       VALUES ('cell-1',?,?,?,?,?,?)""",
                    (cluster_id, digit, priority, 1, now, now),
                )
            db.execute(
                """UPDATE panel_registry SET
                     o3_cell_id=coalesce(nullif(o3_cell_id,''),'cell-1'),
                     o3_cluster_id=coalesce(nullif(o3_cluster_id,''),'C'),
                     o3_cluster_slot=coalesce(o3_cluster_slot,o3_slot,panel_number)
                   WHERE o3_enabled=1 AND deleted=0 AND o3_cluster_slot IS NULL
                     AND coalesce(o3_slot,panel_number) BETWEEN 0 AND 9"""
            )
            db.execute(
                "UPDATE o3_zones SET cell_id='cell-1' WHERE cell_id IS NULL OR cell_id=''"
            )
            db.execute(
                """CREATE UNIQUE INDEX IF NOT EXISTS one_active_o3_panel_per_cluster_slot
                   ON panel_registry(o3_cell_id,o3_cluster_id,o3_cluster_slot)
                   WHERE o3_cluster_slot IS NOT NULL"""
            )
            db.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS one_active_o3_panel_per_slot "
                "ON panel_registry(o3_slot) WHERE o3_slot IS NOT NULL"
            )
            # A controller restart can interrupt an ACME subprocess. Returning
            # durable in-flight rows to the queue is safe because issuance is
            # serialized and Certbot reuses the same lineage/certificate name.
            db.execute(
                """UPDATE managed_certificates SET status='pending',
                   last_error=coalesce(last_error,'controller restarted during issuance'),
                   updated_at=? WHERE managed=1 AND status IN ('issuing','renewing')""",
                (utc_now(),),
            )
            for table in ("o3_core_settings", "o3_inbound_settings"):
                columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                if "state" not in columns:
                    db.execute(
                        f"ALTER TABLE {table} ADD COLUMN state TEXT NOT NULL DEFAULT 'enabled'"
                    )
            # Scope reconciliation is durable but not resumable inside a dead
            # process. Expose interrupted transitions as retryable errors
            # instead of leaving the UI permanently stuck on "disabling".
            db.execute(
                """UPDATE panel_registry SET o3_state='error',updated_at=?
                   WHERE o3_state IN ('enabling','disabling')""",
                (utc_now(),),
            )
            for table in ("o3_core_settings", "o3_inbound_settings"):
                db.execute(
                    f"UPDATE {table} SET state='error',updated_at=? "
                    "WHERE state IN ('enabling','disabling')",
                    (utc_now(),),
                )
            assignment_columns = {row[1] for row in db.execute("PRAGMA table_info(route_assignments)")}
            assignment_migrations = {
                "destination_type": "TEXT NOT NULL DEFAULT 'physical'",
                "destination_address": "TEXT",
                "destination_port": "INTEGER",
                "destination_slot": "INTEGER",
                "path_mode": "TEXT NOT NULL DEFAULT 'relay'",
            }
            for column, declaration in assignment_migrations.items():
                if column not in assignment_columns:
                    db.execute(f"ALTER TABLE route_assignments ADD COLUMN {column} {declaration}")
            reconciliation_columns = {
                row[1] for row in db.execute("PRAGMA table_info(reconciliation_jobs)")
            }
            for column, declaration in RECONCILIATION_JOB_MIGRATIONS.items():
                if column not in reconciliation_columns:
                    db.execute(
                        f"ALTER TABLE reconciliation_jobs ADD COLUMN {column} {declaration}"
                    )
            operation_columns = {
                row[1] for row in db.execute("PRAGMA table_info(controller_operations)")
            }
            for column, declaration in CONTROLLER_OPERATION_MIGRATIONS.items():
                if column not in operation_columns:
                    db.execute(
                        f"ALTER TABLE controller_operations ADD COLUMN {column} {declaration}"
                    )
            if "next_event_sequence" not in operation_columns:
                db.execute(
                    "ALTER TABLE controller_operations ADD COLUMN "
                    "next_event_sequence INTEGER NOT NULL DEFAULT 1"
                )
            db.execute(
                """UPDATE controller_operations
                   SET next_event_sequence=max(
                     next_event_sequence,
                     coalesce((SELECT max(event.sequence)
                               FROM controller_operation_events AS event
                               WHERE event.operation_id=controller_operations.id),1)
                   )"""
            )
            db.execute(
                """UPDATE reconciliation_jobs SET lane=CASE
                         WHEN kind IN ('routing.health','routing.rollback','routing.replan',
                                       'routing.replace','routing.promote','routing.plan','provider.dns',
                                       'zone.dns','route.dns')
                       THEN 'edge'
                     WHEN kind IN ('zone.ip-change','agent.release','zone.reconcile','zone.audit',
                                   'zone.drain','zone.retire')
                       THEN 'node'
                     WHEN kind='panel.node-repair'
                       THEN 'recovery'
                     WHEN kind IN ('panel.scan','panel.fingerprint','panel.inventory',
                                   'panel.action','host.manage','scope.change')
                       THEN 'panel'
                     ELSE 'maintenance' END
                   WHERE lane IS NULL OR lane='' OR lane NOT IN
                     ('edge','node','recovery','panel','maintenance')
                     OR (kind='panel.node-repair' AND lane<>'recovery')"""
            )
            db.execute(
                """CREATE INDEX IF NOT EXISTS reconciliation_jobs_lane_ready
                   ON reconciliation_jobs(
                     lane,status,available_at_ms,priority DESC,updated_at
                   )"""
            )
            db.execute(
                """UPDATE reconciliation_jobs
                   SET exclusion_key=scope_type || ':' || scope_id
                   WHERE exclusion_key IS NULL OR exclusion_key=''"""
            )
            db.execute(
                """CREATE INDEX IF NOT EXISTS reconciliation_jobs_exclusion
                   ON reconciliation_jobs(exclusion_key,status,lease_expires_at_ms)"""
            )
            # Route entry points are independent from node ownership. Adopt the
            # historical routeN -> relayN records without changing DNS, then
            # track them under a dedicated owner so relay CRUD cannot remove or
            # overwrite a route binding.
            now = utc_now()
            for row in db.execute(
                "SELECT zone_id FROM o3_zones WHERE enabled=1 AND role='relay'"
            ).fetchall():
                zone_id = str(row[0])
                if not (zone_id.startswith("relay") and zone_id[5:].isdigit()):
                    continue
                number = int(zone_id[5:])
                if not 0 <= number <= 9:
                    continue
                db.execute(
                    """INSERT OR IGNORE INTO o3_route_bindings
                       (route_number,target_zone,created_at,updated_at) VALUES (?,?,?,?)""",
                    (number, zone_id, now, now),
                )
                db.execute(
                    """UPDATE o3_zone_dns_records SET zone_id=?
                       WHERE zone_id=? AND fqdn=?""",
                    (f"route:{number}", zone_id, f"route{number}.o3.w4r.app"),
                )

    def save_zone_telemetry(self, samples: list[dict[str, Any]]) -> None:
        if not samples:
            return
        columns = (
            "zone_id", "collected_at_ms", "sampled_at_ms", "online", "cpu_percent",
            "memory_used_bytes", "memory_total_bytes", "uptime_seconds",
            "rx_bytes_total", "tx_bytes_total",
            "rx_bytes_per_second", "tx_bytes_per_second", "interface",
            "cpu_pressure_avg10", "load_per_cpu", "retransmits_per_second",
            "network_drops_per_second", "softnet_drops_per_second",
            "softnet_squeezed_per_second", "listen_drops_per_second",
            "conntrack_percent", "warning_score",
        )
        with self.connect() as db:
            db.executemany(
                f"INSERT OR REPLACE INTO zone_telemetry_samples ({','.join(columns)}) "
                f"VALUES ({','.join('?' for _ in columns)})",
                [tuple(sample.get(column) for column in columns) for sample in samples],
            )

    def prune_zone_telemetry(self, before_ms: int, batch_size: int = 5000) -> int:
        with self.connect() as db:
            cursor = db.execute(
                """DELETE FROM zone_telemetry_samples WHERE rowid IN
                   (SELECT rowid FROM zone_telemetry_samples
                    WHERE collected_at_ms < ? ORDER BY collected_at_ms LIMIT ?)""",
                (before_ms, max(1, int(batch_size))),
            )
            return int(cursor.rowcount)

    def telemetry_sample_count(self) -> int:
        with self.connect() as db:
            return int(db.execute("SELECT count(*) FROM zone_telemetry_samples").fetchone()[0])

    def zone_telemetry(self, start_ms: int, bucket_seconds: int) -> list[dict[str, Any]]:
        bucket_ms = int(bucket_seconds * 1000)
        with self.connect() as db:
            rows = db.execute(
                """SELECT zone_id,
                          (collected_at_ms / ?) * ? AS bucket_ms,
                          count(*) AS sample_count,
                          sum(online) AS online_count,
                          avg(cpu_percent) AS cpu_percent,
                          max(cpu_percent) AS cpu_max,
                          avg(CASE WHEN memory_total_bytes > 0
                              THEN memory_used_bytes * 100.0 / memory_total_bytes END) AS memory_percent,
                          max(CASE WHEN memory_total_bytes > 0
                              THEN memory_used_bytes * 100.0 / memory_total_bytes END) AS memory_max,
                          avg(rx_bytes_per_second) AS rx_bytes_per_second,
                          max(rx_bytes_per_second) AS rx_max,
                          avg(tx_bytes_per_second) AS tx_bytes_per_second,
                          max(tx_bytes_per_second) AS tx_max
                          ,avg(cpu_pressure_avg10) AS cpu_pressure_avg10
                          ,max(cpu_pressure_avg10) AS cpu_pressure_max
                          ,avg(load_per_cpu) AS load_per_cpu
                          ,max(load_per_cpu) AS load_per_cpu_max
                          ,avg(retransmits_per_second) AS retransmits_per_second
                          ,max(retransmits_per_second) AS retransmits_max
                          ,avg(network_drops_per_second) AS network_drops_per_second
                          ,max(network_drops_per_second) AS network_drops_max
                          ,avg(softnet_drops_per_second) AS softnet_drops_per_second
                          ,max(softnet_drops_per_second) AS softnet_drops_max
                          ,avg(softnet_squeezed_per_second) AS softnet_squeezed_per_second
                          ,max(softnet_squeezed_per_second) AS softnet_squeezed_max
                          ,avg(listen_drops_per_second) AS listen_drops_per_second
                          ,max(listen_drops_per_second) AS listen_drops_max
                          ,avg(conntrack_percent) AS conntrack_percent
                          ,max(conntrack_percent) AS conntrack_max_percent
                          ,avg(warning_score) AS warning_score
                          ,max(warning_score) AS warning_max
                   FROM zone_telemetry_samples
                   WHERE collected_at_ms >= ?
                   GROUP BY zone_id, bucket_ms
                   ORDER BY zone_id, bucket_ms""",
                (bucket_ms, bucket_ms, int(start_ms)),
            ).fetchall()
        return [dict(row) for row in rows]

    def zone_telemetry_bounds(self) -> dict[str, int | None]:
        with self.connect() as db:
            row = db.execute(
                "SELECT min(collected_at_ms) AS oldest, max(collected_at_ms) AS newest "
                "FROM zone_telemetry_samples"
            ).fetchone()
        return {"oldest": row["oldest"], "newest": row["newest"]}

    def ingest_traffic(self, zone_id: str, payload: dict[str, Any], collected_at_ms: int,
                       connection: sqlite3.Connection | None = None,
                       stats: dict[str, int] | None = None) -> int:
        """Persist monotonic counter deltas atomically across raw, 5m, and lifetime layers."""
        epoch = str(payload.get("counter_epoch") or "")
        if not epoch:
            return 0
        if connection is None:
            with self.connect() as db:
                return self.ingest_traffic(
                    zone_id, payload, collected_at_ms, db, stats
                )
        accepted = 0
        db = connection
        if db is not None:
            counters = payload.get("counters") or []
            if counters and self.is_postgres:
                # Agent pushes and the CDN receiver share panel totals. Take
                # the same transaction lock before updating any meter rows.
                db.execute("SELECT pg_advisory_xact_lock(hashtext('cdn-metering-panel-totals'))")
            for item in counters:
                meter_id = str(item.get("meter_id") or "")
                panel_id = str(item.get("panel_id") or "")
                if not meter_id or not panel_id:
                    continue
                values = tuple(max(0, int(item.get(key) or 0)) for key in (
                    "client_to_backend_bytes", "backend_to_client_bytes",
                    "client_to_backend_packets", "backend_to_client_packets",
                ))
                previous = db.execute(
                    "SELECT * FROM traffic_meter_state WHERE zone_id=? AND meter_id=?",
                    (zone_id, meter_id),
                ).fetchone()
                delta = (0, 0, 0, 0)
                sample_interval_ms = 0
                if previous and previous["counter_epoch"] == epoch:
                    old = (previous["rx_bytes"], previous["tx_bytes"],
                           previous["rx_packets"], previous["tx_packets"])
                    if all(value >= prior for value, prior in zip(values, old)):
                        delta = tuple(value - prior for value, prior in zip(values, old))
                        sample_interval_ms = max(
                            1, collected_at_ms - int(previous["last_seen_ms"])
                        )
                db.execute(
                    """INSERT INTO traffic_meter_state
                       (zone_id,meter_id,counter_epoch,rx_bytes,tx_bytes,rx_packets,tx_packets,last_seen_ms)
                       VALUES (?,?,?,?,?,?,?,?)
                       ON CONFLICT(zone_id,meter_id) DO UPDATE SET
                         counter_epoch=excluded.counter_epoch,rx_bytes=excluded.rx_bytes,
                         tx_bytes=excluded.tx_bytes,rx_packets=excluded.rx_packets,
                         tx_packets=excluded.tx_packets,last_seen_ms=excluded.last_seen_ms""",
                    (zone_id, meter_id, epoch, *values, collected_at_ms),
                )
                if not any(delta):
                    continue
                metadata = (
                    panel_id, str(item.get("backend_id") or item.get("backend_ip") or "unknown"),
                    str(item.get("backend_ip") or "unknown"), str(item.get("scope") or "hop"),
                    int(bool(item.get("edge_accounted"))),
                    int(item["public_port"]) if item.get("public_port") is not None else None,
                    str(item.get("inbound_id") or ""), str(item.get("protocol") or ""),
                    str(item.get("core_id") or ""), str(item.get("inbound_tag") or ""),
                )
                seconds = max(0.001, sample_interval_ms / 1000)
                rates = tuple(value / seconds for value in delta)
                reasons = []
                if max(rates[:2]) > self.traffic_max_bytes_per_second:
                    reasons.append("byte_rate_exceeded")
                if max(rates[2:]) > self.traffic_max_packets_per_second:
                    reasons.append("packet_rate_exceeded")
                if reasons:
                    db.execute(
                        """INSERT INTO traffic_meter_anomalies
                           (zone_id,meter_id,panel_id,collected_at_ms,sample_interval_ms,
                            reason,rx_bytes,tx_bytes,rx_packets,tx_packets,
                            rx_bytes_per_second,tx_bytes_per_second,
                            rx_packets_per_second,tx_packets_per_second,metadata_json)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (zone_id, meter_id, panel_id, collected_at_ms,
                         sample_interval_ms, ",".join(reasons), *delta, *rates,
                         json.dumps({
                             "backend_id": metadata[1], "backend_ip": metadata[2],
                             "scope": metadata[3], "edge_accounted": bool(metadata[4]),
                             "public_port": metadata[5], "inbound_id": metadata[6],
                             "protocol": metadata[7], "core_id": metadata[8],
                             "inbound_tag": metadata[9],
                         }, separators=(",", ":"))),
                    )
                    if stats is not None:
                        stats["quarantined"] = stats.get("quarantined", 0) + 1
                    continue
                cursor = db.execute(
                    """INSERT OR IGNORE INTO traffic_meter_raw
                       (zone_id,meter_id,panel_id,backend_id,backend_ip,scope,edge_accounted,
                        public_port,inbound_id,protocol,
                        core_id,inbound_tag,
                        collected_at_ms,sample_interval_ms,
                        rx_bytes,tx_bytes,rx_packets,tx_packets)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (zone_id, meter_id, *metadata, collected_at_ms,
                     sample_interval_ms, *delta),
                )
                if cursor.rowcount != 1:
                    continue
                accepted += 1
                bucket_ms = (collected_at_ms // 300_000) * 300_000
                db.execute(
                    """INSERT INTO traffic_meter_5m
                       (zone_id,meter_id,panel_id,backend_id,backend_ip,scope,edge_accounted,
                        public_port,inbound_id,protocol,
                        core_id,inbound_tag,
                        bucket_ms,sample_interval_ms,
                        rx_bytes,tx_bytes,rx_packets,tx_packets,sample_count)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)
                       ON CONFLICT(zone_id,meter_id,bucket_ms) DO UPDATE SET
                         sample_interval_ms=coalesce(traffic_meter_5m.sample_interval_ms,0)+excluded.sample_interval_ms,
                         rx_bytes=traffic_meter_5m.rx_bytes+excluded.rx_bytes,
                         tx_bytes=traffic_meter_5m.tx_bytes+excluded.tx_bytes,
                         rx_packets=traffic_meter_5m.rx_packets+excluded.rx_packets,
                         tx_packets=traffic_meter_5m.tx_packets+excluded.tx_packets,
                         sample_count=traffic_meter_5m.sample_count+1""",
                    (zone_id, meter_id, *metadata, bucket_ms,
                     sample_interval_ms, *delta),
                )
                db.execute(
                    """INSERT INTO traffic_meter_totals
                       (zone_id,meter_id,panel_id,backend_id,backend_ip,scope,edge_accounted,
                        public_port,inbound_id,protocol,
                        core_id,inbound_tag,
                        first_seen_ms,last_seen_ms,rx_bytes,tx_bytes,rx_packets,tx_packets)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(zone_id,meter_id) DO UPDATE SET
                         panel_id=excluded.panel_id,backend_id=excluded.backend_id,
                         backend_ip=excluded.backend_ip,scope=excluded.scope,
                         edge_accounted=excluded.edge_accounted,public_port=excluded.public_port,
                         inbound_id=excluded.inbound_id,protocol=excluded.protocol,
                         core_id=excluded.core_id,inbound_tag=excluded.inbound_tag,
                         last_seen_ms=excluded.last_seen_ms,
                         rx_bytes=traffic_meter_totals.rx_bytes+excluded.rx_bytes,
                         tx_bytes=traffic_meter_totals.tx_bytes+excluded.tx_bytes,
                         rx_packets=traffic_meter_totals.rx_packets+excluded.rx_packets,
                         tx_packets=traffic_meter_totals.tx_packets+excluded.tx_packets""",
                    (zone_id, meter_id, *metadata, collected_at_ms, collected_at_ms, *delta),
                )
                if metadata[4]:
                    db.execute(
                        """INSERT INTO panel_traffic_totals
                           (panel_id,first_seen_ms,last_seen_ms,rx_bytes,tx_bytes,rx_packets,tx_packets)
                           VALUES (?,?,?,?,?,?,?)
                           ON CONFLICT(panel_id) DO UPDATE SET
                             last_seen_ms=excluded.last_seen_ms,
                             rx_bytes=panel_traffic_totals.rx_bytes+excluded.rx_bytes,
                             tx_bytes=panel_traffic_totals.tx_bytes+excluded.tx_bytes,
                             rx_packets=panel_traffic_totals.rx_packets+excluded.rx_packets,
                             tx_packets=panel_traffic_totals.tx_packets+excluded.tx_packets""",
                        (panel_id, collected_at_ms, collected_at_ms, *delta),
                    )
        return accepted

    def ingest_traffic_batch(self, payloads: list[tuple[str, dict[str, Any]]],
                             collected_at_ms: int) -> dict[str, Any]:
        """Ingest one fleet sample in one SQLite writer transaction.

        A malformed zone is isolated with a savepoint so healthy siblings are
        committed without opening one transaction per agent.
        """
        accepted = 0
        stats = {"quarantined": 0}
        failures: list[dict[str, str]] = []
        with self.connect() as db:
            for index, (zone_id, payload) in enumerate(payloads):
                savepoint = f"meter_zone_{index}"
                db.execute(f"SAVEPOINT {savepoint}")
                try:
                    accepted += self.ingest_traffic(
                        str(zone_id), payload, int(collected_at_ms), db, stats
                    )
                    db.execute(f"RELEASE SAVEPOINT {savepoint}")
                except Exception as exc:
                    db.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    db.execute(f"RELEASE SAVEPOINT {savepoint}")
                    failures.append({"zone_id": str(zone_id), "error": str(exc)})
        return {
            "accepted": accepted,
            "quarantined": stats["quarantined"],
            "failures": failures,
        }

    def record_worker_health(self, worker: str, *, started_at: str | None = None,
                             success: bool | None = None, duration_ms: int | None = None,
                             error: str | None = None,
                             details: dict[str, Any] | None = None) -> None:
        now = utc_now()
        try:
            with self.connect() as db:
                db.execute(
                    """INSERT INTO worker_health
                       (worker,last_started_at,last_success_at,last_error_at,last_error,
                        last_duration_ms,consecutive_failures,details)
                       VALUES (?,?,?,?,?,?,?,?)
                       ON CONFLICT(worker) DO UPDATE SET
                         last_started_at=coalesce(excluded.last_started_at,worker_health.last_started_at),
                         last_success_at=CASE WHEN ? THEN excluded.last_success_at ELSE worker_health.last_success_at END,
                         last_error_at=CASE WHEN ? THEN excluded.last_error_at ELSE worker_health.last_error_at END,
                         last_error=CASE WHEN ? THEN NULL WHEN ? THEN excluded.last_error ELSE worker_health.last_error END,
                         last_duration_ms=coalesce(excluded.last_duration_ms,worker_health.last_duration_ms),
                         consecutive_failures=CASE WHEN ? THEN 0 WHEN ? THEN worker_health.consecutive_failures+1 ELSE worker_health.consecutive_failures END,
                         details=CASE WHEN excluded.details<>'{}' THEN excluded.details ELSE worker_health.details END""",
                    (worker, started_at, now if success else None, now if success is False else None,
                     error, duration_ms, 0 if success else int(success is False),
                     json.dumps(details or {}, separators=(",", ":")),
                     success is True, success is False, success is True, success is False,
                     success is True, success is False),
                )
        except sqlite3.OperationalError as exc:
            # Health reporting is diagnostic and must never terminate the
            # worker it observes. A large rollup can temporarily own SQLite's
            # single writer slot even after busy_timeout; the next cycle will
            # refresh this row.
            if "locked" not in str(exc).lower():
                raise

    def worker_health(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM worker_health ORDER BY worker").fetchall()
        result = []
        for row in rows:
            value = dict(row)
            value["details"] = json.loads(value.get("details") or "{}")
            result.append(value)
        return result

    def save_current_zones(self, zones: list[dict[str, Any]], collected_at_ms: int,
                           skip_zone_ids: set[str] | None = None) -> None:
        """Publish a compact token-free snapshot for HTTP-only replicas."""
        skip_zone_ids = skip_zone_ids or set()
        seen = []
        with self.connect() as db:
            for zone in zones:
                zone_id = str(zone.get("zone_id") or zone.get("id") or "")
                if not zone_id:
                    continue
                # Push-fed snapshots are already committed atomically by
                # ingest_agent_telemetry. A collector in another process may
                # still have an older in-memory copy, so it must not publish
                # that copy over the shared current row.
                if zone_id in skip_zone_ids:
                    seen.append(zone_id)
                    continue
                public = {
                    key: value for key, value in zone.items()
                    if key not in {"api_token", "bedrock_secret", "metering"}
                }
                observability = public.get("observability") or {}
                host = observability.get("host") or {}
                sampled = host.get("sampled_at") or observability.get("sampled_at")
                sampled_ms = None
                if sampled:
                    try:
                        sampled_ms = int(datetime.fromisoformat(
                            str(sampled).replace("Z", "+00:00")
                        ).timestamp() * 1000)
                    except (TypeError, ValueError):
                        sampled_ms = None
                db.execute(
                    """INSERT INTO controller_zone_current
                       (zone_id,collected_at_ms,status,observability_sampled_at_ms,
                        observability_present,metering_present,metering_error,payload_json)
                       VALUES (?,?,?,?,?,?,?,?)
                       ON CONFLICT(zone_id) DO UPDATE SET
                         collected_at_ms=excluded.collected_at_ms,status=excluded.status,
                         observability_sampled_at_ms=excluded.observability_sampled_at_ms,
                         observability_present=excluded.observability_present,
                         metering_present=excluded.metering_present,
                         metering_error=excluded.metering_error,
                         payload_json=excluded.payload_json""",
                    (zone_id, int(collected_at_ms), str(zone.get("status") or "unknown"),
                     sampled_ms, int(bool(observability)),
                     int(isinstance(zone.get("metering"), dict)),
                     zone.get("metering_error"),
                    json.dumps(public, separators=(",", ":"))),
                )
                seen.append(zone_id)
            if seen:
                placeholders = ",".join("?" for _ in seen)
                db.execute(
                    f"DELETE FROM controller_zone_current WHERE zone_id NOT IN ({placeholders})",
                    tuple(seen),
                )

    def ingest_agent_telemetry(self, *, zone_id: str, instance_id: str, boot_id: str,
                               sequence: int, captured_at_ms: int,
                               zone: dict[str, Any], sample: dict[str, Any]) -> dict[str, Any]:
        """Atomically ingest one durable agent snapshot and acknowledge it.

        Cursor advancement, host telemetry, cumulative traffic deltas, and the
        UI's current-zone snapshot share one transaction. A retry after an
        ambiguous HTTP response is therefore harmless.
        """
        now_ms = int(time.time() * 1000)
        columns = (
            "zone_id", "collected_at_ms", "sampled_at_ms", "online", "cpu_percent",
            "memory_used_bytes", "memory_total_bytes", "uptime_seconds",
            "rx_bytes_total", "tx_bytes_total",
            "rx_bytes_per_second", "tx_bytes_per_second", "interface",
            "cpu_pressure_avg10", "load_per_cpu", "retransmits_per_second",
            "network_drops_per_second", "softnet_drops_per_second",
            "softnet_squeezed_per_second", "listen_drops_per_second",
            "conntrack_percent", "warning_score",
        )
        with self.connect() as db:
            if self.is_postgres:
                db.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(?))",
                    (f"o3-telemetry:{zone_id}:{instance_id}:{boot_id}",),
                )
            prior = db.execute(
                """SELECT last_sequence FROM agent_telemetry_ingest_cursors
                   WHERE zone_id=? AND instance_id=? AND boot_id=?""",
                (zone_id, instance_id, boot_id),
            ).fetchone()
            previous_sequence = int(prior["last_sequence"]) if prior else 0
            if sequence <= previous_sequence:
                return {"accepted": 0, "duplicate": True,
                        "ack_sequence": sequence, "gap": None}
            db.execute(
                f"INSERT OR REPLACE INTO zone_telemetry_samples ({','.join(columns)}) "
                f"VALUES ({','.join('?' for _ in columns)})",
                tuple(sample.get(column) for column in columns),
            )
            stats = {"quarantined": 0}
            accepted = 0
            metering = zone.get("metering")
            if isinstance(metering, dict):
                accepted = self.ingest_traffic(
                    zone_id, metering, captured_at_ms, db, stats
                )
            public = {
                key: value for key, value in zone.items()
                if key not in {"api_token", "bedrock_secret", "metering"}
            }
            observability = public.get("observability") or {}
            host = observability.get("host") or {}
            sampled = host.get("sampled_at") or observability.get("sampled_at")
            sampled_ms = None
            if sampled:
                try:
                    sampled_ms = int(datetime.fromisoformat(
                        str(sampled).replace("Z", "+00:00")
                    ).timestamp() * 1000)
                except (TypeError, ValueError):
                    sampled_ms = None
            db.execute(
                """INSERT INTO controller_zone_current
                   (zone_id,collected_at_ms,status,observability_sampled_at_ms,
                    observability_present,metering_present,metering_error,payload_json)
                   VALUES (?,?,?,?,?,?,?,?)
                   ON CONFLICT(zone_id) DO UPDATE SET
                     collected_at_ms=excluded.collected_at_ms,status=excluded.status,
                     observability_sampled_at_ms=excluded.observability_sampled_at_ms,
                     observability_present=excluded.observability_present,
                     metering_present=excluded.metering_present,
                     metering_error=excluded.metering_error,payload_json=excluded.payload_json
                   WHERE excluded.collected_at_ms>=controller_zone_current.collected_at_ms""",
                (zone_id, captured_at_ms, str(zone.get("status") or "connected"),
                 sampled_ms, int(bool(observability)), int(isinstance(metering, dict)),
                 zone.get("metering_error"), json.dumps(public, separators=(",", ":"))),
            )
            db.execute(
                """INSERT INTO agent_telemetry_ingest_cursors
                   (zone_id,instance_id,boot_id,last_sequence,last_captured_at_ms,last_ingested_at_ms)
                   VALUES (?,?,?,?,?,?)
                   ON CONFLICT(zone_id,instance_id,boot_id) DO UPDATE SET
                     last_sequence=excluded.last_sequence,
                     last_captured_at_ms=excluded.last_captured_at_ms,
                     last_ingested_at_ms=excluded.last_ingested_at_ms""",
                (zone_id, instance_id, boot_id, sequence, captured_at_ms, now_ms),
            )
        return {
            "accepted": accepted, "quarantined": stats["quarantined"],
            "duplicate": False, "ack_sequence": sequence,
            "gap": ({"expected": previous_sequence + 1, "received": sequence}
                    if previous_sequence and sequence > previous_sequence + 1 else None),
        }

    def fresh_agent_telemetry_zones(self, since_ms: int) -> set[str]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT DISTINCT zone_id FROM agent_telemetry_ingest_cursors
                   WHERE last_ingested_at_ms>=?""",
                (int(since_ms),),
            ).fetchall()
        return {str(row[0]) for row in rows}

    def current_zones(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM controller_zone_current ORDER BY zone_id"
            ).fetchall()
        result = []
        for row in rows:
            value = json.loads(row["payload_json"])
            value["_collected_at_ms"] = row["collected_at_ms"]
            value["_metering_present"] = bool(row["metering_present"])
            value["_observability_sampled_at_ms"] = row["observability_sampled_at_ms"]
            result.append(value)
        return result

    def telemetry_coverage(self, now_ms: int, stale_after_ms: int) -> dict[str, Any]:
        zones = self.zone_connections()
        current = {str(row.get("zone_id") or row.get("id")): row
                   for row in self.current_zones()}
        groups = {key: [] for key in ("fresh", "stale", "missing", "metering_fresh",
                                      "metering_stale", "metering_missing")}
        for zone in zones:
            zone_id = str(zone.get("zone_id") or zone.get("id"))
            row = current.get(zone_id)
            if not row:
                groups["missing"].append(zone_id)
                groups["metering_missing"].append(zone_id)
                continue
            sampled = int(row.get("_observability_sampled_at_ms") or 0)
            fresh = sampled > 0 and now_ms - sampled <= stale_after_ms
            groups["fresh" if fresh else "stale"].append(zone_id)
            metering = bool(row.get("_metering_present"))
            groups["metering_fresh" if metering and fresh else
                   "metering_stale" if metering else "metering_missing"].append(zone_id)
        return {
            "expected": len(zones),
            **{key: len(value) for key, value in groups.items()},
            "zone_ids": groups,
            "online": len(groups["fresh"]), "total": len(zones),
        }

    def controller_setting(self, key: str, default: Any = None) -> Any:
        with self.connect() as db:
            row = db.execute(
                "SELECT value_json FROM controller_settings WHERE setting_key=?",
                (str(key),),
            ).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value_json"])
        except json.JSONDecodeError:
            return default

    def save_controller_setting(self, key: str, value: Any) -> None:
        with self.connect() as db:
            db.execute(
                """INSERT INTO controller_settings(setting_key,value_json,updated_at)
                   VALUES (?,?,?) ON CONFLICT(setting_key) DO UPDATE SET
                   value_json=excluded.value_json,updated_at=excluded.updated_at""",
                (str(key), json.dumps(value, separators=(",", ":")), utc_now()),
            )

    def delete_controller_setting(self, key: str) -> None:
        with self.connect() as db:
            db.execute(
                "DELETE FROM controller_settings WHERE setting_key=?",
                (str(key),),
            )

    def record_probe_cycle(self, vantage_id: str,
                           cycle: dict[str, Any]) -> dict[str, Any]:
        """Persist reporter lifecycle and derive evidence continuity.

        The reporter's monotonic uptime and sequence are authoritative inside
        one kernel boot. Wall-clock duration is retained only for display and
        legacy compatibility; it never decides whether failures are consecutive.
        """
        key = f"probe_cycle_state:{vantage_id}"
        def cycle_int(name: str) -> int:
            try:
                return int(cycle.get(name) or 0)
            except (TypeError, ValueError, OverflowError):
                return 0

        boot_id = str(cycle.get("boot_id") or "")[:128]
        state = str(cycle.get("cycle_state") or "")[:16]
        sequence = cycle_int("cycle_sequence")
        if not boot_id or sequence < 1 or state not in {
            "started", "running", "completed", "aborted", "idle",
        }:
            return {"version": 0, "accepted": True, "legacy": True,
                    "path_series_contiguous": None}
        with self.connect() as db:
            # Serialize the read/decide/write section across API replicas.
            # PostgreSQL translates this into a transaction-scoped advisory
            # lock; SQLite acquires its immediate writer lock.
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT value_json FROM controller_settings WHERE setting_key=?",
                (key,),
            ).fetchone()
            try:
                previous = json.loads(row["value_json"]) if row else {}
            except (TypeError, json.JSONDecodeError):
                previous = {}
            same_boot = str(previous.get("boot_id") or "") == boot_id
            latest_sequence = int(previous.get("latest_sequence") or 0) if same_boot else 0
            last_completed = int(previous.get("last_completed_sequence") or 0) if same_boot else 0
            last_processed = int(previous.get("last_processed_sequence") or 0) if same_boot else 0
            if state != "completed" and sequence <= last_completed:
                if state == "idle":
                    return {"version": 3, "accepted": True,
                            "reason": "heartbeat_after_completion",
                            "path_series_contiguous": False,
                            "process_evidence": False, "state": previous}
                return {"version": 3, "accepted": False,
                        "reason": "cycle_already_completed",
                        "path_series_contiguous": False, "process_evidence": False}
            if sequence < latest_sequence:
                return {"version": 3, "accepted": False, "reason": "out_of_order",
                        "path_series_contiguous": False, "process_evidence": False}

            duplicate_completion = state == "completed" and sequence <= last_processed
            contiguous = bool(state == "completed" and last_completed > 0
                              and sequence == last_completed + 1)
            durations = list(previous.get("durations_ms") or []) if same_boot else []
            cadences = list(previous.get("cadences_ms") or []) if same_boot else []
            completed_uptime = cycle_int("completed_uptime_ms")
            started_uptime = cycle_int("cycle_started_uptime_ms")
            previous_completed_uptime = (
                int(previous.get("last_completed_uptime_ms") or 0) if same_boot else 0
            )
            if state == "completed" and not duplicate_completion:
                if completed_uptime >= started_uptime > 0:
                    durations.append(completed_uptime - started_uptime)
                if completed_uptime > previous_completed_uptime > 0:
                    cadences.append(completed_uptime - previous_completed_uptime)
                durations = durations[-32:]
                cadences = cadences[-32:]
                last_completed = sequence
                last_processed = sequence
                previous_completed_uptime = completed_uptime

            value = {
                "contract_version": 3, "boot_id": boot_id,
                "latest_sequence": max(latest_sequence, sequence),
                "latest_state": state,
                "cycle_id": str(cycle.get("cycle_id") or f"{boot_id}:{sequence}")[:200],
                "cycle_started_wall_ms": cycle_int("cycle_started_wall_ms"),
                "cycle_started_uptime_ms": started_uptime,
                "reported_wall_ms": cycle_int("reported_wall_ms"),
                "reported_uptime_ms": cycle_int("reported_uptime_ms"),
                "completed_wall_ms": cycle_int("completed_wall_ms"),
                "completed_uptime_ms": completed_uptime,
                "next_cycle_due_uptime_ms": cycle_int("next_cycle_due_uptime_ms"),
                "configs_expected": cycle_int("configs_expected"),
                "configs_completed": cycle_int("configs_completed"),
                "last_completed_sequence": last_completed,
                "last_processed_sequence": last_processed,
                "last_completed_uptime_ms": previous_completed_uptime,
                "durations_ms": durations, "cadences_ms": cadences,
                "received_at_ms": int(time.time() * 1000),
            }
            db.execute(
                """INSERT INTO controller_settings(setting_key,value_json,updated_at)
                   VALUES (?,?,?) ON CONFLICT(setting_key) DO UPDATE SET
                   value_json=excluded.value_json,updated_at=excluded.updated_at""",
                (key, json.dumps(value, separators=(",", ":")), utc_now()),
            )
        return {
            "version": 3, "accepted": not duplicate_completion,
            "duplicate": duplicate_completion,
            "path_series_contiguous": contiguous,
            "process_evidence": state == "completed" and not duplicate_completion,
            "state": value,
        }

    def probe_cycle_state(self, vantage_id: str) -> dict[str, Any]:
        value = self.controller_setting(f"probe_cycle_state:{vantage_id}", {})
        return value if isinstance(value, dict) else {}

    _STORAGE_TABLES = {
        "main": (
            ("scans", "started_at"),
            ("panel_snapshots", None),
            ("nodes", None),
            ("inbounds", None),
            ("hosts", None),
            ("host_inventory_refs", None),
            ("host_inventory_revisions", None),
            ("changes", "created_at"),
            ("zone_telemetry_samples", "collected_at_ms"),
            ("traffic_meter_raw", "collected_at_ms"),
            ("traffic_meter_5m", "bucket_ms"),
            ("traffic_meter_anomalies", "collected_at_ms"),
            ("access_log_minute", "minute_ms"),
            ("access_log_hourly", "hour_ms"),
            ("access_log_hourly_dest", "hour_ms"),
            ("access_log_daily", "day_ms"),
            ("notification_delivery_logs", "created_at"),
            ("certificate_events", "created_at"),
            ("controller_operations", "requested_at"),
            ("controller_operation_events", "created_at"),
            ("reconciliation_jobs", "updated_at"),
            ("probe_vantage_reports", "checked_at_ms"),
            ("probe_subscription_results", "checked_at_ms"),
            ("probe_subscription_latest", "checked_at_ms"),
        ),
        "hop": (("access_log_hop_5s", "bucket_ms"),),
    }

    def refresh_storage_accounting(self) -> dict[str, Any]:
        """Refresh table counters outside request-time health checks.

        This uses planner row estimates and indexed MIN/MAX queries instead of
        ``dbstat`` or full-table counts. The result is cached in a tiny table
        so /healthz remains constant-time even when the database is several
        GiB. Small fresh databases use exact counts until ANALYZE has run.
        """
        measured_at = utc_now()
        measurements: list[tuple[str, str, int, int, str | None, str | None]] = []
        for database_name, specs in self._STORAGE_TABLES.items():
            if self.is_postgres:
                specs = tuple(spec for spec in specs if not spec[0].startswith("access_log_"))
                if not specs:
                    continue
            connector = self.connect_hop if database_name == "hop" else self.connect
            path = self.hop_path if database_name == "hop" else self.path
            with connector() as source:
                statistics: dict[str, int] = {}
                if self.is_postgres:
                    statistics = {
                        str(row[0]): max(0, int(row[1] or 0))
                        for row in source.execute(
                            "SELECT relname,n_live_tup FROM pg_stat_user_tables"
                        )
                    }
                else:
                    try:
                        for row in source.execute("SELECT tbl,stat FROM sqlite_stat1"):
                            try:
                                estimate = int(str(row[1]).split()[0])
                            except (TypeError, ValueError, IndexError):
                                continue
                            statistics[str(row[0])] = max(
                                estimate, statistics.get(str(row[0]), 0)
                            )
                    except sqlite3.OperationalError:
                        pass
                for table_name, time_column in specs:
                    if self.is_postgres and table_name not in statistics:
                        # The control product has dropped legacy VPN tables;
                        # pg_stat_user_tables only lists tables that exist.
                        continue
                    source_table = table_name
                    if time_column:
                        # SQLite's MIN/MAX endpoint optimization applies to
                        # one aggregate at a time. Combining both can scan the
                        # complete multi-million-row index.
                        oldest_row = source.execute(
                            f"SELECT min({time_column}) FROM {source_table}"
                        ).fetchone()
                        newest_row = source.execute(
                            f"SELECT max({time_column}) FROM {source_table}"
                        ).fetchone()
                        oldest = None if oldest_row[0] is None else str(oldest_row[0])
                        newest = None if newest_row[0] is None else str(newest_row[0])
                    else:
                        oldest = newest = None
                    if source_table in statistics:
                        row_count, estimated = statistics[source_table], 1
                    elif path.exists() and path.stat().st_size <= 64 * 1024 * 1024:
                        row_count = int(source.execute(
                            f"SELECT count(*) FROM {source_table}"
                        ).fetchone()[0])
                        estimated = 0
                    else:
                        # Never turn hourly accounting into a full-table scan
                        # merely because ANALYZE has not sampled a new table.
                        row_count, estimated = -1, 1
                    measurements.append(
                        (database_name, table_name, row_count, estimated, oldest, newest)
                    )
        with self.connect() as db:
            db.executemany(
                """INSERT INTO storage_table_stats
                   (database_name,table_name,row_count,row_count_estimated,
                    oldest_value,newest_value,measured_at)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(database_name,table_name) DO UPDATE SET
                     row_count=excluded.row_count,
                     row_count_estimated=excluded.row_count_estimated,
                     oldest_value=excluded.oldest_value,
                     newest_value=excluded.newest_value,
                     measured_at=excluded.measured_at""",
                [(*row, measured_at) for row in measurements],
            )
        return self.storage_accounting()

    def record_storage_retention(self, deletions: dict[str, int]) -> None:
        """Accumulate bounded-retention work without rescanning large tables."""
        now = utc_now()
        clean: list[tuple[str, str, int]] = []
        for identity, count in deletions.items():
            database_name, separator, table_name = str(identity).partition(".")
            value = max(0, int(count or 0))
            if separator and database_name in {"main", "hop"} and table_name:
                clean.append((database_name, table_name, value))
        with self.connect() as db:
            db.executemany(
                """INSERT INTO storage_table_stats
                   (database_name,table_name,row_count,retention_deleted_total,
                    retention_deleted_last,retention_at)
                   VALUES (?,?,0,?,?,?)
                   ON CONFLICT(database_name,table_name) DO UPDATE SET
                     retention_deleted_total=storage_table_stats.retention_deleted_total+
                                             excluded.retention_deleted_total,
                     retention_deleted_last=excluded.retention_deleted_last,
                     retention_at=excluded.retention_at""",
                [(database_name, table_name, count, count, now)
                 for database_name, table_name, count in clean],
            )

    def storage_accounting(self) -> dict[str, Any]:
        with self.connect() as db:
            rows = [dict(row) for row in db.execute(
                """SELECT database_name,table_name,row_count,row_count_estimated,
                          oldest_value,newest_value,
                          retention_deleted_total,retention_deleted_last,measured_at,retention_at
                   FROM storage_table_stats ORDER BY database_name,table_name"""
            )]
        files = {}
        for name, path in (("main", self.path), ("hop", self.hop_path)):
            wal = Path(f"{path}-wal")
            files[name] = {
                "database_bytes": path.stat().st_size if path.exists() else 0,
                "wal_bytes": wal.stat().st_size if wal.exists() else 0,
            }
        measured = max(
            (str(row["measured_at"]) for row in rows if row.get("measured_at")),
            default=None,
        )
        return {"measured_at": measured, "files": files, "tables": rows}

    def prune_event_journals(self, *, notification_days: int = 30,
                             certificate_days: int = 90,
                             panel_evidence_days: int = 30,
                             keep_latest: int = 1000,
                             batch_size: int = 1000) -> dict[str, int]:
        """Bound append-only operator journals while retaining recent context."""
        now = datetime.now(timezone.utc)
        notification_cutoff = (now - timedelta(days=max(1, notification_days))).isoformat()
        certificate_cutoff = (now - timedelta(days=max(1, certificate_days))).isoformat()
        panel_evidence_cutoff = (
            now - timedelta(days=max(1, panel_evidence_days))
        ).isoformat()
        keep = max(100, int(keep_latest))
        limit = max(1, min(int(batch_size), 5000))
        with self.connect() as db:
            notifications = db.execute(
                """DELETE FROM notification_delivery_logs WHERE id IN (
                     SELECT id FROM notification_delivery_logs
                     WHERE created_at<? AND id NOT IN (
                       SELECT id FROM notification_delivery_logs ORDER BY id DESC LIMIT ?
                     ) ORDER BY created_at,id LIMIT ?
                   )""",
                (notification_cutoff, keep, limit),
            ).rowcount
            certificates = db.execute(
                """DELETE FROM certificate_events WHERE id IN (
                     SELECT id FROM certificate_events
                     WHERE created_at<? AND id NOT IN (
                       SELECT id FROM certificate_events ORDER BY id DESC LIMIT ?
                     ) ORDER BY created_at,id LIMIT ?
                   )""",
                (certificate_cutoff, keep, limit),
            ).rowcount
            if db.execute(
                "SELECT 1 FROM information_schema.tables "
                "WHERE table_schema=current_schema() AND table_name='panel_evidence_events'"
            ).fetchone():
                panel_evidence = db.execute(
                    """DELETE FROM panel_evidence_events WHERE id IN (
                         SELECT id FROM panel_evidence_events
                         WHERE created_at<? AND id NOT IN (
                           SELECT id FROM panel_evidence_events ORDER BY id DESC LIMIT ?
                         ) ORDER BY created_at,id LIMIT ?
                       )""",
                    (panel_evidence_cutoff, max(keep, 5000), limit),
                ).rowcount
            else:
                panel_evidence = 0
        return {
            "notification_delivery_logs": int(notifications),
            "certificate_events": int(certificates),
            "panel_evidence_events": int(panel_evidence),
        }

    def prune_inventory(self, *, detailed_hours: int = 72, archive_days: int = 30,
                        batch_size: int = 50) -> dict[str, int]:
        """Bound full inventory history while retaining daily and recent change points."""
        detailed_cutoff = datetime.now(timezone.utc) - timedelta(hours=max(24, detailed_hours))
        archive_cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, archive_days))
        with self.connect() as db:
            if not db.execute(
                "SELECT 1 FROM information_schema.tables "
                "WHERE table_schema=current_schema() AND table_name='scans'"
            ).fetchone():
                return {"scans": 0, "inventory_rows": 0}
            host_inventory.serialize_writes(db, postgres=self.is_postgres)
            if self.is_postgres and db.execute(
                "SELECT 1 FROM controller_settings WHERE setting_key='inventory_host_reclaim'"
            ).fetchone():
                # The conversion verifies each source generation before the
                # shared legacy table can be reclaimed.
                return {"scans": 0, "inventory_rows": 0}
            rows = db.execute(
                """SELECT s.id FROM scans s
                   WHERE s.finished_at IS NOT NULL AND s.started_at < ?
                     AND s.id NOT IN (
                       SELECT max(id) FROM scans WHERE started_at >= ?
                       GROUP BY substr(started_at,1,10)
                     )
                     AND NOT EXISTS (
                       SELECT 1 FROM changes c
                       WHERE c.scan_id=s.id AND c.created_at >= ?
                     )
                     AND s.id NOT IN (SELECT scan_id FROM route_plans)
                     AND s.id NOT IN (SELECT coalesce(source_scan_id,-1) FROM zone_plan_state)
                     AND s.id NOT IN (SELECT coalesce(trigger_scan_id,-1) FROM panel_version_state)
                     AND s.id NOT IN (SELECT coalesce(last_acknowledged_scan_id,-1) FROM panel_version_state)
                     AND s.id NOT IN (SELECT coalesce(source_scan_id,-1) FROM panel_inventory_heads)
                   ORDER BY s.id LIMIT ?""",
                (detailed_cutoff.isoformat(), archive_cutoff.isoformat(),
                 archive_cutoff.isoformat(), max(1, int(batch_size))),
            ).fetchall()
            ids = [int(row[0]) for row in rows]
            if not ids:
                return {"scans": 0, "inventory_rows": 0}
            placeholders = ",".join("?" for _ in ids)
            removed = host_inventory.prune(db, ids)
            for table in (
                "panel_snapshots", "nodes", "inbounds", "hosts", "egress_outbounds",
                "egress_targets", "inbound_egress_bindings", "changes",
            ):
                removed += db.execute(
                    f"DELETE FROM {table} WHERE scan_id IN ({placeholders})", ids
                ).rowcount
            db.execute(f"DELETE FROM scans WHERE id IN ({placeholders})", ids)
        return {"scans": len(ids), "inventory_rows": int(removed)}

    def replace_traffic_meter_catalog(self, zone_id: str, policy_hash: str,
                                      meters: list[dict[str, Any]],
                                      updated_at_ms: int | None = None) -> None:
        """Atomically replace static meter metadata for one policy revision."""
        if not zone_id or not policy_hash:
            raise ValueError("zone_id and policy_hash are required")
        timestamp = int(updated_at_ms if updated_at_ms is not None else time.time() * 1000)
        clean = []
        for meter in meters:
            meter_id = str(meter.get("meter_id") or "")
            if meter_id:
                clean.append((zone_id, policy_hash, meter_id,
                              json.dumps(meter, separators=(",", ":"), sort_keys=True), timestamp))
        with self.connect() as db:
            db.execute(
                "DELETE FROM traffic_meter_catalog WHERE zone_id=? AND policy_hash=?",
                (zone_id, policy_hash),
            )
            db.executemany(
                """INSERT INTO traffic_meter_catalog
                   (zone_id,policy_hash,meter_id,metadata_json,updated_at_ms)
                   VALUES (?,?,?,?,?)""",
                clean,
            )
            db.execute(
                "DELETE FROM traffic_meter_catalog WHERE zone_id=? AND policy_hash<>?",
                (zone_id, policy_hash),
            )

    def traffic_meter_catalog(self, zone_id: str, policy_hash: str) -> dict[str, dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT meter_id,metadata_json FROM traffic_meter_catalog
                   WHERE zone_id=? AND policy_hash=?""",
                (zone_id, policy_hash),
            ).fetchall()
        return {str(row["meter_id"]): json.loads(row["metadata_json"]) for row in rows}

    def prune_traffic(self, raw_before_ms: int, rollup_before_ms: int,
                      batch_size: int = 5000) -> tuple[int, int]:
        limit = max(1, int(batch_size))
        with self.connect() as db:
            raw = db.execute(
                """DELETE FROM traffic_meter_raw WHERE rowid IN
                   (SELECT rowid FROM traffic_meter_raw WHERE collected_at_ms < ?
                    ORDER BY collected_at_ms LIMIT ?)""", (raw_before_ms, limit)
            ).rowcount
            rollup = db.execute(
                """DELETE FROM traffic_meter_5m WHERE rowid IN
                   (SELECT rowid FROM traffic_meter_5m WHERE bucket_ms < ?
                    ORDER BY bucket_ms LIMIT ?)""", (rollup_before_ms, limit)
            ).rowcount
            db.execute(
                """DELETE FROM traffic_meter_anomalies WHERE rowid IN
                   (SELECT rowid FROM traffic_meter_anomalies WHERE collected_at_ms < ?
                    ORDER BY collected_at_ms LIMIT ?)""",
                (int(time.time() * 1000) - 30 * 86_400_000, limit),
            )
        return int(raw), int(rollup)

    @staticmethod
    def _default_access_log_settings() -> dict[str, Any]:
        return {
            "enabled": True,
            "retention_hours": 24,
            "controller_quota_bytes": 768 * 1024 * 1024,
            "agent_spool_bytes": 128 * 1024 * 1024,
            "batch_events": 1000,
            "flush_interval_seconds": 5,
            # Exact per-connection NAT tuples are a transient correlation
            # buffer, not historical telemetry.  Aggregated access records
            # continue to follow retention_hours.
            "hop_raw_minutes": 10,
            "evidence_enabled": True,
            "evidence_retention_hours": 72,
            "evidence_max_rows": 1_000_000,
        }

    def access_log_settings(self) -> dict[str, Any]:
        value = self._default_access_log_settings()
        with self.connect() as db:
            row = db.execute(
                "SELECT value_json,updated_at FROM controller_settings WHERE setting_key=?",
                ("access_logs",),
            ).fetchone()
        if row:
            try:
                saved = json.loads(row["value_json"])
                if isinstance(saved, dict):
                    value.update(saved)
            except (TypeError, json.JSONDecodeError):
                pass
            value["updated_at"] = row["updated_at"]
        else:
            value["updated_at"] = None
        return value

    def save_access_log_settings(self, data: dict[str, Any]) -> dict[str, Any]:
        current = self.access_log_settings()
        value = {
            "evidence_enabled": bool(data.get("evidence_enabled", current["evidence_enabled"])),
            "evidence_retention_hours": int(data.get("evidence_retention_hours", current["evidence_retention_hours"])),
            "evidence_max_rows": int(data.get("evidence_max_rows", current["evidence_max_rows"])),
            "enabled": bool(data.get("enabled", current["enabled"])),
            "retention_hours": int(data.get("retention_hours", current["retention_hours"])),
            "controller_quota_bytes": int(data.get(
                "controller_quota_bytes", current["controller_quota_bytes"]
            )),
            "agent_spool_bytes": int(data.get(
                "agent_spool_bytes", current["agent_spool_bytes"]
            )),
            "batch_events": int(data.get("batch_events", current["batch_events"])),
            "flush_interval_seconds": int(data.get(
                "flush_interval_seconds", current["flush_interval_seconds"]
            )),
            "hop_raw_minutes": int(data.get(
                "hop_raw_minutes", current["hop_raw_minutes"]
            )),
        }
        if not 1 <= value["evidence_retention_hours"] <= 168:
            raise ValueError("evidence_retention_hours must be between 1 and 168")
        if not 1000 <= value["evidence_max_rows"] <= 10_000_000:
            raise ValueError("evidence_max_rows must be between 1000 and 10000000")
        if not 1 <= value["retention_hours"] <= 168:
            raise ValueError("retention_hours must be between 1 and 168")
        if not 64 * 1024**2 <= value["controller_quota_bytes"] <= 4 * 1024**3:
            raise ValueError("controller_quota_bytes must be between 64 MiB and 4 GiB")
        if not 16 * 1024**2 <= value["agent_spool_bytes"] <= 512 * 1024**2:
            raise ValueError("agent_spool_bytes must be between 16 MiB and 512 MiB")
        if not 50 <= value["batch_events"] <= 2000:
            raise ValueError("batch_events must be between 50 and 2000")
        if not 1 <= value["flush_interval_seconds"] <= 30:
            raise ValueError("flush_interval_seconds must be between 1 and 30")
        if not 5 <= value["hop_raw_minutes"] <= 120:
            raise ValueError("hop_raw_minutes must be between 5 and 120")
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO controller_settings(setting_key,value_json,updated_at)
                   VALUES (?,?,?) ON CONFLICT(setting_key) DO UPDATE SET
                   value_json=excluded.value_json,updated_at=excluded.updated_at""",
                ("access_logs", json.dumps(value, separators=(",", ":"), sort_keys=True), now),
            )
        return {**value, "updated_at": now}

    @staticmethod
    def _access_destination_network(destination: str) -> str:
        value = destination.strip().strip("[]").lower()
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return "dns:" + value[:253]
        prefix = 24 if address.version == 4 else 48
        return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))

    def ingest_access_log_batch(self, zone_id: str, instance_id: str, boot_id: str,
                                events: list[dict[str, Any]], first_sequence: int,
                                last_sequence: int, received_at_ms: int, *, allow_empty: bool = False) -> dict[str, Any]:
        """Deduplicate one ordered agent batch and atomically add minute counters."""
        if (not events and not allow_empty) or first_sequence <= 0 or last_sequence < first_sequence:
            raise ValueError("invalid or empty access-log batch")
        for attempt in range(3):
            try:
                return self._ingest_access_log_batch(
                    zone_id, instance_id, boot_id, events, first_sequence, last_sequence, received_at_ms
                )
            except Exception as exc:
                # PostgreSQL has rolled back the cursor and all aggregates.
                # Re-enter the transaction so retries still pass deduplication.
                if not self.is_postgres or getattr(exc, "sqlstate", None) != "40P01" or attempt == 2:
                    raise
                logging.getLogger(__name__).warning(
                    "retrying access log transaction after deadlock zone_id=%s sequence=%s",
                    zone_id, last_sequence,
                )
                time.sleep(0.05 * (2 ** attempt))

    def ingest_access_log_group(self, batches: list[tuple]) -> None:
        """Commit up to two ordered batches from one stream together."""
        if self.is_postgres:
            raise RuntimeError("PostgreSQL access replay is retired")
        if not 1 <= len(batches) <= 2 or any(b[:3] != batches[0][:3] for b in batches):
            raise ValueError("invalid access log write group")
        if len(batches) == 2 and batches[0][5] >= batches[1][4]:
            raise ValueError("overlapping access log write group")

        settings = self.access_log_settings()
        hops = []
        reservations = []
        with self.connect() as db:
            for batch in batches:
                self._ingest_access_log_batch(*batch, connection=db, settings=settings,
                                              deferred_hops=hops, reservations=reservations)
            access_evidence.reserve(db, sum(reservations), int(settings["evidence_max_rows"]))
        for args in hops:
            self._write_access_hops(*args)

    def _ingest_access_log_batch(self, zone_id: str, instance_id: str, boot_id: str,
                                 events: list[dict[str, Any]], first_sequence: int,
                                 last_sequence: int, received_at_ms: int, *, connection=None,
                                 settings=None, deferred_hops=None, reservations=None) -> dict[str, Any]:
        if self.is_postgres:
            raise RuntimeError("PostgreSQL access replay is retired")
        evidence_settings = self.access_log_settings() if settings is None else settings
        evidence_enabled = evidence_settings["evidence_enabled"]
        evidence_inserted = 0
        with (self.connect() if connection is None else nullcontext(connection)) as db:
            if self.is_postgres:
                # Blue/green replicas can briefly receive retries at the same
                # time. Serialize only this node's cursor across processes;
                # unrelated nodes remain fully concurrent.
                db.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(?))",
                    (f"o3-access:{zone_id}:{instance_id}:{boot_id}",),
                )
            row = db.execute(
                """SELECT last_sequence FROM access_log_ingest_cursors
                   WHERE zone_id=? AND instance_id=? AND boot_id=?""",
                (zone_id, instance_id, boot_id),
            ).fetchone()
            previous = int(row[0]) if row else 0
            if last_sequence <= previous:
                return {"accepted": 0, "duplicate": True, "ack_sequence": previous, "gap": None}
            gap = None
            if first_sequence > previous + 1:
                gap = {"first": previous + 1, "last": first_sequence - 1}
                db.execute(
                    """INSERT INTO access_log_gaps
                       (zone_id,instance_id,boot_id,first_missing_sequence,
                        last_missing_sequence,observed_at_ms) VALUES (?,?,?,?,?,?)""",
                    (zone_id, instance_id, boot_id, gap["first"], gap["last"], received_at_ms),
                )
            counters: dict[tuple[Any, ...], list[int]] = {}
            hop_counters: dict[tuple[Any, ...], list[int]] = {}
            known_zone_ips = {
                str(value).strip().lower()
                for zone in db.execute(
                    "SELECT address,observed_ipv4 FROM o3_zones WHERE enabled=1"
                ).fetchall()
                for value in zone
                if value and not str(value).startswith(("http://", "https://"))
            }
            accepted = 0
            if evidence_enabled:
                from .nat_lifetimes import persist_batch
                nat_events=[event for event in events if event.get('kind')=='conntrack_nat'
                            and previous < int(event.get('sequence') or 0) <= last_sequence]
                evidence_inserted += persist_batch(db,zone_id,instance_id,boot_id,nat_events)
                evidence_inserted += access_evidence.persist_batch(
                    db, zone_id, instance_id, boot_id,
                    [event for event in events if previous < int(event.get('sequence') or 0) <= last_sequence],
                    received_at_ms)
            for event in events:
                sequence = int(event.get("sequence") or 0)
                if sequence <= previous or sequence > last_sequence:
                    continue
                accepted += 1
                if event.get('kind') in ('conntrack_nat', 'xray_socket_open', 'xray_capture_gap'):
                    continue  # Evidence supplements access logs; never duplicate counters.
                source_port = int(event.get("source_port") or 0)
                outcome = str(event.get("outcome") or "accepted")[:16].lower()
                # Schema-2 agents emitted one edge_attempt per ephemeral
                # client source port.  Those events duplicate the richer NAT
                # tuple and can make a single upload contain hundreds of
                # thousands of rows.  Schema-4 agents emit compact pre-auth
                # counters with source_port=0, which remain useful.
                if outcome == "edge_attempt" and source_port:
                    continue
                observed = int(event["observed_at_ms"])
                hour = observed - observed % 3_600_000
                destination = str(event.get("destination") or "")[:253].lower()
                key = (
                    hour, zone_id, str(event.get("panel_id") or "")[:63],
                    str(event.get("container_name") or "")[:63],
                    str(event.get("user_key") or "")[:255],
                    str(event.get("inbound_tag") or "")[:255],
                    str(event.get("source_ip") or "")[:64], destination,
                    self._access_destination_network(destination),
                    int(event.get("destination_port") or 0),
                    str(event.get("network") or "tcp")[:8].lower(),
                    outcome,
                )
                value = counters.setdefault(key, [0, observed, observed])
                value[0] += max(1, int(event.get("count") or 1))
                value[1] = min(value[1], observed)
                value[2] = max(value[2], observed)
                source_ip = str(event.get("source_ip") or "")[:64].lower()
                public_port = int(event.get("public_port") or 0)
                translated_source_port = int(event.get("translated_source_port") or 0)
                # Preserve high-cardinality tuples only when they can explain
                # an O3 hop.  A nat_mapping already contains the original
                # client tuple, public ingress port, translated source port,
                # and backend destination, so retaining the separate
                # edge_attempt tuple would duplicate every new connection.
                # The low-cardinality minute table above still accounts for
                # edge_attempt totals.
                if (source_port or public_port) and (
                    outcome == "nat_mapping"
                    or (source_ip in known_zone_ips and source_port % 64 == 0)
                ):
                    hop_key = (
                        observed - observed % 5_000, zone_id,
                        str(event.get("panel_id") or "")[:63],
                        str(event.get("container_name") or "")[:63],
                        str(event.get("user_key") or "")[:255],
                        str(event.get("inbound_tag") or "")[:255],
                        source_ip, source_port, public_port, translated_source_port, destination,
                        int(event.get("destination_port") or 0),
                        str(event.get("network") or "tcp")[:8].lower(), outcome,
                    )
                    hop_value = hop_counters.setdefault(hop_key, [0, observed, observed])
                    hop_value[0] += max(1, int(event.get("count") or 1))
                    hop_value[1] = min(hop_value[1], observed)
                    hop_value[2] = max(hop_value[2], observed)
            destination_table = self._access_dest_table()
            db.executemany(
                f"""INSERT INTO {destination_table}
                   (hour_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                    source_ip,destination,destination_network,destination_port,network,outcome,
                    connection_count,first_seen_ms,last_seen_ms)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(hour_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                     source_ip,destination,destination_network,destination_port,network,outcome)
                   DO UPDATE SET
                     connection_count={destination_table}.connection_count+excluded.connection_count,
                     first_seen_ms=min({destination_table}.first_seen_ms,excluded.first_seen_ms),
                     last_seen_ms=max({destination_table}.last_seen_ms,excluded.last_seen_ms)""",
                [key + tuple(value) for key, value in counters.items()],
            )
            panel_counters: dict[tuple[int, str], list[int]] = {}
            panel_users: set[tuple[int, str, str]] = set()
            panel_sources: set[tuple[int, str, str]] = set()
            for key, value in counters.items():
                hour, panel_id = int(key[0]), str(key[2])
                user_key, source_ip, outcome = str(key[4]), str(key[6]), str(key[11])
                count, first_seen, last_seen = map(int, value)
                aggregate = panel_counters.setdefault(
                    (hour, panel_id), [0, 0, 0, first_seen, last_seen]
                )
                aggregate[0] += count
                aggregate[1] += count if not user_key else 0
                aggregate[2] += count if outcome == "edge_attempt" else 0
                aggregate[3] = min(aggregate[3], first_seen)
                aggregate[4] = max(aggregate[4], last_seen)
                if user_key:
                    panel_users.add((hour, panel_id, user_key))
                if source_ip:
                    panel_sources.add((hour, panel_id, source_ip))
            db.executemany(
                """INSERT INTO access_log_panel_hourly
                   (hour_ms,panel_id,connection_count,unknown_connections,
                    edge_attempts,first_seen_ms,last_seen_ms)
                   VALUES (?,?,?,?,?,?,?) ON CONFLICT(hour_ms,panel_id) DO UPDATE SET
                     connection_count=access_log_panel_hourly.connection_count+excluded.connection_count,
                     unknown_connections=access_log_panel_hourly.unknown_connections+excluded.unknown_connections,
                     edge_attempts=access_log_panel_hourly.edge_attempts+excluded.edge_attempts,
                     first_seen_ms=min(access_log_panel_hourly.first_seen_ms,excluded.first_seen_ms),
                     last_seen_ms=max(access_log_panel_hourly.last_seen_ms,excluded.last_seen_ms)""",
                [key + tuple(panel_counters[key]) for key in sorted(panel_counters)],
            )
            db.executemany(
                """INSERT OR IGNORE INTO access_log_panel_user_hourly
                   (hour_ms,panel_id,user_key) VALUES (?,?,?)""",
                sorted(panel_users),
            )
            db.executemany(
                """INSERT OR IGNORE INTO access_log_panel_source_hourly
                   (hour_ms,panel_id,source_ip) VALUES (?,?,?)""",
                sorted(panel_sources),
            )
            db.execute(
                """INSERT INTO access_log_ingest_cursors
                   (zone_id,instance_id,boot_id,last_sequence,last_received_at_ms)
                   VALUES (?,?,?,?,?) ON CONFLICT(zone_id,instance_id,boot_id) DO UPDATE SET
                   last_sequence=max(access_log_ingest_cursors.last_sequence,excluded.last_sequence),
                   last_received_at_ms=excluded.last_received_at_ms""",
                (zone_id, instance_id, boot_id, last_sequence, received_at_ms),
            )
            if reservations is None:
                access_evidence.reserve(db, evidence_inserted,
                                        int(evidence_settings["evidence_max_rows"]))
            else:
                reservations.append(evidence_inserted)
        if hop_counters:
            args = (hop_counters, zone_id, instance_id, boot_id, first_sequence, last_sequence)
            if deferred_hops is None:
                self._write_access_hops(*args)
            else:
                deferred_hops.append(args)
        return {"accepted": accepted, "duplicate": False,
                "ack_sequence": last_sequence, "gap": gap}

    def _write_access_hops(self, hop_counters, zone_id, instance_id, boot_id,
                           first_sequence, last_sequence) -> None:
        # Correlation samples are explicitly best-effort and short-lived. They
        # use a separate writer so a slow tuple index can never delay the
        # durable aggregate/cursor transaction above or cause agent retries.
        try:
            with self.connect_hop() as hop:
                hop.executemany(
                    """INSERT INTO access_log_hop_5s
                       (bucket_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                        source_ip,source_port,public_port,translated_source_port,
                        destination,destination_port,network,outcome,
                        connection_count,first_seen_ms,last_seen_ms)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(
                         bucket_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                         source_ip,source_port,public_port,translated_source_port,
                         destination,destination_port,network,outcome
                       ) DO UPDATE SET
                         connection_count=access_log_hop_5s.connection_count+excluded.connection_count,
                         first_seen_ms=min(access_log_hop_5s.first_seen_ms,excluded.first_seen_ms),
                         last_seen_ms=max(access_log_hop_5s.last_seen_ms,excluded.last_seen_ms)""",
                    [key + tuple(value) for key, value in hop_counters.items()],
                )
        except Exception:
            logging.getLogger(__name__).exception(
                "access hop evidence write failed zone_id=%s instance_id=%s "
                "boot_id=%s first_sequence=%s last_sequence=%s",
                zone_id, instance_id, boot_id, first_sequence, last_sequence)

    def compile_access_logs(self, now_ms: int | None = None,
                            retention_hours: int | None = None,
                            check_quota: bool = True) -> dict[str, int | bool]:
        """Fold closed minute buckets into hourly/daily rows and enforce retention."""
        if self.is_postgres:
            raise RuntimeError("PostgreSQL access log compilation is retired")
        now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        settings = self.access_log_settings()
        retention_hours = int(retention_hours or settings["retention_hours"])
        minute_ms, hour_ms, day_ms = 60_000, 3_600_000, 86_400_000
        closed_minute = ((now_ms - 5 * minute_ms) // minute_ms) * minute_ms
        closed_hour = ((now_ms - 5 * 60_000) // hour_ms) * hour_ms
        closed_day = ((now_ms - 15 * 60_000) // day_ms) * day_ms
        cutoff = now_ms - retention_hours * hour_ms
        hop_cutoff = now_ms - int(settings["hop_raw_minutes"]) * minute_ms
        compiled_minutes = compiled_hours = compiled_days = removed = quota_removed = 0
        processed_rows = 0
        destination_table = self._access_dest_table()
        destination_sources = self._access_dest_sources()

        if self.is_postgres:
            with self.connect() as db:
                self._ensure_access_dest_partitions(db, now_ms=now_ms)

        # Fold a small number of closed minute buckets at a time. At steady
        # state this is one bucket per pass, avoiding the former top-of-hour
        # transaction that grouped and deleted more than a million rows while
        # holding SQLite's only writer slot.
        with self.connect() as db:
            row = db.execute(
                """SELECT min(minute_ms) FROM access_log_minute
                   WHERE minute_ms < ?""",
                (closed_minute,),
            ).fetchone()
            minutes = [int(row[0])] if row and row[0] is not None else []
        for bucket in minutes:
            hour = (bucket // hour_ms) * hour_ms
            with self.connect() as db:
                db.execute(
                    f"""INSERT INTO {destination_table}
                       (hour_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                        source_ip,destination,destination_network,destination_port,network,outcome,
                        connection_count,first_seen_ms,last_seen_ms)
                       SELECT ?,zone_id,panel_id,container_name,user_key,inbound_tag,
                              source_ip,destination,destination_network,destination_port,network,outcome,
                              connection_count,first_seen_ms,last_seen_ms
                       FROM access_log_minute WHERE minute_ms=?
                       ORDER BY zone_id,panel_id,container_name,user_key,inbound_tag,
                                source_ip,destination,destination_network,destination_port,
                                network,outcome
                       LIMIT 100
                       ON CONFLICT(hour_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                         source_ip,destination,destination_network,destination_port,network,outcome)
                       DO UPDATE SET
                         connection_count={destination_table}.connection_count+excluded.connection_count,
                         first_seen_ms=min({destination_table}.first_seen_ms,excluded.first_seen_ms),
                         last_seen_ms=max({destination_table}.last_seen_ms,excluded.last_seen_ms)""",
                    (hour, bucket),
                )
                chunk_removed = db.execute(
                    """DELETE FROM access_log_minute WHERE
                       (minute_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                        source_ip,destination,destination_network,destination_port,network,outcome)
                       IN (SELECT minute_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                                  source_ip,destination,destination_network,destination_port,network,outcome
                           FROM access_log_minute WHERE minute_ms=?
                           ORDER BY zone_id,panel_id,container_name,user_key,inbound_tag,
                                    source_ip,destination,destination_network,destination_port,
                                    network,outcome LIMIT 100)""",
                    (bucket,),
                ).rowcount
                remaining = db.execute(
                    "SELECT 1 FROM access_log_minute WHERE minute_ms=? LIMIT 1", (bucket,)
                ).fetchone()
            removed += chunk_removed
            processed_rows += chunk_removed
            if remaining is None:
                compiled_minutes += 1

        # Finalize user-level summaries only after every minute in that hour
        # has moved to the compact destination table.
        # DISTINCT/NOT EXISTS over this table scanned every destination row on
        # every pass (nearly two million in production), even when every hour
        # was already finalized. Walk the small, retention-bounded set of hour
        # keys through indexed MAX lookups instead. Each step jumps directly to
        # the preceding key without visiting the rows within an hour.
        with self.connect() as db:
            hours: list[int] = []
            cursor = int(closed_hour)
            max_hour_keys = max(48, retention_hours + 4)
            for _ in range(max_hour_keys):
                if self.is_postgres:
                    row = db.execute(
                        "SELECT max(hour_ms) FROM access_log_hourly_dest_v2 WHERE hour_ms<?",
                        (cursor,),
                    ).fetchone()
                else:
                    row = db.execute(
                        "SELECT max(hour_ms) FROM access_log_hourly_dest WHERE hour_ms<?",
                        (cursor,),
                    ).fetchone()
                if not row or row[0] is None:
                    break
                bucket = int(row[0])
                if bucket < 0:
                    break
                cursor = bucket
                summarized = db.execute(
                    "SELECT 1 FROM access_log_hourly WHERE hour_ms=? LIMIT 1", (bucket,)
                ).fetchone()
                pending_minute = db.execute(
                    """SELECT 1 FROM access_log_minute
                       WHERE minute_ms>=? AND minute_ms<? LIMIT 1""",
                    (bucket, bucket + hour_ms),
                ).fetchone()
                if summarized is None and pending_minute is None:
                    hours.append(bucket)
                    if len(hours) >= 4:
                        break
            hours.sort()
        for bucket in hours:
            with self.connect() as db:
                db.execute(
                    f"""INSERT INTO access_log_hourly
                       (hour_ms,zone_id,panel_id,user_key,inbound_tag,connection_count,
                        unique_client_ips,unique_destinations,unique_destination_networks,
                        accepted_count,rejected_count,first_seen_ms,last_seen_ms)
                       SELECT ?,zone_id,panel_id,user_key,inbound_tag,sum(connection_count),
                              count(DISTINCT source_ip),count(DISTINCT destination),
                              count(DISTINCT destination_network),
                              sum(CASE WHEN outcome='accepted' THEN connection_count ELSE 0 END),
                              sum(CASE WHEN outcome='rejected' THEN connection_count ELSE 0 END),
                              min(first_seen_ms),max(last_seen_ms)
                       FROM {destination_sources}
                       WHERE hour_ms=?
                       GROUP BY zone_id,panel_id,user_key,inbound_tag""",
                    (bucket, bucket),
                )
            compiled_hours += 1

        with self.connect() as db:
            days = [int(row[0]) for row in db.execute(
                """SELECT DISTINCT (h.hour_ms / ?) * ? AS day_ms
                   FROM access_log_hourly h WHERE h.hour_ms < ?
                     AND NOT EXISTS (SELECT 1 FROM access_log_daily d
                                     WHERE d.day_ms=(h.hour_ms / ?) * ?)
                   ORDER BY day_ms LIMIT 7""",
                (day_ms, day_ms, closed_day, day_ms, day_ms),
            ).fetchall()]
        for bucket in days:
            with self.connect() as db:
                db.execute(
                    """INSERT INTO access_log_daily
                       (day_ms,zone_id,panel_id,user_key,inbound_tag,connection_count,
                        accepted_count,rejected_count,peak_hour_client_ips,
                        peak_hour_destinations,peak_hour_destination_networks,
                        first_seen_ms,last_seen_ms)
                       SELECT ?,zone_id,panel_id,user_key,inbound_tag,sum(connection_count),
                              sum(accepted_count),sum(rejected_count),max(unique_client_ips),
                              max(unique_destinations),max(unique_destination_networks),
                              min(first_seen_ms),max(last_seen_ms)
                       FROM access_log_hourly WHERE hour_ms>=? AND hour_ms<?
                       GROUP BY zone_id,panel_id,user_key,inbound_tag""",
                    (bucket, bucket, bucket + day_ms),
                )
            compiled_days += 1

        # Retention writes commit before the optional full logical-size scan;
        # the latter is read-only and must not monopolize SQLite's writer slot.
        # Tuple retention has its own WAL/writer and therefore cannot block
        # control-plane writes even on slow disks.
        with self.connect_hop() as hop:
            removed += hop.execute(
                """DELETE FROM access_log_hop_5s WHERE
                   (bucket_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                    source_ip,source_port,public_port,translated_source_port,
                    destination,destination_port,network,outcome)
                   IN (SELECT bucket_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                              source_ip,source_port,public_port,translated_source_port,
                              destination,destination_port,network,outcome
                       FROM access_log_hop_5s WHERE bucket_ms<?
                       ORDER BY bucket_ms LIMIT 1000)""", (hop_cutoff,)
            ).rowcount
        with self.connect() as db:
            dropped_partitions = self._drop_expired_access_dest_partitions(db, cutoff)
            # Retention is intentionally incremental. Large, unbounded DELETEs
            # monopolize SQLite's only writer and used to make unrelated API
            # requests appear hung under a busy access-log workload.
            retention = (
                ("access_log_minute", "minute_ms", "minute_ms,zone_id,panel_id,container_name,user_key,inbound_tag,source_ip,destination,destination_network,destination_port,network,outcome"),
                ("access_log_hourly", "hour_ms", "hour_ms,zone_id,panel_id,user_key,inbound_tag"),
                ("access_log_panel_hourly", "hour_ms", "hour_ms,panel_id"),
                ("access_log_panel_user_hourly", "hour_ms", "hour_ms,panel_id,user_key"),
                ("access_log_panel_source_hourly", "hour_ms", "hour_ms,panel_id,source_ip"),
                ("access_log_daily", "day_ms", "day_ms,zone_id,panel_id,user_key,inbound_tag"),
            )
            if not self.is_postgres:
                retention = (
                    retention[:1]
                    + (("access_log_hourly_dest", "hour_ms", "hour_ms,zone_id,panel_id,container_name,user_key,inbound_tag,source_ip,destination,destination_network,destination_port,network,outcome"),)
                    + retention[1:]
                )
            for table, timestamp, keys in retention:
                limit = 5_000
                removed += db.execute(
                    f"DELETE FROM {table} WHERE ({keys}) IN "
                    f"(SELECT {keys} FROM {table} WHERE {timestamp}<? "
                    f"ORDER BY {timestamp} LIMIT {limit})", (cutoff,),
                ).rowcount
            if self.is_postgres:
                # The oldest retained partition can straddle the exact cutoff;
                # trim only that small boundary while complete days disappear
                # through the metadata-only drop above.
                removed += db.execute(
                    """DELETE FROM access_log_hourly_dest_v2 WHERE hour_ms<? AND ctid IN
                       (SELECT ctid FROM access_log_hourly_dest_v2
                        WHERE hour_ms<? ORDER BY hour_ms LIMIT 20000)""",
                    (cutoff, cutoff),
                ).rowcount
            removed += db.execute(
                """DELETE FROM access_log_gaps WHERE id IN
                   (SELECT id FROM access_log_gaps WHERE observed_at_ms<?
                    ORDER BY observed_at_ms LIMIT 5000)""", (cutoff,),
            ).rowcount

        if check_quota:
            # A logical SUM(length(...)) over the multi-million-row destination
            # table used to run here.  Besides burning a core for minutes, that
            # made the worker fail readiness while it was otherwise healthy.
            # Advance the previous conservative estimate by database-file
            # growth instead.  Retention/quota deletes reduce the estimate
            # below, while unrelated database growth merely makes the guard
            # stricter (never less safe).
            with self.connect() as db:
                storage_bytes, database_bytes = self._cached_access_log_storage_bytes(db)
            if storage_bytes > int(settings["controller_quota_bytes"]):
                with self.connect() as db:
                    quota_removed, storage_bytes = self._enforce_access_log_quota(
                        db, int(settings["controller_quota_bytes"]), storage_bytes
                    )
        else:
            with self.connect() as db:
                # Reuse the last full estimate. Walking every high-cardinality
                # access row merely to recompute size made an otherwise empty
                # minute pass expensive under production traffic.
                row = db.execute(
                    "SELECT details FROM worker_health WHERE worker='access-log-compiler'"
                ).fetchone()
            try:
                storage_bytes = int(json.loads(row[0]).get("storage_bytes", 0)) if row else 0
            except (TypeError, ValueError, json.JSONDecodeError):
                storage_bytes = 0
            database_bytes = int(self.database_storage()["database_bytes"])
        with self.connect() as db:
            evidence_report = access_evidence.prune(
                db, now_ms=now_ms, retention_hours=int(settings["evidence_retention_hours"]),
                max_rows=int(settings["evidence_max_rows"]), check_quota=True,
                skip_locked=self.is_postgres)
        counters = self.refresh_operational_counters()
        return {**evidence_report, "processed_rows": processed_rows, "compiled_minutes": compiled_minutes,
                "compiled_hours": compiled_hours, "compiled_days": compiled_days,
                "removed_rows": int(removed), "quota_removed_rows": int(quota_removed),
                "storage_bytes": int(storage_bytes), "database_bytes": int(database_bytes),
                "quota_checked": bool(check_quota),
                "dropped_partitions": int(dropped_partitions),
                "estimated_rows": counters.get("rows", {})}

    def _cached_access_log_storage_bytes(
        self, db: sqlite3.Connection,
    ) -> tuple[int, int]:
        """Return an O(1), conservative access-log size estimate.

        The last exact estimate is retained for upgrades from older releases.
        Between checks we add positive main-database growth.  SQLite file reuse
        or unrelated writes can overestimate access-log usage, which is safe for
        a hard quota; the bounded deletion path corrects that estimate without a
        full b-tree walk.
        """
        row = db.execute(
            "SELECT details FROM worker_health WHERE worker='access-log-compiler'"
        ).fetchone()
        try:
            details = json.loads(row[0]) if row else {}
        except (TypeError, json.JSONDecodeError):
            details = {}
        previous = max(0, int(details.get("storage_bytes") or 0))
        previous_database = max(0, int(details.get("database_bytes") or 0))
        database_bytes = int(self.database_storage()["database_bytes"])
        growth = max(0, database_bytes - previous_database) if previous_database else 0
        return previous + growth, database_bytes

    @staticmethod
    def _access_log_storage_bytes(db: sqlite3.Connection) -> int:
        # dbstat traverses every b-tree in the shared controller database even
        # when filtered by name. On a multi-gigabyte inventory DB that made an
        # empty access-log maintenance pass take seconds. These deliberately
        # conservative row estimates cover table and index key overhead while
        # touching only the bounded access tables themselves.
        queries = (
            """SELECT coalesce(sum(256 + length(zone_id)+length(panel_id)+
                       length(container_name)+length(user_key)+length(inbound_tag)+
                       length(source_ip)+length(destination)+length(destination_network)+
                       length(network)+length(outcome)),0) FROM access_log_minute""",
            """SELECT coalesce(sum(192 + length(zone_id)+length(panel_id)+
                       length(user_key)+length(inbound_tag)),0) FROM access_log_hourly""",
            """SELECT coalesce(sum(256 + length(zone_id)+length(panel_id)+
                       length(container_name)+length(user_key)+length(inbound_tag)+
                       length(source_ip)+length(destination)+length(destination_network)+
                       length(network)+length(outcome)),0) FROM access_log_hourly_dest""",
            """SELECT coalesce(sum(160 + length(zone_id)+length(panel_id)+
                       length(user_key)+length(inbound_tag)),0) FROM access_log_daily""",
            "SELECT count(*) * 128 FROM access_log_ingest_cursors",
            "SELECT count(*) * 96 FROM access_log_gaps",
            "SELECT count(*) * 96 FROM access_log_panel_hourly",
            "SELECT count(*) * 96 FROM access_log_panel_user_hourly",
            "SELECT count(*) * 96 FROM access_log_panel_source_hourly",
        )
        return sum(int(db.execute(query).fetchone()[0] or 0) for query in queries)

    def _enforce_access_log_quota(self, db: sqlite3.Connection, quota_bytes: int,
                                  storage_bytes: int | None = None) -> tuple[int, int]:
        """Bound access-log b-trees without vacuuming the shared controller DB.

        Freed pages remain reusable by SQLite, avoiding disruptive VACUUM runs.
        Minute detail is discarded first, followed by hourly and daily summaries.
        """
        current = (self._access_log_storage_bytes(db)
                   if storage_bytes is None else int(storage_bytes))
        if quota_bytes <= 0 or current <= quota_bytes:
            return 0, current
        target = int(quota_bytes * 0.9)
        keys = {
            "access_log_minute": (
                "minute_ms,zone_id,panel_id,container_name,user_key,inbound_tag,"
                "source_ip,destination,destination_network,destination_port,network,outcome"
            ),
            "access_log_hourly_dest": (
                "hour_ms,zone_id,panel_id,container_name,user_key,inbound_tag,"
                "source_ip,destination,destination_network,destination_port,network,outcome"
            ),
            "access_log_hourly": "hour_ms,zone_id,panel_id,user_key,inbound_tag",
            "access_log_panel_hourly": "hour_ms,panel_id",
            "access_log_panel_user_hourly": "hour_ms,panel_id,user_key",
            "access_log_panel_source_hourly": "hour_ms,panel_id,source_ip",
            "access_log_daily": "day_ms,zone_id,panel_id,user_key,inbound_tag",
        }
        if self.is_postgres:
            keys.pop("access_log_hourly_dest", None)
            keys = {
                "access_log_minute": keys.pop("access_log_minute"),
                "access_log_hourly_dest_v2": (
                    "hour_ms,zone_id,panel_id,container_name,user_key,inbound_tag,"
                    "source_ip,destination,destination_network,destination_port,network,outcome"
                ),
                **keys,
            }
        removed = 0
        estimated_row_bytes = {
            "access_log_minute": 512,
            "access_log_hourly_dest": 512,
            "access_log_hourly_dest_v2": 512,
            "access_log_hourly": 256,
            "access_log_panel_hourly": 128,
            "access_log_panel_user_hourly": 128,
            "access_log_panel_source_hourly": 128,
            "access_log_daily": 224,
        }
        for table, columns in keys.items():
            order = columns.split(",", 1)[0]
            cursor = db.execute(
                f"DELETE FROM {table} WHERE ({columns}) IN "
                f"(SELECT {columns} FROM {table} ORDER BY {order} LIMIT 5000)"
            )
            count = int(cursor.rowcount)
            if count:
                # One small transaction per compiler cycle. The returned
                # pre-delete estimate deliberately remains above quota so the
                # worker schedules another bounded pass instead of trying to
                # reclaim hundreds of thousands of rows while holding the
                # controller's only SQLite writer slot.
                return count, max(0, current - count * estimated_row_bytes[table])
        return removed, current

    def refresh_operational_counters(self) -> dict[str, Any]:
        """Refresh dashboard counters outside request handling.

        This runs from the access compiler worker. Root dashboard requests only
        deserialize retained snapshots; they never aggregate fleet tables.
        """
        measured_at = utc_now()
        now_ms = int(time.time() * 1000)
        tables = (
            "access_log_minute", "access_log_hourly", "access_log_hourly_dest",
            "access_log_daily", "access_log_gaps", "access_log_hop_5s",
        )
        with self.connect() as db:
            if self.is_postgres:
                value = {**self.access_archive().coverage(), "rows": {}, "bytes": {},
                         "exact": False, "measured_at": measured_at}
            else:
                estimates = {}
                try:
                    estimates = {
                        str(row[0]): max(0, int(str(row[1]).split()[0]))
                        for row in db.execute(
                            "SELECT tbl,stat FROM sqlite_stat1 WHERE tbl LIKE 'access_log_%'"
                        ).fetchall()
                    }
                except (sqlite3.OperationalError, ValueError, IndexError):
                    pass
                sizes = {}
                partition_names = []
                legacy_exists = False
                latest = db.execute(
                    "SELECT max(last_received_at_ms) FROM access_log_ingest_cursors"
                ).fetchone()[0]
                value = {
                    "rows": {table: estimates.get(table) for table in tables},
                    "bytes": {table: sizes.get(table) for table in tables},
                    "last_received_at_ms": int(latest) if latest is not None else None,
                    "partition_count": len(partition_names),
                    "oldest_partition": partition_names[0] if partition_names else None,
                    "newest_partition": partition_names[-1] if partition_names else None,
                    "legacy_table_present": legacy_exists,
                    "exact": False,
                    "measured_at": measured_at,
                }
            queue_rows = db.execute(
                """SELECT lane,status,count(*) AS total,
                          min(CASE WHEN status='pending' THEN available_at_ms END)
                            AS oldest_pending_at_ms
                   FROM reconciliation_jobs GROUP BY lane,status"""
            ).fetchall()
            queue_counts: dict[str, int] = {}
            queue_lanes: dict[str, dict[str, Any]] = {}
            oldest_pending_at_ms: int | None = None
            for row in queue_rows:
                lane, status, total = str(row["lane"]), str(row["status"]), int(row["total"])
                queue_counts[status] = queue_counts.get(status, 0) + total
                lane_value = queue_lanes.setdefault(lane, {"counts": {}})
                lane_value["counts"][status] = total
                pending_at = row["oldest_pending_at_ms"]
                if pending_at is not None:
                    pending_at = int(pending_at)
                    oldest_pending_at_ms = (
                        pending_at if oldest_pending_at_ms is None
                        else min(oldest_pending_at_ms, pending_at)
                    )
            queue_panels = [{
                "panel_id": str(row["panel_id"]),
                "pending": int(row["pending"] or 0),
                "running": int(row["running"] or 0),
                "failed": int(row["failed"] or 0),
                "oldest_pending_age_ms": max(
                    0, now_ms - int(row["oldest_pending_at_ms"])
                ) if row["oldest_pending_at_ms"] else 0,
            } for row in db.execute(
                """SELECT scope_id AS panel_id,
                          sum(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending,
                          sum(CASE WHEN status='running' THEN 1 ELSE 0 END) AS running,
                          sum(CASE WHEN status IN ('dead','blocked') THEN 1 ELSE 0 END) AS failed,
                          min(CASE WHEN status='pending' THEN available_at_ms END)
                            AS oldest_pending_at_ms
                   FROM reconciliation_jobs WHERE scope_type='panel'
                   GROUP BY scope_id ORDER BY scope_id"""
            ).fetchall()]
            queue_value = {
                "counts": queue_counts,
                "lanes": queue_lanes,
                "panels": queue_panels,
                "oldest_pending_age_ms": max(
                    0, now_ms - oldest_pending_at_ms
                ) if oldest_pending_at_ms else 0,
                "measured_at": measured_at,
            }

            panel_states: dict[str, int] = {}
            inventory_panels: list[dict[str, Any]] = []
            stale_panels = 0
            for row in db.execute(
                """SELECT p.panel_id,p.name,p.enabled,p.deleted,
                          coalesce(h.state,'missing') AS state,
                          coalesce(h.desired_generation,0) AS desired_generation,
                          coalesce(h.observed_generation,0) AS observed_generation,
                          coalesce(h.published_generation,0) AS published_generation,
                          h.last_good_at,h.last_failed_at,h.next_due_at_ms,
                          coalesce(h.consecutive_failures,0) AS consecutive_failures,
                          h.last_error,h.source_scan_id,h.updated_at
                   FROM panel_registry p LEFT JOIN panel_inventory_heads h
                     ON h.panel_id=p.panel_id
                   WHERE p.enabled=1 AND p.deleted=0 ORDER BY p.panel_id"""
            ).fetchall():
                item = dict(row)
                state = str(item["state"])
                panel_states[state] = panel_states.get(state, 0) + 1
                due = int(item.get("next_due_at_ms") or 0)
                item["stale"] = bool(due and now_ms > due)
                item["age_ms"] = max(0, now_ms - due) if item["stale"] else 0
                stale_panels += int(item["stale"])
                inventory_panels.append(item)
            latest_scan = db.execute(
                "SELECT id,status,started_at,finished_at FROM scans ORDER BY id DESC LIMIT 1"
            ).fetchone()
            inventory_rows = {"panels": 0, "nodes": 0, "inbounds": 0, "hosts": 0}
            if latest_scan:
                scan_id = int(latest_scan["id"])
                for table, key in (("panel_snapshots", "panels"), ("nodes", "nodes"),
                                   ("inbounds", "inbounds"), ("inventory_hosts", "hosts")):
                    inventory_rows[key] = int(db.execute(
                        f"SELECT count(*) FROM {table} WHERE scan_id=?", (scan_id,)
                    ).fetchone()[0] or 0)
            inventory_value = {
                "active_panels": int(db.execute(
                    "SELECT count(*) FROM panel_registry WHERE enabled=1 AND deleted=0"
                ).fetchone()[0] or 0),
                "states": panel_states,
                "stale_panels": stale_panels,
                "panels": inventory_panels,
                "latest_scan": dict(latest_scan) if latest_scan else None,
                "latest_rows": inventory_rows,
                "measured_at": measured_at,
            }

            zone_rows = db.execute(
                """SELECT enabled,role,identity_state,count(*) AS total
                   FROM o3_zones GROUP BY enabled,role,identity_state"""
            ).fetchall()
            fleet_value: dict[str, Any] = {
                "total": 0, "enabled": 0, "disabled": 0,
                "roles": {}, "identity_states": {}, "measured_at": measured_at,
            }
            for row in zone_rows:
                total = int(row["total"])
                fleet_value["total"] += total
                fleet_value["enabled" if row["enabled"] else "disabled"] += total
                role = str(row["role"] or "unknown")
                identity = str(row["identity_state"] or "unknown")
                fleet_value["roles"][role] = fleet_value["roles"].get(role, 0) + total
                fleet_value["identity_states"][identity] = (
                    fleet_value["identity_states"].get(identity, 0) + total
                )

            active_plan = db.execute(
                """SELECT id,status,scan_id,created_at FROM route_plans
                   WHERE status='active' ORDER BY id DESC LIMIT 1"""
            ).fetchone()
            route_value: dict[str, Any] = {
                "active_plan": dict(active_plan) if active_plan else None,
                "assignments": 0, "panels": 0, "relay_zones": 0,
                "physical_zones": 0, "path_modes": {},
                "active_incidents": {}, "measured_at": measured_at,
            }
            if active_plan:
                plan_id = int(active_plan["id"])
                summary = db.execute(
                    """SELECT count(*) AS assignments,count(DISTINCT panel_id) AS panels,
                              count(DISTINCT relay_zone) AS relay_zones,
                              count(DISTINCT physical_zone) AS physical_zones
                       FROM route_assignments WHERE plan_id=?""", (plan_id,)
                ).fetchone()
                route_value.update({key: int(summary[key] or 0) for key in (
                    "assignments", "panels", "relay_zones", "physical_zones"
                )})
                route_value["path_modes"] = {
                    str(row["path_mode"]): int(row["total"])
                    for row in db.execute(
                        """SELECT path_mode,count(*) AS total FROM route_assignments
                           WHERE plan_id=? GROUP BY path_mode""", (plan_id,)
                    ).fetchall()
                }
            route_value["active_incidents"] = {
                str(row["state"]): int(row["total"])
                for row in db.execute(
                    """SELECT state,count(*) AS total FROM edge_reachability_incidents
                       WHERE active=1 GROUP BY state"""
                ).fetchall()
            }

            probe_row = db.execute(
                """SELECT count(*) AS total,
                          sum(CASE WHEN enabled=1 THEN 1 ELSE 0 END) AS enabled,
                          sum(CASE WHEN primary_authority=1 THEN 1 ELSE 0 END) AS primary_count,
                          max(last_seen_at_ms) AS latest_seen_at_ms
                   FROM probe_vantages"""
            ).fetchone()
            subscription_row = db.execute(
                """SELECT count(*) AS configurations,count(DISTINCT panel_id) AS panels,
                          count(DISTINCT vantage_id) AS vantages,
                          max(checked_at_ms) AS latest_checked_at_ms
                   FROM probe_subscription_latest"""
            ).fetchone()
            probe_value = {
                "total": int(probe_row["total"] or 0),
                "enabled": int(probe_row["enabled"] or 0),
                "primary_count": int(probe_row["primary_count"] or 0),
                "latest_seen_at_ms": probe_row["latest_seen_at_ms"],
                "configurations": int(subscription_row["configurations"] or 0),
                "panels": int(subscription_row["panels"] or 0),
                "reporting_vantages": int(subscription_row["vantages"] or 0),
                "latest_checked_at_ms": subscription_row["latest_checked_at_ms"],
                "active_incidents": int(db.execute(
                    "SELECT count(*) FROM probe_vantage_incidents WHERE state='active'"
                ).fetchone()[0] or 0),
                "measured_at": measured_at,
            }

            worker_row = db.execute(
                """SELECT count(*) AS total,
                          sum(CASE WHEN last_error IS NOT NULL THEN 1 ELSE 0 END) AS errors,
                          sum(CASE WHEN consecutive_failures>0 THEN 1 ELSE 0 END) AS failing
                   FROM worker_health"""
            ).fetchone()
            worker_value = {
                "total": int(worker_row["total"] or 0),
                "errors": int(worker_row["errors"] or 0),
                "failing": int(worker_row["failing"] or 0),
                "measured_at": measured_at,
            }
            values = {
                "access_logs": value, "queue": queue_value,
                "inventory": inventory_value, "fleet": fleet_value,
                "routes": route_value, "probes": probe_value,
                "workers": worker_value,
            }
            for key, counter_value in values.items():
                db.execute(
                    """INSERT INTO operational_counters(counter_key,value_json,updated_at)
                       VALUES (?,?,?) ON CONFLICT(counter_key) DO UPDATE SET
                       value_json=excluded.value_json,updated_at=excluded.updated_at""",
                    (key, json.dumps(counter_value, separators=(",", ":"), default=str),
                     measured_at),
                )
        return value

    def operational_counters(self) -> dict[str, dict[str, Any]]:
        """Return every retained counter snapshot with one small indexed read."""
        with self.connect() as db:
            rows = db.execute(
                "SELECT counter_key,value_json,updated_at FROM operational_counters ORDER BY counter_key"
            ).fetchall()
        values: dict[str, dict[str, Any]] = {}
        for row in rows:
            try:
                value = json.loads(row["value_json"])
            except (TypeError, json.JSONDecodeError):
                continue
            if isinstance(value, dict):
                value.setdefault("measured_at", row["updated_at"])
                values[str(row["counter_key"])] = value
        return values

    def operational_counter(self, key: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT value_json FROM operational_counters WHERE counter_key=?", (key,)
            ).fetchone()
        if not row:
            return None
        try:
            value = json.loads(row[0])
        except (TypeError, json.JSONDecodeError):
            return None
        return value if isinstance(value, dict) else None

    def access_archive(self):
        from .access_archive import archive_at
        return archive_at(self.path.parent / "access-raw")

    def access_log_status(self) -> dict[str, Any]:
        settings = self.access_log_settings()
        if self.is_postgres:
            archive = self.access_archive().coverage()
            return {**archive, "settings": settings, "rows": {}, "row_counts_exact": False,
                    "counter_measured_at": None, "table_bytes": {}, "hop_storage_bytes": 0}
        retained = self.operational_counter("access_logs")
        with self.connect() as db:
            # The destination table is intentionally high-cardinality and
            # WITHOUT ROWID; COUNT(*) walks its entire b-tree (tens of seconds
            # at production scale). Status must remain an O(1)/small-table
            # operation, so expose that count as unavailable until incremental
            # cardinality counters are introduced.
            if retained:
                counts = dict(retained.get("rows") or {})
            else:
                counts = {
                    table: int(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0])
                    for table in ("access_log_minute", "access_log_hourly",
                                  "access_log_daily", "access_log_gaps")
                }
                counts["access_log_hourly_dest"] = None
            latest = db.execute(
                "SELECT max(last_received_at_ms) FROM access_log_ingest_cursors"
            ).fetchone()[0]
            worker = db.execute(
                "SELECT details FROM worker_health WHERE worker='access-log-compiler'"
            ).fetchone()
            try:
                storage_bytes = int(json.loads(worker[0]).get("storage_bytes", 0)) if worker else 0
            except (TypeError, ValueError, json.JSONDecodeError):
                storage_bytes = 0
        with self.connect_hop() as hop:
            counts["access_log_hop_5s"] = int(
                hop.execute("SELECT count(*) FROM access_log_hop_5s").fetchone()[0]
            )
        hop_storage_bytes = 0 if self.is_postgres else sum(
            path.stat().st_size for path in (
                self.hop_path, Path(str(self.hop_path) + "-wal"),
                Path(str(self.hop_path) + "-shm"),
            ) if path.exists()
        )
        return {"settings": settings, "rows": counts,
                "row_counts_exact": False,
                "counter_measured_at": (retained or {}).get("measured_at"),
                "table_bytes": (retained or {}).get("bytes", {}),
                "storage_bytes": storage_bytes + hop_storage_bytes,
                "hop_storage_bytes": hop_storage_bytes,
                "last_received_at_ms": int(latest) if latest is not None else None}

    def panel_access_activity(self, panel_id: str, *, since_ms: int,
                              limit: int = 200) -> dict[str, Any]:
        """Return compact destination counters for one panel without raw events."""
        limit = max(1, min(int(limit), 500))
        if self.is_postgres:
            return self.access_archive().panel_activity(self, panel_id, since_ms=since_ms, limit=limit)
        hour_ms = 3_600_000
        hourly_since = (int(since_ms) // hour_ms) * hour_ms
        fetch_limit = min(2000, max(400, limit * 4))
        destination_sources = self._access_dest_sources()
        with self.connect() as db:
            zone_rows = [dict(row) for row in db.execute(
                """SELECT zone_id,address,observed_ipv4 FROM o3_zones
                   WHERE enabled=1"""
            ).fetchall()]
            panel_summary = db.execute(
                """SELECT coalesce(sum(connection_count),0) AS connections,
                          coalesce(sum(unknown_connections),0) AS unknown_connections,
                          coalesce(sum(edge_attempts),0) AS edge_attempts,
                          min(first_seen_ms) AS first_seen_ms,
                          max(last_seen_ms) AS last_seen_ms
                   FROM access_log_panel_hourly
                   WHERE panel_id=? AND hour_ms>=? AND last_seen_ms>=?""",
                (panel_id, hourly_since, int(since_ms)),
            ).fetchone()
            users = db.execute(
                """SELECT count(DISTINCT user_key) FROM access_log_panel_user_hourly
                   WHERE panel_id=? AND hour_ms>=?""",
                (panel_id, hourly_since),
            ).fetchone()[0]
            sources = db.execute(
                """SELECT count(DISTINCT source_ip) FROM access_log_panel_source_hourly
                   WHERE panel_id=? AND hour_ms>=?""",
                (panel_id, hourly_since),
            ).fetchone()[0]
            recent_rows = [dict(row) for row in db.execute(
                f"""SELECT user_key AS identity_key,user_key='' AS is_unknown,
                          inbound_tag,source_ip,destination,destination_network,
                          destination_port,network,outcome,connection_count,
                          first_seen_ms,last_seen_ms,zone_id
                   FROM {destination_sources}
                   WHERE panel_id=? AND hour_ms>=? AND first_seen_ms>=?
                     AND (user_key<>'' OR outcome NOT IN ('edge_attempt','nat_mapping'))
                   ORDER BY hour_ms DESC,first_seen_ms DESC LIMIT ?""",
                (panel_id, hourly_since, int(since_ms), fetch_limit),
            ).fetchall()]
        with self.connect_hop() as db:
            # The raw tuple buffer is bounded by both retention and this query.
            # Correlation happens in memory: an SQL self-join/window over even
            # 8k tuples produced millions of candidates and blocked the panel
            # modal for 10–25 seconds.
            hop_rows = [dict(row) for row in db.execute(
                """SELECT bucket_ms,zone_id,user_key,inbound_tag,source_ip,
                          source_port,public_port,translated_source_port,
                          destination,destination_port,network,outcome,
                          connection_count,first_seen_ms,last_seen_ms
                   FROM access_log_hop_5s
                   WHERE panel_id=? AND bucket_ms>=?
                   ORDER BY bucket_ms DESC LIMIT 30000""",
                (panel_id, int(since_ms)),
            ).fetchall()]
        return self._render_panel_access_activity(
            panel_id, since_ms, limit, zone_rows, panel_summary, users, sources, recent_rows, hop_rows,
        )

    def _render_panel_access_activity(self, panel_id, since_ms, limit, zone_rows,
                                      panel_summary, users, sources, recent_rows, hop_rows):
        grouped_rows: dict[tuple[Any, ...], dict[str, Any]] = {}
        for row in recent_rows:
            key = (row["identity_key"], row["inbound_tag"], row["source_ip"],
                   row["destination"], row["destination_network"],
                   row["destination_port"], row["network"], row["outcome"])
            value = grouped_rows.setdefault(key, {
                **row, "connection_count": 0, "zone_ids": set(),
            })
            value["connection_count"] += int(row["connection_count"] or 0)
            value["first_seen_ms"] = min(int(value["first_seen_ms"]),
                                         int(row["first_seen_ms"]))
            value["last_seen_ms"] = max(int(value["last_seen_ms"]),
                                        int(row["last_seen_ms"]))
            value["zone_ids"].add(str(row["zone_id"]))
        rows = sorted(grouped_rows.values(),
                      key=lambda row: (int(row["connection_count"]),
                                       int(row["last_seen_ms"])), reverse=True)[:limit]
        destination_count = len({(row["destination"], row["destination_port"])
                                 for row in recent_rows})
        summary = {
            **dict(panel_summary), "users": int(users or 0),
            "source_ips": int(sources or 0), "destinations": destination_count,
        }
        observations = sum(int(row["connection_count"] or 0) for row in hop_rows)
        edge_tuples = sum(int(row["connection_count"] or 0) for row in hop_rows
                          if row["outcome"] == "nat_mapping")
        backend_tuples = sum(int(row["connection_count"] or 0) for row in hop_rows
                             if row["outcome"] == "accepted" and row["user_key"])
        hop_summary = {
            "observations": observations, "edge_tuples": edge_tuples,
            "backend_tuples": backend_tuples,
            "zones": len({row["zone_id"] for row in hop_rows}),
            "source_tuples": len({(row["source_ip"], row["source_port"])
                                  for row in hop_rows}),
            "first_seen_ms": min((row["first_seen_ms"] for row in hop_rows), default=None),
            "last_seen_ms": max((row["last_seen_ms"] for row in hop_rows), default=None),
        }
        correlations = self._correlate_hop_paths(
            hop_rows, zone_rows, limit=min(limit, 100), tolerance_ms=30_000,
        )
        display_rows = []
        for row in rows:
            value = dict(row)
            raw_identity = str(value.get("identity_key") or "")
            value["user_key"] = ("unknown" if value.get("is_unknown")
                                 else display_user_key(raw_identity))
            value["identity_key"] = raw_identity
            zones = value.get("zone_ids")
            value["zone_ids"] = (sorted(zones) if isinstance(zones, set)
                                 else str(zones or "").split(","))
            value.pop("zone_id", None)
            value["path_kind"] = "xray-final"
            display_rows.append(value)
        # Exact sampled paths carry the real customer source instead of the
        # SNAT address. Put them first and label every traversed O3 zone.
        correlated_rows = [{
            "user_key": display_user_key(str(row["identity_key"])),
            "identity_key": row["identity_key"], "is_unknown": False,
            "inbound_tag": row["inbound_tag"], "source_ip": row["client_ip"],
            "destination": row["destination"],
            "destination_network": self._access_destination_network(row["destination"]),
            "destination_port": row["destination_port"], "network": row["network"],
            "outcome": "accepted", "connection_count": row["connection_count"],
            "first_seen_ms": row["first_seen_ms"], "last_seen_ms": row["last_seen_ms"],
            "zone_ids": row["path_zones"], "path_kind": "correlated",
            "hop_count": row["hop_count"],
        } for row in correlations]
        display_rows = (correlated_rows + display_rows)[:limit]
        correlated_connections = sum(
            int(row["connection_count"] or 0) for row in correlations
        )
        backend_connections = int(hop_summary["backend_tuples"] or 0)
        return {
            "panel_id": panel_id, "since_ms": int(since_ms), "summary": dict(summary),
            "rows": display_rows,
            "hop_summary": hop_summary,
            "hop_rows": hop_rows[:min(limit, 100)],
            "correlation_summary": {
                "matched_connections_shown": correlated_connections,
                "backend_connections_observed": backend_connections,
                "exact_paths_shown": len(correlations),
                "nat_sample_modulus": 64,
                "sampled": True,
                "limited": len(correlations) >= min(limit, 100),
            },
            "correlations": correlations,
        }

    @staticmethod
    def _correlate_hop_paths(hops: list[dict[str, Any]],
                             zones: list[dict[str, Any]], *, limit: int,
                             tolerance_ms: int) -> list[dict[str, Any]]:
        """Stitch sampled NAT tuples through any number of O3 hops to Xray.

        Matching uses the translated source tuple plus bounded timestamps. It
        deliberately starts only from non-O3 source addresses, preventing an
        intermediate relay from being presented as a customer destination.
        """
        ip_to_zone: dict[str, str] = {}
        zone_ips: dict[str, set[str]] = {}
        for zone in zones:
            zone_id = str(zone.get("zone_id") or "")
            values = set()
            for field in ("address", "observed_ipv4"):
                value = str(zone.get(field) or "").strip().lower()
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    continue
                values.add(value)
                ip_to_zone[value] = zone_id
            zone_ips[zone_id] = values
        all_zone_ips = set(ip_to_zone)
        by_source: dict[tuple[str, str, int, str, str], list[dict[str, Any]]] = {}
        nat_rows = []
        for row in hops:
            outcome = str(row.get("outcome") or "")
            if outcome == "nat_mapping":
                nat_rows.append(row)
            if outcome == "nat_mapping" or (outcome == "accepted" and row.get("user_key")):
                key = (str(row.get("zone_id") or ""), str(row.get("source_ip") or "").lower(),
                       int(row.get("source_port") or 0), str(row.get("inbound_tag") or ""),
                       str(row.get("network") or ""))
                by_source.setdefault(key, []).append(row)
        for values in by_source.values():
            values.sort(key=lambda row: int(row.get("first_seen_ms") or 0))

        results = []
        roots = [row for row in nat_rows
                 if str(row.get("source_ip") or "").lower() not in all_zone_ips]
        roots.sort(key=lambda row: int(row.get("last_seen_ms") or 0), reverse=True)
        for root in roots:
            current = root
            path = [str(root.get("zone_id") or "")]
            visited = set()
            final = None
            for _ in range(8):
                marker = (current.get("zone_id"), current.get("bucket_ms"),
                          current.get("source_ip"), current.get("source_port"),
                          current.get("translated_source_port"))
                if marker in visited:
                    break
                visited.add(marker)
                next_zone = ip_to_zone.get(str(current.get("destination") or "").lower())
                if not next_zone:
                    break
                if next_zone not in path:
                    path.append(next_zone)
                expected_sources = zone_ips.get(str(current.get("zone_id") or ""), set())
                candidates = []
                for source in expected_sources:
                    key = (next_zone, source,
                           int(current.get("translated_source_port") or 0),
                           str(current.get("inbound_tag") or ""),
                           str(current.get("network") or ""))
                    candidates.extend(by_source.get(key, ()))
                timestamp = int(current.get("first_seen_ms") or 0)
                candidates = [row for row in candidates
                              if abs(int(row.get("first_seen_ms") or 0) - timestamp)
                              <= tolerance_ms]
                if not candidates:
                    break
                candidate = min(
                    candidates,
                    key=lambda row: (abs(int(row.get("first_seen_ms") or 0) - timestamp),
                                     0 if row.get("outcome") == "accepted" else 1),
                )
                if candidate.get("outcome") == "accepted" and candidate.get("user_key"):
                    final = candidate
                    break
                current = candidate
            if final is None:
                continue
            results.append({
                "identity_key": str(final.get("user_key") or ""),
                "user_key": display_user_key(str(final.get("user_key") or "")),
                "inbound_tag": str(final.get("inbound_tag") or ""),
                "client_ip": str(root.get("source_ip") or ""),
                "client_port": int(root.get("source_port") or 0),
                "public_port": int(root.get("public_port") or 0),
                "translated_source_port": int(root.get("translated_source_port") or 0),
                "edge_zone": str(root.get("zone_id") or ""),
                "backend_zone": str(final.get("zone_id") or ""),
                "path_zones": path, "hop_count": max(0, len(path) - 1),
                "destination": str(final.get("destination") or ""),
                "destination_port": int(final.get("destination_port") or 0),
                "network": str(final.get("network") or ""),
                "connection_count": int(final.get("connection_count") or 0),
                "first_seen_ms": min(int(root.get("first_seen_ms") or 0),
                                     int(final.get("first_seen_ms") or 0)),
                "last_seen_ms": max(int(root.get("last_seen_ms") or 0),
                                    int(final.get("last_seen_ms") or 0)),
                "confidence": "exact-nat", "sampled": True,
            })
            if len(results) >= limit:
                break
        return results

    def upsert_panel_traffic_history(self, panel_id: str, source: str, *,
                                     first_seen_ms: int | None, last_seen_ms: int | None,
                                     cutoff_ms: int, rx_bytes: int, tx_bytes: int,
                                     sample_count: int, metadata: dict[str, Any] | None = None) -> None:
        """Store an audited pre-metering aggregate without modifying live counters."""
        if min(int(rx_bytes), int(tx_bytes), int(sample_count)) < 0:
            raise ValueError("historical traffic values cannot be negative")
        with self.connect() as db:
            if not db.execute("SELECT 1 FROM panel_registry WHERE panel_id=?", (panel_id,)).fetchone():
                raise KeyError(panel_id)
            db.execute(
                """INSERT INTO panel_traffic_history
                   (panel_id,source,first_seen_ms,last_seen_ms,cutoff_ms,rx_bytes,tx_bytes,
                    sample_count,imported_at,metadata)
                   VALUES (?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(panel_id,source) DO UPDATE SET
                     first_seen_ms=excluded.first_seen_ms,last_seen_ms=excluded.last_seen_ms,
                     cutoff_ms=excluded.cutoff_ms,rx_bytes=excluded.rx_bytes,
                     tx_bytes=excluded.tx_bytes,sample_count=excluded.sample_count,
                     imported_at=excluded.imported_at,metadata=excluded.metadata""",
                (panel_id, source, first_seen_ms, last_seen_ms, int(cutoff_ms),
                 int(rx_bytes), int(tx_bytes), int(sample_count), utc_now(),
                 json.dumps(metadata or {}, sort_keys=True)),
            )

    def traffic(self, view: str, panel_id: str | None, now_ms: int) -> dict[str, Any]:
        if view not in {"raw", "5m", "total"}:
            raise ValueError("range must be one of: total, 5m, raw")
        with self.connect() as db:
            panel_where = " WHERE p.panel_id=?" if panel_id else ""
            panel_args: tuple[Any, ...] = (panel_id,) if panel_id else ()
            if view == "total":
                panels = [dict(row) for row in db.execute(
                    """WITH live AS (
                           SELECT panel_id,first_seen_ms,last_seen_ms,rx_bytes,tx_bytes,
                                  rx_packets,tx_packets FROM panel_traffic_totals
                       ), historic AS (
                           SELECT panel_id,min(first_seen_ms) AS first_seen_ms,
                                  max(last_seen_ms) AS last_seen_ms,sum(rx_bytes) AS rx_bytes,
                                  sum(tx_bytes) AS tx_bytes,sum(sample_count) AS sample_count
                           FROM panel_traffic_history GROUP BY panel_id
                       ), ids AS (
                           SELECT panel_id FROM live UNION SELECT panel_id FROM historic
                       )
                       SELECT ids.panel_id,coalesce(r.name,ids.panel_id) AS name,
                              CASE WHEN h.first_seen_ms IS NULL THEN l.first_seen_ms
                                   WHEN l.first_seen_ms IS NULL THEN h.first_seen_ms
                                   ELSE min(h.first_seen_ms,l.first_seen_ms) END AS first_seen_ms,
                              coalesce(l.last_seen_ms,h.last_seen_ms) AS last_seen_ms,
                              coalesce(l.rx_bytes,0)+coalesce(h.rx_bytes,0) AS rx_bytes,
                              coalesce(l.tx_bytes,0)+coalesce(h.tx_bytes,0) AS tx_bytes,
                              coalesce(l.rx_packets,0) AS rx_packets,
                              coalesce(l.tx_packets,0) AS tx_packets,
                              coalesce(h.rx_bytes,0) AS historical_rx_bytes,
                              coalesce(h.tx_bytes,0) AS historical_tx_bytes,
                              coalesce(l.rx_bytes,0) AS metered_rx_bytes,
                              coalesce(l.tx_bytes,0) AS metered_tx_bytes,
                              coalesce(h.sample_count,0) AS historical_samples,
                              h.last_seen_ms AS historical_cutoff_ms
                       FROM ids LEFT JOIN live l ON l.panel_id=ids.panel_id
                       LEFT JOIN historic h ON h.panel_id=ids.panel_id
                       LEFT JOIN panel_registry r ON r.panel_id=ids.panel_id"""
                    + (" WHERE ids.panel_id=?" if panel_id else "")
                    + " ORDER BY ids.panel_id", panel_args
                )]
                where = " WHERE t.panel_id=?" if panel_id else ""
                totals = [dict(row) for row in db.execute(
                    """SELECT t.*,coalesce(z.name,t.zone_id) AS zone_name,z.role
                       FROM traffic_meter_totals t LEFT JOIN o3_zones z ON z.zone_id=t.zone_id"""
                    + where + " ORDER BY t.zone_id,t.panel_id,t.backend_id", panel_args
                )]
                assignments: dict[tuple[str, int], list[dict[str, Any]]] = {}
                latest_plan = db.execute("SELECT max(id) FROM route_plans").fetchone()[0]
                if latest_plan is not None:
                    for row in db.execute(
                        """SELECT panel_id,host_id,public_port,inbound_number,inbound_tag,remark,
                                  route_host,relay_zone,physical_zone,core_id
                           FROM route_assignments WHERE plan_id=?""", (latest_plan,),
                    ):
                        assignments.setdefault(
                            (str(row["panel_id"]), int(row["public_port"])), []
                        ).append(dict(row))
                grouped: dict[tuple[str, int, str, str], dict[str, Any]] = {}
                for row in totals:
                    if not row["edge_accounted"] or row.get("public_port") is None:
                        continue
                    key = (str(row["panel_id"]), int(row["public_port"]),
                           str(row.get("inbound_id") or ""), str(row.get("protocol") or ""))
                    route = grouped.setdefault(key, {
                        "panel_id": key[0], "public_port": key[1], "inbound_id": key[2],
                        "protocol": key[3], "rx_bytes": 0, "tx_bytes": 0,
                        "rx_packets": 0, "tx_packets": 0, "first_seen_ms": None,
                        "last_seen_ms": None, "zones": [], "backends": [],
                    })
                    route["core_id"] = route.get("core_id") or row.get("core_id")
                    route["inbound_tag"] = route.get("inbound_tag") or row.get("inbound_tag")
                    for metric in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets"):
                        route[metric] += int(row[metric])
                    first, last = row["first_seen_ms"], row["last_seen_ms"]
                    route["first_seen_ms"] = first if route["first_seen_ms"] is None else min(route["first_seen_ms"], first)
                    route["last_seen_ms"] = last if route["last_seen_ms"] is None else max(route["last_seen_ms"], last)
                    if row["zone_id"] not in route["zones"]:
                        route["zones"].append(row["zone_id"])
                    if row["backend_id"] not in route["backends"]:
                        route["backends"].append(row["backend_id"])
                routes = []
                for route in grouped.values():
                    matched = assignments.get((route["panel_id"], route["public_port"]), [])
                    route["hosts"] = [{key: item.get(key) for key in (
                        "host_id", "remark", "route_host",
                    )} for item in matched]
                    route["shared_host_group"] = len(matched) > 1
                    if matched:
                        assignment = matched[0]
                        for key in ("inbound_number", "inbound_tag", "core_id",
                                    "relay_zone", "physical_zone"):
                            route[key] = route.get(key) or assignment.get(key)
                    routes.append(route)
                routes.sort(key=lambda row: (row["panel_id"], row["public_port"]))
                return {"panels": panels, "totals": totals, "routes": routes, "series": []}

            table = "traffic_meter_raw" if view == "raw" else "traffic_meter_5m"
            time_column = "collected_at_ms" if view == "raw" else "bucket_ms"
            start_ms = now_ms - (60 * 60 * 1000 if view == "raw" else 24 * 60 * 60 * 1000)
            conditions = [f"t.{time_column}>=?"]
            args: list[Any] = [start_ms]
            if panel_id:
                conditions.append("t.panel_id=?")
                args.append(panel_id)
            rows = [dict(row) for row in db.execute(
                f"""SELECT t.*,t.{time_column} AS timestamp_ms,
                           coalesce(z.name,t.zone_id) AS zone_name,z.role
                    FROM {table} t LEFT JOIN o3_zones z ON z.zone_id=t.zone_id
                    WHERE {' AND '.join(conditions)}
                    ORDER BY t.zone_id,t.panel_id,t.backend_id,t.{time_column}""", tuple(args)
            )]
            series_map: dict[tuple[str, str, str, str], dict[str, Any]] = {}
            panel_map: dict[str, dict[str, Any]] = {}
            for row in rows:
                key = (row["zone_id"], row["panel_id"], row["backend_id"],
                       str(row.get("public_port") or ""))
                series = series_map.setdefault(key, {
                    "key": "|".join(key), "zone_id": row["zone_id"],
                    "zone_name": row["zone_name"], "role": row["role"],
                    "panel_id": row["panel_id"], "backend_id": row["backend_id"],
                    "backend_ip": row["backend_ip"], "public_port": row.get("public_port"),
                    "inbound_id": row.get("inbound_id"), "protocol": row.get("protocol"), "points": [],
                })
                series["points"].append({
                    "timestamp_ms": row["timestamp_ms"], "rx_bytes": row["rx_bytes"],
                    "tx_bytes": row["tx_bytes"], "rx_packets": row["rx_packets"],
                    "tx_packets": row["tx_packets"],
                    "sample_interval_ms": max(1, int(
                        row.get("sample_interval_ms") or self.expected_traffic_interval_ms
                    )),
                    "sample_seconds": max(1, int(
                        row.get("sample_interval_ms") or self.expected_traffic_interval_ms
                    )) / 1000,
                    "sample_count": int(row.get("sample_count") or 1),
                })
                point = series["points"][-1]
                seconds = point["sample_seconds"]
                point.update({
                    "rx_bytes_per_second": point["rx_bytes"] / seconds,
                    "tx_bytes_per_second": point["tx_bytes"] / seconds,
                    "rx_packets_per_second": point["rx_packets"] / seconds,
                    "tx_packets_per_second": point["tx_packets"] / seconds,
                    "coverage_ratio": min(1.0, seconds / 300) if view == "5m" else 1.0,
                })
                if row["edge_accounted"]:
                    panel = panel_map.setdefault(row["panel_id"], {
                        "panel_id": row["panel_id"], "name": row["panel_id"],
                        "rx_bytes": 0, "tx_bytes": 0, "rx_packets": 0, "tx_packets": 0,
                    })
                    for metric in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets"):
                        panel[metric] += int(row[metric])
            names = {row["panel_id"]: row["name"] for row in db.execute(
                "SELECT panel_id,name FROM panel_registry"
            )}
            for item in panel_map.values():
                item["name"] = names.get(item["panel_id"], item["panel_id"])
            return {
                "panels": sorted(panel_map.values(), key=lambda x: x["panel_id"]),
                "totals": [], "series": list(series_map.values()),
                "expected_interval_ms": self.expected_traffic_interval_ms,
                "bucket_ms": None if view == "raw" else 300_000,
                "generated_at_ms": now_ms,
            }

    def live_traffic(self, now_ms: int, window_ms: int = 120_000,
                     expected_interval_ms: int = 30_000) -> dict[str, Any]:
        """Return only the newest raw counter delta for each metered path.

        The topology polls this read model every telemetry interval.  Keeping the
        query bounded and returning one row per meter avoids shipping the full
        one-hour raw history just to paint current flow rates.
        """
        expected_interval_ms = max(1, int(expected_interval_ms))
        stale_after_ms = max(90_000, expected_interval_ms * 3)
        with self.connect() as db:
            rows = [dict(row) for row in db.execute(
                """WITH ranked AS (
                       SELECT t.*,row_number() OVER (
                           PARTITION BY t.zone_id,t.meter_id
                           ORDER BY t.collected_at_ms DESC
                       ) AS rank
                       FROM traffic_meter_raw t
                       WHERE t.collected_at_ms>=?
                   )
                   SELECT r.*,coalesce(z.name,r.zone_id) AS zone_name,z.role
                   FROM ranked r LEFT JOIN o3_zones z ON z.zone_id=r.zone_id
                   WHERE r.rank=1
                   ORDER BY r.zone_id,r.panel_id,r.backend_id,r.public_port""",
                (now_ms - max(1, int(window_ms)),),
            )]
        stale_count = 0
        for row in rows:
            interval_ms = int(row.get("sample_interval_ms") or expected_interval_ms)
            interval_ms = max(1, interval_ms)
            row["sample_interval_ms"] = interval_ms
            row["sample_seconds"] = interval_ms / 1000
            row["rx_bytes_per_second"] = int(row.get("rx_bytes") or 0) * 1000 / interval_ms
            row["tx_bytes_per_second"] = int(row.get("tx_bytes") or 0) * 1000 / interval_ms
            age_ms = max(0, now_ms - int(row.get("collected_at_ms") or 0))
            reasons = []
            if interval_ms > stale_after_ms:
                reasons.append("delayed_interval")
            if age_ms > stale_after_ms:
                reasons.append("sample_age")
            row["sample_age_ms"] = age_ms
            row["stale_reasons"] = reasons
            row["fresh_until_ms"] = int(row.get("collected_at_ms") or 0) + stale_after_ms
            row["stale"] = bool(reasons)
            if row["stale"]:
                stale_count += 1
        with self.connect() as db:
            anomaly = db.execute(
                """SELECT count(*) AS count,max(collected_at_ms) AS latest_at_ms
                   FROM traffic_meter_anomalies WHERE collected_at_ms>=?""",
                (now_ms - 24 * 60 * 60 * 1000,),
            ).fetchone()
        return {
            "samples": rows,
            "stale_sample_count": stale_count,
            "stale_after_ms": stale_after_ms,
            "anomalies": {
                "last_24h": int(anomaly["count"] or 0),
                "latest_at_ms": anomaly["latest_at_ms"],
            },
        }

    def begin_probe_run(self, samples: int, timeout_ms: int) -> int:
        with self.connect() as db:
            cursor = db.execute(
                "INSERT INTO probe_runs(started_at,status,samples,timeout_ms) VALUES (?,?,?,?)",
                (utc_now(), "running", samples, timeout_ms),
            )
            return int(cursor.lastrowid)

    def save_probe_result(self, run_id: int, source_zone: str, target_zone: str,
                          result: dict[str, Any]) -> None:
        with self.connect() as db:
            db.execute(
                """INSERT OR REPLACE INTO probe_results
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, source_zone, target_zone, int(result.get("sent", 0)),
                 int(result.get("received", 0)), float(result.get("loss_pct", 100)),
                 result.get("min_ms"), result.get("average_ms"), result.get("median_ms"),
                 result.get("p95_ms"), result.get("max_ms"), result.get("error")),
            )

    def finish_probe_run(self, run_id: int, status: str, error: str | None = None) -> None:
        with self.connect() as db:
            db.execute(
                "UPDATE probe_runs SET finished_at=?,status=?,error=? WHERE id=?",
                (utc_now(), status, error, run_id),
            )

    def latest_probe_run(self) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM probe_runs WHERE status IN ('ok','degraded') ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row else None

    def probe_results(self, run_id: int) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM probe_results WHERE run_id=? ORDER BY source_zone,target_zone",
                (run_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def routing_inventory(self) -> dict[str, Any]:
        if not self._has_table("scans"):
            return {"scan_id": None, "hosts": [], "inbounds": []}
        with self.connect() as db:
            scan = db.execute(
                "SELECT id FROM scans WHERE status IN ('ok','degraded') ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if not scan:
                raise ValueError("no completed inventory scan")
            scan_id = int(scan[0])
            hosts = [dict(row) for row in db.execute(
                "SELECT * FROM inventory_hosts WHERE scan_id=? ORDER BY panel_id,host_id", (scan_id,)
            )]
            inbounds = [dict(row) for row in db.execute(
                """SELECT i.*,r.inbound_number,p.panel_number,
                          coalesce(p.o3_cluster_slot,p.o3_slot,p.panel_number) AS o3_slot,
                          p.o3_cell_id,p.o3_cluster_id,c.port_digit AS o3_cluster_digit,
                          p.panel_type,p.external_target,p.external_slot,p.xui_node_mode,
                          p.xui_node_zone_ids
                   FROM inbounds i
                   JOIN inbound_registry r ON r.panel_id=i.panel_id AND r.core_id=i.core_id AND r.tag=i.tag
                   JOIN panel_registry p ON p.panel_id=i.panel_id
                   JOIN o3_clusters c ON c.cell_id=p.o3_cell_id
                     AND c.cluster_id=p.o3_cluster_id AND c.enabled=1
                   LEFT JOIN o3_core_settings cs
                     ON cs.panel_id=i.panel_id AND cs.core_id=i.core_id
                   LEFT JOIN o3_inbound_settings ins
                     ON ins.panel_id=i.panel_id AND ins.core_id=i.core_id AND ins.tag=i.tag
                   WHERE i.scan_id=? AND p.enabled=1 AND p.deleted=0 AND p.o3_enabled=1
                     AND coalesce(cs.enabled,1)=1 AND coalesce(ins.enabled,1)=1
                   ORDER BY i.panel_id,r.inbound_number""", (scan_id,)
            )]
        return {"scan_id": scan_id, "hosts": hosts, "inbounds": inbounds}

    @staticmethod
    def route_assignment_hash(assignments: list[dict[str, Any]]) -> str:
        fields = (
            "panel_id", "host_id", "inbound_tag", "core_id", "inbound_number",
            "relay_zone", "route_host", "physical_zone", "public_port",
            "destination_type", "destination_address", "destination_port",
            "destination_slot", "path_mode",
        )
        normalized = []
        for item in assignments:
            addresses = item.get("addresses") or []
            if isinstance(addresses, str):
                try:
                    addresses = json.loads(addresses)
                except json.JSONDecodeError:
                    addresses = [addresses]
            normalized.append({
                **{field: item.get(field) for field in fields},
                "addresses": sorted(str(value) for value in addresses),
            })
            normalized[-1]["destination_type"] = (
                item.get("destination_type") or "physical"
            )
            normalized[-1]["path_mode"] = item.get("path_mode") or "relay"
        normalized.sort(key=lambda row: (
            str(row.get("panel_id") or ""), str(row.get("host_id") or "")
        ))
        encoded = json.dumps(
            normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode()
        return hashlib.sha256(encoded).hexdigest()

    @staticmethod
    def _canonical_json(value: Any) -> str:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        )

    def _ensure_route_plan_snapshot(self, db: Any, plan_id: int) -> None:
        """Persist the original plan and assignments once, then never rewrite it."""
        if db.execute(
            "SELECT 1 FROM route_plan_snapshots WHERE plan_id=?", (int(plan_id),)
        ).fetchone():
            return
        plan = db.execute(
            "SELECT * FROM route_plans WHERE id=?", (int(plan_id),)
        ).fetchone()
        if plan is None:
            raise KeyError(plan_id)
        assignments = [dict(row) for row in db.execute(
            """SELECT * FROM route_assignments WHERE plan_id=?
               ORDER BY panel_id,host_id""",
            (int(plan_id),),
        ).fetchall()]
        snapshot = {
            "schema_version": 1,
            "plan": dict(plan),
            "assignments": assignments,
        }
        encoded = self._canonical_json(snapshot)
        digest = hashlib.sha256(encoded.encode()).hexdigest()
        db.execute(
            """INSERT INTO route_plan_snapshots
               (plan_id,snapshot_sha256,snapshot_json,created_at)
               VALUES (?,?,?,?) ON CONFLICT(plan_id) DO NOTHING""",
            (int(plan_id), digest, encoded, utc_now()),
        )

    def save_route_plan_config_snapshot(self, plan_id: int, zone_id: str,
                                        desired: dict[str, Any]) -> dict[str, Any]:
        """Append the exact routing payload rendered for one agent generation.

        Container materials and credentials are deliberately excluded. They
        are mutable runtime secrets, while this archive is the immutable
        operator record of the route/network configuration sent to the agent.
        """
        config = {
            key: desired.get(key) for key in (
                "version", "generation", "plan_id", "node_id", "role", "network",
                "routes",
            ) if key in desired
        }
        encoded = self._canonical_json(config)
        # Agent generations change for every accepted state and are preserved
        # in the archived payload, but they are not a routing-config change.
        # Deduplicate identical route/network content across reconciliations.
        comparable = {key: value for key, value in config.items() if key != "generation"}
        digest = hashlib.sha256(self._canonical_json(comparable).encode()).hexdigest()
        captured_at = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO route_plan_config_snapshots
                   (plan_id,zone_id,config_sha256,config_json,captured_at)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(plan_id,zone_id,config_sha256) DO NOTHING""",
                (int(plan_id), str(zone_id), digest, encoded, captured_at),
            )
        return {
            "plan_id": int(plan_id), "zone_id": str(zone_id),
            "config_sha256": digest, "captured_at": captured_at,
        }

    def archive_rendered_route_config(self, path: Path, zone_id: str | None = None) -> bool:
        """Archive one existing desired-state file without changing live state."""
        try:
            desired = json.loads(path.read_text())
            plan_id = int(desired.get("plan_id") or 0)
            resolved_zone = str(zone_id or desired.get("node_id") or path.parent.name)
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            return False
        if plan_id <= 0 or not resolved_zone:
            return False
        with self.connect() as db:
            if db.execute("SELECT 1 FROM route_plans WHERE id=?", (plan_id,)).fetchone() is None:
                return False
        self.save_route_plan_config_snapshot(plan_id, resolved_zone, desired)
        return True

    def archive_rendered_route_configs(self) -> int:
        """Backfill every retained per-zone route payload on controller startup."""
        root = self.path.parent / "desired"
        if not root.is_dir():
            return 0
        archived = 0
        for path in sorted(root.glob("*/desired.json")):
            archived += int(self.archive_rendered_route_config(path))
        return archived

    def save_route_plan(self, probe_run_id: int, scan_id: int,
                        assignments: list[dict[str, Any]], summary: dict[str, Any]) -> int:
        assignment_hash = self.route_assignment_hash(assignments)
        evaluated_at = utc_now()
        with self.connect() as db:
            # A panel adapter failure produces a deliberately partial inventory
            # generation.  Never interpret that omission as an operator asking
            # us to withdraw the panel's existing routes.  Explicit scope/panel
            # disables are represented by an OK scan and remain removable.
            active = db.execute(
                "SELECT id FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if active is not None:
                proposed_counts = Counter(
                    str(item.get("panel_id") or "") for item in assignments
                )
                degraded = db.execute(
                    """SELECT ps.panel_id,ps.status,ps.error
                       FROM panel_snapshots ps
                       JOIN panel_registry p ON p.panel_id=ps.panel_id
                       WHERE ps.scan_id=? AND ps.status!='ok'
                         AND p.enabled=1 AND p.deleted=0 AND p.o3_enabled=1""",
                    (int(scan_id),),
                ).fetchall()
                for panel in degraded:
                    previous_count = int(db.execute(
                        """SELECT count(*) FROM route_assignments
                           WHERE plan_id=? AND panel_id=?""",
                        (int(active["id"]), str(panel["panel_id"])),
                    ).fetchone()[0])
                    proposed_count = proposed_counts[str(panel["panel_id"])]
                    if previous_count and proposed_count < previous_count:
                        detail = str(panel["error"] or panel["status"] or "scan degraded")
                        raise ValueError(
                            "refusing route loss from degraded inventory for "
                            f"{panel['panel_id']}: proposed {proposed_count}, "
                            f"active {previous_count}; {detail}"
                        )
            latest = db.execute(
                """SELECT * FROM route_plans
                   WHERE status IN ('active','preview','observed')
                   ORDER BY id DESC LIMIT 1"""
            ).fetchone()
            if latest:
                previous_hash = latest["assignment_hash"]
                if not previous_hash:
                    previous = [dict(row) for row in db.execute(
                        "SELECT * FROM route_assignments WHERE plan_id=?",
                        (int(latest["id"]),),
                    )]
                    previous_hash = self.route_assignment_hash(previous)
                if previous_hash == assignment_hash:
                    db.execute(
                        """UPDATE route_plans SET assignment_hash=?,
                           last_evaluated_scan_id=?,last_evaluated_probe_run_id=?,
                           last_evaluated_at=? WHERE id=?""",
                        (assignment_hash, int(scan_id), int(probe_run_id), evaluated_at,
                         int(latest["id"])),
                    )
                    return int(latest["id"])
            cursor = db.execute(
                """INSERT INTO route_plans
                   (probe_run_id,scan_id,created_at,status,summary,assignment_hash,
                    last_evaluated_scan_id,last_evaluated_probe_run_id,last_evaluated_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (probe_run_id, scan_id, evaluated_at,
                 "preview" if active is not None else "active", json.dumps(summary),
                 assignment_hash, scan_id, probe_run_id, evaluated_at),
            )
            plan_id = int(cursor.lastrowid)
            for item in assignments:
                db.execute(
                    """INSERT INTO route_assignments
                       (plan_id,panel_id,host_id,remark,addresses,inbound_tag,core_id,
                        inbound_number,relay_zone,route_host,physical_zone,public_port,
                        destination_type,destination_address,destination_port,destination_slot,
                        path_mode,latency_ms,loss_pct,score)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (plan_id, item["panel_id"], item["host_id"], item.get("remark"),
                     json.dumps(item["addresses"]), item["inbound_tag"], item["core_id"],
                     item["inbound_number"], item["relay_zone"], item["route_host"],
                     item["physical_zone"], item["public_port"],
                     item.get("destination_type", "physical"), item.get("destination_address"),
                     item.get("destination_port"), item.get("destination_slot"),
                     item.get("path_mode", "relay"), item.get("latency_ms"),
                        item.get("loss_pct"), item["score"]),
                )
            impact = self._route_plan_impact_with_db(
                db, plan_id, int(active["id"]) if active is not None else None,
            )
            enriched_summary = {
                **summary,
                "baseline_plan_id": (
                    int(impact["baseline_plan"]["id"])
                    if impact.get("baseline_plan") else None
                ),
                "impact": impact["summary"],
            }
            db.execute(
                "UPDATE route_plans SET summary=? WHERE id=?",
                (json.dumps(enriched_summary), plan_id),
            )
            self._ensure_route_plan_snapshot(db, plan_id)
        return plan_id

    def route_plan_history(self, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with self.connect() as db:
            total = int(db.execute("SELECT count(*) FROM route_plans").fetchone()[0])
            snapshot_bytes = int(db.execute(
                "SELECT coalesce(sum(length(snapshot_json)),0) FROM route_plan_snapshots"
            ).fetchone()[0] or 0)
            config_bytes = int(db.execute(
                "SELECT coalesce(sum(length(config_json)),0) FROM route_plan_config_snapshots"
            ).fetchone()[0] or 0)
            rows = [dict(row) for row in db.execute(
                """SELECT p.*,
                          s.snapshot_sha256,
                          length(s.snapshot_json) AS snapshot_bytes,
                          (SELECT count(*) FROM route_plan_config_snapshots c
                           WHERE c.plan_id=p.id) AS config_revisions,
                          (SELECT count(DISTINCT c.zone_id) FROM route_plan_config_snapshots c
                           WHERE c.plan_id=p.id) AS configured_zones,
                          (SELECT count(DISTINCT a.panel_id) FROM route_assignments a
                           WHERE a.plan_id=p.id) AS panels,
                          (SELECT count(DISTINCT a.relay_zone) FROM route_assignments a
                           WHERE a.plan_id=p.id) AS ingress_zones,
                          (SELECT count(*) FROM route_assignments a
                           WHERE a.plan_id=p.id) AS assignments
                   FROM route_plans p
                   LEFT JOIN route_plan_snapshots s ON s.plan_id=p.id
                   ORDER BY p.id DESC LIMIT ? OFFSET ?""",
                (limit, offset),
            ).fetchall()]
        for row in rows:
            try:
                row["summary"] = json.loads(row.get("summary") or "{}")
            except (TypeError, json.JSONDecodeError):
                row["summary"] = {}
            row["healthy"] = self.route_plan_is_healthy(int(row["id"]))
        return {
            "plans": rows, "total": total, "limit": limit, "offset": offset,
            "storage_bytes": snapshot_bytes + config_bytes,
            "snapshot_bytes": snapshot_bytes, "config_bytes": config_bytes,
        }

    @staticmethod
    def _route_assignment_endpoint(row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        addresses = row.get("addresses") or []
        if isinstance(addresses, str):
            try:
                addresses = json.loads(addresses)
            except json.JSONDecodeError:
                addresses = [addresses]
        return {
            "addresses": sorted(str(value) for value in addresses),
            "public_port": int(row.get("public_port") or 0),
            "inbound_tag": str(row.get("inbound_tag") or ""),
            "core_id": str(row.get("core_id") or ""),
        }

    @staticmethod
    def _route_assignment_path(row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        return {
            "ingress_edge": row.get("relay_zone"),
            "route_host": row.get("route_host"),
            "mode": row.get("path_mode") or "relay",
            "backend": row.get("physical_zone"),
            "destination_type": row.get("destination_type") or "physical",
            "destination_address": row.get("destination_address"),
            "destination_port": row.get("destination_port"),
            "destination_slot": row.get("destination_slot"),
        }

    def _route_plan_impact_with_db(self, db: Any, plan_id: int,
                                   baseline_plan_id: int | None = None) -> dict[str, Any]:
        candidate = db.execute(
            "SELECT id,status,created_at FROM route_plans WHERE id=?", (int(plan_id),)
        ).fetchone()
        if candidate is None:
            raise KeyError(plan_id)
        if baseline_plan_id is None:
            baseline = db.execute(
                """SELECT id,status,created_at FROM route_plans
                   WHERE status='active' AND id!=? ORDER BY id DESC LIMIT 1""",
                (int(plan_id),),
            ).fetchone()
            if baseline is None and str(candidate["status"]) == "active":
                baseline = db.execute(
                    """SELECT id,status,created_at FROM route_plans
                       WHERE id<? AND status IN ('superseded','active')
                       ORDER BY id DESC LIMIT 1""",
                    (int(plan_id),),
                ).fetchone()
        else:
            baseline = db.execute(
                "SELECT id,status,created_at FROM route_plans WHERE id=?",
                (int(baseline_plan_id),),
            ).fetchone()
            if baseline is None:
                raise KeyError(baseline_plan_id)

        def assignments(source_id: int | None) -> dict[tuple[str, str], dict[str, Any]]:
            if source_id is None:
                return {}
            return {
                (str(row["panel_id"]), str(row["host_id"])): dict(row)
                for row in db.execute(
                    "SELECT * FROM route_assignments WHERE plan_id=?",
                    (int(source_id),),
                ).fetchall()
            }

        before = assignments(int(baseline["id"]) if baseline is not None else None)
        after = assignments(int(candidate["id"]))
        panel_names = {
            str(row["panel_id"]): str(row["name"])
            for row in db.execute("SELECT panel_id,name FROM panel_registry").fetchall()
        }
        changes: list[dict[str, Any]] = []
        counts = Counter()
        panels: set[str] = set()
        for key in sorted(set(before) | set(after)):
            old = before.get(key)
            new = after.get(key)
            old_endpoint = self._route_assignment_endpoint(old)
            new_endpoint = self._route_assignment_endpoint(new)
            old_path = self._route_assignment_path(old)
            new_path = self._route_assignment_path(new)
            if old is None:
                kind = "added"
            elif new is None:
                kind = "removed"
            elif old_endpoint != new_endpoint:
                kind = "endpoint_changed"
            elif old_path != new_path:
                kind = "rerouted"
            else:
                kind = "unchanged"
            counts[kind] += 1
            if kind != "unchanged":
                panels.add(key[0])
            ingress_changed = bool(
                old_path and new_path and
                (old_path["ingress_edge"], old_path["route_host"]) !=
                (new_path["ingress_edge"], new_path["route_host"])
            )
            if kind == "endpoint_changed":
                connection_effect = "subscription_update_required"
            elif kind in {"added", "removed"}:
                connection_effect = "availability_changes"
            elif ingress_changed:
                connection_effect = "new_connections_change_ingress"
            elif kind == "rerouted":
                connection_effect = "new_connections_change_backend"
            else:
                connection_effect = "none"
            changes.append({
                "panel_id": key[0],
                "panel_name": panel_names.get(key[0], key[0]),
                "host_id": key[1],
                "remark": (new or old or {}).get("remark"),
                "kind": kind,
                "connection_effect": connection_effect,
                "subscription_change": kind == "endpoint_changed",
                "ingress_changed": ingress_changed,
                "before": {"endpoint": old_endpoint, "path": old_path},
                "after": {"endpoint": new_endpoint, "path": new_path},
            })
        changed = sum(value for name, value in counts.items() if name != "unchanged")
        subscription_changes = int(counts["endpoint_changed"])
        return {
            "baseline_plan": dict(baseline) if baseline is not None else None,
            "candidate_plan": dict(candidate),
            "summary": {
                "assignments_before": len(before),
                "assignments_after": len(after),
                "changed": changed,
                "unchanged": int(counts["unchanged"]),
                "rerouted": int(counts["rerouted"]),
                "added": int(counts["added"]),
                "removed": int(counts["removed"]),
                "endpoint_changes": subscription_changes,
                "subscription_changes": subscription_changes,
                "panels_affected": len(panels),
                "ingress_changes": sum(bool(row["ingress_changed"]) for row in changes),
            },
            "changes": changes,
        }

    def route_plan_impact(self, plan_id: int,
                          baseline_plan_id: int | None = None) -> dict[str, Any]:
        with self.connect() as db:
            return self._route_plan_impact_with_db(db, plan_id, baseline_plan_id)

    def route_plan_archive(self, plan_id: int) -> dict[str, Any]:
        with self.connect() as db:
            self._ensure_route_plan_snapshot(db, int(plan_id))
            row = db.execute(
                "SELECT * FROM route_plan_snapshots WHERE plan_id=?", (int(plan_id),)
            ).fetchone()
            configs = [dict(item) for item in db.execute(
                """SELECT id,plan_id,zone_id,config_sha256,config_json,captured_at
                   FROM route_plan_config_snapshots WHERE plan_id=?
                   ORDER BY captured_at,id""",
                (int(plan_id),),
            ).fetchall()]
        if row is None:
            raise KeyError(plan_id)
        snapshot = json.loads(row["snapshot_json"])
        for config in configs:
            config["config"] = json.loads(config.pop("config_json"))
        return {
            "plan_id": int(plan_id), "snapshot_sha256": row["snapshot_sha256"],
            "snapshot_bytes": len(row["snapshot_json"].encode()),
            "snapshot": snapshot, "configs": configs,
            "healthy": self.route_plan_is_healthy(int(plan_id)),
        }

    def rollback_plan_preview(self, plan_id: int) -> dict[str, Any]:
        source = self.routing_overview(int(plan_id))
        active = self.routing_overview()
        if not source.get("plan"):
            raise KeyError(plan_id)
        active_rows = {
            (str(row["panel_id"]), str(row["host_id"])): row
            for row in active.get("assignments") or []
        }
        source_rows = {
            (str(row["panel_id"]), str(row["host_id"])): row
            for row in source.get("assignments") or []
        }
        shared = sorted(set(active_rows) & set(source_rows))
        def backend_shape(row: dict[str, Any]) -> tuple[Any, ...]:
            return (
                row.get("relay_zone"), row.get("physical_zone"),
                row.get("destination_type"), row.get("destination_address"),
                row.get("destination_port"), row.get("destination_slot"),
                row.get("path_mode"),
            )
        changed = sum(
            backend_shape(active_rows[key]) != backend_shape(source_rows[key])
            for key in shared
        )
        return {
            "source_plan_id": int(plan_id),
            "active_plan_id": int(active["plan"]["id"]) if active.get("plan") else None,
            "healthy": self.route_plan_is_healthy(int(plan_id)),
            "shared_assignments": len(shared),
            "historical_only": len(set(source_rows) - set(active_rows)),
            "current_only": len(set(active_rows) - set(source_rows)),
            "backend_changes": changed,
            "subscription_endpoint_changes": 0,
        }

    def clone_route_plan_for_rollback(self, plan_id: int) -> int:
        """Create a staged candidate from history under today's endpoint leases."""
        source = self.routing_overview(int(plan_id))
        active = self.routing_overview()
        if not source.get("plan"):
            raise KeyError(plan_id)
        if not self.route_plan_is_healthy(int(plan_id)):
            raise ValueError(f"route plan {plan_id} depends on unavailable zones")
        active_rows = {
            (str(row["panel_id"]), str(row["host_id"])): row
            for row in active.get("assignments") or []
        }
        restored: list[dict[str, Any]] = []
        for historical in source.get("assignments") or []:
            key = (str(historical["panel_id"]), str(historical["host_id"]))
            current = active_rows.pop(key, None)
            if current is None:
                continue
            restored.append({
                **historical,
                # The public hostname(s) and port are customer contracts.
                # route_host is the internal CNAME target and belongs to the
                # backend topology being restored; preserving it would leave
                # every endpoint pinned to the failed/current ingress.
                "addresses": current.get("addresses") or historical.get("addresses") or [],
                "public_port": int(current["public_port"]),
            })
        # Endpoints created after the historical plan remain on their current
        # route instead of disappearing from customer subscriptions.
        restored.extend(active_rows.values())
        source_plan = source["plan"]
        summary = {
            "kind": "operator-rollback",
            "source_plan_id": int(plan_id),
            "source_snapshot_sha256": self.route_plan_archive(int(plan_id))["snapshot_sha256"],
            "preserved_endpoint_leases": True,
            "assignments": len(restored),
        }
        return self.save_route_plan(
            int(source_plan["probe_run_id"]), int(source_plan["scan_id"]),
            restored, summary,
        )

    def routing_overview(self, plan_id: int | None = None) -> dict[str, Any]:
        with self.connect() as db:
            if plan_id is None:
                plan = db.execute(
                    "SELECT * FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if plan is None:
                    plan = db.execute(
                        "SELECT * FROM route_plans WHERE status!='failed' ORDER BY id DESC LIMIT 1"
                    ).fetchone()
            else:
                plan = db.execute("SELECT * FROM route_plans WHERE id=?", (plan_id,)).fetchone()
            runs = [dict(row) for row in db.execute(
                "SELECT * FROM probe_runs ORDER BY id DESC LIMIT 20"
            )]
            if not plan:
                return {"plan": None, "assignments": [], "probe_runs": runs, "probe_results": []}
            assignments = []
            for row in db.execute(
                "SELECT * FROM route_assignments WHERE plan_id=? ORDER BY panel_id,CAST(host_id AS INTEGER),host_id",
                (plan["id"],),
            ):
                item = dict(row)
                item["addresses"] = json.loads(item["addresses"])
                # Public topology vocabulary.  Keep the legacy column names
                # for stored-plan and agent compatibility, while API clients
                # can describe O3 independently from panel/node terminology.
                # The edge is always the first O3 server customers reach.
                destination_type = str(item.get("destination_type") or "physical")
                path_mode = str(item.get("path_mode") or "relay")
                item["edge_zone"] = item.get("relay_zone")
                item["backend_zone"] = item.get("physical_zone")
                item["edge_mode"] = (
                    "external" if destination_type == "external"
                    else "local" if path_mode == "direct"
                    else "peer"
                )
                assignments.append(item)
            probes = [dict(row) for row in db.execute(
                "SELECT * FROM probe_results WHERE run_id=? ORDER BY source_zone,target_zone",
                (plan["probe_run_id"],),
            )]
            result_plan = dict(plan)
            result_plan["summary"] = json.loads(result_plan["summary"])
        from .relay_dependencies import project_assignments
        assignments = project_assignments(self, assignments)
        return {"plan": result_plan, "assignments": assignments,
                "probe_runs": runs, "probe_results": probes}

    def active_route_plan_id(self) -> int | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT id FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return int(row[0]) if row else None

    def promote_route_plan(self, plan_id: int) -> int | None:
        """Atomically make a verified preview active and retain its predecessor."""
        with self.connect() as db:
            candidate = db.execute(
                "SELECT id,status FROM route_plans WHERE id=?", (int(plan_id),)
            ).fetchone()
            if candidate is None:
                raise ValueError(f"route plan {plan_id} does not exist")
            if str(candidate["status"]) == "failed":
                raise ValueError(f"route plan {plan_id} has failed verification")
            prior = db.execute(
                "SELECT id FROM route_plans WHERE status='active' AND id!=? ORDER BY id DESC LIMIT 1",
                (int(plan_id),),
            ).fetchone()
            db.execute(
                "UPDATE route_plans SET status='superseded' WHERE status='active' AND id!=?",
                (int(plan_id),),
            )
            db.execute(
                "UPDATE route_plans SET status='active' WHERE id=?", (int(plan_id),)
            )
        return int(prior[0]) if prior else None

    def hold_route_plan(self, plan_id: int, *, reason: str) -> None:
        """Keep a dry-run or approval candidate out of agent desired state."""
        with self.connect() as db:
            row = db.execute(
                "SELECT status,summary FROM route_plans WHERE id=?", (int(plan_id),)
            ).fetchone()
            if row is None:
                raise KeyError(plan_id)
            if str(row["status"]) == "active":
                return
            try:
                summary = json.loads(row["summary"] or "{}")
            except (TypeError, json.JSONDecodeError):
                summary = {}
            summary["hold_reason"] = str(reason)
            summary["held_at"] = utc_now()
            db.execute(
                "UPDATE route_plans SET status='observed',summary=? WHERE id=?",
                (json.dumps(summary), int(plan_id)),
            )

    def stage_held_route_plan(self, plan_id: int) -> None:
        """Expose one retained candidate to staged agent reconciliation."""
        with self.connect() as db:
            row = db.execute(
                "SELECT status FROM route_plans WHERE id=?", (int(plan_id),)
            ).fetchone()
            if row is None:
                raise KeyError(plan_id)
            if str(row["status"]) == "failed":
                raise ValueError(f"route plan {plan_id} has failed verification")
            if str(row["status"]) == "active":
                return
            db.execute(
                """UPDATE route_plans SET status='superseded'
                   WHERE status='preview' AND id!=?""", (int(plan_id),)
            )
            db.execute(
                "UPDATE route_plans SET status='preview' WHERE id=?", (int(plan_id),)
            )

    def fail_route_plan(self, plan_id: int, error: str) -> None:
        """Reject a candidate without deleting it or disturbing the active plan."""
        with self.connect() as db:
            row = db.execute(
                "SELECT summary,status FROM route_plans WHERE id=?", (int(plan_id),)
            ).fetchone()
            if row is None or str(row["status"]) == "active":
                return
            try:
                summary = json.loads(row["summary"] or "{}")
            except (TypeError, json.JSONDecodeError):
                summary = {}
            summary["promotion_error"] = str(error)[:2000]
            summary["failed_at"] = utc_now()
            db.execute(
                "UPDATE route_plans SET status='failed',summary=? WHERE id=?",
                (json.dumps(summary), int(plan_id)),
            )

    def route_plan_is_healthy(self, plan_id: int) -> bool:
        """Conservatively decide whether a retained plan is a safe rollback."""
        primary_vantage_id = self.primary_probe_vantage_id()
        with self.connect() as db:
            rows = db.execute(
                """SELECT relay_zone,physical_zone,destination_type,path_mode
                   FROM route_assignments WHERE plan_id=?""",
                (int(plan_id),),
            ).fetchall()
            required = {
                str(value) for row in rows
                for value in (
                    row["relay_zone"],
                    row["physical_zone"] if str(row["destination_type"]) != "external" else None,
                )
                if value and not str(value).startswith("external:")
            }
            if not required:
                return bool(rows)
            placeholders = ",".join("?" for _ in required)
            zones = {
                str(row["zone_id"]): dict(row) for row in db.execute(
                    f"""SELECT zone_id,enabled,last_heartbeat_at FROM o3_zones
                        WHERE zone_id IN ({placeholders})""",
                    tuple(sorted(required)),
                )
            }
            reachability = {
                str(row["zone_id"]): dict(row) for row in db.execute(
                    f"""SELECT zone_id,ssh_ok,agent_ok,consecutive_failures,
                               icmp_ok,icmp_authoritative,icmp_consecutive_failures,
                               path_ok,path_authoritative,path_consecutive_failures
                        FROM zone_reachability
                        WHERE vantage_id=?
                          AND zone_id IN ({placeholders})""",
                    (primary_vantage_id, *tuple(sorted(required))),
                )
            }
        if set(zones) != required:
            return False
        for zone_id, zone in zones.items():
            if not bool(zone.get("enabled")):
                return False
            report = reachability.get(zone_id) or {}
            path_failed = (
                bool(report.get("path_authoritative"))
                and report.get("path_ok") is not None
                and not bool(report.get("path_ok"))
                and int(report.get("path_consecutive_failures") or 0) >= 3
            )
            icmp_failed = (
                bool(report.get("icmp_authoritative"))
                and report.get("icmp_ok") is not None
                and not bool(report.get("icmp_ok"))
                and int(report.get("icmp_consecutive_failures") or 0) >= 3
            )
            control_failed = (
                not bool(report.get("agent_ok"))
                and not bool(report.get("ssh_ok"))
                and int(report.get("consecutive_failures") or 0) >= 3
            )
            if path_failed or icmp_failed or control_failed:
                return False
        return True

    def relay_route_dependencies(self, plan_id: int | None = None) -> dict[str, set[str]]:
        """Physical zones that must be acknowledged before each relay is staged."""
        with self.connect() as db:
            if plan_id is None:
                row = db.execute(
                    """SELECT id FROM route_plans
                       WHERE status IN ('preview','active') ORDER BY id DESC LIMIT 1"""
                ).fetchone()
                if not row:
                    return {}
                plan_id = int(row[0])
            rows = db.execute(
                """SELECT DISTINCT relay_zone,physical_zone FROM route_assignments
                   WHERE plan_id=? AND coalesce(destination_type,'physical')!='external'
                     AND physical_zone NOT LIKE 'external:%'""",
                (int(plan_id),),
            ).fetchall()
        dependencies: dict[str, set[str]] = {}
        for row in rows:
            dependencies.setdefault(str(row["relay_zone"]), set()).add(
                str(row["physical_zone"])
            )
        return dependencies

    def configured_egress(self) -> dict[str, Any]:
        """Configured destinations aligned to the inventory scan of the active plan."""
        with self.connect() as db:
            plan = db.execute(
                "SELECT * FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if not plan:
                return {"plan_id": None, "scan_id": None,
                        "coverage": {"routes": 0, "resolved_routes": 0, "unknown_routes": 0,
                                     "inventory_available": False},
                        "endpoints": [], "route_destinations": []}
            plan_id, scan_id = int(plan["id"]), int(plan["scan_id"])
            assignments = [dict(row) for row in db.execute(
                "SELECT * FROM route_assignments WHERE plan_id=? ORDER BY panel_id,public_port",
                (plan_id,),
            )]
            bindings = {
                (row["panel_id"], row["core_id"], row["inbound_tag"]): dict(row)
                for row in db.execute("SELECT * FROM inbound_egress_bindings WHERE scan_id=?", (scan_id,))
            }
            outbounds = {
                (row["panel_id"], row["core_id"], row["outbound_tag"]): dict(row)
                for row in db.execute("SELECT * FROM egress_outbounds WHERE scan_id=?", (scan_id,))
            }
            targets: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
            for row in db.execute(
                "SELECT * FROM egress_targets WHERE scan_id=? ORDER BY target_index", (scan_id,)
            ):
                key = (row["panel_id"], row["core_id"], row["outbound_tag"])
                targets.setdefault(key, []).append(dict(row))
            panel_names = {row["panel_id"]: row["name"] for row in db.execute(
                "SELECT panel_id,name FROM panel_registry"
            )}
            core_names = {(row["panel_id"], row["core_id"]): row["core_name"] for row in db.execute(
                "SELECT DISTINCT panel_id,core_id,core_name FROM inbounds WHERE scan_id=?", (scan_id,)
            )}

        endpoints: dict[str, dict[str, Any]] = {}
        destinations = []
        resolved = 0
        for assignment in assignments:
            panel_id, core_id = str(assignment["panel_id"]), str(assignment["core_id"])
            tag, zone = str(assignment["inbound_tag"]), str(assignment["physical_zone"])
            route_key = f"{panel_id}|{assignment['public_port']}"
            outbound_tag = None
            protocol = "unknown"
            reason = ""
            if assignment.get("destination_type") == "external":
                address = str(assignment.get("destination_address") or zone)
                port = assignment.get("destination_port")
                endpoint_id = f"external:{panel_id}:{address}:{port or 0}"
                kind, resolution = "external", "deterministic"
                title = f"{address}:{port}" if port else address
            else:
                binding = bindings.get((panel_id, core_id, tag))
                resolution = str(binding["resolution"]) if binding else "unknown"
                outbound_tag = binding.get("primary_outbound_tag") if binding else None
                outbound = outbounds.get((panel_id, core_id, str(outbound_tag))) if outbound_tag else None
                protocol = str(outbound["protocol"]) if outbound else "unknown"
                outbound_targets = targets.get((panel_id, core_id, str(outbound_tag)), []) if outbound else []
                reason = str(binding.get("reason") or "") if binding else "egress inventory unavailable for plan scan"
                if outbound and outbound["kind"] == "freedom":
                    endpoint_id, kind, title = f"freedom:{zone}", "freedom", f"Freedom · {zone}"
                elif resolution in {"deterministic", "default"} and len(outbound_targets) == 1:
                    target = outbound_targets[0]
                    endpoint_id = f"network:{target['address']}:{target['port']}"
                    kind, title = "network", f"{target['address']}:{target['port']}"
                elif resolution == "blocked":
                    endpoint_id, kind, title = "blocked:configured", "blocked", "Blocked"
                elif resolution == "policy":
                    endpoint_id, kind, title = "policy:configured", "policy", "Policy-routed"
                elif resolution == "balanced":
                    endpoint_id, kind, title = "balanced:configured", "balanced", "Balanced"
                elif resolution == "multi_target":
                    endpoint_id, kind, title = "multi:configured", "multi_target", "Multiple targets"
                else:
                    endpoint_id, kind, title = f"unknown:{zone}", "unknown", "Unresolved egress"
            if resolution != "unknown":
                resolved += 1
            endpoint = endpoints.setdefault(endpoint_id, {
                "endpoint_id": endpoint_id, "kind": kind, "title": title,
                "address": title.rsplit(":", 1)[0] if kind == "network" else None,
                "port": int(title.rsplit(":", 1)[1]) if kind == "network" else None,
                "references": [], "route_keys": [],
            })
            ref_key = (panel_id, core_id, outbound_tag or resolution)
            reference = next((item for item in endpoint["references"] if item["reference_key"] == "|".join(ref_key)), None)
            if reference is None:
                reference = {
                    "reference_key": "|".join(ref_key), "panel_id": panel_id,
                    "panel_name": panel_names.get(panel_id, panel_id), "core_id": core_id,
                    "core_name": core_names.get((panel_id, core_id)),
                    "outbound_tag": outbound_tag or ("Freedom" if kind == "freedom" else title),
                    "protocol": protocol, "resolution": resolution, "reason": reason,
                    "route_keys": [],
                }
                endpoint["references"].append(reference)
            reference["route_keys"].append(route_key)
            endpoint["route_keys"].append(route_key)
            destinations.append({"route_key": route_key, "endpoint_id": endpoint_id,
                                 "panel_id": panel_id, "core_id": core_id,
                                 "inbound_tag": tag, "physical_zone": zone,
                                 "resolution": resolution})
        for endpoint in endpoints.values():
            endpoint["route_keys"] = sorted(set(endpoint["route_keys"]))
            endpoint["references"].sort(key=lambda item: (item["panel_name"], item["core_id"], item["outbound_tag"]))
        return {
            "plan_id": plan_id, "scan_id": scan_id,
            "coverage": {"routes": len(assignments), "resolved_routes": resolved,
                         "unknown_routes": len(assignments) - resolved,
                         "inventory_available": bool(bindings)},
            "endpoints": sorted(endpoints.values(), key=lambda item: (item["kind"], item["title"], item["endpoint_id"])),
            "route_destinations": destinations,
            "attribution": "configured_route",
        }

    def zones(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT zone_id,node_number,node_alias,name,role,role_mode,provision_state,"
                "classification_reason,address,advertised_ipv4,api_url,enabled,edge_enabled,"
                "lifecycle_state,lifecycle_detail,drain_started_at,drained_at,"
                "retire_started_at,retired_at,"
                "identity_state,observed_ipv4,last_heartbeat_at,bedrock_last_seen_at,"
                "active_boot_id,active_instance_id,active_kernel_boot_id,"
                "lease_generation,lease_acquired_at_ms,lease_last_seen_at_ms,"
                "lease_expires_at_ms,incarnation_state,incarnation_detail,"
                "bedrock_last_error,agent_version,agent_update_state,agent_update_error,"
                "agent_version_observed_at,created_at,updated_at "
                "FROM o3_zones ORDER BY enabled DESC,node_number IS NULL,node_number,zone_id"
            ).fetchall()
        return [self._server_projection(dict(row)) for row in rows]

    @staticmethod
    def _server_projection(row: dict[str, Any]) -> dict[str, Any]:
        """Expose a stable machine vocabulary without rewriting zone storage.

        ``o3_zones`` and the node-shaped agent protocol predate the public
        MehrControl terminology.  A server is the O³-managed machine; a node
        belongs to a panel adapter.  Keep both legacy keys for old agents and
        retained plans while giving all new consumers canonical server keys.
        """
        result = dict(row)
        alias = str(result.get("node_alias") or "")
        result["node_fqdn"] = f"n-{alias}.o3.w4r.app"
        result["server_id"] = result.get("zone_id")
        result["server_alias"] = alias
        result["server_fqdn"] = result["node_fqdn"]
        return result

    def set_agent_rollout(self, release_id: str, zone_id: str, state: str, *,
                          transport: str | None = None,
                          observed_version: str | None = None,
                          error: str | None = None) -> None:
        allowed = {"deferred", "queued", "accepted", "installing", "confirmed",
                   "failed", "rolled_back", "superseded"}
        if state not in allowed:
            raise ValueError(f"invalid agent rollout state: {state}")
        now = utc_now()
        accepted = now if state in {"accepted", "installing", "confirmed"} else None
        confirmed = now if state == "confirmed" else None
        failed = now if state == "failed" else None
        with self.connect() as db:
            db.execute(
                """INSERT INTO agent_release_rollouts
                   (release_id,zone_id,state,transport,desired_at,accepted_at,
                    confirmed_at,failed_at,observed_version,error,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(release_id,zone_id) DO UPDATE SET
                     state=excluded.state,
                     transport=coalesce(excluded.transport,agent_release_rollouts.transport),
                     accepted_at=coalesce(excluded.accepted_at,agent_release_rollouts.accepted_at),
                     confirmed_at=coalesce(excluded.confirmed_at,agent_release_rollouts.confirmed_at),
                     failed_at=coalesce(excluded.failed_at,agent_release_rollouts.failed_at),
                     observed_version=coalesce(excluded.observed_version,agent_release_rollouts.observed_version),
                     error=excluded.error,updated_at=excluded.updated_at""",
                (release_id, zone_id, state, transport, now, accepted, confirmed,
                 failed, observed_version, str(error)[:2000] if error else None, now),
            )

    def observe_agent_version(self, zone_id: str, version: str,
                              update_pending: bool = False,
                              update_error: str | None = None) -> None:
        now = utc_now()
        state = "installing" if update_pending else "current"
        with self.connect() as db:
            db.execute(
                """UPDATE o3_zones SET agent_version=?,agent_update_state=?,
                   agent_update_error=?,agent_version_observed_at=?,updated_at=?
                   WHERE zone_id=?""",
                (version or None, state, str(update_error)[:2000] if update_error else None,
                 now, now, zone_id),
            )
            rows = db.execute(
                """SELECT release_id,state FROM agent_release_rollouts
                   WHERE zone_id=? AND state NOT IN ('confirmed','rolled_back','superseded')""",
                (zone_id,),
            ).fetchall()
            for row in rows:
                release_id = str(row["release_id"])
                if version == release_id and not update_pending:
                    db.execute(
                        """UPDATE agent_release_rollouts SET state='confirmed',
                           confirmed_at=?,observed_version=?,error=NULL,updated_at=?
                           WHERE release_id=? AND zone_id=?""",
                        (now, version, now, release_id, zone_id),
                    )
                elif update_error:
                    db.execute(
                        """UPDATE agent_release_rollouts SET state='failed',failed_at=?,
                           observed_version=?,error=?,updated_at=?
                           WHERE release_id=? AND zone_id=?""",
                        (now, version or None, str(update_error)[:2000], now,
                         release_id, zone_id),
                    )

    def agent_release_overview(self, release_id: str | None = None) -> dict[str, Any]:
        if release_id is None:
            release_id = str(self.controller_setting("agent_release_queued", "") or "")
        with self.connect() as db:
            rows = [dict(row) for row in db.execute(
                """SELECT r.*,z.name AS zone_name,z.node_alias,z.role,
                          z.last_heartbeat_at,z.agent_version,z.agent_update_state,
                          z.agent_update_error
                   FROM agent_release_rollouts r
                   LEFT JOIN o3_zones z ON z.zone_id=r.zone_id
                   WHERE r.release_id=? ORDER BY r.zone_id""",
                (release_id,),
            )] if release_id else []
        counts: dict[str, int] = {}
        for row in rows:
            counts[str(row["state"])] = counts.get(str(row["state"]), 0) + 1
        return {
            "desired_release": release_id or None,
            "total": len(rows), "counts": counts, "zones": rows,
            "complete": bool(rows) and counts.get("confirmed", 0) == len(rows),
        }

    def bootstrap_edge_promotions(self) -> list[dict[str, Any]]:
        """Adopt live edges without changing routing, and discover idle nodes.

        This migration is deliberately observational. Zones already referenced
        by the active plan are grandfathered as promoted; unused zones start as
        discovered and must pass the promotion workflow before enforcement can
        safely admit them to a future plan.
        """
        now = utc_now()
        with self.connect() as db:
            active = {
                str(row[0])
                for row in db.execute(
                    """SELECT a.relay_zone FROM route_assignments a
                       JOIN route_plans p ON p.id=a.plan_id WHERE p.status='active'
                       UNION
                       SELECT a.physical_zone FROM route_assignments a
                       JOIN route_plans p ON p.id=a.plan_id WHERE p.status='active'"""
                ).fetchall()
                if row[0]
            }
            zones = db.execute(
                """SELECT zone_id,address,advertised_ipv4,observed_ipv4
                   FROM o3_zones WHERE enabled=1
                     AND coalesce(edge_enabled,1)=1
                     AND coalesce(lifecycle_state,'active')='active'"""
            ).fetchall()
            for zone in zones:
                zone_id = str(zone["zone_id"])
                address = str(
                    zone["advertised_ipv4"] or zone["observed_ipv4"]
                    or zone["address"] or ""
                )
                state = "promoted" if zone_id in active else "discovered"
                db.execute(
                    """INSERT INTO edge_promotions
                       (zone_id,generation,state,candidate_address,active_address,
                        required_vantages,required_probe_rounds,promoted_at,
                        created_at,updated_at)
                       VALUES (?,1,?,?,?,2,3,?,?,?)
                       ON CONFLICT(zone_id) DO NOTHING""",
                    (zone_id, state,
                     None if state == "promoted" else address,
                     address if state == "promoted" else None,
                     now if state == "promoted" else None, now, now),
                )
                if address:
                    db.execute(
                        """INSERT INTO edge_address_history
                           (zone_id,address,disposition,reason,first_seen_at,last_seen_at)
                           VALUES (?,?,?,?,?,?)
                           ON CONFLICT(zone_id,address) DO UPDATE SET
                             last_seen_at=excluded.last_seen_at""",
                        (zone_id, address,
                         "active" if state == "promoted" else "observed",
                         "adopted from active route plan" if state == "promoted"
                         else "discovered without active assignments", now, now),
                    )
            rows = db.execute(
                "SELECT * FROM edge_promotions ORDER BY zone_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def edge_promotion(self, zone_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM edge_promotions WHERE zone_id=?", (str(zone_id),)
            ).fetchone()
        return dict(row) if row else None

    def edge_promotions(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM edge_promotions ORDER BY zone_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def begin_edge_promotion_candidate(self, zone_id: str, address: str, *,
                                       operation_id: str | None = None,
                                       operator_override: bool = False
                                       ) -> dict[str, Any]:
        """Start a new fenced generation for an observed edge address."""
        self.bootstrap_edge_promotions()
        now = utc_now()
        with self.connect() as db:
            current = db.execute(
                "SELECT * FROM edge_promotions WHERE zone_id=?", (str(zone_id),)
            ).fetchone()
            if current is None:
                raise KeyError(zone_id)
            if str(current["state"]) == "retired":
                raise ValueError("retired edge cannot accept a promotion candidate")
            generation = int(current["generation"]) + 1
            previous = str(current["active_address"] or "") or None
            changed = db.execute(
                """UPDATE edge_promotions SET generation=?,state='staging',
                   candidate_address=?,previous_address=?,successful_probe_rounds=0,
                   failed_probe_rounds=0,soak_started_at_ms=NULL,soak_until_ms=NULL,
                   evidence_expires_at_ms=NULL,failure_reason=NULL,
                   operator_override=?,operation_id=?,updated_at=?
                   WHERE zone_id=? AND generation=? AND state!='retired'""",
                (generation, str(address), previous, int(operator_override),
                 operation_id, now, str(zone_id), int(current["generation"])),
            ).rowcount
            if changed != 1:
                raise ValueError("edge promotion generation changed")
            db.execute(
                """INSERT INTO edge_address_history
                   (zone_id,address,disposition,reason,first_seen_at,last_seen_at)
                   VALUES (?,?,'candidate','reported by authenticated agent',?,?)
                   ON CONFLICT(zone_id,address) DO UPDATE SET
                     disposition='candidate',reason=excluded.reason,
                     last_seen_at=excluded.last_seen_at""",
                (str(zone_id), str(address), now, now),
            )
            row = db.execute(
                "SELECT * FROM edge_promotions WHERE zone_id=?", (str(zone_id),)
            ).fetchone()
        return dict(row)

    def transition_edge_promotion(self, zone_id: str, *, expected_generation: int,
                                  from_states: set[str], state: str,
                                  values: dict[str, Any] | None = None) -> dict[str, Any]:
        allowed_columns = {
            "candidate_address", "active_address", "previous_address",
            "required_vantages", "required_probe_rounds",
            "successful_probe_rounds", "failed_probe_rounds",
            "soak_started_at_ms", "soak_until_ms", "evidence_expires_at_ms",
            "promoted_at", "quarantined_at", "failure_reason",
            "operator_override", "operation_id",
        }
        updates = {key: value for key, value in (values or {}).items()
                   if key in allowed_columns}
        assignments = ["state=?", "updated_at=?"]
        parameters: list[Any] = [str(state), utc_now()]
        for key, value in updates.items():
            assignments.append(f"{key}=?")
            parameters.append(value)
        placeholders = ",".join("?" for _ in from_states)
        parameters.extend([str(zone_id), int(expected_generation), *sorted(from_states)])
        with self.connect() as db:
            cursor = db.execute(
                f"""UPDATE edge_promotions SET {','.join(assignments)}
                    WHERE zone_id=? AND generation=? AND state IN ({placeholders})""",
                tuple(parameters),
            )
            if not cursor.rowcount:
                raise ValueError("edge promotion generation or state changed")
            if state == "promoted":
                candidate = updates.get("active_address") or db.execute(
                    "SELECT candidate_address FROM edge_promotions WHERE zone_id=?",
                    (str(zone_id),),
                ).fetchone()[0]
                if candidate:
                    db.execute(
                        """UPDATE edge_address_history SET disposition='superseded',
                           reason='replaced by a promoted address',last_seen_at=?
                           WHERE zone_id=? AND disposition='active' AND address!=?""",
                        (utc_now(), str(zone_id), str(candidate)),
                    )
                    db.execute(
                        """UPDATE edge_address_history SET disposition='active',
                           reason='promotion completed',last_seen_at=?
                           WHERE zone_id=? AND address=?""",
                        (utc_now(), str(zone_id), str(candidate)),
                    )
            row = db.execute(
                "SELECT * FROM edge_promotions WHERE zone_id=?", (str(zone_id),)
            ).fetchone()
        return dict(row)

    def record_edge_promotion_evidence(
        self, zone_id: str, generation: int, gate_name: str, status: str, *,
        vantage_id: str | None = None, probe_round: int | None = None,
        latency_ms: float | None = None, details: dict[str, Any] | None = None,
        expires_at_ms: int | None = None,
    ) -> int:
        with self.connect() as db:
            cursor = db.execute(
                """INSERT INTO edge_promotion_evidence
                   (zone_id,generation,gate_name,vantage_id,probe_round,status,
                    latency_ms,details_json,observed_at_ms,expires_at_ms)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (str(zone_id), int(generation), str(gate_name), vantage_id,
                 probe_round, str(status), latency_ms,
                 json.dumps(redact(details or {}), ensure_ascii=False),
                 int(time.time() * 1000), expires_at_ms),
            )
            return int(cursor.lastrowid or 0)

    def edge_promotion_evidence(self, zone_id: str, *, limit: int = 200
                                ) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM edge_promotion_evidence WHERE zone_id=?
                   ORDER BY observed_at_ms DESC,id DESC LIMIT ?""",
                (str(zone_id), max(1, min(int(limit), 1000))),
            ).fetchall()
        values = []
        for row in rows:
            item = dict(row)
            try:
                item["details"] = json.loads(item.pop("details_json") or "{}")
            except json.JSONDecodeError:
                item["details"] = {}
            values.append(item)
        return values

    @staticmethod
    def _public_edge_promotion_decision(row: Any) -> dict[str, Any]:
        item = dict(row)
        for column, public_name, fallback in (
            ("affected_panels_json", "affected_panels", []),
            ("affected_zones_json", "affected_zones", []),
            ("gates_json", "gates", []),
            ("plan_json", "plan", {}),
        ):
            try:
                item[public_name] = json.loads(item.pop(column) or json.dumps(fallback))
            except (TypeError, json.JSONDecodeError):
                item[public_name] = fallback
        return item

    def save_edge_promotion_decision(
        self, *, mode: str, trigger: str, status: str,
        source_plan_id: int | None, candidate_plan_id: int | None,
        changed_assignments: int, affected_panels: list[str],
        affected_zones: list[str], gates: list[dict[str, Any]],
        plan: dict[str, Any], rationale: str,
        operation_id: str | None = None,
    ) -> dict[str, Any]:
        """Persist the exact evidence and proposed action before any promotion."""
        decision_id = f"promotion-{_new_ulid()}"
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO edge_promotion_decisions
                   (id,mode,trigger,status,source_plan_id,candidate_plan_id,
                    changed_assignments,affected_panels_json,affected_zones_json,
                    gates_json,plan_json,rationale,operation_id,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (decision_id, str(mode), str(trigger), str(status),
                 source_plan_id, candidate_plan_id, int(changed_assignments),
                 json.dumps(sorted(set(map(str, affected_panels)))),
                 json.dumps(sorted(set(map(str, affected_zones)))),
                 json.dumps(redact(gates), ensure_ascii=False),
                 json.dumps(redact(plan), ensure_ascii=False),
                 str(rationale)[:4000], operation_id, now, now),
            )
            row = db.execute(
                "SELECT * FROM edge_promotion_decisions WHERE id=?", (decision_id,)
            ).fetchone()
        return self._public_edge_promotion_decision(row)

    def update_edge_promotion_decision(
        self, decision_id: str, status: str, *, rationale: str | None = None,
        operation_id: str | None = None, override_id: str | None = None,
        completed: bool = False,
    ) -> dict[str, Any]:
        now = utc_now()
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM edge_promotion_decisions WHERE id=?", (decision_id,)
            ).fetchone()
            if row is None:
                raise KeyError(decision_id)
            db.execute(
                """UPDATE edge_promotion_decisions SET status=?,
                   rationale=coalesce(?,rationale),
                   operation_id=coalesce(?,operation_id),
                   override_id=coalesce(?,override_id),updated_at=?,
                   completed_at=CASE WHEN ? THEN ? ELSE completed_at END
                   WHERE id=?""",
                (str(status), rationale, operation_id, override_id, now,
                 bool(completed), now, str(decision_id)),
            )
            updated = db.execute(
                "SELECT * FROM edge_promotion_decisions WHERE id=?", (decision_id,)
            ).fetchone()
        return self._public_edge_promotion_decision(updated)

    def edge_promotion_decision(self, decision_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM edge_promotion_decisions WHERE id=?", (str(decision_id),)
            ).fetchone()
        return self._public_edge_promotion_decision(row) if row else None

    def edge_promotion_decisions(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM edge_promotion_decisions
                   ORDER BY updated_at DESC LIMIT ?""",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
        return [self._public_edge_promotion_decision(row) for row in rows]

    def edge_promotion_decision_for_candidate(
        self, candidate_plan_id: int,
    ) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                """SELECT * FROM edge_promotion_decisions
                   WHERE candidate_plan_id=? ORDER BY created_at DESC LIMIT 1""",
                (int(candidate_plan_id),),
            ).fetchone()
        return self._public_edge_promotion_decision(row) if row else None

    @staticmethod
    def _public_route_override(row: Any) -> dict[str, Any]:
        item = dict(row)
        item["locked"] = bool(item.get("locked"))
        for column, public_name, fallback in (
            ("protected_zones_json", "protected_zones", []),
            ("baseline_json", "baseline", {}),
            ("last_outcome_json", "last_outcome_details", {}),
        ):
            try:
                item[public_name] = json.loads(item.pop(column) or json.dumps(fallback))
            except (TypeError, json.JSONDecodeError):
                item[public_name] = fallback
        return item

    def create_operator_route_override(
        self, *, decision_id: str | None, plan_id: int, locked: bool,
        reason: str, actor: str | None, protected_zones: list[str],
        baseline: dict[str, Any], expires_at_ms: int | None = None,
    ) -> dict[str, Any]:
        """Give a human-owned route plan precedence over normal automation."""
        override_id = f"override-{_new_ulid()}"
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """UPDATE operator_route_overrides SET status='superseded',
                   released_at=?,updated_at=? WHERE status='active'""",
                (now, now),
            )
            db.execute(
                """INSERT INTO operator_route_overrides
                   (id,decision_id,plan_id,status,locked,reason,actor,
                    protected_zones_json,baseline_json,expires_at_ms,
                    created_at,updated_at)
                   VALUES (?,?,?,'active',?,?,?,?,?,?,?,?)""",
                (override_id, decision_id, int(plan_id), int(bool(locked)),
                 str(reason)[:2000], actor,
                 json.dumps(sorted(set(map(str, protected_zones)))),
                 json.dumps(redact(baseline), ensure_ascii=False),
                 expires_at_ms, now, now),
            )
            row = db.execute(
                "SELECT * FROM operator_route_overrides WHERE id=?", (override_id,)
            ).fetchone()
        return self._public_route_override(row)

    def active_operator_route_override(self, *, now_ms: int | None = None
                                       ) -> dict[str, Any] | None:
        current_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        with self.connect() as db:
            row = db.execute(
                """SELECT * FROM operator_route_overrides
                   WHERE status='active' ORDER BY created_at DESC LIMIT 1"""
            ).fetchone()
            if row is not None and row["expires_at_ms"] is not None \
                    and int(row["expires_at_ms"]) <= current_ms:
                now = utc_now()
                db.execute(
                    """UPDATE operator_route_overrides SET status='expired',
                       released_at=?,updated_at=? WHERE id=? AND status='active'""",
                    (now, now, row["id"]),
                )
                row = None
        return self._public_route_override(row) if row else None

    def release_operator_route_override(self, override_id: str, *, actor: str | None = None
                                        ) -> dict[str, Any]:
        now = utc_now()
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM operator_route_overrides WHERE id=?", (override_id,)
            ).fetchone()
            if row is None:
                raise KeyError(override_id)
            detail = {"released_by": actor} if actor else {}
            db.execute(
                """UPDATE operator_route_overrides SET status='released',
                   last_outcome='released',last_outcome_json=?,released_at=?,updated_at=?
                   WHERE id=?""",
                (json.dumps(detail), now, now, override_id),
            )
            updated = db.execute(
                "SELECT * FROM operator_route_overrides WHERE id=?", (override_id,)
            ).fetchone()
        return self._public_route_override(updated)

    def update_operator_route_override_outcome(
        self, override_id: str, outcome: str, details: dict[str, Any],
    ) -> tuple[dict[str, Any], bool]:
        """Persist monitoring comparisons and return whether the outcome changed."""
        now = utc_now()
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM operator_route_overrides WHERE id=?", (override_id,)
            ).fetchone()
            if row is None:
                raise KeyError(override_id)
            changed = str(row["last_outcome"] or "") != str(outcome)
            db.execute(
                """UPDATE operator_route_overrides SET last_outcome=?,
                   last_outcome_json=?,updated_at=? WHERE id=?""",
                (str(outcome), json.dumps(redact(details), ensure_ascii=False),
                 now, override_id),
            )
            updated = db.execute(
                "SELECT * FROM operator_route_overrides WHERE id=?", (override_id,)
            ).fetchone()
        return self._public_route_override(updated), changed

    def operator_route_overrides(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM operator_route_overrides
                   ORDER BY updated_at DESC LIMIT ?""",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
        return [self._public_route_override(row) for row in rows]

    def request_panel_inventory(self, panel_id: str) -> dict[str, Any]:
        now, now_ms = utc_now(), int(time.time() * 1000)
        with self.connect() as db:
            db.execute(
                """INSERT INTO panel_inventory_heads
                   (panel_id,desired_generation,state,last_requested_at,
                    next_due_at_ms,updated_at)
                   VALUES (?,1,'queued',?,?,?)
                   ON CONFLICT(panel_id) DO UPDATE SET
                     desired_generation=panel_inventory_heads.desired_generation+1,
                     state=CASE WHEN panel_inventory_heads.state='fetching'
                       THEN panel_inventory_heads.state ELSE 'queued' END,
                     last_requested_at=excluded.last_requested_at,
                     next_due_at_ms=excluded.next_due_at_ms,
                     updated_at=excluded.updated_at""",
                (str(panel_id), now, now_ms, now),
            )
            row = db.execute(
                "SELECT * FROM panel_inventory_heads WHERE panel_id=?",
                (str(panel_id),),
            ).fetchone()
        return dict(row)

    def start_panel_inventory(self, panel_id: str) -> dict[str, Any]:
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO panel_inventory_heads
                   (panel_id,desired_generation,observed_generation,state,
                    last_started_at,updated_at)
                   VALUES (?,1,1,'fetching',?,?)
                   ON CONFLICT(panel_id) DO UPDATE SET
                     observed_generation=panel_inventory_heads.desired_generation,
                     state='fetching',last_started_at=excluded.last_started_at,
                     updated_at=excluded.updated_at""",
                (str(panel_id), now, now),
            )
            row = db.execute(
                "SELECT * FROM panel_inventory_heads WHERE panel_id=?",
                (str(panel_id),),
            ).fetchone()
        return dict(row)

    def complete_panel_inventory(self, panel_id: str, scan_id: int, *,
                                 content_hash: str, routing_hash: str,
                                 next_due_seconds: int, _db: Any = None) -> dict[str, Any]:
        now, now_ms = utc_now(), int(time.time() * 1000)
        with (nullcontext(_db) if _db is not None else self.connect()) as db:
            row = db.execute(
                "SELECT * FROM panel_inventory_heads WHERE panel_id=?",
                (str(panel_id),),
            ).fetchone()
            if row is None:
                raise KeyError(panel_id)
            observed = int(row["observed_generation"])
            desired = int(row["desired_generation"])
            state = "queued" if desired > observed else "idle"
            db.execute(
                """UPDATE panel_inventory_heads SET published_generation=?,
                   state=?,content_hash=?,routing_hash=?,last_good_at=?,
                   next_due_at_ms=?,consecutive_failures=0,last_error=NULL,
                   source_scan_id=?,updated_at=? WHERE panel_id=?""",
                (observed, state, str(content_hash), str(routing_hash), now,
                 now_ms + max(10, int(next_due_seconds)) * 1000,
                 int(scan_id), now, str(panel_id)),
            )
            updated = db.execute(
                "SELECT * FROM panel_inventory_heads WHERE panel_id=?",
                (str(panel_id),),
            ).fetchone()
        return dict(updated)

    @staticmethod
    def _inventory_entity_disabled(value: dict[str, Any]) -> bool:
        """Interpret only explicit lifecycle evidence; absence is never disabled."""
        for key in ("is_disabled", "isDisabled", "disabled"):
            if key in value:
                return bool(value.get(key))
        if "enabled" in value:
            return not bool(value.get("enabled"))
        return str(value.get("status") or "").strip().lower() in {
            "disabled", "deleted", "inactive", "stopped",
        }

    @staticmethod
    def _inventory_candidate_resources(result: dict[str, Any]
                                       ) -> dict[str, dict[str, dict[str, Any]]]:
        resources: dict[str, dict[str, dict[str, Any]]] = {
            "node": {}, "host": {}, "inbound": {},
        }
        nodes = result.get("nodes") or []
        if isinstance(nodes, dict):
            nodes = nodes.get("nodes") or []
        for value in nodes:
            if not isinstance(value, dict):
                continue
            identity = str(value.get("id", value.get("name", "unknown")))
            resources["node"][identity] = {
                "id": identity, "name": value.get("name"),
                "address": value.get("address"), "port": value.get("port"),
                "status": value.get("status"),
                "disabled": Store._inventory_entity_disabled(value),
            }
        for value in result.get("hosts") or []:
            if not isinstance(value, dict):
                continue
            identity = str(value.get(
                "id", f"{value.get('remark', 'unknown')}:{value.get('port', '')}",
            ))
            address = value.get("address")
            if isinstance(address, list):
                address = ",".join(map(str, address))
            resources["host"][identity] = {
                "id": identity, "remark": value.get("remark"),
                "address": address, "port": value.get("port"),
                "inbound_tag": value.get("inbound_tag"),
                "disabled": Store._inventory_entity_disabled(value),
            }
        cores = result.get("cores") or []
        for core in cores:
            if not isinstance(core, dict):
                continue
            core_id = str(core.get("id", core.get("name", "unknown")))
            core_name = core.get("name")
            for value in (core.get("config") or {}).get("inbounds") or []:
                if not isinstance(value, dict):
                    continue
                tag = str(value.get("tag", "unknown"))
                stream = value.get("streamSettings") or {}
                identity = f"{core_id}:{tag}"
                resources["inbound"][identity] = {
                    "id": identity, "core_id": core_id, "core_name": core_name,
                    "tag": tag, "listen": value.get("listen"),
                    "port": value.get("port"), "protocol": value.get("protocol"),
                    "network": stream.get("network"),
                    "security": stream.get("security"),
                    "disabled": Store._inventory_entity_disabled(value),
                }
        # A few adapter fixtures expose already-normalized inbounds. Support
        # that contract without replacing richer core-derived evidence.
        for value in result.get("inbounds") or []:
            if not isinstance(value, dict):
                continue
            core_id = str(value.get("core_id", value.get("core", "default")))
            tag = str(value.get("tag", value.get("id", "unknown")))
            identity = f"{core_id}:{tag}"
            resources["inbound"].setdefault(identity, {
                "id": identity, "core_id": core_id,
                "core_name": value.get("core_name"), "tag": tag,
                "listen": value.get("listen"), "port": value.get("port"),
                "protocol": value.get("protocol"), "network": value.get("network"),
                "security": value.get("security"),
                "disabled": Store._inventory_entity_disabled(value),
            })
        return resources

    @staticmethod
    def _inventory_published_resources_db(db: Any, panel_id: str
                                         ) -> tuple[int | None, dict[str, dict[str, dict[str, Any]]]]:
        head = db.execute(
            "SELECT source_scan_id FROM panel_inventory_heads WHERE panel_id=?",
            (str(panel_id),),
        ).fetchone()
        scan_id = int(head["source_scan_id"]) if head and head["source_scan_id"] else None
        resources: dict[str, dict[str, dict[str, Any]]] = {
            "node": {}, "host": {}, "inbound": {},
        }
        if scan_id is None:
            return None, resources
        for row in db.execute(
            "SELECT * FROM nodes WHERE scan_id=? AND panel_id=?", (scan_id, panel_id),
        ):
            value = _decoded_payload(row["payload"])
            identity = str(row["node_id"])
            resources["node"][identity] = {
                "id": identity, "name": row["name"], "address": row["address"],
                "port": row["port"], "status": row["status"],
                "disabled": Store._inventory_entity_disabled(value),
            }
        for row in db.execute(
            "SELECT * FROM inventory_hosts WHERE scan_id=? AND panel_id=?", (scan_id, panel_id),
        ):
            value = _decoded_payload(row["payload"])
            identity = str(row["host_id"])
            resources["host"][identity] = {
                "id": identity, "remark": row["remark"], "address": row["address"],
                "port": row["port"], "inbound_tag": row["inbound_tag"],
                "disabled": Store._inventory_entity_disabled(value),
            }
        for row in db.execute(
            "SELECT * FROM inbounds WHERE scan_id=? AND panel_id=?", (scan_id, panel_id),
        ):
            identity = f"{row['core_id']}:{row['tag']}"
            value = _decoded_payload(row["payload"])
            resources["inbound"][identity] = {
                "id": identity, "core_id": str(row["core_id"]),
                "core_name": row["core_name"], "tag": row["tag"],
                "listen": row["listen"], "port": row["port"],
                "protocol": row["protocol"], "network": row["network"],
                "security": row["security"],
                "disabled": Store._inventory_entity_disabled(value),
            }
        return scan_id, resources

    @staticmethod
    def _panel_incident_key(panel_id: str, event_type: str,
                            entity_type: str, entity_id: str) -> str:
        source = "\0".join((panel_id, event_type, entity_type, entity_id))
        return "pei-" + hashlib.sha256(source.encode()).hexdigest()[:24]

    def _append_panel_evidence_db(self, db: Any, *, panel_id: str,
                                  event_type: str, entity_type: str,
                                  entity_id: str, severity: str,
                                  decision: str, authoritative: bool,
                                  summary: str, evidence: dict[str, Any],
                                  incident_key: str | None = None,
                                  observed_at_ms: int | None = None) -> None:
        observed_at_ms = int(observed_at_ms or time.time() * 1000)
        db.execute(
            """INSERT INTO panel_evidence_events
               (incident_key,panel_id,event_type,entity_type,entity_id,severity,
                decision,authoritative,summary,evidence_json,observed_at_ms,created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (incident_key, str(panel_id), str(event_type), str(entity_type),
             str(entity_id), str(severity), str(decision), int(authoritative),
             str(summary)[:1000], json.dumps(redact(evidence), ensure_ascii=False),
             observed_at_ms, utc_now()),
        )

    def _observe_panel_incident_db(self, db: Any, *, panel_id: str,
                                   event_type: str, entity_type: str,
                                   entity_id: str, severity: str,
                                   summary: str, evidence: dict[str, Any],
                                   required_observations: int,
                                   authoritative: bool = True,
                                   candidate_key: str | None = None) -> dict[str, Any]:
        now, now_ms = utc_now(), int(time.time() * 1000)
        key = self._panel_incident_key(panel_id, event_type, entity_type, entity_id)
        candidate_hash = hashlib.sha256((candidate_key or json.dumps(
            redact(evidence), sort_keys=True, separators=(",", ":"), default=str,
        )).encode()).hexdigest()
        old = db.execute(
            "SELECT * FROM panel_inventory_incidents WHERE incident_key=?", (key,),
        ).fetchone()
        if old and str(old["state"]) != "resolved" and \
                str(old["candidate_hash"]) == candidate_hash:
            consecutive = int(old["consecutive_observations"] or 0) + (
                1 if authoritative else 0
            )
            first_ms = int(old["first_observed_at_ms"])
        else:
            consecutive = 1 if authoritative else 0
            first_ms = now_ms
        required = max(1, int(required_observations))
        confirmed = bool(authoritative and consecutive >= required)
        state = "confirmed" if confirmed else "observing"
        confirmed_at = now_ms if confirmed else (
            int(old["confirmed_at_ms"]) if old and old["confirmed_at_ms"] else None
        )
        db.execute(
            """INSERT INTO panel_inventory_incidents
               (incident_key,panel_id,event_type,entity_type,entity_id,state,severity,
                candidate_hash,consecutive_observations,required_observations,
                first_observed_at_ms,last_observed_at_ms,confirmed_at_ms,resolved_at_ms,
                summary,evidence_json,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?,?,?)
               ON CONFLICT(incident_key) DO UPDATE SET
                 state=excluded.state,severity=excluded.severity,
                 candidate_hash=excluded.candidate_hash,
                 consecutive_observations=excluded.consecutive_observations,
                 required_observations=excluded.required_observations,
                 first_observed_at_ms=excluded.first_observed_at_ms,
                 last_observed_at_ms=excluded.last_observed_at_ms,
                 confirmed_at_ms=CASE
                   WHEN panel_inventory_incidents.state='resolved'
                     THEN excluded.confirmed_at_ms
                   ELSE coalesce(panel_inventory_incidents.confirmed_at_ms,
                                 excluded.confirmed_at_ms)
                 END,
                 resolved_at_ms=NULL,summary=excluded.summary,
                 evidence_json=excluded.evidence_json,updated_at=excluded.updated_at""",
            (key, panel_id, event_type, entity_type, entity_id, state, severity,
             candidate_hash, consecutive, required, first_ms, now_ms, confirmed_at,
             summary[:1000], json.dumps(redact(evidence), ensure_ascii=False), now),
        )
        self._append_panel_evidence_db(
            db, panel_id=panel_id, event_type=event_type,
            entity_type=entity_type, entity_id=entity_id, severity=severity,
            decision=state, authoritative=authoritative, summary=summary,
            evidence={**evidence, "consecutive_observations": consecutive,
                      "required_observations": required}, incident_key=key,
            observed_at_ms=now_ms,
        )
        return {"incident_key": key, "event_type": event_type,
                "entity_type": entity_type, "entity_id": entity_id,
                "evidence": redact(evidence),
                "state": state, "confirmed": confirmed,
                "consecutive_observations": consecutive,
                "required_observations": required, "summary": summary,
                "repair_evidence": f"{first_ms}:{candidate_hash}"}

    def _resolve_panel_incident_db(self, db: Any, row: Any, *,
                                   summary: str, evidence: dict[str, Any]) -> None:
        if str(row["state"]) == "resolved":
            return
        now, now_ms = utc_now(), int(time.time() * 1000)
        db.execute(
            """UPDATE panel_inventory_incidents SET state='resolved',resolved_at_ms=?,
               last_observed_at_ms=?,summary=?,evidence_json=?,updated_at=?
               WHERE incident_key=?""",
            (now_ms, now_ms, summary[:1000],
             json.dumps(redact(evidence), ensure_ascii=False), now,
             str(row["incident_key"])),
        )
        self._append_panel_evidence_db(
            db, panel_id=str(row["panel_id"]), event_type=str(row["event_type"]),
            entity_type=str(row["entity_type"]), entity_id=str(row["entity_id"]),
            severity="info", decision="resolved", authoritative=True,
            summary=summary, evidence=evidence,
            incident_key=str(row["incident_key"]), observed_at_ms=now_ms,
        )

    def _evaluate_panel_inventory_candidate_db(
        self, db: Any, panel_id: str, result: dict[str, Any], *,
        duration_ms: int | None = None, slow_threshold_ms: int = 5_000,
    ) -> dict[str, Any]:
        """Classify a panel response before it can replace authoritative state."""
        failures = [str(value) for value in result.get("errors") or []]
        source_scan_id, before = self._inventory_published_resources_db(db, panel_id)
        after = self._inventory_candidate_resources(result)
        active = db.execute(
            """SELECT * FROM panel_inventory_incidents
               WHERE panel_id=? AND state!='resolved'""", (panel_id,),
        ).fetchall()

        slow = duration_ms is not None and int(duration_ms) >= max(250, int(slow_threshold_ms))
        if slow:
            self._observe_panel_incident_db(
                db, panel_id=panel_id, event_type="panel.api.slow",
                entity_type="panel", entity_id=panel_id, severity="warning",
                summary=(f"Panel inventory API took {int(duration_ms)} ms; "
                         "the response was evaluated independently of its latency."),
                evidence={"duration_ms": int(duration_ms),
                          "threshold_ms": int(slow_threshold_ms)},
                required_observations=1, authoritative=True,
                candidate_key="panel-api-slow",
            )
        if failures:
            incident = self._observe_panel_incident_db(
                db, panel_id=panel_id, event_type="panel.scan.degraded",
                entity_type="panel", entity_id=panel_id, severity="error",
                summary=("Panel returned an incomplete inventory; the last complete "
                         "generation remains authoritative."),
                evidence={"errors": failures, "source_scan_id": source_scan_id,
                          "candidate_counts": {key: len(value) for key, value in after.items()}},
                required_observations=1, authoritative=False,
                candidate_key="panel-scan-degraded",
            )
            return {"publish": True, "held": False, "degraded": True,
                    "incidents": [incident], "source_scan_id": source_scan_id,
                    "reason": "adapter reported incomplete inventory"}

        # A complete scan resolves transport/degradation evidence. Slow API
        # recovery is independent from inventory correctness.
        for row in active:
            event_type = str(row["event_type"])
            if event_type in {"panel.scan.degraded", "panel.scan.failed"}:
                self._resolve_panel_incident_db(
                    db, row, summary="Panel returned a complete authoritative inventory.",
                    evidence={"duration_ms": duration_ms},
                )
            elif event_type == "panel.api.slow" and not slow:
                self._resolve_panel_incident_db(
                    db, row, summary="Panel API latency returned below the warning threshold.",
                    evidence={"duration_ms": duration_ms,
                              "threshold_ms": int(slow_threshold_ms)},
                )

        if source_scan_id is None:
            self._append_panel_evidence_db(
                db, panel_id=panel_id, event_type="panel.inventory.baseline",
                entity_type="panel", entity_id=panel_id, severity="info",
                decision="accepted", authoritative=True,
                summary="Accepted the first complete inventory as the evidence baseline.",
                evidence={"counts": {key: len(value) for key, value in after.items()}},
            )
            return {"publish": True, "held": False, "degraded": False,
                    "incidents": [], "source_scan_id": None, "reason": None}

        supplied_sections = {
            "node": "nodes" in result,
            "host": "hosts" in result,
            "inbound": "cores" in result or "inbounds" in result,
        }
        missing_sections = [
            entity_type for entity_type, supplied in supplied_sections.items()
            if before[entity_type] and not supplied
        ]
        if missing_sections:
            incidents = [self._observe_panel_incident_db(
                db, panel_id=panel_id,
                event_type=f"{entity_type}.inventory.section_missing",
                entity_type=entity_type, entity_id="*", severity="error",
                summary=(f"The complete response omitted the {entity_type} section; "
                         "absence is not accepted as deletion and publication is held."),
                evidence={"source_scan_id": source_scan_id,
                          "previous_count": len(before[entity_type]),
                          "response_keys": sorted(map(str, result.keys()))},
                required_observations=1, authoritative=False,
                candidate_key=f"{entity_type}-section-missing",
            ) for entity_type in missing_sections]
            return {
                "publish": False, "held": True, "degraded": False,
                "incidents": incidents, "source_scan_id": source_scan_id,
                "reason": "; ".join(item["summary"] for item in incidents),
                "counts": {key: {"before": len(before[key]), "after": len(after[key])}
                           for key in before},
            }

        facts: list[dict[str, Any]] = []
        changed_events: list[dict[str, Any]] = []
        collapse_types: set[str] = set()
        for entity_type in ("node", "host", "inbound"):
            old_values, new_values = before[entity_type], after[entity_type]
            removed = sorted(old_values.keys() - new_values.keys())
            collapse = len(removed) >= 2 and len(new_values) * 4 < len(old_values) * 3
            if collapse:
                collapse_types.add(entity_type)
                facts.append({
                    "event_type": f"{entity_type}.inventory.collapse",
                    "entity_type": entity_type, "entity_id": "*",
                    "severity": "critical", "required": 3,
                    "summary": (f"{entity_type.title()} inventory fell from "
                                f"{len(old_values)} to {len(new_values)} entries; "
                                "publication is held for corroboration."),
                    "evidence": {"before_count": len(old_values),
                                 "after_count": len(new_values),
                                 "removed_ids": removed[:100],
                                 "source_scan_id": source_scan_id},
                })
            for entity_id in removed:
                facts.append({
                    "event_type": f"{entity_type}.removed",
                    "entity_type": entity_type, "entity_id": entity_id,
                    "severity": "error", "required": 3 if collapse else 2,
                    "summary": (f"{entity_type.title()} {entity_id} is absent from a "
                                "complete response; destructive publication is held "
                                "until the same evidence is repeated."),
                    "evidence": {"before": old_values[entity_id], "after": None,
                                 "source_scan_id": source_scan_id},
                })
            for entity_id in sorted(old_values.keys() & new_values.keys()):
                old_value, new_value = old_values[entity_id], new_values[entity_id]
                if not bool(old_value.get("disabled")) and bool(new_value.get("disabled")):
                    facts.append({
                        "event_type": f"{entity_type}.disabled",
                        "entity_type": entity_type, "entity_id": entity_id,
                        "severity": "warning", "required": 2,
                        "summary": (f"{entity_type.title()} {entity_id} changed to an "
                                    "explicit disabled state; publication awaits confirmation."),
                        "evidence": {"before": old_value, "after": new_value,
                                     "source_scan_id": source_scan_id},
                    })
                elif old_value != new_value:
                    changed_events.append({
                        "event_type": f"{entity_type}.changed",
                        "entity_type": entity_type, "entity_id": entity_id,
                        "summary": f"{entity_type.title()} {entity_id} changed in the panel inventory.",
                        "evidence": {"before": old_value, "after": new_value,
                                     "source_scan_id": source_scan_id},
                    })
            for entity_id in sorted(new_values.keys() - old_values.keys()):
                changed_events.append({
                    "event_type": f"{entity_type}.added",
                    "entity_type": entity_type, "entity_id": entity_id,
                    "summary": f"{entity_type.title()} {entity_id} appeared in the panel inventory.",
                    "evidence": {"before": None, "after": new_values[entity_id],
                                 "source_scan_id": source_scan_id},
                })

        current_fact_keys = {
            self._panel_incident_key(panel_id, item["event_type"],
                                     item["entity_type"], item["entity_id"])
            for item in facts
        }
        # Resolve an observation only when the new complete response contains
        # affirmative recovery evidence. A confirmed deletion remains open
        # until that exact resource reappears; mere silence is not recovery.
        for row in active:
            event_type = str(row["event_type"])
            entity_type = str(row["entity_type"])
            entity_id = str(row["entity_id"])
            key = str(row["incident_key"])
            resolve = False
            if event_type.endswith(".removed"):
                resolve = entity_id in after.get(entity_type, {})
            elif event_type.endswith(".disabled"):
                value = after.get(entity_type, {}).get(entity_id)
                resolve = value is not None and not bool(value.get("disabled"))
            elif event_type.endswith(".inventory.collapse"):
                try:
                    old_evidence = json.loads(row["evidence_json"] or "{}")
                except (TypeError, json.JSONDecodeError):
                    old_evidence = {}
                resolve = len(after.get(entity_type, {})) >= int(
                    old_evidence.get("before_count") or 0
                )
            elif event_type.endswith(".inventory.section_missing"):
                resolve = supplied_sections.get(entity_type, False)
            elif key not in current_fact_keys and event_type not in {
                "panel.api.slow", "panel.scan.degraded",
            } and str(row["state"]) == "observing":
                resolve = True
            if resolve:
                self._resolve_panel_incident_db(
                    db, row, summary=f"{entity_type.title()} {entity_id} recovered in a complete scan.",
                    evidence={"candidate": after.get(entity_type, {}).get(entity_id),
                              "source_scan_id": source_scan_id},
                )

        incidents = [self._observe_panel_incident_db(
            db, panel_id=panel_id, event_type=item["event_type"],
            entity_type=item["entity_type"], entity_id=item["entity_id"],
            severity=item["severity"], summary=item["summary"],
            evidence=item["evidence"], required_observations=item["required"],
            authoritative=True,
        ) for item in facts]
        held = any(not item["confirmed"] for item in incidents)
        decision = "held" if held else "accepted"
        for item in changed_events:
            self._append_panel_evidence_db(
                db, panel_id=panel_id, event_type=item["event_type"],
                entity_type=item["entity_type"], entity_id=item["entity_id"],
                severity="info", decision=decision, authoritative=True,
                summary=item["summary"], evidence=item["evidence"],
            )
        return {
            "publish": not held, "held": held, "degraded": False,
            "incidents": incidents, "source_scan_id": source_scan_id,
            "reason": "; ".join(item["summary"] for item in incidents[:5]) if held else None,
            "counts": {key: {"before": len(before[key]), "after": len(after[key])}
                       for key in before},
        }

    def record_panel_scan_failure_evidence(self, panel_id: str, error: str, *,
                                           duration_ms: int | None = None) -> None:
        with self.connect() as db:
            self._observe_panel_incident_db(
                db, panel_id=str(panel_id), event_type="panel.scan.failed",
                entity_type="panel", entity_id=str(panel_id), severity="error",
                summary="Panel inventory request failed; no inventory state was changed.",
                evidence={"error": str(error)[:2000], "duration_ms": duration_ms},
                required_observations=1, authoritative=False,
                candidate_key="panel-scan-failed",
            )

    def panel_evidence(self, *, panel_id: str | None = None, limit: int = 200,
                       active_only: bool = False) -> dict[str, Any]:
        clauses, values = [], []
        if panel_id:
            clauses.append("panel_id=?")
            values.append(str(panel_id))
        incident_clauses = list(clauses)
        if active_only:
            incident_clauses.append("state!='resolved'")
        incident_where = " WHERE " + " AND ".join(incident_clauses) \
            if incident_clauses else ""
        event_where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.connect() as db:
            incidents = [dict(row) for row in db.execute(
                "SELECT * FROM panel_inventory_incidents" + incident_where
                + " ORDER BY last_observed_at_ms DESC LIMIT ?",
                tuple(values + [max(1, min(int(limit), 500))]),
            ).fetchall()]
            events = [dict(row) for row in db.execute(
                "SELECT * FROM panel_evidence_events" + event_where
                + " ORDER BY observed_at_ms DESC,id DESC LIMIT ?",
                tuple(values + [max(1, min(int(limit), 500))]),
            ).fetchall()]
        for collection in (incidents, events):
            for row in collection:
                field = "evidence_json"
                try:
                    row["evidence"] = json.loads(row.pop(field) or "{}")
                except (TypeError, json.JSONDecodeError):
                    row["evidence"] = {}
        return {
            "incidents": incidents, "events": events,
            "summary": {
                "active": sum(row["state"] != "resolved" for row in incidents),
                "observing": sum(row["state"] == "observing" for row in incidents),
                "confirmed": sum(row["state"] == "confirmed" for row in incidents),
                "resolved": sum(row["state"] == "resolved" for row in incidents),
            },
        }

    def publish_panel_inventory(self, panel: dict[str, Any], result: dict[str, Any], *,
                                content_hash: str, routing_hash: str,
                                next_due_seconds: int,
                                duration_ms: int | None = None,
                                slow_threshold_ms: int = 5_000) -> dict[str, Any]:
        """Atomically publish a targeted inventory generation and its head.

        Readers only discover ``scan_id`` after every normalized row, change
        record, scan status and freshness field has committed. Any exception
        rolls the transaction back and leaves the previous head authoritative.
        """
        panel_id = str(panel["id"])
        with self.connect() as db:
            host_inventory.serialize_writes(db, postgres=self.is_postgres)
            previous = db.execute(
                "SELECT * FROM panel_inventory_heads WHERE panel_id=?",
                (panel_id,),
            ).fetchone()
            failures = [str(value) for value in result.get("errors") or []]
            evidence = self._evaluate_panel_inventory_candidate_db(
                db, panel_id, result, duration_ms=duration_ms,
                slow_threshold_ms=slow_threshold_ms,
            )
            scan_id = self.begin_scan(_db=db)
            # A partial adapter response is an observation, not an
            # authoritative replacement.  Keep the last complete normalized
            # rows in the new fleet generation so an unrelated zone reconcile
            # cannot interpret a temporarily missing core/inbound endpoint as
            # an instruction to delete every panel workload.  The degraded
            # snapshot itself is still retained for diagnosis and alerting.
            self.seed_scan_from_latest(
                scan_id,
                exclude_panel_id=None if failures or evidence["held"] else panel_id,
                _db=db,
            )
            if evidence["held"]:
                panel_number = self.panel_number(panel_id)
                db.execute(
                    "INSERT OR REPLACE INTO panel_snapshots VALUES (?,?,?,?,?,?)",
                    (scan_id, panel_id, panel["name"], "held",
                     json.dumps(compact_panel_snapshot(result, panel_number)),
                     str(evidence.get("reason") or "candidate requires corroboration")),
                )
            elif failures:
                panel_number = self.panel_number(panel_id)
                db.execute(
                    "INSERT OR REPLACE INTO panel_snapshots VALUES (?,?,?,?,?,?)",
                    (scan_id, panel_id, panel["name"], "degraded",
                     json.dumps(compact_panel_snapshot(result, panel_number)),
                     "\n".join(failures)),
                )
            else:
                self.save_panel(scan_id, panel, result, _db=db)
            self.finish_scan(
                scan_id, "partial" if evidence["held"] else (
                    "degraded" if failures else "ok"
                ),
                str(evidence.get("reason") or "") or "\n".join(failures) or None,
                _db=db,
            )
            if evidence["held"]:
                now, now_ms = utc_now(), int(time.time() * 1000)
                db.execute(
                    """UPDATE panel_inventory_heads SET state='observing',
                       next_due_at_ms=?,last_error=?,updated_at=? WHERE panel_id=?""",
                    (now_ms + 15_000, str(evidence.get("reason") or "")[:2000],
                     now, panel_id),
                )
                head = dict(db.execute(
                    "SELECT * FROM panel_inventory_heads WHERE panel_id=?", (panel_id,),
                ).fetchone())
            elif failures:
                head = self.fail_panel_inventory(
                    panel_id, "\n".join(failures), _db=db,
                )
            else:
                head = self.complete_panel_inventory(
                    panel_id, scan_id, content_hash=content_hash,
                    routing_hash=routing_hash, next_due_seconds=next_due_seconds,
                    _db=db,
                )
            previous_content_hash = str(previous["content_hash"] or "") if previous else ""
            previous_routing_hash = str(previous["routing_hash"] or "") if previous else ""
        return {
            "scan_id": scan_id,
            "head": head,
            "previous_content_hash": previous_content_hash,
            "previous_routing_hash": previous_routing_hash,
            # Degraded observations never change authoritative content.  This
            # also prevents callers from scheduling routing or subscription
            # mutations from an incomplete response.
            "content_changed": False if failures or evidence["held"] else (
                not previous or previous_content_hash != str(content_hash)
            ),
            "routing_changed": False if failures else (
                False if evidence["held"] else
                (not previous or previous_routing_hash != str(routing_hash))
            ),
            "degraded": bool(failures),
            "held": bool(evidence["held"]),
            "evidence": evidence,
        }

    def fail_panel_inventory(self, panel_id: str, error: str,
                             *, _db: Any = None) -> dict[str, Any]:
        now, now_ms = utc_now(), int(time.time() * 1000)
        with (nullcontext(_db) if _db is not None else self.connect()) as db:
            db.execute(
                """INSERT INTO panel_inventory_heads
                   (panel_id,desired_generation,state,last_failed_at,next_due_at_ms,
                    consecutive_failures,last_error,updated_at)
                   VALUES (?,1,'failed',?,?,1,?,?)
                   ON CONFLICT(panel_id) DO UPDATE SET
                     state='failed',last_failed_at=excluded.last_failed_at,
                     consecutive_failures=panel_inventory_heads.consecutive_failures+1,
                     last_error=excluded.last_error,
                     next_due_at_ms=? + 15 * (1 << CASE
                       WHEN panel_inventory_heads.consecutive_failures > 6 THEN 6
                       ELSE panel_inventory_heads.consecutive_failures END) * 1000,
                     updated_at=excluded.updated_at""",
                (str(panel_id), now, now_ms + 15_000, str(error)[:2000], now, now_ms),
            )
            row = db.execute(
                "SELECT * FROM panel_inventory_heads WHERE panel_id=?",
                (str(panel_id),),
            ).fetchone()
        return dict(row)

    def panel_inventory_freshness(self) -> list[dict[str, Any]]:
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            rows = db.execute(
                """SELECT h.*,p.name,p.enabled,p.deleted
                   FROM panel_inventory_heads h
                   LEFT JOIN panel_registry p ON p.panel_id=h.panel_id
                   ORDER BY h.panel_id"""
            ).fetchall()
        values = []
        for row in rows:
            item = dict(row)
            due = int(item.get("next_due_at_ms") or 0)
            item["stale"] = bool(
                item.get("enabled") and not item.get("deleted") and due and now_ms > due
            )
            item["age_ms"] = max(0, now_ms - due) if item["stale"] else 0
            values.append(item)
        return values

    def due_panel_inventories(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """Return enabled panel heads whose durable freshness deadline is due."""
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            rows = db.execute(
                """SELECT p.panel_id,p.name,
                          coalesce(h.state,'missing') AS state,
                          coalesce(h.desired_generation,0) AS desired_generation,
                          coalesce(h.published_generation,0) AS published_generation,
                          h.next_due_at_ms,h.consecutive_failures,h.last_error
                   FROM panel_registry p
                   LEFT JOIN panel_inventory_heads h ON h.panel_id=p.panel_id
                   WHERE p.enabled=1 AND p.deleted=0
                     AND (coalesce(h.state,'missing')!='fetching' OR EXISTS (
                         SELECT 1 FROM reconciliation_jobs j
                         WHERE j.work_key='panel-scan:' || p.panel_id
                           AND j.status IN ('done','dead','cancelled')
                           AND j.finished_at>=h.last_started_at
                     ))
                     AND (h.panel_id IS NULL OR h.state='queued'
                          OR h.next_due_at_ms IS NULL OR h.next_due_at_ms<=?)
                   ORDER BY coalesce(h.next_due_at_ms,0),p.panel_id LIMIT ?""",
                (now_ms, max(1, min(int(limit), 500))),
            ).fetchall()
        return [dict(row) for row in rows]

    def zone_connections(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT * FROM o3_zones WHERE enabled=1 ORDER BY node_number IS NULL,node_number,zone_id"
            )]

    def routable_zone_connections(self) -> list[dict[str, Any]]:
        """Zones eligible for new assignments; draining zones remain manageable."""
        with self.connect() as db:
            return [dict(row) for row in db.execute(
                """SELECT z.*,ep.state AS edge_promotion_state,
                          ep.generation AS edge_promotion_generation
                   FROM o3_zones z LEFT JOIN edge_promotions ep ON ep.zone_id=z.zone_id
                   WHERE z.enabled=1 AND coalesce(z.edge_enabled,1)=1
                     AND coalesce(z.lifecycle_state,'active')='active'
                   ORDER BY z.node_number IS NULL,z.node_number,z.zone_id"""
            )]

    def zone_connection(self, zone_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute("SELECT * FROM o3_zones WHERE zone_id=? AND enabled=1", (zone_id,)).fetchone()
        return dict(row) if row else None

    def zone_has_active_assignments(self, zone_id: str) -> bool:
        """Whether the active plan currently sends customer traffic through a zone."""
        with self.connect() as db:
            return bool(db.execute(
                """SELECT 1 FROM route_assignments a
                   JOIN route_plans p ON p.id=a.plan_id
                   WHERE p.status='active'
                     AND (a.relay_zone=? OR a.physical_zone=?) LIMIT 1""",
                (str(zone_id), str(zone_id)),
            ).fetchone())

    def reusable_enrollment(self, *, address: str, name: str,
                            role: str) -> dict[str, Any] | None:
        """Return an enrollment which never reached its first heartbeat.

        The bootstrap is intentionally retryable: package/network failures must
        not register a new logical zone every time an operator reruns the same
        auto-provision command on the same machine.
        """
        with self.connect() as db:
            row = db.execute(
                """SELECT * FROM o3_zones
                   WHERE enabled=1 AND identity_state='unseen'
                     AND address=? AND name=? AND role=?
                   ORDER BY created_at DESC LIMIT 1""",
                (address, name, role),
            ).fetchone()
        return dict(row) if row else None

    def save_reachability(self, vantage_id: str, checked_at_ms: int,
                          results: list[dict[str, Any]], *,
                          path_series_contiguous: bool | None = None) -> list[dict[str, Any]]:
        transitions: list[dict[str, Any]] = []
        with self.connect() as db:
            for item in results:
                zone_id = str(item["zone_id"])
                ssh_ok = int(bool(item.get("ssh_ok")))
                agent_ok = int(bool(item.get("agent_ok")))
                old = db.execute(
                    """SELECT ssh_ok,agent_ok,consecutive_successes,consecutive_failures,
                              icmp_ok,icmp_authoritative,icmp_consecutive_successes,
                              icmp_consecutive_failures,checked_at_ms,path_ok,
                              path_authoritative,path_consecutive_successes,
                              path_consecutive_failures
                       FROM zone_reachability WHERE vantage_id=? AND zone_id=?""",
                    (vantage_id, zone_id),
                ).fetchone()
                control_contiguous = bool(
                    old and 0 < int(checked_at_ms) - int(old[8] or 0) <= 90_000
                )
                path_contiguous = bool(
                    old and (
                        path_series_contiguous is True
                        if path_series_contiguous is not None else
                        0 < int(checked_at_ms) - int(old[8] or 0)
                        <= LEGACY_PROBE_PATH_EVIDENCE_CONTIGUITY_MS
                    )
                )
                successes = (
                    int(old[2]) + 1 if control_contiguous and ssh_ok else int(ssh_ok)
                )
                failures = (
                    int(old[3]) + 1 if control_contiguous and not ssh_ok else int(not ssh_ok)
                )
                icmp_ok_raw = item.get("icmp_ok")
                icmp_ok = None if icmp_ok_raw is None else int(bool(icmp_ok_raw))
                icmp_authoritative = int(bool(item.get("icmp_authoritative")))
                old_icmp_successes = int(old[6] or 0) if old else 0
                old_icmp_failures = int(old[7] or 0) if old else 0
                if icmp_authoritative and icmp_ok is not None:
                    icmp_successes = old_icmp_successes + 1 if icmp_ok else 0
                    icmp_failures = old_icmp_failures + 1 if not icmp_ok else 0
                else:
                    icmp_successes, icmp_failures = old_icmp_successes, old_icmp_failures
                stored_icmp_ok = icmp_ok if icmp_authoritative else (old[4] if old else None)
                stored_icmp_authoritative = (
                    icmp_authoritative if icmp_authoritative else int(old[5] or 0) if old else 0
                )
                path_ok_raw = item.get("path_ok")
                path_ok = None if path_ok_raw is None else int(bool(path_ok_raw))
                path_authoritative = int(bool(item.get("path_authoritative")))
                old_path_ok = old[9] if old else None
                old_path_authoritative = int(old[10] or 0) if old else 0
                old_path_successes = int(old[11] or 0) if old else 0
                old_path_failures = int(old[12] or 0) if old else 0
                was_blocked = bool(
                    old and old_path_authoritative and old_path_ok is not None
                    and not int(old_path_ok)
                )
                if path_authoritative and path_ok is not None:
                    path_successes = (
                        old_path_successes + 1
                        if path_contiguous and path_ok else int(path_ok)
                    )
                    path_failures = (
                        old_path_failures + 1
                        if path_contiguous and not path_ok else int(not path_ok)
                    )
                    # Candidate state is deliberately symmetric: three
                    # authoritative failures quarantine it, and three
                    # authoritative successes restore it. A single lucky
                    # packet must not make an unstable route eligible again.
                    is_blocked = bool(
                        (not was_blocked and not path_ok and path_failures >= 3)
                        or (was_blocked and not (path_ok and path_successes >= 3))
                    )
                    # Keep the effective blocked state separate from the
                    # successful recovery samples while hysteresis is pending.
                    # NULL means a failure is still below the quarantine
                    # threshold. Zero is reserved for the effective blocked
                    # state, so it can be persisted without re-deriving state
                    # from counters that reset during recovery hysteresis.
                    stored_path_ok = 0 if is_blocked else (1 if path_ok else None)
                    stored_path_authoritative = 1
                else:
                    # A degraded vantage or an inconclusive probe breaks the
                    # consecutive-failure window. It must never accumulate
                    # evidence toward a routing transition.
                    path_successes = old_path_successes if was_blocked else 0
                    path_failures = old_path_failures if was_blocked else 0
                    stored_path_ok = old_path_ok if was_blocked else None
                    stored_path_authoritative = old_path_authoritative if was_blocked else 0
                    is_blocked = was_blocked
                db.execute(
                    """INSERT INTO zone_reachability
                       (vantage_id,zone_id,checked_at_ms,ssh_ok,agent_ok,latency_ms,error,
                        consecutive_successes,consecutive_failures,icmp_ok,
                        icmp_authoritative,packet_loss_pct,icmp_latency_ms,
                        icmp_consecutive_successes,icmp_consecutive_failures,path_ok,
                        path_authoritative,path_consecutive_successes,
                        path_consecutive_failures)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(vantage_id,zone_id) DO UPDATE SET
                         checked_at_ms=excluded.checked_at_ms,ssh_ok=excluded.ssh_ok,
                         agent_ok=excluded.agent_ok,latency_ms=excluded.latency_ms,
                         error=excluded.error,
                         consecutive_successes=excluded.consecutive_successes,
                         consecutive_failures=excluded.consecutive_failures,
                         icmp_ok=excluded.icmp_ok,
                         icmp_authoritative=excluded.icmp_authoritative,
                         packet_loss_pct=excluded.packet_loss_pct,
                         icmp_latency_ms=excluded.icmp_latency_ms,
                         icmp_consecutive_successes=excluded.icmp_consecutive_successes,
                         icmp_consecutive_failures=excluded.icmp_consecutive_failures,
                         path_ok=excluded.path_ok,
                         path_authoritative=excluded.path_authoritative,
                         path_consecutive_successes=excluded.path_consecutive_successes,
                         path_consecutive_failures=excluded.path_consecutive_failures""",
                    (vantage_id, zone_id, int(checked_at_ms), ssh_ok, agent_ok,
                     item.get("latency_ms"), item.get("error"), successes, failures,
                     stored_icmp_ok, stored_icmp_authoritative, item.get("packet_loss_pct"),
                     item.get("icmp_latency_ms"), icmp_successes, icmp_failures,
                     stored_path_ok, stored_path_authoritative, path_successes,
                     path_failures),
                )
                if old and was_blocked != is_blocked:
                    transitions.append({
                        "zone_id": zone_id,
                        "state": "blocked" if is_blocked else "recovered",
                        "ssh_ok": bool(ssh_ok), "agent_ok": bool(agent_ok),
                        "consecutive_failures": failures,
                        "consecutive_successes": successes,
                        "icmp_ok": None if icmp_ok is None else bool(icmp_ok),
                        "icmp_authoritative": bool(icmp_authoritative),
                        "packet_loss_pct": item.get("packet_loss_pct"),
                        "icmp_latency_ms": item.get("icmp_latency_ms"),
                        "icmp_consecutive_failures": icmp_failures,
                        "path_ok": None if path_ok is None else bool(path_ok),
                        "path_authoritative": bool(path_authoritative),
                        "path_consecutive_failures": path_failures,
                        "signal": "data-plane" if is_blocked else "recovered",
                        "latency_ms": item.get("latency_ms"),
                        "error": item.get("error"),
                    })
        return transitions

    def reachability(self, vantage_id: str | None = None) -> dict[str, dict[str, Any]]:
        selected_vantage = vantage_id or self.primary_probe_vantage_id()
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM zone_reachability WHERE vantage_id=?", (selected_vantage,)
            ).fetchall()
        return {str(row["zone_id"]): dict(row) for row in rows}

    @staticmethod
    def _edge_incident_evidence(item: dict[str, Any]) -> dict[str, Any]:
        """Keep decision evidence useful without retaining an entire probe payload."""
        return {
            key: item.get(key) for key in (
                "ssh_ok", "agent_ok", "latency_ms", "icmp_ok",
                "icmp_authoritative", "packet_loss_pct", "icmp_latency_ms",
                "data_plane_ok", "xray_ok", "xray_checks", "path_ok",
                "path_authoritative", "path_consecutive_successes",
                "path_consecutive_failures", "signal", "error",
            ) if item.get(key) is not None
        }

    @staticmethod
    def _record_edge_incident_event(
        db: Any, incident_id: str, event_type: str, state: str,
        vantage_id: str, observed_at_ms: int, evidence: dict[str, Any],
    ) -> None:
        row = db.execute(
            """UPDATE edge_reachability_incidents
               SET next_event_sequence=next_event_sequence+1
               WHERE id=? RETURNING next_event_sequence-1 AS sequence""",
            (incident_id,),
        ).fetchone()
        if row is None:
            raise RuntimeError(f"edge incident {incident_id} disappeared")
        db.execute(
            """INSERT INTO edge_reachability_incident_events
               (incident_id,sequence,event_type,state,vantage_id,observed_at_ms,
                evidence_json,created_at) VALUES (?,?,?,?,?,?,?,?)""",
            (incident_id, int(row["sequence"]), event_type, state,
             vantage_id, int(observed_at_ms), json.dumps(evidence), utc_now()),
        )

    def update_edge_reachability_incidents(
        self, *, vantage_id: str, checked_at_ms: int,
        results: list[dict[str, Any]], transitions: list[dict[str, Any]],
        active_zone_ids: set[str], recovery_stability_ms: int = 120_000,
        recovery_observations: int = 5,
    ) -> list[dict[str, Any]]:
        """Advance the durable edge incident timeline.

        A first failed path is retained as a suspicion but never announced.
        ``save_reachability`` supplies confirmed transitions after its existing
        three-report hysteresis. Recovery then remains visible as recovering
        until a further stable window has elapsed. A failure in that window
        reopens the same incident instead of creating notification flapping.
        """
        transition_by_zone = {
            str(row.get("zone_id")): row for row in transitions if row.get("zone_id")
        }
        actions: list[dict[str, Any]] = []
        required_recoveries = max(3, int(recovery_observations))
        stable_for_ms = max(0, int(recovery_stability_ms))
        with self.connect() as db:
            for item in results:
                zone_id = str(item.get("zone_id") or "")
                if not zone_id:
                    continue
                transition = transition_by_zone.get(zone_id)
                authoritative = item.get("path_authoritative") is True
                path_ok = item.get("path_ok") if authoritative else None
                row = db.execute(
                    """SELECT * FROM edge_reachability_incidents
                       WHERE zone_id=? AND active=1 ORDER BY created_at DESC LIMIT 1""",
                    (zone_id,),
                ).fetchone()
                if row is None and path_ok is False and transition is None:
                    retained = db.execute(
                        """SELECT path_ok,path_authoritative,path_consecutive_failures
                           FROM zone_reachability
                           WHERE vantage_id=? AND zone_id=?""",
                        (vantage_id, zone_id),
                    ).fetchone()
                    if (retained is not None
                            and int(retained["path_authoritative"] or 0) == 1
                            and retained["path_ok"] is not None
                            and int(retained["path_ok"]) == 0
                            and int(retained["path_consecutive_failures"] or 0) >= 3):
                        transition = {
                            "zone_id": zone_id, "state": "blocked",
                            "signal": "retained-data-plane",
                            "path_consecutive_failures": int(
                                retained["path_consecutive_failures"] or 0
                            ),
                        }
                evidence = self._edge_incident_evidence({**item, **(transition or {})})
                now = utc_now()

                if row is None and path_ok is False:
                    incident_id = f"edge-{_new_ulid()}"
                    db.execute(
                        """INSERT INTO edge_reachability_incidents
                           (id,zone_id,state,active,affected_live,
                            first_observed_at_ms,last_observed_at_ms,
                            failure_observations,recovery_observations,
                            vantage_ids_json,latest_evidence_json,created_at,updated_at)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (incident_id, zone_id, "suspected", 1,
                         int(zone_id in active_zone_ids), int(checked_at_ms),
                         int(checked_at_ms), 1, 0, json.dumps([vantage_id]),
                         json.dumps(evidence), now, now),
                    )
                    self._record_edge_incident_event(
                        db, incident_id, "failure_suspected", "suspected",
                        vantage_id, checked_at_ms, evidence,
                    )
                    row = db.execute(
                        "SELECT * FROM edge_reachability_incidents WHERE id=?",
                        (incident_id,),
                    ).fetchone()
                elif row is None and transition and transition.get("state") == "recovered":
                    # Preserve a coherent recovery timeline after an upgrade
                    # from a controller version that did not retain incidents.
                    incident_id = f"edge-{_new_ulid()}"
                    db.execute(
                        """INSERT INTO edge_reachability_incidents
                           (id,zone_id,state,active,affected_live,
                            first_observed_at_ms,confirmed_at_ms,
                            recovery_started_at_ms,last_observed_at_ms,
                            failure_observations,recovery_observations,
                            vantage_ids_json,latest_evidence_json,created_at,updated_at)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (incident_id, zone_id, "recovering", 1,
                         int(zone_id in active_zone_ids), int(checked_at_ms),
                         int(checked_at_ms), int(checked_at_ms), int(checked_at_ms),
                         0, int(transition.get("path_consecutive_successes") or 3),
                         json.dumps([vantage_id]), json.dumps(evidence), now, now),
                    )
                    self._record_edge_incident_event(
                        db, incident_id, "recovery_observed", "recovering",
                        vantage_id, checked_at_ms, evidence,
                    )
                    row = db.execute(
                        "SELECT * FROM edge_reachability_incidents WHERE id=?",
                        (incident_id,),
                    ).fetchone()

                if row is None:
                    continue
                incident_id = str(row["id"])
                state = str(row["state"])
                vantages = set(json.loads(row["vantage_ids_json"] or "[]"))
                vantages.add(vantage_id)
                failures = int(row["failure_observations"] or 0)
                recoveries = int(row["recovery_observations"] or 0)
                recovery_started = row["recovery_started_at_ms"]

                if authoritative and path_ok is False:
                    failures += 1 if int(row["last_observed_at_ms"]) != int(checked_at_ms) else 0
                    recoveries = 0
                    if state == "recovering":
                        state = "open"
                        recovery_started = None
                        self._record_edge_incident_event(
                            db, incident_id, "recovery_interrupted", state,
                            vantage_id, checked_at_ms, evidence,
                        )
                    if transition and transition.get("state") == "blocked" and state != "open":
                        state = "open"
                        self._record_edge_incident_event(
                            db, incident_id, "failure_confirmed", state,
                            vantage_id, checked_at_ms, evidence,
                        )
                        actions.append({
                            "action": "opened", "incident_id": incident_id,
                            "zone_id": zone_id, "state": state,
                            "affected_live": bool(zone_id in active_zone_ids),
                            "first_observed_at_ms": int(row["first_observed_at_ms"]),
                            "observed_at_ms": int(checked_at_ms),
                            "failure_observations": failures,
                            "evidence": evidence,
                        })
                        db.execute(
                            "UPDATE edge_reachability_incidents SET confirmed_at_ms=? WHERE id=?",
                            (int(checked_at_ms), incident_id),
                        )
                elif authoritative and path_ok is True:
                    if state == "suspected":
                        state = "dismissed"
                        self._record_edge_incident_event(
                            db, incident_id, "transient_cleared", state,
                            vantage_id, checked_at_ms, evidence,
                        )
                        db.execute(
                            """UPDATE edge_reachability_incidents
                               SET state=?,active=0,resolved_at_ms=?,last_observed_at_ms=?,
                                   recovery_observations=1,vantage_ids_json=?,
                                   latest_evidence_json=?,updated_at=? WHERE id=?""",
                            (state, int(checked_at_ms), int(checked_at_ms),
                             json.dumps(sorted(vantages)), json.dumps(evidence), now,
                             incident_id),
                        )
                        continue
                    if transition and transition.get("state") == "recovered" and state == "open":
                        state = "recovering"
                        recovery_started = int(checked_at_ms)
                        recoveries = int(transition.get("path_consecutive_successes") or 3)
                        self._record_edge_incident_event(
                            db, incident_id, "recovery_observed", state,
                            vantage_id, checked_at_ms, evidence,
                        )
                    elif state == "recovering":
                        recoveries += 1 if int(row["last_observed_at_ms"]) != int(checked_at_ms) else 0
                    if (state == "recovering" and recovery_started is not None
                            and recoveries >= required_recoveries
                            and int(checked_at_ms) - int(recovery_started) >= stable_for_ms):
                        state = "resolved"
                        self._record_edge_incident_event(
                            db, incident_id, "recovery_confirmed", state,
                            vantage_id, checked_at_ms, evidence,
                        )
                        actions.append({
                            "action": "resolved", "incident_id": incident_id,
                            "zone_id": zone_id, "state": state,
                            "affected_live": bool(row["affected_live"]),
                            "first_observed_at_ms": int(row["first_observed_at_ms"]),
                            "confirmed_at_ms": row["confirmed_at_ms"],
                            "observed_at_ms": int(checked_at_ms),
                            "recovery_observations": recoveries,
                            "evidence": evidence,
                        })
                        db.execute(
                            """UPDATE edge_reachability_incidents
                               SET state=?,active=0,resolved_at_ms=?,last_observed_at_ms=?,
                                   recovery_observations=?,vantage_ids_json=?,
                                   latest_evidence_json=?,updated_at=? WHERE id=?""",
                            (state, int(checked_at_ms), int(checked_at_ms), recoveries,
                             json.dumps(sorted(vantages)), json.dumps(evidence), now,
                             incident_id),
                        )
                        continue

                db.execute(
                    """UPDATE edge_reachability_incidents
                       SET state=?,affected_live=?,recovery_started_at_ms=?,
                           last_observed_at_ms=?,failure_observations=?,
                           recovery_observations=?,vantage_ids_json=?,
                           latest_evidence_json=?,updated_at=? WHERE id=?""",
                    (state, int(bool(row["affected_live"]) or zone_id in active_zone_ids),
                     recovery_started, int(checked_at_ms), failures, recoveries,
                     json.dumps(sorted(vantages)), json.dumps(evidence), now,
                     incident_id),
                )
        return actions

    def edge_reachability_incidents(
        self, *, limit: int = 100, active_only: bool = False,
        include_events: bool = False,
    ) -> list[dict[str, Any]]:
        where = " WHERE active=1" if active_only else ""
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM edge_reachability_incidents" + where
                + " ORDER BY updated_at DESC LIMIT ?", (max(1, min(int(limit), 500)),),
            ).fetchall()
            zones = {
                str(row["zone_id"]): dict(row) for row in db.execute(
                    "SELECT zone_id,name,node_alias,address FROM o3_zones"
                ).fetchall()
            }
            incidents = [dict(row) for row in rows]
            for incident in incidents:
                zone = zones.get(str(incident["zone_id"])) or {}
                incident["zone_name"] = zone.get("name") or incident["zone_id"]
                incident["node_alias"] = zone.get("node_alias")
                incident["address"] = zone.get("address")
                incident["active"] = bool(incident["active"])
                incident["affected_live"] = bool(incident["affected_live"])
                incident["vantage_ids"] = json.loads(
                    incident.pop("vantage_ids_json") or "[]"
                )
                incident["latest_evidence"] = json.loads(
                    incident.pop("latest_evidence_json") or "{}"
                )
                if include_events:
                    events = db.execute(
                        """SELECT * FROM edge_reachability_incident_events
                           WHERE incident_id=? ORDER BY sequence""",
                        (incident["id"],),
                    ).fetchall()
                    incident["events"] = []
                    for event_row in events:
                        event = dict(event_row)
                        event["evidence"] = json.loads(
                            event.pop("evidence_json") or "{}"
                        )
                        incident["events"].append(event)
        return incidents

    @staticmethod
    def _probe_vantage_id(value: str) -> str:
        vantage_id = str(value or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", vantage_id):
            raise ValueError("probe vantage ID must contain lowercase letters, numbers, or hyphens")
        return vantage_id

    @staticmethod
    def _probe_secret_hash(value: str) -> str:
        return hashlib.sha256(str(value).encode()).hexdigest()

    @staticmethod
    def _probe_color(value: str | None, *, default: str = "blue") -> str:
        color = str(value or default).strip().lower()
        allowed = {"blue", "yellow", "green", "purple", "pink", "teal"}
        if color not in allowed:
            raise ValueError(
                "probe color must be blue, yellow, green, purple, pink, or teal"
            )
        return color

    def probe_vantages(self, *, include_disabled: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM probe_vantages"
        if not include_disabled:
            query += " WHERE enabled=1"
        query += " ORDER BY primary_authority DESC,name,vantage_id"
        with self.connect() as db:
            rows = db.execute(query).fetchall()
        return [
            {
                "vantage_id": str(row["vantage_id"]),
                "name": str(row["name"]),
                "color": str(row["color"] or "blue"),
                "primary": bool(row["primary_authority"]),
                "enabled": bool(row["enabled"]),
                "created_at_ms": int(row["created_at_ms"]),
                "updated_at_ms": int(row["updated_at_ms"]),
                "last_seen_at_ms": (
                    int(row["last_seen_at_ms"])
                    if row["last_seen_at_ms"] is not None else None
                ),
            }
            for row in rows
        ]

    def claim_probe_vantage_notifications(
        self, *, now_ms: int | None = None,
        stale_after_ms: int = PROBE_VANTAGE_STALE_MS,
        claim_ms: int = 120_000,
    ) -> list[dict[str, Any]]:
        """Claim durable outage/recovery notices for enabled probe vantages.

        Notification delivery is acknowledged separately. This keeps a failed
        Telegram request from advancing the human reminder schedule.
        """
        current_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        now = utc_now()
        actions: list[dict[str, Any]] = []
        with self.connect() as db:
            vantages = [dict(row) for row in db.execute(
                "SELECT * FROM probe_vantages ORDER BY vantage_id"
            ).fetchall()]
            active_rows = {
                str(row["vantage_id"]): dict(row) for row in db.execute(
                    "SELECT * FROM probe_vantage_incidents WHERE state='active'"
                ).fetchall()
            }
            for vantage in vantages:
                vantage_id = str(vantage["vantage_id"])
                incident = active_rows.get(vantage_id)
                if not bool(vantage["enabled"]):
                    if incident:
                        db.execute(
                            """UPDATE probe_vantage_incidents
                               SET state='disabled',resolved_at_ms=?,updated_at=? WHERE id=?""",
                            (current_ms, now, incident["id"]),
                        )
                    continue
                last_seen = (
                    int(vantage["last_seen_at_ms"])
                    if vantage["last_seen_at_ms"] is not None
                    else int(vantage["created_at_ms"])
                )
                stale = current_ms - last_seen >= max(1, int(stale_after_ms))
                if stale and incident is None:
                    incident_id = str(uuid.uuid4())
                    due_at = last_seen + max(1, int(stale_after_ms))
                    db.execute(
                        """INSERT INTO probe_vantage_incidents
                           (id,vantage_id,state,outage_started_at_ms,detected_at_ms,
                            last_report_at_ms,last_notified_at_ms,next_notification_at_ms,
                            notification_claimed_until_ms,reminder_count,resolved_at_ms,
                            created_at,updated_at)
                           VALUES (?,?, 'active', ?,?,?,?,?,NULL,0,NULL,?,?)""",
                        (incident_id, vantage_id, last_seen, current_ms, last_seen,
                         None, due_at, now, now),
                    )
                    db.execute(
                        """INSERT INTO probe_vantage_incident_events
                           (incident_id,event_type,observed_at_ms,detail_json,created_at)
                           VALUES (?,?,?,?,?)""",
                        (incident_id, "detected", current_ms, json.dumps({
                            "last_report_at_ms": last_seen,
                            "stale_after_ms": int(stale_after_ms),
                        }), now),
                    )
                    incident = {
                        "id": incident_id, "vantage_id": vantage_id,
                        "outage_started_at_ms": last_seen,
                        "last_report_at_ms": last_seen,
                        "last_notified_at_ms": None,
                        "next_notification_at_ms": due_at,
                        "notification_claimed_until_ms": None,
                        "reminder_count": 0,
                    }
                if incident is None:
                    continue
                claimed_until = int(incident.get("notification_claimed_until_ms") or 0)
                if claimed_until > current_ms:
                    continue
                if stale:
                    if int(incident["next_notification_at_ms"]) > current_ms:
                        continue
                    action = "offline" if incident.get("last_notified_at_ms") is None else "reminder"
                else:
                    action = "recovered"
                cursor = db.execute(
                    """UPDATE probe_vantage_incidents
                       SET notification_claimed_until_ms=?,updated_at=?
                       WHERE id=? AND state='active'
                         AND (notification_claimed_until_ms IS NULL
                              OR notification_claimed_until_ms<=?)""",
                    (current_ms + max(1, int(claim_ms)), now, incident["id"], current_ms),
                )
                if not cursor.rowcount:
                    continue
                actions.append({
                    "incident_id": str(incident["id"]),
                    "vantage_id": vantage_id,
                    "vantage_name": str(vantage["name"]),
                    "primary": bool(vantage["primary_authority"]),
                    "action": action,
                    "outage_started_at_ms": int(incident["outage_started_at_ms"]),
                    "last_report_at_ms": int(incident.get("last_report_at_ms") or last_seen),
                    "reminder_count": int(incident.get("reminder_count") or 0),
                    "observed_at_ms": current_ms,
                })
        return actions

    def acknowledge_probe_vantage_notification(
        self, incident_id: str, action: str, *, delivered: bool,
        now_ms: int | None = None, error: str | None = None,
    ) -> None:
        current_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        now = utc_now()
        with self.connect() as db:
            raw = db.execute(
                "SELECT * FROM probe_vantage_incidents WHERE id=?", (incident_id,)
            ).fetchone()
            if not raw or str(raw["state"]) != "active":
                return
            row = dict(raw)
            details = {"action": action, "delivered": bool(delivered)}
            if error:
                details["error"] = str(error)[:500]
            if not delivered:
                db.execute(
                    """UPDATE probe_vantage_incidents
                       SET notification_claimed_until_ms=?,updated_at=? WHERE id=?""",
                    (current_ms + 5 * 60 * 1000, now, incident_id),
                )
                event_type = "notification_failed"
            elif action == "recovered":
                db.execute(
                    """UPDATE probe_vantage_incidents
                       SET state='resolved',resolved_at_ms=?,notification_claimed_until_ms=NULL,
                           updated_at=? WHERE id=?""",
                    (current_ms, now, incident_id),
                )
                event_type = "recovered"
            else:
                next_at = next_probe_vantage_notification_ms(
                    int(row["outage_started_at_ms"]), current_ms
                )
                db.execute(
                    """UPDATE probe_vantage_incidents
                       SET last_notified_at_ms=?,next_notification_at_ms=?,
                           notification_claimed_until_ms=NULL,reminder_count=reminder_count+1,
                           updated_at=? WHERE id=?""",
                    (current_ms, next_at, now, incident_id),
                )
                details["next_notification_at_ms"] = next_at
                event_type = "notified"
            db.execute(
                """INSERT INTO probe_vantage_incident_events
                   (incident_id,event_type,observed_at_ms,detail_json,created_at)
                   VALUES (?,?,?,?,?)""",
                (incident_id, event_type, current_ms,
                 json.dumps(details, separators=(",", ":")), now),
            )

    def probe_vantage_incidents(self, *, limit: int = 100,
                                active_only: bool = False) -> list[dict[str, Any]]:
        clauses = "WHERE i.state='active'" if active_only else ""
        with self.connect() as db:
            rows = db.execute(
                f"""SELECT i.*,v.name AS vantage_name,v.primary_authority
                    FROM probe_vantage_incidents i
                    LEFT JOIN probe_vantages v ON v.vantage_id=i.vantage_id
                    {clauses} ORDER BY i.detected_at_ms DESC LIMIT ?""",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
            result = []
            for raw in rows:
                item = dict(raw)
                item["primary"] = bool(item.pop("primary_authority") or 0)
                item["active"] = item["state"] == "active"
                events = db.execute(
                    """SELECT event_type,observed_at_ms,detail_json,created_at
                       FROM probe_vantage_incident_events WHERE incident_id=?
                       ORDER BY observed_at_ms,id""",
                    (item["id"],),
                ).fetchall()
                item["events"] = [{
                    "event_type": event["event_type"],
                    "observed_at_ms": int(event["observed_at_ms"]),
                    "details": json.loads(event["detail_json"] or "{}"),
                    "created_at": event["created_at"],
                } for event in events]
                result.append(item)
        return result

    def probe_vantage_count(self) -> int:
        with self.connect() as db:
            row = db.execute("SELECT count(*) AS count FROM probe_vantages").fetchone()
        return int(row["count"] or 0)

    def primary_probe_vantage_id(self) -> str:
        if not self._has_table("probe_vantages"):
            return "cellular-primary"
        with self.connect() as db:
            row = db.execute(
                """SELECT vantage_id FROM probe_vantages
                   WHERE enabled=1 AND primary_authority=1 LIMIT 1"""
            ).fetchone()
        return str(row["vantage_id"]) if row else "cellular-primary"

    def create_probe_vantage(self, *, name: str, vantage_id: str,
                             primary: bool = False,
                             color: str = "blue") -> dict[str, Any]:
        normalized_id = self._probe_vantage_id(vantage_id)
        clean_name = str(name or "").strip()[:100]
        if not clean_name:
            raise ValueError("probe vantage name is required")
        clean_color = self._probe_color(color)
        secret = _new_base62_secret(54)
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            if primary:
                db.execute(
                    "UPDATE probe_vantages SET primary_authority=0,updated_at_ms=?",
                    (now_ms,),
                )
            db.execute(
                """INSERT INTO probe_vantages
                   (vantage_id,name,color,secret_hash,primary_authority,enabled,
                    created_at_ms,updated_at_ms,last_seen_at_ms)
                   VALUES (?,?,?,?,?,1,?,?,NULL)""",
                (normalized_id, clean_name, clean_color,
                 self._probe_secret_hash(secret),
                 int(primary), now_ms, now_ms),
            )
        return {
            "vantage_id": normalized_id, "name": clean_name,
            "color": clean_color,
            "primary": bool(primary), "enabled": True, "secret": secret,
            "created_at_ms": now_ms, "updated_at_ms": now_ms,
            "last_seen_at_ms": None,
        }

    def update_probe_vantage(self, vantage_id: str, *, name: str | None = None,
                             enabled: bool | None = None,
                             primary: bool | None = None,
                             color: str | None = None) -> dict[str, Any]:
        normalized_id = self._probe_vantage_id(vantage_id)
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM probe_vantages WHERE vantage_id=?", (normalized_id,)
            ).fetchone()
            if not row:
                raise KeyError(normalized_id)
            next_name = str(name if name is not None else row["name"]).strip()[:100]
            if not next_name:
                raise ValueError("probe vantage name is required")
            next_color = self._probe_color(
                color if color is not None else row["color"]
            )
            next_enabled = bool(row["enabled"]) if enabled is None else bool(enabled)
            next_primary = bool(row["primary_authority"]) if primary is None else bool(primary)
            if next_primary and not next_enabled:
                raise ValueError("the primary probe vantage cannot be disabled")
            if next_primary:
                db.execute(
                    "UPDATE probe_vantages SET primary_authority=0,updated_at_ms=?",
                    (now_ms,),
                )
            db.execute(
                """UPDATE probe_vantages SET name=?,color=?,enabled=?,primary_authority=?,updated_at_ms=?
                   WHERE vantage_id=?""",
                (next_name, next_color, int(next_enabled), int(next_primary),
                 now_ms, normalized_id),
            )
        return next(
            row for row in self.probe_vantages()
            if row["vantage_id"] == normalized_id
        )

    def rotate_probe_vantage_secret(self, vantage_id: str) -> dict[str, Any]:
        normalized_id = self._probe_vantage_id(vantage_id)
        secret = _new_base62_secret(54)
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            cursor = db.execute(
                """UPDATE probe_vantages SET secret_hash=?,updated_at_ms=?
                   WHERE vantage_id=?""",
                (self._probe_secret_hash(secret), now_ms, normalized_id),
            )
            if not cursor.rowcount:
                raise KeyError(normalized_id)
        return {"vantage_id": normalized_id, "secret": secret, "updated_at_ms": now_ms}

    def authenticate_probe_vantage(self, vantage_id: str,
                                   secret: str) -> dict[str, Any] | None:
        try:
            normalized_id = self._probe_vantage_id(vantage_id)
        except ValueError:
            return None
        with self.connect() as db:
            row = db.execute(
                """SELECT * FROM probe_vantages
                   WHERE vantage_id=? AND enabled=1""",
                (normalized_id,),
            ).fetchone()
        if not row:
            return None
        supplied = self._probe_secret_hash(secret)
        expected = str(row["secret_hash"])
        if len(supplied) != len(expected) or not secrets.compare_digest(supplied, expected):
            return None
        return {
            "vantage_id": normalized_id, "name": str(row["name"]),
            "primary": bool(row["primary_authority"]), "enabled": True,
        }

    def save_probe_vantage_report(self, *, vantage_id: str, checked_at_ms: int,
                                  state: str, authoritative: bool,
                                  suppressed_reason: str | None,
                                  duration_ms: float | None,
                                  controller_latency_ms: float | None,
                                  payload: dict[str, Any],
                                  replace_snapshot: bool = True,
                                  record_history: bool = True) -> int:
        received_at_ms = int(time.time() * 1000)
        raw_subscriptions = payload.get("xray_results") or []
        deduplicated: dict[tuple[str, str], dict[str, Any]] = {}
        for item in raw_subscriptions:
            if not isinstance(item, dict):
                continue
            panel_id = str(item.get("panel_id") or "").strip()
            config_id = str(item.get("config_id") or "").strip()
            if panel_id and config_id:
                key = (panel_id, config_id)
                previous = deduplicated.get(key)
                if previous is not None:
                    indexes = [
                        int(value) for value in (
                            previous.get("subscription_index"), item.get("subscription_index")
                        ) if str(value).isdigit()
                    ]
                    item = {**item}
                    if indexes:
                        item["subscription_index"] = min(indexes)
                deduplicated[key] = item
        subscriptions = list(deduplicated.values())
        payload = {**payload, "xray_results": subscriptions}
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        observed_configs: dict[str, set[str]] = {}
        for item in subscriptions:
            if not isinstance(item, dict):
                continue
            panel_id = str(item.get("panel_id") or "").strip()
            config_id = str(item.get("config_id") or "").strip()
            if panel_id and config_id:
                observed_configs.setdefault(panel_id, set()).add(config_id)
        with self.connect() as db:
            db.execute(
                """UPDATE probe_vantages SET last_seen_at_ms=?,updated_at_ms=?
                   WHERE vantage_id=?""",
                (received_at_ms, received_at_ms, vantage_id),
            )
            cursor = db.execute(
                """INSERT INTO probe_vantage_reports
                   (vantage_id,checked_at_ms,received_at_ms,state,authoritative,
                    suppressed_reason,duration_ms,controller_latency_ms,payload_json)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(vantage_id,checked_at_ms) DO UPDATE SET
                    received_at_ms=excluded.received_at_ms,state=excluded.state,
                    authoritative=excluded.authoritative,
                    suppressed_reason=excluded.suppressed_reason,
                    duration_ms=excluded.duration_ms,
                    controller_latency_ms=excluded.controller_latency_ms,
                    payload_json=excluded.payload_json""",
                (vantage_id, int(checked_at_ms), received_at_ms, state,
                 int(authoritative), suppressed_reason, duration_ms,
                 controller_latency_ms, encoded),
            )
            report = db.execute(
                """SELECT id FROM probe_vantage_reports
                   WHERE vantage_id=? AND checked_at_ms=?""",
                (vantage_id, int(checked_at_ms)),
            ).fetchone()
            report_id = int(report["id"] if report else cursor.lastrowid)
            if record_history:
                db.execute(
                    "DELETE FROM probe_subscription_results WHERE report_id=?",
                    (report_id,),
                )
            # A probe run is an atomic view of each included subscription.
            # Remove stale configs before inserting the new view; otherwise a
            # previous successful run can hide a newly paused/deleted monitor.
            if replace_snapshot:
                for panel_id, config_ids in observed_configs.items():
                    placeholders = ",".join("?" for _ in config_ids)
                    db.execute(
                        f"""DELETE FROM probe_subscription_latest
                            WHERE vantage_id=? AND panel_id=?
                              AND config_id NOT IN ({placeholders})""",
                        (vantage_id, panel_id, *sorted(config_ids)),
                    )
            for item in subscriptions:
                if not isinstance(item, dict):
                    continue
                panel_id = str(item.get("panel_id") or "").strip()
                config_id = str(item.get("config_id") or "").strip()
                if not panel_id or not config_id:
                    continue
                result_payload = json.dumps(
                    item, separators=(",", ":"), ensure_ascii=False,
                )
                values = (
                    report_id, vantage_id, int(checked_at_ms), panel_id, config_id,
                    str(item.get("remark") or "")[:300] or None,
                    str(item.get("protocol") or "")[:32] or None,
                    str(item.get("endpoint_host") or "")[:255] or None,
                    int(item.get("endpoint_port") or 0) or None,
                    str(item.get("backend_alias") or "")[:64] or None,
                    str(item.get("relay_zone") or "")[:64] or None,
                    str(item.get("physical_zone") or "")[:64] or None,
                    str(item.get("status") or "unknown")[:32],
                    item.get("cold_ttfb_ms"), item.get("warm_ttfb_ms"),
                    str(item.get("target_url") or "")[:500] or None,
                    str(item.get("error") or "")[:500] or None, result_payload,
                )
                if record_history:
                    db.execute(
                        """INSERT INTO probe_subscription_results
                           (report_id,vantage_id,checked_at_ms,panel_id,config_id,remark,
                            protocol,endpoint_host,endpoint_port,backend_alias,relay_zone,
                            physical_zone,status,cold_ttfb_ms,warm_ttfb_ms,target_url,error,
                            payload_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        values,
                    )
                db.execute(
                    """INSERT INTO probe_subscription_latest
                       (vantage_id,panel_id,config_id,checked_at_ms,payload_json)
                       VALUES (?,?,?,?,?) ON CONFLICT(vantage_id,panel_id,config_id)
                       DO UPDATE SET checked_at_ms=excluded.checked_at_ms,
                         payload_json=excluded.payload_json
                       WHERE excluded.checked_at_ms>=probe_subscription_latest.checked_at_ms""",
                    (vantage_id, panel_id, config_id, int(checked_at_ms), result_payload),
                )
        return report_id

    def recent_probe_vantage_reports(self, since_ms: int) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM probe_vantage_reports WHERE checked_at_ms>=?
                   ORDER BY checked_at_ms DESC""",
                (int(since_ms),),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(item.pop("payload_json") or "{}")
            item["authoritative"] = bool(item["authoritative"])
            result.append(item)
        return result

    def radar_panel_monitoring(self, panel_id: str) -> dict[str, Any]:
        """Return a Radar-native, multi-operator current monitoring view.

        Each operator remains independent. A stale or missing MCI sample must
        never overwrite MTN or DE-H, and configuration failures never imply
        that the operator itself stopped reporting.
        """
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            identities = [dict(row) for row in db.execute(
                """SELECT * FROM probe_vantages
                   WHERE enabled=1 AND vantage_id LIKE 'radar-%'
                   ORDER BY name,vantage_id"""
            ).fetchall()]
            rows = [dict(row) for row in db.execute(
                """SELECT * FROM probe_subscription_latest
                   WHERE panel_id=? AND vantage_id LIKE 'radar-%'
                   ORDER BY config_id,vantage_id""",
                (panel_id,),
            ).fetchall()]
            report_rows = [dict(row) for row in db.execute(
                """SELECT vantage_id,checked_at_ms FROM probe_vantage_reports
                   WHERE checked_at_ms>=? AND vantage_id LIKE 'radar-%'
                   ORDER BY vantage_id,checked_at_ms DESC""",
                (now_ms - 24 * 3_600_000,),
            ).fetchall()]

        report_times: dict[str, list[int]] = {}
        for row in report_rows:
            values = report_times.setdefault(str(row["vantage_id"]), [])
            checked = int(row["checked_at_ms"])
            if checked not in values and len(values) < 128:
                values.append(checked)

        operators = []
        operator_by_id: dict[str, dict[str, Any]] = {}
        for identity in identities:
            vantage_id = str(identity["vantage_id"])
            times = sorted(report_times.get(vantage_id, []))
            gaps = [right - left for left, right in zip(times, times[1:]) if right > left]
            expected_ms = int(self._probe_percentile([float(gap) for gap in gaps], 0.95) or 300_000)
            stale_after_ms = max(5 * 60_000, min(30 * 60_000, expected_ms * 4))
            last_seen = int(identity.get("last_seen_at_ms") or 0)
            age_ms = max(0, now_ms - last_seen) if last_seen else None
            name = str(identity.get("name") or vantage_id)
            lower_name = name.lower()
            code = (
                "MCI" if "mci" in lower_name or "همراه" in name
                else "MTN" if "mtn" in lower_name or "irancell" in lower_name or "ایرانسل" in name
                else "DE-H" if "de-h" in lower_name or "🇩🇪" in name
                else name
            )
            operator = {
                "vantage_id": vantage_id,
                "name": name,
                "code": code,
                "color": str(identity.get("color") or "teal"),
                "last_seen_at_ms": last_seen or None,
                "age_ms": age_ms,
                "expected_interval_ms": expected_ms,
                "stale_after_ms": stale_after_ms,
                "freshness": (
                    "awaiting" if age_ms is None
                    else "stale" if age_ms > stale_after_ms
                    else "fresh"
                ),
            }
            operators.append(operator)
            operator_by_id[vantage_id] = operator
        operator_order = {"MCI": 0, "MTN": 1, "DE-H": 2}
        operators.sort(key=lambda row: (
            operator_order.get(str(row.get("code") or ""), 99),
            str(row.get("name") or "").lower(),
        ))

        configurations: dict[str, dict[str, Any]] = {}
        for row in rows:
            try:
                payload = json.loads(row.get("payload_json") or "{}")
            except (TypeError, json.JSONDecodeError):
                continue
            status = str(payload.get("status") or "unknown").lower()
            if status in {"ignored", "skipped"}:
                continue
            config_id = str(row.get("config_id") or "")
            if not config_id:
                continue
            item = configurations.setdefault(config_id, {
                "config_id": config_id,
                "remark": str(payload.get("remark") or ""),
                "protocol": str(payload.get("protocol") or ""),
                "transport": str(payload.get("transport") or ""),
                "security": str(payload.get("security") or ""),
                "endpoint_host": str(payload.get("endpoint_host") or ""),
                "endpoint_port": payload.get("endpoint_port"),
                "subscription_index": payload.get("subscription_index"),
                "content_hash": str(payload.get("content_hash") or ""),
                "backend_alias": payload.get("backend_alias"),
                "relay_zone": payload.get("relay_zone"),
                "physical_zone": payload.get("physical_zone"),
                "path_mode": payload.get("path_mode"),
                "attribution_state": payload.get("attribution_state"),
                "operators": {},
            })
            # Newer materializations carry richer metadata; retain it without
            # letting an empty observation erase an earlier useful value.
            for field in ("remark", "protocol", "transport", "security",
                          "endpoint_host", "endpoint_port", "subscription_index",
                          "content_hash", "backend_alias", "relay_zone",
                          "physical_zone", "path_mode", "attribution_state"):
                if payload.get(field) not in (None, ""):
                    item[field] = payload[field]
            vantage_id = str(row.get("vantage_id") or "")
            checked_at = int(row.get("checked_at_ms") or 0)
            operator = operator_by_id.get(vantage_id)
            item["operators"][vantage_id] = {
                "code": (operator or {}).get("code"),
                "status": status,
                "latency_ms": payload.get("warm_ttfb_ms"),
                "checked_at_ms": checked_at or None,
                "age_ms": max(0, now_ms - checked_at) if checked_at else None,
                "error": payload.get("error"),
                "freshness": (operator or {}).get("freshness", "unknown"),
                "radar": payload.get("radar") or {},
            }

        items = list(configurations.values())
        items.sort(key=lambda row: (
            int(row["subscription_index"])
            if str(row.get("subscription_index", "")).isdigit() else 2_147_483_647,
            str(row.get("remark") or "").lower(), str(row["config_id"]),
        ))
        for item in items:
            samples = list(item["operators"].values())
            passing = sum(row.get("status") == "ok" for row in samples)
            failing = sum(row.get("status") == "failed" for row in samples)
            item["summary"] = {
                "passing": passing, "failing": failing,
                "pending": max(0, len(operators) - len(samples)),
                "operators": len(operators),
            }
        for operator in operators:
            vantage_id = str(operator["vantage_id"])
            samples = [
                row["operators"][vantage_id] for row in items
                if vantage_id in row["operators"]
            ]
            attempted = [row for row in samples if row.get("status") in {"ok", "failed"}]
            passing = [row for row in attempted if row.get("status") == "ok"]
            latencies = [
                float(row["latency_ms"]) for row in passing
                if isinstance(row.get("latency_ms"), (int, float))
            ]
            operator["coverage"] = {
                "passing": len(passing), "attempted": len(attempted),
                "configurations": len(items),
                "success_percent": round(100 * len(passing) / len(attempted), 1)
                if attempted else None,
                "latency_p50_ms": self._probe_percentile(latencies, 0.50),
                "latency_p95_ms": self._probe_percentile(latencies, 0.95),
            }
        return {
            "source": "radar", "panel_id": panel_id,
            "generated_at_ms": now_ms, "operators": operators,
            "configurations": items,
            "summary": {
                "operators": len(operators),
                "configurations": len(items),
                "passing": sum(bool(row["summary"]["passing"]) for row in items),
                "unanimous": sum(
                    row["summary"]["passing"] == len(operators) and not row["summary"]["pending"]
                    for row in items
                ),
                "disagreement": sum(
                    bool(row["summary"]["passing"])
                    and bool(row["summary"]["failing"] or row["summary"]["pending"])
                    for row in items
                ),
                "failed_everywhere": sum(
                    bool(operators)
                    and row["summary"]["failing"] == len(operators)
                    and not row["summary"]["pending"]
                    for row in items
                ),
            },
        }

    @staticmethod
    def _probe_percentile(values: list[float], percentile: float) -> float | None:
        if not values:
            return None
        ordered = sorted(values)
        index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * percentile))))
        return round(float(ordered[index]), 2)

    def probe_observability(self, *, range_ms: int = 3_600_000,
                            compact: bool = False) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        try:
            with self.connect() as db:
                if not db.execute(
                    "SELECT 1 FROM information_schema.tables "
                    "WHERE table_schema=current_schema() AND table_name='panel_registry'"
                ).fetchone():
                    return {}
        except Exception:
            return {}
        reports = self.recent_probe_vantage_reports(now_ms - max(60_000, range_ms))
        latest: dict[str, dict[str, Any]] = {}
        for report in reports:
            latest.setdefault(str(report["vantage_id"]), report)
        identities = self.probe_vantages()
        identity_by_id = {row["vantage_id"]: row for row in identities}
        primary_vantage_id = self.primary_probe_vantage_id()
        # A disabled vantage may retain useful historical rows, but it must
        # never become the current source of truth merely because its old
        # report is still present.
        primary = latest.get(primary_vantage_id)
        primary_cycle = self.probe_cycle_state(primary_vantage_id)
        cycle_freshness = "legacy"
        cycle_overdue = False
        if int(primary_cycle.get("contract_version") or 0) >= 3:
            latest_state = str(primary_cycle.get("latest_state") or "")
            latest_sequence = int(primary_cycle.get("latest_sequence") or 0)
            completed_sequence = int(primary_cycle.get("last_completed_sequence") or 0)
            if latest_state in {"started", "running"} and latest_sequence > completed_sequence:
                cycle_freshness = "checking"
            elif latest_state == "aborted" and latest_sequence > completed_sequence:
                cycle_freshness = "aborted"
            else:
                cycle_freshness = "current"
            reported_uptime = int(primary_cycle.get("reported_uptime_ms") or 0)
            received_at = int(primary_cycle.get("received_at_ms") or 0)
            next_due = int(primary_cycle.get("next_cycle_due_uptime_ms") or 0)
            durations = [
                float(value) for value in primary_cycle.get("durations_ms") or []
                if isinstance(value, (int, float)) and value >= 0
            ]
            expected_duration = self._probe_percentile(durations, 0.95) or 0
            estimated_uptime = reported_uptime + max(0, now_ms - received_at)
            # Runtime is learned from successful cycles. The controller does
            # not impose a fixed full-cycle timeout on constrained probes.
            cycle_overdue = bool(
                next_due > 0 and expected_duration > 0
                and estimated_uptime > next_due + expected_duration * 1.5
            )
            if cycle_overdue:
                cycle_freshness = "overdue"
        with self.connect() as db:
            subscription_rows = db.execute(
                """SELECT * FROM probe_subscription_latest
                   ORDER BY vantage_id,panel_id,config_id"""
            ).fetchall()
            panel_names = {
                str(row["panel_id"]): str(row["name"])
                for row in db.execute(
                    "SELECT panel_id,name FROM panel_registry WHERE deleted=0"
                ).fetchall()
            }
            node_incident_rows = db.execute(
                """SELECT panel_id,entity_id,event_type,state,severity,summary,
                          evidence_json,last_observed_at_ms
                   FROM panel_inventory_incidents
                   WHERE state!='resolved' AND event_type LIKE 'node.health.%'
                   ORDER BY CASE state WHEN 'confirmed' THEN 0 ELSE 1 END,
                            last_observed_at_ms DESC"""
            ).fetchall()
        node_incidents: dict[tuple[str, str], dict[str, Any]] = {}
        for row in node_incident_rows:
            zone_id = str(row["entity_id"] or "").split(":", 1)[0]
            if not zone_id:
                continue
            key = (str(row["panel_id"]), zone_id)
            if key in node_incidents:
                continue
            try:
                evidence = json.loads(row["evidence_json"] or "{}")
            except (TypeError, json.JSONDecodeError):
                evidence = {}
            node_incidents[key] = {
                "diagnosis": str(row["event_type"]).removeprefix("node.health."),
                "state": str(row["state"]),
                "severity": str(row["severity"]),
                "summary": str(row["summary"]),
                "last_observed_at_ms": int(row["last_observed_at_ms"] or 0),
                "evidence": evidence,
            }
        subscriptions_by_vantage: dict[str, list[dict[str, Any]]] = {}
        for row in subscription_rows:
            try:
                item = json.loads(row["payload_json"] or "{}")
            except (TypeError, json.JSONDecodeError):
                continue
            item["checked_at_ms"] = int(row["checked_at_ms"])
            legacy_stale = bool(
                not primary_cycle
                and now_ms - item["checked_at_ms"] > LEGACY_PROBE_SUBSCRIPTION_STALE_MS
            )
            if cycle_freshness == "checking":
                # Starting a new cycle does not invalidate the last completed
                # observation.  Keep its status, latency, and error intact so
                # consumers do not render a fleet-wide outage for the whole
                # duration of a constrained probe cycle.  Freshness is an
                # independent lifecycle signal.
                item["observed_status"] = item.get("status")
                item["freshness_state"] = "checking"
            elif cycle_freshness in {"aborted", "overdue"} or legacy_stale:
                item["observed_status"] = item.get("status")
                item["status"] = "stale"
                item["freshness_state"] = cycle_freshness
                item["warm_ttfb_ms"] = None
                item["cold_ttfb_ms"] = None
                item["error"] = (
                    "probe cycle aborted" if cycle_freshness == "aborted"
                    else "probe cycle is overdue"
                    if cycle_freshness == "overdue" else "probe result is stale"
                )
            else:
                item["freshness_state"] = cycle_freshness
            subscriptions_by_vantage.setdefault(str(row["vantage_id"]), []).append(item)
        selected_vantage = str(primary.get("vantage_id")) if primary else primary_vantage_id
        subscriptions = subscriptions_by_vantage.get(selected_vantage, [])
        subscriptions.sort(key=lambda item: (
            str(item.get("panel_id") or ""),
            -1 if str(item.get("config_id") or "") == "subscription-fetch" else 0,
            int(item.get("subscription_index"))
            if str(item.get("subscription_index", "")).isdigit() else 2_147_483_647,
            str(item.get("config_id") or ""),
        ))
        route_groups: dict[str, list[dict[str, Any]]] = {}
        for item in subscriptions:
            alias = str(item.get("backend_alias") or "").strip()
            if alias:
                route_groups.setdefault(alias, []).append(item)
        reachability = self.reachability()
        base_payload = primary.get("payload") if isinstance((primary or {}).get("payload"), dict) else {}
        vantage_suppressed = bool((primary or {}).get("suppressed_reason"))
        for item in subscriptions:
            is_ignored = (
                str(item.get("display_state") or "").lower() == "ignored"
                or str(item.get("status") or "").lower() == "ignored"
            )
            relay = reachability.get(str(item.get("relay_zone") or "")) or {}
            physical = reachability.get(str(item.get("physical_zone") or "")) or {}
            route_reports = [row for row in (relay, physical) if row]
            panel_id = str(item.get("panel_id") or "")
            route_zone_ids = [
                str(value) for value in (
                    item.get("physical_zone"), item.get("relay_zone"),
                ) if value
            ]
            node_cause = next((
                node_incidents[(panel_id, zone_id)]
                for zone_id in route_zone_ids
                if (panel_id, zone_id) in node_incidents
            ), None)
            route_failed = any(
                row.get("path_authoritative") and row.get("path_ok") is not None
                and not row.get("path_ok")
                and int(row.get("path_consecutive_failures") or 0) >= 3
                for row in route_reports
            )
            peers = route_groups.get(str(item.get("backend_alias") or ""), [])
            connection_id = str(item.get("connection_id") or item.get("config_id") or "")
            peer_works = any(
                str(peer.get("connection_id") or peer.get("config_id") or "")
                != connection_id and peer.get("status") == "ok"
                for peer in peers
            )
            is_subscription_control = (
                str(item.get("protocol") or "") == "subscription"
                or str(item.get("config_id") or "") == "subscription-fetch"
            )
            if is_ignored:
                diagnosis = "ignored"
            elif is_subscription_control and item.get("status") != "ok":
                diagnosis = "monitoring_subscription_unavailable"
            elif is_subscription_control:
                diagnosis = "monitoring_subscription_reachable"
            elif item.get("status") == "ok":
                diagnosis = "healthy"
            elif item.get("status") in {"unavailable", "not_run", "stale"}:
                diagnosis = "probe_not_completed"
            elif vantage_suppressed or item.get("status") == "inconclusive":
                diagnosis = "inconclusive_vantage"
            elif node_cause:
                # A probe failure is an end-to-end symptom. Correlated panel
                # and agent evidence is a stronger explanation than guessing
                # that an address or resolver is blocked.
                diagnosis = str(node_cause["diagnosis"])
            elif peer_works:
                diagnosis = "hostname_or_panel_configuration"
            elif route_failed:
                diagnosis = "backend_path"
            else:
                diagnosis = "protocol_or_endpoint"
            item["diagnosis"] = diagnosis
            item["route_health"] = {
                "relay_zone": item.get("relay_zone"),
                "physical_zone": item.get("physical_zone"),
                "confirmed_failed": route_failed,
                "same_backend_passing": peer_works,
                "node_evidence": node_cause,
            }
        config_results = [
            row for row in subscriptions
            if str(row.get("protocol") or "") != "subscription"
            and str(row.get("config_id") or "") != "subscription-fetch"
            and str(row.get("display_state") or "").lower() != "ignored"
            and str(row.get("status") or "").lower() != "ignored"
        ]
        passing = [row for row in config_results if row.get("status") == "ok"]
        warm = [
            float(row["warm_ttfb_ms"]) for row in passing
            if row.get("warm_ttfb_ms") is not None
        ]
        panels: dict[str, dict[str, Any]] = {}
        for row in subscriptions:
            panel_id = str(row.get("panel_id") or "unknown")
            panel = panels.setdefault(panel_id, {
                "panel_id": panel_id,
                "panel_name": panel_names.get(panel_id, panel_id),
                "passing": 0, "total": 0, "results": [],
            })
            panel["results"].append(row)
        panel_values = []
        for panel in panels.values():
            panel["freshness_state"] = cycle_freshness
            panel["checking"] = cycle_freshness == "checking"
            panel["checked_at_ms"] = max(
                (int(row.get("checked_at_ms") or 0) for row in panel["results"]),
                default=0,
            ) or None
            controls = [
                row for row in panel["results"]
                if str(row.get("protocol") or "") == "subscription"
                or str(row.get("config_id") or "") == "subscription-fetch"
            ]
            results = [row for row in panel["results"] if row not in controls]
            ignored = [
                row for row in results
                if str(row.get("display_state") or "").lower() == "ignored"
                or str(row.get("status") or "").lower() == "ignored"
            ]
            configured = [row for row in results if row not in ignored]
            probed = [
                row for row in configured
                if str(row.get("status") or "").lower() in {"ok", "failed"}
            ]
            pending = [row for row in configured if row not in probed]
            panel["total"] = len(configured)
            panel["attempted"] = len(probed)
            panel["pending"] = len(pending)
            panel["passing"] = sum(row.get("status") == "ok" for row in probed)
            panel["ignored"] = len(ignored)
            endpoint = controls[-1] if controls else None
            panel["subscription_endpoint_ok"] = (
                endpoint.get("status") == "ok" if endpoint else None
            )
            if endpoint and endpoint.get("status") != "ok":
                panel["monitoring_state"] = "subscription_unavailable"
            elif not configured:
                panel["monitoring_state"] = "no_results"
            elif panel["passing"] == len(configured):
                panel["monitoring_state"] = "healthy"
            elif panel["passing"]:
                panel["monitoring_state"] = "partial"
            elif probed:
                panel["monitoring_state"] = "configs_failed"
            else:
                panel["monitoring_state"] = "incomplete"
            values = [
                float(row["warm_ttfb_ms"]) for row in probed
                if row.get("status") == "ok" and row.get("warm_ttfb_ms") is not None
            ]
            panel["warm_ttfb_p50_ms"] = self._probe_percentile(values, 0.50)
            panel["warm_ttfb_p95_ms"] = self._probe_percentile(values, 0.95)
            if compact:
                panel.pop("results", None)
            panel_values.append(panel)
        base = primary or {}
        stale_after_ms = 10 * 60 * 1000
        base_checked_at_ms = int(base.get("checked_at_ms") or 0)
        base_stale = bool(
            base_checked_at_ms and now_ms - base_checked_at_ms > stale_after_ms
        )
        payload = base_payload
        network = payload.get("network") if isinstance(payload.get("network"), dict) else {}
        summary = {
            "vantage_id": selected_vantage,
            "vantage_name": (
                identity_by_id.get(selected_vantage, {}).get("name") or selected_vantage
            ),
            "state": "stale" if base_stale else str(base.get("state") or "unknown"),
            "authoritative": bool(base.get("authoritative")) and not base_stale,
            "suppressed": bool(base.get("suppressed_reason")) or base_stale,
            "suppression_reason": (
                "report_stale" if base_stale else base.get("suppressed_reason")
            ),
            "checked_at_ms": base.get("checked_at_ms"),
            "duration_ms": base.get("duration_ms"),
            "controller_latency_ms": base.get("controller_latency_ms"),
            "device": payload.get("device") or {},
            "domestic": (payload.get("classification") or {}).get("domestic", {
                "passing": 0, "total": 0,
            }),
            "global": (payload.get("classification") or {}).get("global", {
                "passing": 0, "total": 0,
            }),
            "fleet": {
                "reachable": sum(row.get("path_ok") is True for row in payload.get("results") or []),
                "tested": sum(row.get("path_ok") is not None for row in payload.get("results") or []),
            },
            "subscriptions": {
                "passing": len(passing), "total": len(config_results),
                "attempted": sum(row["attempted"] for row in panel_values),
                "pending": sum(row["pending"] for row in panel_values),
                "panels_passing": sum(row["monitoring_state"] == "healthy" for row in panel_values),
                "panels_total": len(panel_values),
                "warm_ttfb_p50_ms": self._probe_percentile(warm, 0.50),
                "warm_ttfb_p95_ms": self._probe_percentile(warm, 0.95),
            },
            "circuit_breaker": payload.get("circuit_breaker") or {
                "open": False, "reason": None, "required_vantages": 2,
                "confirming_vantages": 0,
            },
            "probe_cycle": {**primary_cycle, "freshness_state": cycle_freshness},
        }
        if compact:
            return summary
        dns_controls = network.get("dns") if isinstance(network.get("dns"), list) else []
        website_controls = (
            network.get("websites") if isinstance(network.get("websites"), list) else []
        )
        comparison_ids = [
            vantage_id for vantage_id, identity in identity_by_id.items()
            if identity.get("enabled")
        ]
        comparison_ids.extend(
            vantage_id for vantage_id in latest
            if vantage_id not in identity_by_id
        )
        if not comparison_ids and primary:
            comparison_ids.append(selected_vantage)
        vantage_comparison = []
        for vantage_id in comparison_ids:
            identity = identity_by_id.get(vantage_id) or {
                "vantage_id": vantage_id, "name": vantage_id,
                "primary": vantage_id == primary_vantage_id, "enabled": True,
                "last_seen_at_ms": None,
            }
            report = latest.get(vantage_id)
            report_payload = (
                report.get("payload") if isinstance((report or {}).get("payload"), dict)
                else {}
            )
            report_checked_at_ms = int((report or {}).get("checked_at_ms") or 0)
            report_stale = bool(
                report_checked_at_ms
                and now_ms - report_checked_at_ms > stale_after_ms
            )
            vantage_rows = subscriptions_by_vantage.get(vantage_id, [])
            comparable_rows = [
                row for row in vantage_rows
                if str(row.get("protocol") or "") != "subscription"
                and str(row.get("config_id") or "") != "subscription-fetch"
                and str(row.get("display_state") or "").lower() != "ignored"
                and str(row.get("status") or "").lower() != "ignored"
            ]
            passing_rows = [row for row in comparable_rows if row.get("status") == "ok"]
            latency_values = [
                float(row["warm_ttfb_ms"]) for row in passing_rows
                if row.get("warm_ttfb_ms") is not None
            ]
            panel_groups: dict[str, list[dict[str, Any]]] = {}
            for row in comparable_rows:
                panel_groups.setdefault(str(row.get("panel_id") or "unknown"), []).append(row)
            vantage_comparison.append({
                **identity,
                "state": (
                    "stale" if report_stale
                    else str((report or {}).get("state") or "awaiting")
                ),
                "authoritative": (
                    bool((report or {}).get("authoritative")) and not report_stale
                ),
                "suppressed_reason": (
                    "report_stale" if report_stale
                    else (report or {}).get("suppressed_reason")
                ),
                "checked_at_ms": (report or {}).get("checked_at_ms"),
                "duration_ms": (report or {}).get("duration_ms"),
                "controller_latency_ms": (report or {}).get("controller_latency_ms"),
                "device": report_payload.get("device") or {},
                "spool": report_payload.get("spool") or {},
                "domestic": (report_payload.get("classification") or {}).get(
                    "domestic", {"passing": 0, "total": 0},
                ),
                "global": (report_payload.get("classification") or {}).get(
                    "global", {"passing": 0, "total": 0},
                ),
                "fleet": {
                    "reachable": sum(
                        row.get("path_ok") is True
                        for row in report_payload.get("results") or []
                    ),
                    "tested": sum(
                        row.get("path_ok") is not None
                        for row in report_payload.get("results") or []
                    ),
                },
                "subscriptions": {
                    "passing": len(passing_rows), "total": len(comparable_rows),
                    "panels_passing": sum(
                        bool(rows) and all(row.get("status") == "ok" for row in rows)
                        for rows in panel_groups.values()
                    ),
                    "panels_total": len(panel_groups),
                    "warm_ttfb_p50_ms": self._probe_percentile(latency_values, 0.50),
                    "warm_ttfb_p95_ms": self._probe_percentile(latency_values, 0.95),
                },
                "circuit_breaker": report_payload.get("circuit_breaker") or {
                    "open": False, "reason": None, "required_vantages": 2,
                    "confirming_vantages": 0,
                },
            })
        return {
            "summary": summary,
            "vantage_comparison": vantage_comparison,
            "vantages": [
                {key: value for key, value in row.items() if key != "payload"}
                for row in latest.values()
            ],
            "history": [
                {
                    "vantage_id": row["vantage_id"],
                    "checked_at_ms": row["checked_at_ms"],
                    "state": row["state"],
                    "authoritative": row["authoritative"],
                    "suppressed_reason": row.get("suppressed_reason"),
                    "duration_ms": row.get("duration_ms"),
                }
                for row in reversed(reports)
            ],
            "controls": {
                "domestic_dns": [row for row in dns_controls if row.get("scope") == "iran"],
                "global_dns": [row for row in dns_controls if row.get("scope") == "global"],
                "iranian_websites": [
                    row for row in website_controls if row.get("scope") == "iran"
                ],
                "canaries": network.get("canaries") or [],
                "controller": network.get("controller") or {},
            },
            "zones": payload.get("results") or [],
            "subscriptions": subscriptions,
            "subscription_panels": panel_values,
        }

    @staticmethod
    def _probe_rollup_rows(rows: list[dict[str, Any]], bucket_ms: int,
                           *, source_is_rollup: bool = False) -> list[dict[str, Any]]:
        grouped: dict[tuple[Any, ...], dict[str, Any]] = {}
        for source in rows:
            timestamp = int(source.get("bucket_ms") if source_is_rollup
                            else source.get("checked_at_ms") or 0)
            bucket = timestamp // bucket_ms * bucket_ms
            key = (
                bucket, str(source.get("vantage_id") or ""),
                str(source.get("panel_id") or ""),
                str(source.get("config_id") or ""),
            )
            item = grouped.setdefault(key, {
                "bucket_ms": bucket, "vantage_id": key[1], "panel_id": key[2],
                "config_id": key[3], "remark": None, "protocol": None,
                "endpoint_host": None, "endpoint_port": None, "backend_alias": None,
                "relay_zone": None, "physical_zone": None, "sample_count": 0,
                "ok_count": 0, "failed_count": 0, "ignored_count": 0,
                "cold_count": 0, "cold_sum_ms": 0.0, "cold_min_ms": None,
                "cold_max_ms": None, "warm_count": 0, "warm_sum_ms": 0.0,
                "warm_min_ms": None, "warm_max_ms": None, "last_status": None,
                "last_checked_at_ms": 0,
            })
            for field in ("remark", "protocol", "endpoint_host", "endpoint_port",
                          "backend_alias", "relay_zone", "physical_zone"):
                if source.get(field) is not None:
                    item[field] = source[field]
            if source_is_rollup:
                for field in ("sample_count", "ok_count", "failed_count", "ignored_count",
                              "cold_count", "warm_count"):
                    item[field] += int(source.get(field) or 0)
                for field in ("cold_sum_ms", "warm_sum_ms"):
                    item[field] += float(source.get(field) or 0)
                for stem in ("cold", "warm"):
                    low, high = source.get(f"{stem}_min_ms"), source.get(f"{stem}_max_ms")
                    if low is not None:
                        item[f"{stem}_min_ms"] = (
                            float(low) if item[f"{stem}_min_ms"] is None
                            else min(item[f"{stem}_min_ms"], float(low))
                        )
                    if high is not None:
                        item[f"{stem}_max_ms"] = (
                            float(high) if item[f"{stem}_max_ms"] is None
                            else max(item[f"{stem}_max_ms"], float(high))
                        )
                checked = int(source.get("last_checked_at_ms") or timestamp)
            else:
                status = str(source.get("status") or "unknown").lower()
                item["sample_count"] += 1
                item["ok_count"] += int(status == "ok")
                item["ignored_count"] += int(status == "ignored")
                # Scheduler/lifecycle states describe missing evidence, not a
                # failed customer path. Only an executed failed Xray request
                # contributes to availability failure accounting.
                item["failed_count"] += int(status == "failed")
                for stem in ("cold", "warm"):
                    value = source.get(f"{stem}_ttfb_ms")
                    if value is None:
                        continue
                    value = float(value)
                    item[f"{stem}_count"] += 1
                    item[f"{stem}_sum_ms"] += value
                    item[f"{stem}_min_ms"] = (
                        value if item[f"{stem}_min_ms"] is None
                        else min(item[f"{stem}_min_ms"], value)
                    )
                    item[f"{stem}_max_ms"] = (
                        value if item[f"{stem}_max_ms"] is None
                        else max(item[f"{stem}_max_ms"], value)
                    )
                checked = int(source.get("checked_at_ms") or timestamp)
            if checked >= item["last_checked_at_ms"]:
                item["last_checked_at_ms"] = checked
                item["last_status"] = source.get("last_status") if source_is_rollup else source.get("status")
        return list(grouped.values())

    @staticmethod
    def _write_probe_rollups(db: Any, granularity: str,
                             rows: list[dict[str, Any]]) -> None:
        statement = """INSERT INTO probe_subscription_rollups
            (granularity,bucket_ms,vantage_id,panel_id,config_id,remark,protocol,
             endpoint_host,endpoint_port,backend_alias,relay_zone,physical_zone,
             sample_count,ok_count,failed_count,ignored_count,cold_count,cold_sum_ms,
             cold_min_ms,cold_max_ms,warm_count,warm_sum_ms,warm_min_ms,warm_max_ms,
             last_status,last_checked_at_ms)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(granularity,bucket_ms,vantage_id,panel_id,config_id)
            DO UPDATE SET remark=excluded.remark,protocol=excluded.protocol,
             endpoint_host=excluded.endpoint_host,endpoint_port=excluded.endpoint_port,
             backend_alias=excluded.backend_alias,relay_zone=excluded.relay_zone,
             physical_zone=excluded.physical_zone,sample_count=excluded.sample_count,
             ok_count=excluded.ok_count,failed_count=excluded.failed_count,
             ignored_count=excluded.ignored_count,cold_count=excluded.cold_count,
             cold_sum_ms=excluded.cold_sum_ms,cold_min_ms=excluded.cold_min_ms,
             cold_max_ms=excluded.cold_max_ms,warm_count=excluded.warm_count,
             warm_sum_ms=excluded.warm_sum_ms,warm_min_ms=excluded.warm_min_ms,
             warm_max_ms=excluded.warm_max_ms,last_status=excluded.last_status,
             last_checked_at_ms=excluded.last_checked_at_ms"""
        values = []
        for row in rows:
            values.append((granularity, row["bucket_ms"], row["vantage_id"],
                           row["panel_id"], row["config_id"], row["remark"],
                           row["protocol"], row["endpoint_host"], row["endpoint_port"],
                           row["backend_alias"], row["relay_zone"], row["physical_zone"],
                           row["sample_count"], row["ok_count"], row["failed_count"],
                           row["ignored_count"], row["cold_count"], row["cold_sum_ms"],
                           row["cold_min_ms"], row["cold_max_ms"], row["warm_count"],
                           row["warm_sum_ms"], row["warm_min_ms"], row["warm_max_ms"],
                           row["last_status"], row["last_checked_at_ms"]))
        if values:
            db.executemany(statement, values)

    def rollup_probe_observability(self, now_ms: int | None = None) -> dict[str, int]:
        now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        hour_ms, day_ms = 3_600_000, 86_400_000
        current_hour = now_ms // hour_ms * hour_ms
        current_day = now_ms // day_ms * day_ms
        with self.connect() as db:
            correction = db.execute(
                "SELECT value_json FROM controller_settings WHERE setting_key=?",
                ("probe_rollup_status_semantics_v2",),
            ).fetchone()
            if not correction:
                # Old rollups counted unavailable/not_run/stale as failures.
                # They cannot be repaired losslessly after raw retention, so
                # discard them and rebuild every recoverable bucket from raw.
                db.execute("DELETE FROM probe_subscription_rollups")
                db.execute(
                    """INSERT INTO controller_settings(setting_key,value_json,updated_at)
                       VALUES (?,?,?)""",
                    ("probe_rollup_status_semantics_v2", "true", utc_now()),
                )
            raw = [dict(row) for row in db.execute(
                """SELECT * FROM probe_subscription_results
                   WHERE checked_at_ms<? ORDER BY checked_at_ms""", (current_hour,)
            ).fetchall()]
            hourly = self._probe_rollup_rows(raw, hour_ms)
            self._write_probe_rollups(db, "hour", hourly)
            completed_hours = [dict(row) for row in db.execute(
                """SELECT * FROM probe_subscription_rollups
                   WHERE granularity='hour' AND bucket_ms<? ORDER BY bucket_ms""",
                (current_day,),
            ).fetchall()]
            daily = self._probe_rollup_rows(completed_hours, day_ms, source_is_rollup=True)
            self._write_probe_rollups(db, "day", daily)
        return {"hourly": len(hourly), "daily": len(daily)}

    def probe_subscription_history(self, *, range_ms: int, panel_id: str | None = None,
                                   config_id: str | None = None,
                                   vantage_id: str | None = None,
                                   compact: bool = False) -> dict[str, Any]:
        selected_vantage = str(vantage_id).strip() if vantage_id else None
        now_ms = int(time.time() * 1000)
        start_ms = now_ms - max(3_600_000, int(range_ms))
        if range_ms <= 3 * 3_600_000:
            granularity, bucket_ms = "5m", 5 * 60_000
        elif range_ms <= 12 * 3_600_000:
            granularity, bucket_ms = "15m", 15 * 60_000
        elif range_ms >= 90 * 86_400_000:
            granularity, bucket_ms = "day", 86_400_000
        else:
            granularity, bucket_ms = "hour", 3_600_000
        first_bucket_ms = start_ms // bucket_ms * bucket_ms
        clauses = ["granularity=?", "bucket_ms>=?"]
        args: list[Any] = [granularity, first_bucket_ms]
        if selected_vantage:
            clauses.append("vantage_id=?")
            args.append(selected_vantage)
        if panel_id:
            clauses.append("panel_id=?")
            args.append(panel_id)
        if config_id:
            clauses.append("config_id=?")
            args.append(config_id)
        with self.connect() as db:
            if compact:
                stored = [dict(row) for row in db.execute(
                    """SELECT bucket_ms,vantage_id,
                       sum(sample_count) AS sample_count,sum(ok_count) AS ok_count,
                       sum(failed_count) AS failed_count,
                       sum(ignored_count) AS ignored_count,
                       sum(warm_count) AS warm_count,sum(warm_sum_ms) AS warm_sum_ms,
                       min(warm_min_ms) AS warm_min_ms,max(warm_max_ms) AS warm_max_ms,
                       max(last_checked_at_ms) AS last_checked_at_ms
                       FROM probe_subscription_rollups WHERE """
                    + " AND ".join(clauses)
                    + " GROUP BY bucket_ms,vantage_id ORDER BY bucket_ms,vantage_id",
                    tuple(args),
                ).fetchall()]
            else:
                stored = [dict(row) for row in db.execute(
                    "SELECT * FROM probe_subscription_rollups WHERE "
                    + " AND ".join(clauses)
                    + " ORDER BY bucket_ms,panel_id,config_id", tuple(args)
                ).fetchall()]
            raw_clauses = ["checked_at_ms>=?"]
            raw_start_ms = (
                start_ms if granularity in {"5m", "15m"}
                else max(start_ms, now_ms // bucket_ms * bucket_ms)
            )
            raw_args: list[Any] = [raw_start_ms]
            if selected_vantage:
                raw_clauses.append("vantage_id=?")
                raw_args.append(selected_vantage)
            if panel_id:
                raw_clauses.append("panel_id=?")
                raw_args.append(panel_id)
            if config_id:
                raw_clauses.append("config_id=?")
                raw_args.append(config_id)
            raw = [dict(row) for row in db.execute(
                "SELECT * FROM probe_subscription_results WHERE " + " AND ".join(raw_clauses)
                + " ORDER BY checked_at_ms", tuple(raw_args)
            ).fetchall()]
        current = self._probe_rollup_rows(raw, bucket_ms)

        def status_priority(status: Any) -> int:
            value = str(status or "").lower()
            if value and value not in {"ok", "ignored"}:
                return 3
            if value == "ok":
                return 2
            if value == "ignored":
                return 1
            return 0

        def aggregate_vantage_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
            grouped: dict[tuple[int, str], dict[str, Any]] = {}
            for row in rows:
                key = (int(row["bucket_ms"]), str(row["vantage_id"]))
                item = grouped.setdefault(key, {
                    "bucket_ms": key[0], "vantage_id": key[1], "sample_count": 0,
                    "ok_count": 0, "failed_count": 0, "ignored_count": 0,
                    "warm_count": 0, "warm_sum_ms": 0.0, "warm_min_ms": None,
                    "warm_max_ms": None, "last_status": None,
                    "last_checked_at_ms": 0,
                })
                for field in ("sample_count", "ok_count", "failed_count", "ignored_count",
                              "warm_count"):
                    item[field] += int(row.get(field) or 0)
                item["warm_sum_ms"] += float(row.get("warm_sum_ms") or 0)
                for field, operation in (("warm_min_ms", min), ("warm_max_ms", max)):
                    value = row.get(field)
                    if value is not None:
                        item[field] = (
                            float(value) if item[field] is None
                            else operation(float(item[field]), float(value))
                        )
                checked = int(row.get("last_checked_at_ms") or 0)
                if (checked > item["last_checked_at_ms"] or
                        (checked == item["last_checked_at_ms"] and
                         status_priority(row.get("last_status")) >=
                         status_priority(item.get("last_status")))):
                    item["last_checked_at_ms"] = checked
                    item["last_status"] = row.get("last_status")
            return list(grouped.values())

        if compact:
            current = aggregate_vantage_rows(current)
            merged = {
                (int(row["bucket_ms"]), str(row["vantage_id"])): row for row in stored
            }
            merged.update({
                (int(row["bucket_ms"]), str(row["vantage_id"])): row for row in current
            })
        else:
            merged = {
                (row["bucket_ms"], row["vantage_id"], row["panel_id"], row["config_id"]): row
                for row in stored
            }
            merged.update({
                (row["bucket_ms"], row["vantage_id"], row["panel_id"], row["config_id"]): row
                for row in current
            })
        configured_identities = self.probe_vantages(include_disabled=True)
        identities = [row for row in configured_identities if row.get("enabled")]
        if not selected_vantage and configured_identities:
            enabled_ids = {str(row["vantage_id"]) for row in identities}
            merged = {
                key: row for key, row in merged.items()
                if str(row.get("vantage_id") or "") in enabled_ids
            }
        identity_by_id = {row["vantage_id"]: row for row in identities}
        observed_ids = {str(row.get("vantage_id") or "") for row in merged.values()}
        if selected_vantage:
            observed_ids.add(selected_vantage)
        for observed_id in sorted(observed_ids):
            if observed_id and observed_id not in identity_by_id:
                identity_by_id[observed_id] = {
                    "vantage_id": observed_id, "name": observed_id,
                    "primary": observed_id == self.primary_probe_vantage_id(),
                    "enabled": True, "last_seen_at_ms": None,
                }
        if selected_vantage:
            identity_by_id = {
                key: value for key, value in identity_by_id.items()
                if key == selected_vantage
            }
        ordered_identities = sorted(
            identity_by_id.values(),
            key=lambda row: (not bool(row.get("primary")), str(row.get("name") or "").lower(),
                             str(row.get("vantage_id") or "")),
        )

        def point_payload(row: dict[str, Any]) -> dict[str, Any]:
            samples = int(row.get("sample_count") or 0)
            passing = int(row.get("ok_count") or 0)
            failing = int(row.get("failed_count") or 0)
            ignored = int(row.get("ignored_count") or 0)
            attempted = passing + failing
            warm_count = int(row.get("warm_count") or 0)
            last_checked = int(row.get("last_checked_at_ms") or 0)
            current_bucket = int(row["bucket_ms"]) == now_ms // bucket_ms * bucket_ms
            if current_bucket and last_checked and now_ms - last_checked > 10 * 60_000:
                data_state = "stale"
            elif passing and failing:
                data_state = "partial"
            elif failing:
                data_state = "failing"
            elif passing:
                data_state = "passing"
            elif ignored:
                data_state = "skipped"
            else:
                data_state = "no_samples"
            return {
                "bucket_ms": int(row["bucket_ms"]), "samples": samples,
                "passing": passing, "failing": failing, "ignored": ignored,
                "success_percent": round(100 * passing / attempted, 2) if attempted else None,
                "warm_ttfb_average_ms": round(
                    float(row.get("warm_sum_ms") or 0) / warm_count, 2
                ) if warm_count else None,
                "warm_ttfb_min_ms": row.get("warm_min_ms"),
                "warm_ttfb_max_ms": row.get("warm_max_ms"),
                "last_status": row.get("last_status"),
                "last_checked_at_ms": last_checked,
                "data_state": data_state,
            }

        series: dict[tuple[str, str, str], dict[str, Any]] = {}
        vantage_buckets: dict[tuple[str, int], dict[str, Any]] = {}
        sort_key = ((lambda value: (value["vantage_id"], value["bucket_ms"])) if compact
                    else (lambda value: (value["vantage_id"], value["panel_id"],
                                         value["config_id"], value["bucket_ms"])))
        for row in sorted(merged.values(), key=sort_key):
            row_vantage_id = str(row["vantage_id"])
            identity = identity_by_id.get(row_vantage_id, {})
            if not compact:
                key = (row_vantage_id, str(row["panel_id"]), str(row["config_id"]))
                item = series.setdefault(key, {
                    "vantage_id": row_vantage_id,
                    "vantage_name": identity.get("name") or row_vantage_id,
                    "color": identity.get("color") or "blue",
                    "primary": bool(identity.get("primary")),
                    "panel_id": key[1], "config_id": key[2], "remark": row.get("remark"),
                    "protocol": row.get("protocol"), "endpoint_host": row.get("endpoint_host"),
                    "endpoint_port": row.get("endpoint_port"),
                    "backend_alias": row.get("backend_alias"),
                    "relay_zone": row.get("relay_zone"),
                    "physical_zone": row.get("physical_zone"), "points": [],
                })
                for field in ("remark", "protocol", "endpoint_host", "endpoint_port",
                              "backend_alias", "relay_zone", "physical_zone"):
                    if row.get(field) is not None:
                        item[field] = row[field]
                item["points"].append(point_payload(row))

            aggregate_key = (row_vantage_id, int(row["bucket_ms"]))
            aggregate = vantage_buckets.setdefault(
                aggregate_key,
                {"bucket_ms": int(row["bucket_ms"]), "sample_count": 0,
                 "ok_count": 0, "failed_count": 0, "ignored_count": 0,
                 "warm_count": 0, "warm_sum_ms": 0.0, "warm_min_ms": None,
                 "warm_max_ms": None, "last_status": None, "last_checked_at_ms": 0},
            )
            for field in ("sample_count", "ok_count", "failed_count", "ignored_count",
                          "warm_count"):
                aggregate[field] += int(row.get(field) or 0)
            aggregate["warm_sum_ms"] += float(row.get("warm_sum_ms") or 0)
            for field, operation in (("warm_min_ms", min), ("warm_max_ms", max)):
                value = row.get(field)
                if value is not None:
                    aggregate[field] = (
                        float(value) if aggregate[field] is None
                        else operation(float(aggregate[field]), float(value))
                    )
            checked = int(row.get("last_checked_at_ms") or 0)
            if (checked > aggregate["last_checked_at_ms"] or
                    (checked == aggregate["last_checked_at_ms"] and
                     status_priority(row.get("last_status")) >=
                     status_priority(aggregate.get("last_status")))):
                aggregate["last_checked_at_ms"] = checked
                aggregate["last_status"] = row.get("last_status")

        vantage_series = []
        for identity in ordered_identities:
            identity_id = str(identity["vantage_id"])
            points = [
                point_payload(row) for (row_id, _), row in sorted(
                    vantage_buckets.items(), key=lambda pair: pair[0][1]
                ) if row_id == identity_id
            ]
            vantage_series.append({
                "vantage_id": identity_id,
                "name": identity.get("name") or identity_id,
                "color": identity.get("color") or "blue",
                "primary": bool(identity.get("primary")),
                "enabled": True,
                "last_seen_at_ms": identity.get("last_seen_at_ms"),
                "latest_sample_at_ms": max(
                    (point["last_checked_at_ms"] for point in points), default=None
                ),
                "points": points,
            })
        return {
            "start_ms": start_ms, "end_ms": now_ms, "granularity": granularity,
            "bucket_ms": bucket_ms,
            "vantages": [
                {
                    "vantage_id": row["vantage_id"], "name": row.get("name") or row["vantage_id"],
                    "color": row.get("color") or "blue",
                    "primary": bool(row.get("primary")), "enabled": True,
                    "last_seen_at_ms": row.get("last_seen_at_ms"),
                }
                for row in ordered_identities
            ],
            "vantage_series": vantage_series,
            "series": [] if compact else list(series.values()),
        }

    def prune_probe_observability(self, retention_hours: int = 24,
                                  hourly_retention_days: int = 90,
                                  daily_retention_days: int = 730) -> dict[str, int]:
        now_ms = int(time.time() * 1000)
        empty = {
            "reports": 0, "subscription_results": 0, "subscription_latest": 0,
            "hourly_rollups": 0, "daily_rollups": 0,
            "hourly_pruned": 0, "daily_pruned": 0,
        }
        try:
            with self.connect() as db:
                if not db.execute(
                    "SELECT 1 FROM information_schema.tables "
                    "WHERE table_schema=current_schema() "
                    "AND table_name='probe_subscription_results'"
                ).fetchone():
                    return empty
        except Exception:
            return empty
        rollups = self.rollup_probe_observability(now_ms)
        cutoff = now_ms - max(1, retention_hours) * 3_600_000
        with self.connect() as db:
            subscription = db.execute(
                "DELETE FROM probe_subscription_results WHERE checked_at_ms<?", (cutoff,)
            ).rowcount
            latest = db.execute(
                "DELETE FROM probe_subscription_latest WHERE checked_at_ms<?", (cutoff,)
            ).rowcount
            reports = db.execute(
                "DELETE FROM probe_vantage_reports WHERE checked_at_ms<?", (cutoff,)
            ).rowcount
            hourly = db.execute(
                """DELETE FROM probe_subscription_rollups
                   WHERE granularity='hour' AND bucket_ms<?""",
                (now_ms - max(1, hourly_retention_days) * 86_400_000,),
            ).rowcount
            daily = db.execute(
                """DELETE FROM probe_subscription_rollups
                   WHERE granularity='day' AND bucket_ms<?""",
                (now_ms - max(1, daily_retention_days) * 86_400_000,),
            ).rowcount
        return {
            "reports": int(reports or 0),
            "subscription_results": int(subscription or 0),
            "subscription_latest": int(latest or 0),
            "hourly_rollups": int(rollups["hourly"]),
            "daily_rollups": int(rollups["daily"]),
            "hourly_pruned": int(hourly or 0),
            "daily_pruned": int(daily or 0),
        }

    def vantage_probe_config(self) -> dict[str, Any]:
        with self.connect() as db:
            panels = [dict(row) for row in db.execute(
                """SELECT panel_id,name,monitored_subscription_url
                   FROM panel_registry
                   WHERE enabled=1 AND deleted=0
                     AND monitored_subscription_url IS NOT NULL
                     AND monitored_subscription_url<>''
                   ORDER BY panel_number"""
            ).fetchall()]
        assignments = self.routing_overview().get("assignments") or []
        leases = {
            (str(row["panel_id"]), str(row["host_id"])): row
            for row in self.endpoint_leases()
        }
        endpoints = []
        representative_endpoints: list[dict[str, Any]] = []
        active_ingress_zones: set[str] = set()
        for row in assignments:
            key = (str(row["panel_id"]), str(row["host_id"]))
            lease = leases.get(key) or {}
            names = lease.get("public_names") or row.get("addresses") or []
            port = int(lease.get("public_port") or row.get("public_port") or 0)
            ingress_zone = str(row.get("relay_zone") or row.get("physical_zone") or "")
            if ingress_zone:
                active_ingress_zones.add(ingress_zone)
            for name in names:
                host = str(name or "").strip().rstrip(".").lower()
                if not host or not port:
                    continue
                item = {
                    "panel_id": key[0], "host_id": key[1],
                    "remark": row.get("remark"), "host": host, "port": port,
                    "backend_alias": row.get("route_host"),
                    "relay_zone": row.get("relay_zone"),
                    "physical_zone": row.get("physical_zone"),
                    "path_mode": row.get("path_mode"),
                }
                endpoints.append(item)
                selector = {
                    "panel_id": key[0], "host_id": key[1],
                    "endpoint_host": host, "endpoint_port": port,
                }
                if len(representative_endpoints) < 12 and selector not in representative_endpoints:
                    representative_endpoints.append(selector)
        # Candidate addresses are never emitted as raw TCP/SSH/ICMP targets.
        # Iranian vantages clone a known-good subscription outbound and replace
        # only its network destination, preserving SNI, Host and credentials.
        with self.connect() as db:
            promotions = {
                str(row["zone_id"]): dict(row) for row in db.execute(
                    "SELECT * FROM edge_promotions"
                ).fetchall()
            }
        candidate_xray_tests = []
        for zone in self.zone_connections():
            zone_id = str(zone.get("zone_id") or "")
            if not zone_id:
                continue
            promotion = promotions.get(zone_id) or {}
            if not edge_eligible({
                **zone, "edge_promotion_state": promotion.get("state"),
            }):
                continue
            if zone_id in active_ingress_zones and not promotion.get("candidate_address"):
                continue
            address = str(
                promotion.get("candidate_address")
                or zone.get("observed_ipv4") or zone.get("advertised_ipv4")
                or zone.get("address") or ""
            ).strip()
            try:
                if ipaddress.ip_address(address).version != 4:
                    continue
            except ValueError:
                continue
            generation = int(promotion.get("generation") or 0)
            identity = f"{zone_id}\0{generation}\0{address}"
            candidate_xray_tests.append({
                "test_id": hashlib.sha256(identity.encode()).hexdigest()[:20],
                "zone_id": zone_id, "candidate_address": address,
                "generation": generation,
                "selectors": representative_endpoints[:3],
            })
        return {
            "probe_contract_version": 2,
            "generated_at_ms": int(time.time() * 1000),
            "address_family": "ipv4",
            "panels": [
                {
                    "panel_id": row["panel_id"], "name": row["name"],
                    "subscription_url": row["monitored_subscription_url"],
                }
                for row in panels
            ],
            "endpoints": endpoints,
            "zone_targets": {},
            "candidate_xray_tests": candidate_xray_tests[:64],
            "xray_targets": [
                "https://www.gstatic.com/generate_204",
                "https://cp.cloudflare.com/generate_204",
                "https://www.youtube.com/generate_204",
            ],
            # Kept for old reporters. New reporters test all xray_targets in
            # one Xray runtime and retain the minimum successful native delay.
            "xray_delay_test_url": "https://www.gstatic.com/generate_204",
            "required_vantages": 2,
            "xray_interval_seconds": 120,
        }

    def zone_record(self, zone_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
        return dict(row) if row else None

    def upsert_zone(self, data: dict[str, Any], zone_id: str | None = None) -> dict[str, Any]:
        zid = zone_id or str(data["id"])
        requested_number = data.get("node_number")
        node_number = int(requested_number) if requested_number is not None else None
        with self.connect() as db:
            old = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zid,)).fetchone()
            cell_id = str(data.get("cell_id", old["cell_id"] if old else DEFAULT_CELL_ID))
            if not db.execute(
                "SELECT 1 FROM o3_cells WHERE cell_id=? AND enabled=1", (cell_id,)
            ).fetchone():
                raise ValueError(f"unknown or disabled O3 cell: {cell_id}")
            now = utc_now()
            if old:
                db.execute(
                    """UPDATE o3_zones SET node_number=?,name=?,role=?,role_mode=?,
                       provision_state=?,classification_reason=?,address=?,advertised_ipv4=?,api_url=?,
                       api_token=?,cell_id=?,enabled=1,edge_enabled=?,updated_at=? WHERE zone_id=?""",
                    (node_number, data.get("name", old["name"]),
                     data.get("role", old["role"]), data.get("role_mode", old["role_mode"]),
                     data.get("provision_state", old["provision_state"]),
                     data.get("classification_reason", old["classification_reason"]),
                     data.get("address", old["address"]),
                     data.get("advertised_ipv4", old["advertised_ipv4"]),
                     data.get("api_url", old["api_url"]).rstrip("/"),
                     data.get("api_token", old["api_token"]), cell_id,
                     int(bool(data.get("edge_enabled", old["edge_enabled"]))), now, zid),
                )
            else:
                alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
                while True:
                    node_alias = "".join(secrets.choice(alphabet) for _ in range(4))
                    if not db.execute("SELECT 1 FROM o3_zones WHERE node_alias=?", (node_alias,)).fetchone():
                        break
                db.execute(
                    """INSERT INTO o3_zones
                       (zone_id,node_number,node_alias,name,role,role_mode,provision_state,
                        classification_reason,address,advertised_ipv4,api_url,api_token,cell_id,
                        bedrock_id,bedrock_secret,enabled,edge_enabled,identity_state,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,'unseen',?,?)""",
                    (zid, node_number, node_alias, data["name"], data["role"],
                     data.get("role_mode", "fixed"), data.get("provision_state", "ready"),
                     data.get("classification_reason"), data["address"],
                     data.get("advertised_ipv4"), data["api_url"].rstrip("/"),
                     data["api_token"], cell_id,
                     _new_ulid(), _new_base62_secret(54),
                     int(bool(data.get("edge_enabled", True))), now, now),
                )
            row = db.execute(
                "SELECT * FROM o3_zones WHERE zone_id=?",
                (zid,),
            ).fetchone()
        result = dict(row)
        return self._server_projection(result)

    def save_bedrock_probe(self, zone_id: str, *, ok: bool, error: str | None = None) -> None:
        with self.connect() as db:
            db.execute(
                """UPDATE o3_zones SET bedrock_last_seen_at=CASE WHEN ? THEN ? ELSE bedrock_last_seen_at END,
                     bedrock_last_error=?,updated_at=?
                   WHERE zone_id=?""",
                (int(ok), utc_now(), None if ok else (error or "probe failed")[:1000],
                 utc_now(), zone_id),
            )

    def topology_cells(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            cells = [dict(row) for row in db.execute(
                "SELECT * FROM o3_cells ORDER BY priority,cell_id"
            )]
            clusters = [dict(row) for row in db.execute(
                """SELECT c.*,
                          count(p.panel_id) AS panel_count
                   FROM o3_clusters c LEFT JOIN panel_registry p
                     ON p.o3_cell_id=c.cell_id AND p.o3_cluster_id=c.cluster_id
                    AND p.o3_enabled=1 AND p.deleted=0
                   GROUP BY c.cell_id,c.cluster_id
                   ORDER BY c.cell_id,c.priority,c.cluster_id"""
            )]
            zone_counts = {
                str(row["cell_id"]): int(row["count"])
                for row in db.execute(
                    """SELECT cell_id,count(*) AS count FROM o3_zones
                       WHERE enabled=1 GROUP BY cell_id"""
                )
            }
        by_cell: dict[str, list[dict[str, Any]]] = {}
        for cluster in clusters:
            cluster["enabled"] = bool(cluster["enabled"])
            cluster["capacity"] = 10
            by_cell.setdefault(str(cluster["cell_id"]), []).append(cluster)
        for cell in cells:
            cell["enabled"] = bool(cell["enabled"])
            cell["clusters"] = by_cell.get(str(cell["cell_id"]), [])
            cell["zone_count"] = zone_counts.get(str(cell["cell_id"]), 0)
            cell["panel_count"] = sum(int(row["panel_count"]) for row in cell["clusters"])
            cell["capacity"] = sum(int(row["capacity"]) for row in cell["clusters"] if row["enabled"])
        return cells

    def set_cluster_priorities(self, cell_id: str, priorities: dict[str, int]) -> list[dict[str, Any]]:
        normalized = {str(key).upper(): int(value) for key, value in priorities.items()}
        if set(normalized) != {"A", "B", "C", "D", "E"}:
            raise ValueError("cluster priorities must include A, B, C, D and E")
        if set(normalized.values()) != {1, 2, 3, 4, 5}:
            raise ValueError("cluster priorities must be a permutation of 1 through 5")
        with self.connect() as db:
            if not db.execute("SELECT 1 FROM o3_cells WHERE cell_id=?", (cell_id,)).fetchone():
                raise KeyError(cell_id)
            # Avoid transient UNIQUE(cell_id,priority) collisions.
            db.execute("UPDATE o3_clusters SET priority=priority+10 WHERE cell_id=?", (cell_id,))
            for cluster_id, priority in normalized.items():
                db.execute(
                    "UPDATE o3_clusters SET priority=?,updated_at=? WHERE cell_id=? AND cluster_id=?",
                    (priority, utc_now(), cell_id, cluster_id),
                )
        return self.topology_cells()

    def create_control_account(self, *, account_id: str, name: str, role: str,
                               secret_hash: str, panel_ids: list[str],
                               capabilities: list[str] | None = None) -> dict[str, Any]:
        """Create a scoped control-plane principal without retaining its secret."""
        normalized_panels = sorted({str(value).strip() for value in panel_ids if str(value).strip()})
        if role != "operator":
            raise ValueError("non-root control accounts must use the operator role")
        if not normalized_panels:
            raise ValueError("at least one panel assignment is required")
        normalized_capabilities = sorted({
            str(value).strip().lower() for value in (
                capabilities if capabilities is not None
                else DEFAULT_CONTROL_ACCOUNT_CAPABILITIES
            ) if str(value).strip()
        })
        allowed_capabilities = {
            "panels", "panels:admin", "domains", "domains:admin", "operations",
            "notifications", "notifications:admin", "flows", "flows:admin",
            "monitoring", "radar",
        }
        unknown = sorted(set(normalized_capabilities) - allowed_capabilities)
        if unknown:
            raise ValueError("unsupported capability grant(s): " + ", ".join(unknown))
        if "flows" not in normalized_capabilities:
            normalized_capabilities.append("flows")
            normalized_capabilities.sort()
        now = utc_now()
        with self.connect() as db:
            existing = {
                str(row["panel_id"])
                for row in db.execute(
                    "SELECT panel_id FROM panel_registry WHERE panel_id IN ("
                    + ",".join("?" for _ in normalized_panels) + ") AND deleted=0",
                    tuple(normalized_panels),
                )
            }
            missing = sorted(set(normalized_panels) - existing)
            if missing:
                raise ValueError("unknown panel assignment(s): " + ", ".join(missing))
            db.execute(
                """INSERT INTO control_accounts
                   (account_id,name,role,secret_hash,capabilities_json,enabled,created_at,updated_at)
                   VALUES (?,?,?,?,?,1,?,?)""",
                (account_id, name, role, secret_hash,
                 json.dumps(normalized_capabilities, separators=(",", ":")), now, now),
            )
            if self._has_table("control_account_panels"):
                db.executemany(
                    """INSERT INTO control_account_panels
                       (account_id,panel_id,access_level,created_at)
                       VALUES (?,?,?,?)""",
                    [(account_id, panel_id, "write", now) for panel_id in normalized_panels],
                )
        return self.control_account(account_id) or {}

    def control_account(self, account_id: str, *, include_secret_hash: bool = False,
                        touch_login: bool = False) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM control_accounts WHERE account_id=? AND enabled=1",
                (account_id,),
            ).fetchone()
            if row is None:
                return None
            if touch_login:
                db.execute(
                    "UPDATE control_accounts SET last_login_at=?,updated_at=? WHERE account_id=?",
                    (utc_now(), utc_now(), account_id),
                )
            panels = []
            if self._has_table("control_account_panels"):
                panels = [
                    str(item["panel_id"])
                    for item in db.execute(
                        """SELECT panel_id FROM control_account_panels
                           WHERE account_id=? ORDER BY panel_id""",
                        (account_id,),
                    )
                ]
        result = dict(row)
        result["enabled"] = bool(result["enabled"])
        result["panel_ids"] = panels
        try:
            result["capabilities"] = list(json.loads(
                result.pop("capabilities_json", "[]") or "[]"
            ))
        except (TypeError, ValueError):
            result["capabilities"] = list(DEFAULT_CONTROL_ACCOUNT_CAPABILITIES)
        if not include_secret_hash:
            result.pop("secret_hash", None)
        return result

    def control_account_panel_assignments(
            self, account_id: str | None = None) -> list[dict[str, Any]]:
        """Return the lightweight panel-access projection for a principal.

        Root access is configuration-backed rather than stored in
        ``control_account_panels``.  Passing ``None`` therefore projects all
        active panels with administrator access.  Scoped accounts retain
        assignments to disabled or deleted panels in the result so the UI can
        explain why an assigned resource is currently unavailable.
        """
        if not self._has_table("control_account_panels"):
            return []
        with self.connect() as db:
            if account_id is None:
                rows = []
            else:
                rows = db.execute(
                    """SELECT a.panel_id,a.panel_id AS name,'panel' AS panel_type,
                              1 AS enabled,0 AS deleted,a.access_level,
                              a.created_at AS assigned_at
                       FROM control_account_panels a
                       WHERE a.account_id=?
                       ORDER BY a.panel_id""",
                    (account_id,),
                ).fetchall()
        assignments = []
        for row in rows:
            value = dict(row)
            exists = value.get("name") is not None
            value["enabled"] = bool(
                exists and value.get("enabled") and not value.get("deleted")
            )
            value["exists"] = exists
            value.pop("deleted", None)
            assignments.append(value)
        return assignments

    def control_account_resource_counts(
            self, assignments: list[dict[str, Any]], *, include_global: bool) -> dict[str, int]:
        """Return cheap, authorization-scoped counts for the account page."""
        counts = {
            "panel_assignments": len(assignments),
            "panels": sum(bool(row.get("enabled")) for row in assignments),
            "domain_providers": 0,
            "server_providers": 0,
            "compute_accounts": 0,
        }
        if not include_global:
            return counts
        with self.connect() as db:
            counts["domain_providers"] = int(
                db.execute("SELECT count(*) FROM domain_providers").fetchone()[0]
            )
            counts["server_providers"] = int(
                db.execute(
                    "SELECT count(*) FROM server_providers WHERE enabled=1"
                ).fetchone()[0]
            )
            # Public terminology: cloud-provider accounts are Compute accounts.
            # Keep server_providers for old clients and historical payloads.
            counts["compute_accounts"] = counts["server_providers"]
        return counts

    def control_accounts(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            account_ids = [
                str(row["account_id"])
                for row in db.execute(
                    "SELECT account_id FROM control_accounts ORDER BY created_at,account_id"
                )
            ]
        return [
            account for account_id in account_ids
            if (account := self.control_account(account_id)) is not None
        ]

    def issue_enrollment_grant(self, account_id: str, ttl_seconds: int = 600) -> str:
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            db.execute("DELETE FROM o3_enrollment_grants WHERE expires_at_ms<? OR consumed_at_ms IS NOT NULL", (now_ms,))
            db.execute(
                "INSERT INTO o3_enrollment_grants(token_hash,account_id,expires_at_ms,created_at) VALUES(?,?,?,?)",
                (digest, account_id, now_ms + ttl_seconds * 1000, utc_now()),
            )
        return token

    def consume_enrollment_grant(self, token: str, account_id: str) -> bool:
        digest = hashlib.sha256(token.encode()).hexdigest()
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            row = db.execute(
                "SELECT expires_at_ms,consumed_at_ms,account_id FROM o3_enrollment_grants WHERE token_hash=?",
                (digest,),
            ).fetchone()
            if not row or row["account_id"] != account_id or row["consumed_at_ms"] is not None or int(row["expires_at_ms"]) < now_ms:
                return False
            changed = db.execute(
                "UPDATE o3_enrollment_grants SET consumed_at_ms=? WHERE token_hash=? AND consumed_at_ms IS NULL",
                (now_ms, digest),
            ).rowcount
        return changed == 1

    def next_free_node_number(self) -> int | None:
        with self.connect() as db:
            # Enrollment/classification can run concurrently when a rack is
            # bootstrapped. Reserve one legacy digit atomically. Retired rows
            # keep their identity and history, but no longer pin scarce active
            # routing capacity forever.
            db.execute("BEGIN IMMEDIATE")
            active = {int(row[0]) for row in db.execute(
                "SELECT node_number FROM o3_zones WHERE enabled=1 AND node_number IS NOT NULL"
            )}
            number = next((value for value in range(10) if value not in active), None)
            if number is None:
                return None
            retired = db.execute(
                "SELECT zone_id FROM o3_zones WHERE enabled=0 AND node_number=?",
                (number,),
            ).fetchone()
            if retired:
                db.execute(
                    "UPDATE o3_zones SET node_number=NULL,updated_at=? WHERE zone_id=? AND enabled=0",
                    (utc_now(), retired["zone_id"]),
                )
            return number

    def claim_node_number(self, zone_id: str) -> int | None:
        """Atomically reserve a reusable 0-9 slot for an enrolled zone."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute(
                "SELECT node_number FROM o3_zones WHERE zone_id=? AND enabled=1", (zone_id,)
            ).fetchone()
            if not current:
                raise KeyError("zone not found")
            if current["node_number"] is not None:
                return int(current["node_number"])
            active = {int(row[0]) for row in db.execute(
                "SELECT node_number FROM o3_zones WHERE enabled=1 AND node_number IS NOT NULL"
            )}
            number = next((value for value in range(10) if value not in active), None)
            if number is None:
                return None
            db.execute(
                "UPDATE o3_zones SET node_number=NULL,updated_at=? WHERE enabled=0 AND node_number=?",
                (utc_now(), number),
            )
            changed = db.execute(
                "UPDATE o3_zones SET node_number=?,updated_at=? WHERE zone_id=? AND enabled=1 AND node_number IS NULL",
                (number, utc_now(), zone_id),
            ).rowcount
            if changed != 1:
                raise RuntimeError("failed to reserve node number")
            return number

    def observe_zone_identity(self, zone_id: str, *, machine_id_hash: str,
                              instance_id: str, boot_id: str, ipv4: str,
                              state: str = "online", event_type: str | None = None,
                              detail: str | None = None) -> dict[str, Any]:
        """Persist an authenticated agent observation and its identity transition."""
        now = utc_now()
        with self.connect() as db:
            old = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
            if not old:
                raise KeyError(zone_id)
            identity_changed = bool(
                (old["machine_id_hash"] and old["machine_id_hash"] != machine_id_hash)
                or (old["instance_id"] and old["instance_id"] != instance_id)
            )
            ip_changed = bool(old["observed_ipv4"] and old["observed_ipv4"] != ipv4)
            inferred = event_type or (
                "replacement" if identity_changed else "ip_changed" if ip_changed
                else "first_seen" if not old["instance_id"] else "heartbeat"
            )
            if inferred != "heartbeat":
                db.execute(
                    """INSERT INTO o3_zone_identity_events
                       (zone_id,event_type,old_machine_id_hash,new_machine_id_hash,
                        old_instance_id,new_instance_id,old_ipv4,new_ipv4,detail,created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (zone_id, inferred, old["machine_id_hash"], machine_id_hash,
                     old["instance_id"], instance_id, old["observed_ipv4"], ipv4, detail, now),
                )
            db.execute(
                """UPDATE o3_zones SET machine_id_hash=?,instance_id=?,boot_id=?,
                   identity_state=?,observed_ipv4=?,last_heartbeat_at=?,
                   last_identity_change_at=CASE WHEN ?!='heartbeat' THEN ? ELSE last_identity_change_at END,
                   updated_at=? WHERE zone_id=?""",
                (machine_id_hash, instance_id, boot_id, state, ipv4, now,
                 inferred, now, now, zone_id),
            )
            row = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
        return dict(row)

    @staticmethod
    def _record_incarnation_event(db: Any, *, zone_id: str,
                                  boot_id: str | None,
                                  active_boot_id: str | None,
                                  event_type: str, endpoint: str | None,
                                  lease_generation: int,
                                  detail: dict[str, Any] | None,
                                  created_at_ms: int) -> None:
        db.execute(
            """INSERT INTO o3_node_incarnation_events
               (zone_id,boot_id,active_boot_id,event_type,endpoint,
                lease_generation,detail_json,created_at_ms)
               VALUES (?,?,?,?,?,?,?,?)""",
            (zone_id, boot_id, active_boot_id, event_type, endpoint,
             int(lease_generation), json.dumps(detail or {}, separators=(",", ":")),
             int(created_at_ms)),
        )

    def observe_incarnation(self, zone_id: str, *, boot_id: str,
                            instance_id: str = "", machine_id_hash: str = "",
                            kernel_boot_id: str = "", source_ipv4: str = "",
                            endpoint: str = "heartbeat", mode: str = "observe",
                            lease_ttl_ms: int = 120_000,
                            now_ms: int | None = None) -> dict[str, Any]:
        """Observe and, when empty, atomically claim a zone incarnation slot.

        Observe and require modes intentionally shadow-record conflicts without
        fencing legacy production traffic. Enforce mode marks a conflicting
        incarnation rejected. Lease expiry never transfers ownership.
        """
        if mode not in {"observe", "require", "enforce"}:
            raise ValueError(f"invalid incarnation mode: {mode}")
        now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        expires_at_ms = now_ms + max(30_000, int(lease_ttl_ms))
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            zone = db.execute(
                "SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)
            ).fetchone()
            if zone is None:
                raise KeyError(zone_id)
            previous = db.execute(
                "SELECT * FROM o3_node_incarnations WHERE zone_id=? AND boot_id=?",
                (zone_id, boot_id),
            ).fetchone()
            active_boot_id = str(zone["active_boot_id"] or "")
            generation = int(zone["lease_generation"] or 0)
            claimed = False
            if not active_boot_id:
                changed = db.execute(
                    """UPDATE o3_zones SET active_boot_id=?,active_instance_id=?,
                       active_kernel_boot_id=?,lease_generation=lease_generation+1,
                       lease_acquired_at_ms=?,lease_last_seen_at_ms=?,lease_expires_at_ms=?,
                       incarnation_state='active',incarnation_detail=NULL,updated_at=?
                       WHERE zone_id=? AND active_boot_id IS NULL""",
                    (boot_id, instance_id or None, kernel_boot_id or None,
                     now_ms, now_ms, expires_at_ms, utc_now(), zone_id),
                ).rowcount
                if changed == 1:
                    claimed = True
                    active_boot_id = boot_id
                    generation += 1
                    self._record_incarnation_event(
                        db, zone_id=zone_id, boot_id=boot_id,
                        active_boot_id=boot_id, event_type="claimed",
                        endpoint=endpoint, lease_generation=generation,
                        detail={"mode": mode}, created_at_ms=now_ms,
                    )
                else:
                    zone = db.execute(
                        "SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)
                    ).fetchone()
                    active_boot_id = str(zone["active_boot_id"] or "")
                    generation = int(zone["lease_generation"] or 0)
            is_active = active_boot_id == boot_id
            conflict = bool(active_boot_id and not is_active)
            rejected = conflict and mode == "enforce"
            status = "active" if is_active else "rejected" if rejected else "candidate"
            reject_count = int(previous["reject_count"] or 0) if previous else 0
            if rejected:
                reject_count += 1
            db.execute(
                """INSERT INTO o3_node_incarnations
                   (zone_id,boot_id,instance_id,machine_id_hash,kernel_boot_id,
                    source_ipv4,status,lease_generation,first_seen_at_ms,last_seen_at_ms,
                    rejected_at_ms,reject_count,last_error)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(zone_id,boot_id) DO UPDATE SET
                     instance_id=excluded.instance_id,
                     machine_id_hash=excluded.machine_id_hash,
                     kernel_boot_id=excluded.kernel_boot_id,
                     source_ipv4=excluded.source_ipv4,
                     status=excluded.status,
                     lease_generation=excluded.lease_generation,
                     last_seen_at_ms=excluded.last_seen_at_ms,
                     rejected_at_ms=CASE WHEN excluded.status='rejected'
                       THEN excluded.rejected_at_ms ELSE o3_node_incarnations.rejected_at_ms END,
                     reject_count=excluded.reject_count,
                     last_error=excluded.last_error""",
                (zone_id, boot_id, instance_id or None, machine_id_hash or None,
                 kernel_boot_id or None, source_ipv4 or None, status, generation,
                 int(previous["first_seen_at_ms"]) if previous else now_ms, now_ms,
                 now_ms if rejected else None, reject_count,
                 "active incarnation slot is occupied" if conflict else None),
            )
            if is_active:
                unresolved = db.execute(
                    """SELECT count(*) FROM o3_node_incarnations
                       WHERE zone_id=? AND boot_id!=?
                         AND status IN ('candidate','rejected')""",
                    (zone_id, boot_id),
                ).fetchone()[0]
                db.execute(
                    """UPDATE o3_zones SET active_instance_id=?,active_kernel_boot_id=?,
                       lease_last_seen_at_ms=?,lease_expires_at_ms=?,
                       incarnation_state=?,
                       incarnation_detail=CASE WHEN ?=0 THEN NULL ELSE incarnation_detail END,
                       boot_id=?,instance_id=coalesce(?,instance_id),
                       machine_id_hash=coalesce(?,machine_id_hash),updated_at=?
                       WHERE zone_id=? AND active_boot_id=? AND lease_generation=?""",
                    (instance_id or None, kernel_boot_id or None, now_ms, expires_at_ms,
                     "conflict" if unresolved else "active", int(unresolved), boot_id,
                     instance_id or None, machine_id_hash or None,
                     utc_now(), zone_id, boot_id, generation),
                )
            elif conflict:
                detail = json.dumps({
                    "boot_id": boot_id, "active_boot_id": active_boot_id,
                    "mode": mode,
                }, separators=(",", ":"))
                db.execute(
                    """UPDATE o3_zones SET incarnation_state='conflict',
                       incarnation_detail=?,updated_at=?
                       WHERE zone_id=? AND active_boot_id=? AND lease_generation=?""",
                    (detail, utc_now(), zone_id, active_boot_id, generation),
                )
                if previous is None or str(previous["status"]) != status:
                    self._record_incarnation_event(
                        db, zone_id=zone_id, boot_id=boot_id,
                        active_boot_id=active_boot_id,
                        event_type="rejected" if rejected else "conflict_observed",
                        endpoint=endpoint, lease_generation=generation,
                        detail={"mode": mode, "operator_action_required": True},
                        created_at_ms=now_ms,
                    )
            current = db.execute(
                "SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)
            ).fetchone()
        active_expiry = int(current["lease_expires_at_ms"] or 0)
        return {
            "accepted": not rejected,
            "code": "active" if is_active else "incarnation_conflict",
            "zone_id": zone_id,
            "boot_id": boot_id,
            "active_boot_id": active_boot_id or None,
            "lease_generation": int(current["lease_generation"] or 0),
            "lease_expires_at_ms": active_expiry or None,
            "lease_fresh": active_expiry > now_ms,
            "claimed": claimed,
            "conflict": conflict,
            "operator_action_required": conflict,
        }

    def validate_active_incarnation(self, zone_id: str, *, boot_id: str,
                                    lease_generation: int | None = None,
                                    mode: str = "observe",
                                    now_ms: int | None = None) -> dict[str, Any]:
        if mode not in {"observe", "require", "enforce"}:
            raise ValueError(f"invalid incarnation mode: {mode}")
        now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        with self.connect() as db:
            row = db.execute(
                "SELECT active_boot_id,lease_generation,lease_expires_at_ms FROM o3_zones WHERE zone_id=?",
                (zone_id,),
            ).fetchone()
        if row is None:
            raise KeyError(zone_id)
        active_boot_id = str(row["active_boot_id"] or "")
        generation = int(row["lease_generation"] or 0)
        fresh = int(row["lease_expires_at_ms"] or 0) > now_ms
        boot_matches = bool(boot_id and boot_id == active_boot_id)
        generation_matches = lease_generation is not None and int(lease_generation) == generation
        accepted = mode != "enforce" or (boot_matches and generation_matches and fresh)
        code = (
            "incarnation_lease_expired" if boot_matches and generation_matches and not fresh
            else "active" if boot_matches and generation_matches
            else "incarnation_generation_mismatch" if boot_matches
            else "incarnation_conflict"
        )
        return {
            "accepted": accepted, "code": code, "zone_id": zone_id,
            "boot_id": boot_id or None, "active_boot_id": active_boot_id or None,
            "lease_generation": generation, "lease_fresh": fresh,
            "operator_action_required": not (boot_matches and generation_matches),
        }

    def promote_incarnation(self, zone_id: str, boot_id: str, *,
                            expected_active_boot_id: str | None,
                            expected_generation: int,
                            now_ms: int | None = None,
                            lease_ttl_ms: int = 120_000) -> dict[str, Any]:
        now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            zone = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
            if zone is None:
                raise KeyError(zone_id)
            candidate = db.execute(
                "SELECT * FROM o3_node_incarnations WHERE zone_id=? AND boot_id=?",
                (zone_id, boot_id),
            ).fetchone()
            if candidate is None:
                raise KeyError(boot_id)
            actual_boot = str(zone["active_boot_id"] or "") or None
            actual_generation = int(zone["lease_generation"] or 0)
            if actual_boot != (expected_active_boot_id or None) or actual_generation != int(expected_generation):
                raise RuntimeError("incarnation compare-and-swap conflict")
            if actual_boot == boot_id:
                return dict(zone)
            if str(candidate["status"]) not in {"candidate", "rejected"}:
                raise ValueError("incarnation is not an active promotion candidate")
            new_generation = actual_generation + 1
            changed = db.execute(
                """UPDATE o3_zones SET active_boot_id=?,active_instance_id=?,
                   active_kernel_boot_id=?,lease_generation=?,lease_acquired_at_ms=?,
                   lease_last_seen_at_ms=?,lease_expires_at_ms=?,incarnation_state='active',
                   incarnation_detail=NULL,boot_id=?,instance_id=coalesce(?,instance_id),
                   machine_id_hash=coalesce(?,machine_id_hash),updated_at=?
                   WHERE zone_id=? AND coalesce(active_boot_id,'')=coalesce(?,'')
                     AND lease_generation=?""",
                (boot_id, candidate["instance_id"], candidate["kernel_boot_id"],
                 new_generation, now_ms, now_ms, now_ms + max(30_000, lease_ttl_ms),
                 boot_id, candidate["instance_id"], candidate["machine_id_hash"],
                 utc_now(), zone_id, expected_active_boot_id, expected_generation),
            ).rowcount
            if changed != 1:
                raise RuntimeError("incarnation compare-and-swap conflict")
            if actual_boot and actual_boot != boot_id:
                db.execute(
                    "UPDATE o3_node_incarnations SET status='superseded',last_error=? WHERE zone_id=? AND boot_id=?",
                    (f"superseded by {boot_id}", zone_id, actual_boot),
                )
            db.execute(
                """UPDATE o3_node_incarnations SET status='active',lease_generation=?,
                   last_seen_at_ms=?,rejected_at_ms=NULL,last_error=NULL
                   WHERE zone_id=? AND boot_id=?""",
                (new_generation, now_ms, zone_id, boot_id),
            )
            self._record_incarnation_event(
                db, zone_id=zone_id, boot_id=boot_id, active_boot_id=boot_id,
                event_type="promoted", endpoint="root_api",
                lease_generation=new_generation,
                detail={"previous_active_boot_id": actual_boot}, created_at_ms=now_ms,
            )
            current = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
        return dict(current)

    def release_incarnation(self, zone_id: str, *, expected_active_boot_id: str,
                            expected_generation: int,
                            now_ms: int | None = None) -> dict[str, Any]:
        now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            zone = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
            if zone is None:
                raise KeyError(zone_id)
            if (str(zone["active_boot_id"] or "") != expected_active_boot_id
                    or int(zone["lease_generation"] or 0) != int(expected_generation)):
                raise RuntimeError("incarnation compare-and-swap conflict")
            new_generation = int(expected_generation) + 1
            changed = db.execute(
                """UPDATE o3_zones SET active_boot_id=NULL,active_instance_id=NULL,
                   active_kernel_boot_id=NULL,lease_generation=?,lease_acquired_at_ms=NULL,
                   lease_last_seen_at_ms=NULL,lease_expires_at_ms=NULL,
                   incarnation_state='released',incarnation_detail=NULL,updated_at=?
                   WHERE zone_id=? AND active_boot_id=? AND lease_generation=?""",
                (new_generation, utc_now(), zone_id, expected_active_boot_id,
                 expected_generation),
            ).rowcount
            if changed != 1:
                raise RuntimeError("incarnation compare-and-swap conflict")
            db.execute(
                "UPDATE o3_node_incarnations SET status='released',lease_generation=? WHERE zone_id=? AND boot_id=?",
                (new_generation, zone_id, expected_active_boot_id),
            )
            self._record_incarnation_event(
                db, zone_id=zone_id, boot_id=expected_active_boot_id,
                active_boot_id=None, event_type="released", endpoint="root_api",
                lease_generation=new_generation, detail={}, created_at_ms=now_ms,
            )
            current = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
        return dict(current)

    def dismiss_incarnation(self, zone_id: str, boot_id: str, *,
                            expected_generation: int,
                            now_ms: int | None = None) -> dict[str, Any]:
        now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            zone = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
            if zone is None:
                raise KeyError(zone_id)
            if int(zone["lease_generation"] or 0) != int(expected_generation):
                raise RuntimeError("incarnation compare-and-swap conflict")
            if str(zone["active_boot_id"] or "") == boot_id:
                raise ValueError("the active incarnation cannot be dismissed")
            changed = db.execute(
                """UPDATE o3_node_incarnations SET status='dismissed',last_error=NULL
                   WHERE zone_id=? AND boot_id=? AND status!='active'""",
                (zone_id, boot_id),
            ).rowcount
            if changed != 1:
                raise KeyError(boot_id)
            self._record_incarnation_event(
                db, zone_id=zone_id, boot_id=boot_id,
                active_boot_id=str(zone["active_boot_id"] or "") or None,
                event_type="dismissed", endpoint="root_api",
                lease_generation=int(zone["lease_generation"] or 0), detail={},
                created_at_ms=now_ms,
            )
            unresolved = db.execute(
                """SELECT count(*) FROM o3_node_incarnations
                   WHERE zone_id=? AND status IN ('candidate','rejected')""",
                (zone_id,),
            ).fetchone()[0]
            if not unresolved:
                db.execute(
                    """UPDATE o3_zones SET incarnation_state=CASE
                         WHEN active_boot_id IS NULL THEN 'released' ELSE 'active' END,
                       incarnation_detail=NULL,updated_at=? WHERE zone_id=?""",
                    (utc_now(), zone_id),
                )
            row = db.execute(
                "SELECT * FROM o3_node_incarnations WHERE zone_id=? AND boot_id=?",
                (zone_id, boot_id),
            ).fetchone()
        return dict(row)

    def list_incarnations(self, zone_id: str, *, event_limit: int = 100,
                          now_ms: int | None = None) -> dict[str, Any]:
        now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        with self.connect() as db:
            zone = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
            if zone is None:
                raise KeyError(zone_id)
            incarnations = [dict(row) for row in db.execute(
                """SELECT * FROM o3_node_incarnations WHERE zone_id=?
                   ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'candidate' THEN 1
                            WHEN 'rejected' THEN 2 ELSE 3 END,last_seen_at_ms DESC""",
                (zone_id,),
            ).fetchall()]
            events = [dict(row) for row in db.execute(
                """SELECT * FROM o3_node_incarnation_events WHERE zone_id=?
                   ORDER BY created_at_ms DESC,id DESC LIMIT ?""",
                (zone_id, max(1, min(int(event_limit), 500))),
            ).fetchall()]
        for event in events:
            try:
                event["detail"] = json.loads(event.pop("detail_json") or "{}")
            except json.JSONDecodeError:
                event["detail"] = {}
        active_expiry = int(zone["lease_expires_at_ms"] or 0)
        lease_fresh = active_expiry > now_ms
        return {
            "zone": {key: value for key, value in dict(zone).items()
                     if key not in {"api_token", "bedrock_secret"}},
            "active_boot_id": zone["active_boot_id"],
            "lease_generation": int(zone["lease_generation"] or 0),
            "lease_fresh": lease_fresh,
            "lease_state": (
                "unclaimed" if not zone["active_boot_id"] else
                "fresh" if lease_fresh else "stale"
            ),
            "incarnations": incarnations,
            "events": events,
        }

    def incarnation_rollout_status(self, *, now_ms: int | None = None) -> dict[str, Any]:
        now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        with self.connect() as db:
            rows = [dict(row) for row in db.execute(
                """SELECT z.zone_id,z.name,z.role,z.enabled,z.active_boot_id,z.lease_generation,
                          z.lease_expires_at_ms,z.incarnation_state,c.payload_json
                   FROM o3_zones z LEFT JOIN controller_zone_current c ON c.zone_id=z.zone_id
                   WHERE z.enabled=1 ORDER BY z.name,z.zone_id"""
            ).fetchall()]
            conflicts = {
                str(row["zone_id"]): int(row["count"])
                for row in db.execute(
                    """SELECT zone_id,count(*) AS count FROM o3_node_incarnations
                       WHERE status IN ('candidate','rejected') GROUP BY zone_id"""
                ).fetchall()
            }
        zones = []
        for row in rows:
            try:
                payload = json.loads(row.pop("payload_json") or "{}")
            except json.JSONDecodeError:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            control = payload.get("control") if isinstance(payload.get("control"), dict) else payload
            capabilities = sorted({str(value) for value in (
                control.get("capabilities") or payload.get("capabilities") or []
            )})
            restart_policies = control.get("container_restart_policies") or {}
            spools = {
                "access": control.get("access_logs") or payload.get("access_logs") or {},
                "telemetry": control.get("telemetry_spool") or payload.get("telemetry_spool") or {},
            }
            zones.append({
                **row,
                "lease_generation": int(row.get("lease_generation") or 0),
                "lease_fresh": int(row.get("lease_expires_at_ms") or 0) > now_ms,
                "lease_state": (
                    "unclaimed" if not row.get("active_boot_id") else
                    "fresh" if int(row.get("lease_expires_at_ms") or 0) > now_ms
                    else "stale"
                ),
                "capabilities": capabilities,
                "unresolved_conflicts": conflicts.get(str(row["zone_id"]), 0),
                "container_restart_policies": restart_policies,
                "spools": spools,
            })
        return {"generated_at_ms": now_ms, "zones": zones, "total": len(zones)}

    def zone_identity_is_superseded(self, zone_id: str, machine_id_hash: str,
                                    instance_id: str) -> bool:
        with self.connect() as db:
            row = db.execute(
                """SELECT 1 FROM o3_zone_identity_events
                   WHERE zone_id=? AND event_type='replacement'
                     AND old_machine_id_hash=? AND old_instance_id=? LIMIT 1""",
                (zone_id, machine_id_hash, instance_id),
            ).fetchone()
        return bool(row)

    def delete_zone(self, zone_id: str) -> None:
        with self.connect() as db:
            # Removing a zone only unregisters it from the controller. The agent
            # and its workloads are deliberately left alone, while deleting the
            # registry row frees both the zone ID and its one-digit node number
            # for a future replacement.
            db.execute("DELETE FROM o3_zones WHERE zone_id=?", (zone_id,))

    def retire_zone(self, zone_id: str) -> None:
        """Hide an absent node while preserving its identity, history, and DNS aliases."""
        with self.connect() as db:
            db.execute(
                """UPDATE o3_zones SET enabled=0,identity_state='retired',
                   lifecycle_state='retired',retired_at=coalesce(retired_at,?),updated_at=?
                   WHERE zone_id=?""",
                (utc_now(), utc_now(), zone_id),
            )

    def set_zone_lifecycle(self, zone_id: str, state: str,
                           detail: str | None = None) -> dict[str, Any]:
        allowed = {"active", "draining", "drained", "retiring", "retired"}
        if state not in allowed:
            raise ValueError(f"invalid zone lifecycle state: {state}")
        now = utc_now()
        with self.connect() as db:
            row = db.execute("SELECT 1 FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
            if row is None:
                raise KeyError(zone_id)
            db.execute(
                """UPDATE o3_zones SET lifecycle_state=?,lifecycle_detail=?,
                   drain_started_at=CASE WHEN ?='draining' THEN coalesce(drain_started_at,?) ELSE drain_started_at END,
                   drained_at=CASE WHEN ?='drained' THEN coalesce(drained_at,?) ELSE drained_at END,
                   retire_started_at=CASE WHEN ?='retiring' THEN coalesce(retire_started_at,?) ELSE retire_started_at END,
                   retired_at=CASE WHEN ?='retired' THEN ? ELSE retired_at END,
                   enabled=CASE WHEN ? IN ('retiring','retired') THEN 0 ELSE enabled END,
                   identity_state=CASE WHEN ?='retired' THEN 'retired' ELSE identity_state END,
                   updated_at=? WHERE zone_id=?""",
                (state, str(detail)[:2000] if detail else None,
                 state, now, state, now, state, now, state, now,
                 state, state, now, zone_id),
            )
            result = db.execute("SELECT * FROM o3_zones WHERE zone_id=?", (zone_id,)).fetchone()
        return dict(result)

    def active_zone_dependencies(self, zone_id: str) -> dict[str, Any]:
        with self.connect() as db:
            active = db.execute(
                "SELECT id FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            from .relay_dependencies import KEY as relay_key
            configured = db.execute('SELECT value_json FROM controller_settings WHERE setting_key=?', (relay_key,)).fetchone()
            ingress = json.loads(configured['value_json']) if configured else {}
            backends = list(ingress.get(zone_id, []))
            owners = sorted(owner for owner, members in ingress.items() if zone_id in members)
            indirect = (' OR physical_zone IN (' + ','.join('?' for _ in backends) + ')') if backends else ''
            assignments = [] if active is None else [dict(row) for row in db.execute(
                """SELECT panel_id,host_id,route_host,public_port,relay_zone,physical_zone
                   FROM route_assignments WHERE plan_id=?
                     AND (relay_zone=? OR physical_zone=?""" + indirect + """)
                   ORDER BY panel_id,host_id""",
                (int(active["id"]), zone_id, zone_id, *backends),
            ).fetchall()]
            routes = [dict(row) for row in db.execute(
                "SELECT * FROM o3_route_bindings WHERE target_zone=? ORDER BY route_number",
                (zone_id,),
            ).fetchall()]
            registrations = [dict(row) for row in db.execute(
                """SELECT panel_id,container_name,remote_node_id,management_port
                   FROM o3_panel_node_registrations WHERE zone_id=?
                   ORDER BY panel_id,container_name""",
                (zone_id,),
            ).fetchall()]
        return {
            "active_plan_id": int(active["id"]) if active else None,
            "assignments": assignments,
            "route_bindings": routes,
            "managed_ingress_backends": backends,
            "managed_ingress_relays": owners,
            "registrations": registrations,
            "safe_to_retire": not assignments and not routes,
            "safe_to_delete": not assignments and not routes and not registrations,
        }

    def delete_zone_operational_state(self, zone_id: str) -> None:
        """Remove current control-plane state while retaining historical plans/telemetry."""
        with self.connect() as db:
            for table in (
                "o3_panel_node_registrations", "o3_management_port_allocations",
                "zone_plan_state", "controller_zone_current", "agent_release_rollouts",
                "zone_reachability", "traffic_meter_state", "traffic_meter_catalog",
                "agent_telemetry_ingest_cursors",
            ):
                db.execute(f"DELETE FROM {table} WHERE zone_id=?", (zone_id,))
            db.execute("DELETE FROM o3_zones WHERE zone_id=?", (zone_id,))

    def _has_table(self, name: str) -> bool:
        """Whether a table still exists in this database."""
        try:
            with self.connect() as db:
                if self.is_postgres:
                    return bool(db.execute(
                        "SELECT 1 FROM information_schema.tables "
                        "WHERE table_schema=current_schema() AND table_name=?",
                        (name,),
                    ).fetchone())
                return bool(db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                    (name,),
                ).fetchone())
        except Exception:
            return False

    def desired_panel_node_ids(self) -> dict[str, set[str]]:
        """Remote node IDs that belong to currently enabled O3 zones."""
        if not self._has_table("panel_registry"):
            return {}
        with self.connect() as db:
            rows = db.execute(
                """SELECT r.panel_id,r.remote_node_id
                   FROM o3_panel_node_registrations r
                   JOIN o3_zones z ON z.zone_id=r.zone_id
                   JOIN panel_registry p ON p.panel_id=r.panel_id
                   WHERE z.enabled=1 AND p.enabled=1 AND p.deleted=0
                     AND p.o3_enabled=1"""
            ).fetchall()
        result: dict[str, set[str]] = {}
        for row in rows:
            result.setdefault(str(row["panel_id"]), set()).add(str(row["remote_node_id"]))
        return result

    def forget_panel_node_registration(self, panel_id: str, remote_node_id: str) -> None:
        with self.connect() as db:
            db.execute(
                "DELETE FROM o3_panel_node_registrations WHERE panel_id=? AND remote_node_id=?",
                (panel_id, str(remote_node_id)),
            )

    def route_bindings(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT r.route_number,r.target_zone,z.role,z.node_number,z.name,z.address,
                          r.created_at,r.updated_at
                   FROM o3_route_bindings r
                   LEFT JOIN o3_zones z ON z.zone_id=r.target_zone
                   ORDER BY r.route_number"""
            ).fetchall()
        return [dict(row) for row in rows]

    def route_binding(self, route_number: int) -> dict[str, Any] | None:
        return next(
            (row for row in self.route_bindings() if int(row["route_number"]) == int(route_number)),
            None,
        )

    def set_route_binding(self, route_number: int, target_zone: str) -> dict[str, Any]:
        number = int(route_number)
        if not 0 <= number <= 9:
            raise ValueError("route number must be between 0 and 9")
        with self.connect() as db:
            zone = db.execute(
                """SELECT 1 FROM o3_zones WHERE zone_id=? AND enabled=1
                   AND coalesce(lifecycle_state,'active')='active'""", (target_zone,)
            ).fetchone()
            if not zone:
                raise ValueError("route target zone does not exist")
            now = utc_now()
            db.execute(
                """INSERT INTO o3_route_bindings
                   (route_number,target_zone,created_at,updated_at) VALUES (?,?,?,?)
                   ON CONFLICT(route_number) DO UPDATE SET
                    target_zone=excluded.target_zone,updated_at=excluded.updated_at""",
                (number, target_zone, now, now),
            )
        return self.route_binding(number) or {}

    def routes_targeting_zone(self, zone_id: str) -> list[dict[str, Any]]:
        return [row for row in self.route_bindings() if row["target_zone"] == zone_id]

    def o3_dns_connection(self) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute("SELECT * FROM o3_dns_config WHERE singleton_id=1").fetchone()
            if not row:
                return None
            result = dict(row)
            result["proxy_url"] = ""
            try:
                provider = db.execute(
                    """SELECT proxy_url FROM domain_providers
                       WHERE account_id=? AND api_token=? LIMIT 1""",
                    (row["account_id"], row["api_token"]),
                ).fetchone()
                if provider:
                    result["proxy_url"] = str(provider["proxy_url"] or "")
            except Exception:
                pass
        return result

    def copy_o3_dns_connection(self, panel_id: str) -> dict[str, Any]:
        source = self.panel_dns_connection(panel_id)
        if not source or source.get("dns_provider") != "cloudflare" or not source.get("dns_api_token"):
            raise ValueError(f"{panel_id} has no usable Cloudflare DNS credentials")
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO o3_dns_config
                   (singleton_id,provider,account_id,api_token,source_panel_id,created_at,updated_at)
                   VALUES (1,?,?,?,?,?,?)
                   ON CONFLICT(singleton_id) DO UPDATE SET
                    provider=excluded.provider,account_id=excluded.account_id,
                    api_token=excluded.api_token,source_panel_id=excluded.source_panel_id,
                    updated_at=excluded.updated_at""",
                ("cloudflare", source["dns_account_id"], source["dns_api_token"], panel_id, now, now),
            )
        return self.o3_dns_connection() or {}

    def zone_dns_records(self, zone_id: str) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM o3_zone_dns_records WHERE zone_id=? ORDER BY fqdn", (zone_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def replace_zone_dns_records(self, zone_id: str,
                                 records: list[dict[str, Any]]) -> None:
        now = utc_now()
        with self.connect() as db:
            db.execute("DELETE FROM o3_zone_dns_records WHERE zone_id=?", (zone_id,))
            db.executemany(
                """INSERT INTO o3_zone_dns_records
                   (zone_id,fqdn,cloudflare_zone_id,record_id,record_type,content,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                [
                    (zone_id, row["fqdn"], row["cloudflare_zone_id"], row["record_id"],
                     row["record_type"], row["content"], now, now)
                    for row in records
                ],
            )

    def delete_zone_dns_records(self, zone_id: str) -> None:
        with self.connect() as db:
            db.execute("DELETE FROM o3_zone_dns_records WHERE zone_id=?", (zone_id,))

    def sync_panels(self, panels: tuple[PanelConfig, ...]) -> None:
        """Seed the persistent registry from YAML without overwriting UI edits."""
        with self.connect() as db:
            for panel in panels:
                exists = db.execute("SELECT 1 FROM panel_registry WHERE panel_id=?", (panel.id,)).fetchone()
                if exists:
                    continue
                number = int(db.execute(
                    "SELECT coalesce(max(panel_number),-1)+1 FROM panel_registry"
                ).fetchone()[0])
                placement = self._free_o3_placement(db)
                if placement is None:
                    raise RuntimeError("no free O3 cluster slots remain")
                cell_id, cluster_id, slot = placement
                now = utc_now()
                db.execute(
                    """INSERT INTO panel_registry
                       (panel_id,short_id,panel_number,o3_slot,o3_cell_id,o3_cluster_id,o3_cluster_slot,
                        o3_enabled,o3_state,name,base_url,username,password,api_token,
                        proxy_url,verify_tls,timeout_seconds,panel_type,external_target,external_slot,xui_node_mode,xui_node_zone_ids,managed_core_ids,
                        enabled,deleted,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (panel.id, allocate_public_id(db, "panel_registry"), number, slot if cluster_id == "C" else None,
                     cell_id, cluster_id, slot, 1, "enabled", panel.name, panel.base_url,
                     panel.username, panel.password,
                     panel.api_token, panel.proxy_url, int(panel.verify_tls), panel.timeout_seconds, panel.panel_type,
                     panel.external_target, panel.external_slot, panel.xui_node_mode,
                     json.dumps(panel.xui_node_zone_ids) if panel.xui_node_zone_ids is not None else None,
                     json.dumps(panel.managed_core_ids) if panel.managed_core_ids is not None else None,
                     1, 0, now, now),
                )

    def panel_configs(self) -> tuple[PanelConfig, ...]:
        if not self._has_table("panel_registry"):
            return ()
        with self.connect() as db:
            rows = db.execute("SELECT * FROM panel_registry WHERE enabled=1 AND deleted=0 ORDER BY panel_number").fetchall()
        return tuple(
            PanelConfig(id=row["panel_id"], name=row["name"], base_url=row["base_url"], username=row["username"],
                        password=row["password"], api_token=row["api_token"], verify_tls=bool(row["verify_tls"]),
                        proxy_url=row["proxy_url"],
                        timeout_seconds=float(row["timeout_seconds"]), panel_type=row["panel_type"],
                        external_target=row["external_target"], external_slot=row["external_slot"],
                        xui_node_mode=row["xui_node_mode"] or "external",
                        xui_node_zone_ids=(tuple(json.loads(row["xui_node_zone_ids"]))
                                           if row["xui_node_zone_ids"] is not None else None),
                        managed_core_ids=(tuple(json.loads(row["managed_core_ids"]))
                                          if row["managed_core_ids"] is not None else None)) for row in rows
        )

    def panel_dns_connection(self, panel_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                """SELECT panel_id,dns_provider,dns_account_id,dns_api_token
                   FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0""",
                (panel_id,),
            ).fetchone()
            if not row:
                return None
            result = dict(row)
            result["proxy_url"] = ""
            # Domain-provider connections own transport settings. Prefer an
            # explicit panel link, while also supporting migrated legacy
            # credentials that have not yet been linked in the UI.
            try:
                provider = db.execute(
                    """SELECT dp.proxy_url
                       FROM domain_providers dp
                       LEFT JOIN panel_domain_providers pdp
                         ON pdp.provider_id=dp.id AND pdp.panel_id=?
                       WHERE dp.account_id=? AND dp.api_token=?
                       ORDER BY CASE WHEN pdp.panel_id IS NOT NULL THEN 0 ELSE 1 END
                       LIMIT 1""",
                    (panel_id, row["dns_account_id"], row["dns_api_token"]),
                ).fetchone()
                if provider:
                    result["proxy_url"] = str(provider["proxy_url"] or "")
            except Exception:
                # Standalone Store users may run before provider tables are
                # initialized; legacy DNS remains direct in that case.
                pass
        return result

    def panel_config(self, panel_id: str) -> PanelConfig | None:
        if not self._has_table("panel_registry"):
            return None
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0",
                (panel_id,),
            ).fetchone()
        if not row:
            return None
        return PanelConfig(
            id=row["panel_id"], name=row["name"], base_url=row["base_url"],
            username=row["username"], password=row["password"], api_token=row["api_token"],
            proxy_url=row["proxy_url"],
            verify_tls=bool(row["verify_tls"]), timeout_seconds=float(row["timeout_seconds"]),
            panel_type=row["panel_type"], external_target=row["external_target"],
            external_slot=row["external_slot"],
            xui_node_mode=row["xui_node_mode"] or "external",
            xui_node_zone_ids=(tuple(json.loads(row["xui_node_zone_ids"]))
                               if row["xui_node_zone_ids"] is not None else None),
            managed_core_ids=(tuple(json.loads(row["managed_core_ids"]))
                              if row["managed_core_ids"] is not None else None),
        )

    def ensure_native_xui_zone_membership(self, zone_id: str) -> list[str]:
        """Converge fleet-wide native 3x-ui placement to usable physical zones.

        ``native-canary`` remains an explicit allowlist. Once promoted to
        ``native``, a 3x-ui panel is expected on every physical server in its
        cell so a newly provisioned edge can never receive customer routes
        without first rendering and registering the panel worker. Retired and
        deleted zone IDs are removed at the same time; an append-only placement
        list otherwise recreates dead panel nodes forever.
        """
        with self.connect() as db:
            zone = db.execute(
                """SELECT zone_id,cell_id,role,enabled,lifecycle_state
                   FROM o3_zones WHERE zone_id=?""",
                (str(zone_id),),
            ).fetchone()
            if (
                zone is None or str(zone["role"]) != "physical"
                or not bool(zone["enabled"])
                or str(zone["lifecycle_state"] or "active") != "active"
            ):
                return []
            desired = [
                str(row["zone_id"]) for row in db.execute(
                    """SELECT zone_id FROM o3_zones
                       WHERE cell_id=? AND role='physical' AND enabled=1
                         AND coalesce(lifecycle_state,'active')='active'
                       ORDER BY created_at,zone_id""",
                    (str(zone["cell_id"] or DEFAULT_CELL_ID),),
                ).fetchall()
            ]
            rows = db.execute(
                """SELECT panel_id,xui_node_zone_ids FROM panel_registry
                   WHERE enabled=1 AND deleted=0 AND o3_enabled=1
                     AND panel_type='xui' AND xui_node_mode='native'
                     AND o3_cell_id=?""",
                (str(zone["cell_id"] or DEFAULT_CELL_ID),),
            ).fetchall()
            changed: list[str] = []
            now = utc_now()
            for row in rows:
                try:
                    selected = [
                        str(value) for value in json.loads(row["xui_node_zone_ids"] or "[]")
                        if str(value)
                    ]
                except (TypeError, json.JSONDecodeError):
                    selected = []
                if selected == desired:
                    continue
                db.execute(
                    """UPDATE panel_registry SET xui_node_zone_ids=?,updated_at=?
                       WHERE panel_id=?""",
                    (json.dumps(desired), now, row["panel_id"]),
                )
                changed.append(str(row["panel_id"]))
            return changed

    def native_xui_registered_zones(self) -> dict[str, set[str]]:
        """Return usable worker registrations grouped by native 3x-ui panel."""
        if not self._has_table("panel_registry"):
            return {}
        with self.connect() as db:
            rows = db.execute(
                """SELECT DISTINCT r.panel_id,r.zone_id
                   FROM o3_panel_node_registrations r
                   JOIN panel_registry p ON p.panel_id=r.panel_id
                   JOIN o3_zones z ON z.zone_id=r.zone_id
                   WHERE p.enabled=1 AND p.deleted=0 AND p.o3_enabled=1
                     AND p.panel_type='xui' AND p.xui_node_mode='native'
                     AND z.enabled=1 AND z.role='physical'
                     AND coalesce(z.lifecycle_state,'active')='active'
                     AND z.cell_id=p.o3_cell_id"""
            ).fetchall()
        result: dict[str, set[str]] = {}
        for row in rows:
            result.setdefault(str(row["panel_id"]), set()).add(str(row["zone_id"]))
        return result

    def latest_panel_snapshot(self, panel_id: str) -> dict[str, Any]:
        """Read one compact published panel snapshot without loading fleet inventory."""
        with self.connect() as db:
            row = db.execute(
                """SELECT ps.payload FROM panel_snapshots ps
                   JOIN scans s ON s.id=ps.scan_id
                   WHERE ps.panel_id=? AND s.finished_at IS NOT NULL
                     AND s.status IN ('ok','degraded')
                   ORDER BY ps.scan_id DESC LIMIT 1""",
                (panel_id,),
            ).fetchone()
        if row is None:
            return {}
        try:
            value = json.loads(row["payload"] or "{}")
        except (TypeError, ValueError):
            return {}
        return value if isinstance(value, dict) else {}

    def published_panel_host(self, panel_id: str,
                             host_id: str) -> dict[str, Any] | None:
        """Return one host from the panel's last atomically published generation."""
        with self.connect() as db:
            row = db.execute(
                """SELECT h.*,head.source_scan_id FROM panel_inventory_heads head
                   JOIN inventory_hosts h ON h.scan_id=head.source_scan_id
                     AND h.panel_id=head.panel_id
                   WHERE head.panel_id=? AND h.host_id=?""",
                (str(panel_id), str(host_id)),
            ).fetchone()
        if row is None:
            return None
        result = _decoded_payload(row["payload"])
        for key in ("host_id", "remark", "address", "port", "inbound_tag", "source_scan_id"):
            if row[key] is not None:
                result[key] = row[key]
        return result

    def panel_proxy_url(self, panel_id: str) -> str:
        with self.connect() as db:
            row = db.execute(
                "SELECT proxy_url FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0",
                (panel_id,),
            ).fetchone()
        if not row:
            raise KeyError(panel_id)
        return str(row["proxy_url"] or "")

    def monitored_subscription_url(self, panel_id: str) -> str:
        """Return the root-only subscription source for a live panel.

        ``panel_registry()`` deliberately redacts this URL because its path is
        often a credential.  Background integrations must use this dedicated
        method rather than accidentally treating that redaction as absence.
        """
        with self.connect() as db:
            row = db.execute(
                """SELECT monitored_subscription_url FROM panel_registry
                   WHERE panel_id=? AND enabled=1 AND deleted=0""",
                (panel_id,),
            ).fetchone()
        if not row:
            raise KeyError(panel_id)
        return str(row["monitored_subscription_url"] or "")

    def panel_credentials(self, panel_id: str) -> dict[str, str]:
        with self.connect() as db:
            row = db.execute(
                """SELECT username,password,api_token,proxy_url,monitored_subscription_url
                   FROM panel_registry
                   WHERE panel_id=? AND enabled=1 AND deleted=0""",
                (panel_id,),
            ).fetchone()
        if not row:
            raise KeyError(panel_id)
        return {
            key: str(row[key] or "")
            for key in (
                "username", "password", "api_token", "proxy_url",
                "monitored_subscription_url",
            )
        }

    def set_version_host(self, panel_id: str, host_id: str | None) -> dict[str, Any]:
        normalized = str(host_id or "").strip() or None
        with self.connect() as db:
            panel = db.execute(
                "SELECT * FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0",
                (panel_id,),
            ).fetchone()
            if not panel:
                raise KeyError(panel_id)
            if normalized is not None:
                if not self._version_target_exists(db, panel_id, normalized):
                    raise ValueError("version target is not present in the latest panel inventory")
            changed = panel["version_host_id"] != normalized
            db.execute(
                "UPDATE panel_registry SET version_host_id=?,updated_at=? WHERE panel_id=?",
                (normalized, utc_now(), panel_id),
            )
            if changed:
                db.execute(
                    """INSERT INTO panel_version_state(panel_id,status,updated_at)
                       VALUES (?,'idle',?) ON CONFLICT(panel_id) DO UPDATE SET
                       pending_since_ms=NULL,last_change_at_ms=NULL,due_at_ms=NULL,
                       status='idle',reason=NULL,trigger_scan_id=NULL,last_bumped_at_ms=NULL,
                       last_acknowledged_scan_id=NULL,last_version=NULL,last_error=NULL,
                       updated_at=excluded.updated_at""",
                    (panel_id, utc_now()),
                )
            updated = db.execute(
                "SELECT * FROM panel_registry WHERE panel_id=?", (panel_id,)
            ).fetchone()
        return self._public_panel(updated)

    def version_target_exists(self, panel_id: str, target_id: str) -> bool:
        """Return whether a target exists, or cannot yet be disproved."""
        with self.connect() as db:
            if str(target_id).startswith("xui-inbound:"):
                latest_scan = db.execute(
                    "SELECT max(scan_id) FROM inbounds WHERE panel_id=?", (str(panel_id),)
                ).fetchone()[0]
            else:
                latest_scan = host_inventory.latest_scan(db, str(panel_id))
            if latest_scan is None:
                # A missing inventory is not evidence that the configured live
                # target disappeared. Let the panel API remain authoritative.
                return True
            return self._version_target_exists(db, str(panel_id), str(target_id))

    def version_host_candidates(self, panel_id: str) -> list[dict[str, Any]]:
        """Return latest concrete hosts that can replace a stale revision target."""
        with self.connect() as db:
            latest_scan = host_inventory.latest_scan(db, str(panel_id))
            if latest_scan is None:
                return []
            return [dict(row) for row in db.execute(
                """SELECT host_id,remark,address,port,inbound_tag
                   FROM inventory_hosts WHERE scan_id=? AND panel_id=? ORDER BY host_id""",
                (latest_scan, str(panel_id)),
            )]

    def rebind_version_host(self, panel_id: str, old_target_id: str,
                            new_target_id: str) -> bool:
        """Atomically repair a stale target without resetting its pending bump."""
        with self.connect() as db:
            if not self._version_target_exists(db, panel_id, new_target_id):
                return False
            return bool(db.execute(
                """UPDATE panel_registry SET version_host_id=?,updated_at=?
                   WHERE panel_id=? AND version_host_id=? AND enabled=1 AND deleted=0""",
                (new_target_id, utc_now(), panel_id, old_target_id),
            ).rowcount)

    def complete_version_sync(self, panel_id: str, version: str) -> None:
        """Record the version observed after activating a revision target."""
        if not self._has_table("scans"):
            return
        with self.connect() as db:
            latest_scan = db.execute(
                "SELECT max(id) FROM scans WHERE status IN ('ok','degraded')"
            ).fetchone()[0]
            db.execute(
                """INSERT INTO panel_version_state
                   (panel_id,status,last_version,last_acknowledged_scan_id,updated_at)
                   VALUES (?,'idle',?,?,?) ON CONFLICT(panel_id) DO UPDATE SET
                   pending_since_ms=NULL,last_change_at_ms=NULL,due_at_ms=NULL,
                   status='idle',reason=NULL,trigger_scan_id=NULL,
                   last_version=excluded.last_version,last_error=NULL,
                   last_acknowledged_scan_id=coalesce(
                       panel_version_state.last_acknowledged_scan_id,
                       excluded.last_acknowledged_scan_id
                   ),
                   updated_at=excluded.updated_at""",
                (panel_id, version, latest_scan, utc_now()),
            )

    def fail_version_sync(self, panel_id: str, error: str) -> None:
        with self.connect() as db:
            db.execute(
                """INSERT INTO panel_version_state(panel_id,status,last_error,updated_at)
                   VALUES (?,'error',?,?) ON CONFLICT(panel_id) DO UPDATE SET
                   status='error',last_error=excluded.last_error,due_at_ms=NULL,
                   updated_at=excluded.updated_at""",
                (panel_id, str(error)[:1000], utc_now()),
            )

    @staticmethod
    def _version_target_exists(db: sqlite3.Connection, panel_id: str,
                               target_id: str) -> bool:
        prefix = "xui-inbound:"
        if target_id.startswith(prefix):
            raw_id = target_id[len(prefix):]
            if not raw_id.isdigit():
                return False
            latest_scan = db.execute(
                "SELECT max(scan_id) FROM inbounds WHERE panel_id=?", (panel_id,)
            ).fetchone()[0]
            if latest_scan is None:
                return False
            for row in db.execute(
                "SELECT payload FROM inbounds WHERE scan_id=? AND panel_id=?",
                (latest_scan, panel_id),
            ):
                try:
                    payload = json.loads(row["payload"])
                except (TypeError, json.JSONDecodeError):
                    continue
                if str(payload.get("source_inbound_id")) == raw_id:
                    return True
            return False
        latest_scan = host_inventory.latest_scan(db, panel_id)
        return bool(latest_scan is not None and db.execute(
            "SELECT 1 FROM inventory_hosts WHERE scan_id=? AND panel_id=? AND host_id=?",
            (latest_scan, panel_id, target_id),
        ).fetchone())

    def route_assignment(self, panel_id: str, host_id: str) -> dict[str, Any] | None:
        overview = self.routing_overview()
        return next(
            (row for row in overview.get("assignments") or []
             if row["panel_id"] == panel_id and str(row["host_id"]) == str(host_id)),
            None,
        )

    def managed_host(self, panel_id: str, host_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM managed_hosts WHERE panel_id=? AND host_id=?",
                (panel_id, str(host_id)),
            ).fetchone()
        if not row:
            return None
        result = dict(row)
        for key in ("original_payload", "managed_payload", "dns_snapshots"):
            result[key] = json.loads(result[key])
        return result

    def managed_hosts(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM managed_hosts ORDER BY panel_id,host_id").fetchall()
        result = []
        for row in rows:
            item = dict(row)
            for key in ("original_payload", "managed_payload", "dns_snapshots"):
                item[key] = json.loads(item[key])
            result.append(item)
        return result

    @staticmethod
    def _public_managed_host_intent(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        item = dict(row)
        item["desired_managed"] = bool(item.get("desired_managed"))
        item["generation"] = int(item.get("generation") or 0)
        item["applied_generation"] = int(item.get("applied_generation") or 0)
        return item

    def managed_host_intent(self, panel_id: str,
                            host_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                """SELECT * FROM managed_host_intents
                   WHERE panel_id=? AND host_id=?""",
                (str(panel_id), str(host_id)),
            ).fetchone()
        return self._public_managed_host_intent(row) if row else None

    def managed_host_intents(self, panel_id: str, *,
                             actionable_only: bool = False) -> list[dict[str, Any]]:
        suffix = (
            " AND state IN ('pending','applying','retiring','failed','degraded','suspended')"
            if actionable_only else ""
        )
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM managed_host_intents WHERE panel_id=?" + suffix
                + " ORDER BY host_id",
                (str(panel_id),),
            ).fetchall()
        return [self._public_managed_host_intent(row) for row in rows]

    def desired_managed_host_keys(self) -> set[tuple[str, str]]:
        """Return hosts explicitly retained in O3 scope, including disabled hosts.

        Upstream panels may disable a host temporarily while an operator still
        expects its DNS and route to remain promotion-ready.  Routing uses this
        compact projection instead of treating every disabled panel host as an
        O3 workload.
        """
        with self.connect() as db:
            rows = db.execute(
                """SELECT panel_id,host_id FROM managed_host_intents
                   WHERE desired_managed=1"""
            ).fetchall()
        return {(str(row["panel_id"]), str(row["host_id"])) for row in rows}

    def request_managed_host_intents(
        self, panel_id: str, host_ids: list[str], desired_managed: bool, *,
        requested_by: str | None = None, reason: str | None = None,
        idempotency_key: str | None = None, operation_id: str | None = None,
        source_scan_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """Persist latest desired host state with last-write-wins generations."""
        normalized = sorted({str(value).strip() for value in host_ids if str(value).strip()})
        if not normalized:
            raise ValueError("at least one host id is required")
        now = utc_now()
        state = "pending" if desired_managed else "retiring"
        with self.connect() as db:
            for host_id in normalized:
                current = db.execute(
                    """SELECT * FROM managed_host_intents
                       WHERE panel_id=? AND host_id=?""",
                    (str(panel_id), host_id),
                ).fetchone()
                if (
                    current is not None
                    and idempotency_key
                    and str(current["idempotency_key"] or "") == str(idempotency_key)
                    and bool(current["desired_managed"]) == bool(desired_managed)
                ):
                    continue
                generation = int(current["generation"] or 0) + 1 if current else 1
                applied_generation = int(current["applied_generation"] or 0) if current else 0
                db.execute(
                    """INSERT INTO managed_host_intents
                       (panel_id,host_id,desired_managed,state,generation,
                        applied_generation,requested_by,request_reason,idempotency_key,
                        operation_id,source_scan_id,last_error,requested_at,started_at,
                        finished_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,?,NULL,NULL,?)
                       ON CONFLICT(panel_id,host_id) DO UPDATE SET
                         desired_managed=excluded.desired_managed,
                         state=excluded.state,generation=excluded.generation,
                         requested_by=excluded.requested_by,
                         request_reason=excluded.request_reason,
                         idempotency_key=excluded.idempotency_key,
                         operation_id=excluded.operation_id,
                         source_scan_id=excluded.source_scan_id,last_error=NULL,
                         requested_at=excluded.requested_at,started_at=NULL,
                         finished_at=NULL,updated_at=excluded.updated_at""",
                    (str(panel_id), host_id, int(bool(desired_managed)), state,
                     generation, applied_generation, requested_by, reason,
                     idempotency_key, operation_id, source_scan_id, now, now),
                )
            rows = db.execute(
                """SELECT * FROM managed_host_intents WHERE panel_id=? AND host_id IN (%s)
                   ORDER BY host_id""" % ",".join("?" for _ in normalized),
                (str(panel_id), *normalized),
            ).fetchall()
        return [self._public_managed_host_intent(row) for row in rows]

    def transition_managed_host_intent(
        self, panel_id: str, host_id: str, generation: int, state: str, *,
        error: str | None = None, operation_id: str | None = None,
    ) -> bool:
        allowed = {
            "suspended", "pending", "applying", "applied", "degraded",
            "failed", "retiring",
        }
        if state not in allowed:
            raise ValueError(f"invalid managed-host lifecycle state: {state}")
        now = utc_now()
        started_at = now if state in {"applying", "retiring"} else None
        finished_at = now if state in {"applied", "degraded", "failed", "suspended"} else None
        with self.connect() as db:
            cursor = db.execute(
                """UPDATE managed_host_intents SET state=?,last_error=?,
                   operation_id=coalesce(?,operation_id),
                   started_at=coalesce(?,started_at),finished_at=?,
                   applied_generation=CASE WHEN ?='applied' THEN ?
                     ELSE applied_generation END,updated_at=?
                   WHERE panel_id=? AND host_id=? AND generation=?""",
                (state, str(error)[:2000] if error else None, operation_id,
                 started_at, finished_at, state, int(generation), now,
                 str(panel_id), str(host_id), int(generation)),
            )
        return bool(cursor.rowcount)

    def panel_managed_host_states(self, panel_id: str) -> dict[str, dict[str, Any]]:
        """Return compact O3 ownership state without loading retained payloads."""
        with self.connect() as db:
            rows = db.execute(
                """SELECT coalesce(i.host_id,m.host_id) AS host_id,
                          i.desired_managed,i.state AS lifecycle_state,
                          i.generation,i.applied_generation,i.operation_id,
                          coalesce(i.last_error,m.last_error) AS last_error,
                          coalesce(i.updated_at,m.updated_at) AS updated_at,
                          m.host_id IS NOT NULL AS applied_managed
                   FROM managed_host_intents i
                   FULL OUTER JOIN managed_hosts m
                     ON m.panel_id=i.panel_id AND m.host_id=i.host_id
                   WHERE coalesce(i.panel_id,m.panel_id)=?
                   ORDER BY coalesce(i.host_id,m.host_id)""",
                (str(panel_id),),
            ).fetchall()
        return {
            str(row["host_id"]): {
                "desired_managed": bool(row["desired_managed"])
                    if row["desired_managed"] is not None else True,
                "applied_managed": bool(row["applied_managed"]),
                "lifecycle_state": str(row["lifecycle_state"] or "applied"),
                "operation_id": row["operation_id"],
                "generation": int(row["generation"] or 0),
                "applied_generation": int(row["applied_generation"] or 0),
                "o3_managed": bool(row["desired_managed"])
                    if row["desired_managed"] is not None else True,
                "o3_status": (
                    "managed" if str(row["lifecycle_state"] or "applied") == "applied"
                    and bool(row["applied_managed"])
                    else str(row["lifecycle_state"] or "unmanaged")
                ),
                "o3_error": row["last_error"],
                "o3_updated_at": row["updated_at"],
            }
            for row in rows
        }

    def managed_host_intent_rows(self) -> list[dict[str, Any]]:
        """Return the fleet desired/applied host-state projection.

        This deliberately excludes retained host payloads and DNS snapshots;
        the Admin divergence view only needs lifecycle and generation state.
        """
        with self.connect() as db:
            rows = db.execute(
                """SELECT coalesce(i.panel_id,m.panel_id) AS panel_id,
                          coalesce(i.host_id,m.host_id) AS host_id,
                          coalesce(i.desired_managed,1) AS desired_managed,
                          i.state AS lifecycle_state,i.generation,
                          i.applied_generation,i.operation_id,i.last_error,
                          i.requested_at,i.started_at,i.finished_at,
                          coalesce(i.updated_at,m.updated_at) AS updated_at,
                          m.host_id IS NOT NULL AS applied_managed,
                          m.status AS applied_status,
                          m.last_error AS applied_error
                   FROM managed_host_intents i
                   FULL OUTER JOIN managed_hosts m
                     ON m.panel_id=i.panel_id AND m.host_id=i.host_id
                   ORDER BY coalesce(i.updated_at,m.updated_at),
                            coalesce(i.panel_id,m.panel_id),
                            coalesce(i.host_id,m.host_id)"""
            ).fetchall()
        return [self._public_managed_host_intent(row) for row in rows]

    def save_managed_host(self, panel_id: str, host_id: str, plan_id: int,
                          original_payload: dict[str, Any], managed_payload: dict[str, Any],
                          dns_snapshots: list[dict[str, Any]]) -> None:
        now = utc_now()
        public_names = sorted({
            str(row.get("public_name") or "").strip().rstrip(".").lower()
            for row in dns_snapshots if str(row.get("public_name") or "").strip()
        })
        public_port = int(managed_payload.get("port") or 0)
        rendered = {
            key: managed_payload.get(key) for key in sorted(HOST_CLIENT_FIELDS)
            if key in managed_payload
        }
        rendered.update({"address": public_names, "port": public_port})
        rendered_fingerprint = hashlib.sha256(json.dumps(
            rendered, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode()).hexdigest()
        with self.connect() as db:
            db.execute(
                """INSERT INTO managed_hosts
                   (panel_id,host_id,plan_id,original_payload,managed_payload,dns_snapshots,
                    status,last_error,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,'managed',NULL,?,?)
                   ON CONFLICT(panel_id,host_id) DO UPDATE SET
                    plan_id=excluded.plan_id,managed_payload=excluded.managed_payload,
                    dns_snapshots=excluded.dns_snapshots,status='managed',last_error=NULL,
                    updated_at=excluded.updated_at""",
                (panel_id, str(host_id), plan_id, json.dumps(original_payload),
                 json.dumps(managed_payload), json.dumps(dns_snapshots), now, now),
            )
            db.execute(
                """INSERT INTO managed_host_intents
                   (panel_id,host_id,desired_managed,state,generation,
                    applied_generation,requested_by,request_reason,
                    requested_at,finished_at,updated_at)
                   VALUES (?,?,1,'applied',1,1,'compatibility',
                           'applied managed host persisted',?,?,?)
                   ON CONFLICT(panel_id,host_id) DO UPDATE SET
                     state=CASE WHEN managed_host_intents.desired_managed=1
                       THEN 'applied' ELSE managed_host_intents.state END,
                     applied_generation=CASE WHEN managed_host_intents.desired_managed=1
                       THEN managed_host_intents.generation
                       ELSE managed_host_intents.applied_generation END,
                     last_error=CASE WHEN managed_host_intents.desired_managed=1
                       THEN NULL ELSE managed_host_intents.last_error END,
                     finished_at=CASE WHEN managed_host_intents.desired_managed=1
                       THEN excluded.finished_at ELSE managed_host_intents.finished_at END,
                     updated_at=excluded.updated_at""",
                (panel_id, str(host_id), now, now, now),
            )
            if public_names and public_port:
                db.execute(
                    """INSERT INTO managed_endpoint_leases
                       (panel_id,host_id,public_names,public_port,rendered_fingerprint,
                        created_at,updated_at) VALUES (?,?,?,?,?,?,?)
                       ON CONFLICT(panel_id,host_id) DO UPDATE SET
                        public_names=excluded.public_names,
                        rendered_fingerprint=excluded.rendered_fingerprint,
                        updated_at=excluded.updated_at""",
                    (panel_id, str(host_id), json.dumps(public_names), public_port,
                     rendered_fingerprint, now, now),
                )

    def endpoint_lease(self, panel_id: str, host_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                """SELECT * FROM managed_endpoint_leases
                   WHERE panel_id=? AND host_id=?""",
                (panel_id, str(host_id)),
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["public_names"] = json.loads(result["public_names"] or "[]")
        return result

    def endpoint_leases(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM managed_endpoint_leases ORDER BY panel_id,host_id"
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["public_names"] = json.loads(item["public_names"] or "[]")
            result.append(item)
        return result

    def delete_managed_host(self, panel_id: str, host_id: str) -> None:
        with self.connect() as db:
            db.execute(
                "DELETE FROM managed_hosts WHERE panel_id=? AND host_id=?",
                (panel_id, str(host_id)),
            )
            db.execute(
                """UPDATE managed_host_intents SET state='applied',last_error=NULL,
                   applied_generation=generation,finished_at=?,updated_at=?
                   WHERE panel_id=? AND host_id=? AND desired_managed=0""",
                (utc_now(), utc_now(), panel_id, str(host_id)),
            )

    def dns_record_owners(self, zone_id: str, record_id: str,
                          exclude: tuple[str, str] | None = None) -> list[dict[str, Any]]:
        owners = []
        for managed in self.managed_hosts():
            if exclude and (managed["panel_id"], str(managed["host_id"])) == exclude:
                continue
            for snapshot in managed["dns_snapshots"]:
                if (str(snapshot.get("managed_zone_id")) == str(zone_id)
                        and str(snapshot.get("managed_record_id")) == str(record_id)):
                    owners.append({"managed": managed, "snapshot": snapshot})
        return owners

    def latest_route_plan_id(self) -> int | None:
        with self.connect() as db:
            # During staged deployment agents must consume the newest preview.
            # Failed plans are excluded, after which the active plan naturally
            # becomes the rollback target.
            row = db.execute(
                """SELECT id FROM route_plans
                   WHERE status IN ('preview','active') ORDER BY id DESC LIMIT 1"""
            ).fetchone()
        return int(row[0]) if row else None

    def zone_plan_is_current(self, zone_id: str, plan_id: int) -> bool:
        with self.connect() as db:
            row = db.execute(
                "SELECT plan_id FROM zone_plan_state WHERE zone_id=?", (zone_id,)
            ).fetchone()
        return bool(row and int(row[0]) == int(plan_id))

    def zone_reconciliation_state(self, zone_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM zone_plan_state WHERE zone_id=?", (zone_id,)
            ).fetchone()
        return dict(row) if row else None

    def edge_candidate_readiness(self, zone_ids: list[str], *,
                                 plan_id: int | None = None,
                                 now_ms: int | None = None) -> dict[str, dict[str, Any]]:
        """Return one cached readiness snapshot without contacting any edge.

        Dry-run decisions must describe the evidence the controller already has
        without accidentally turning observation into a live probe or route
        mutation. Guarded promotion stages the candidate later and reuses the
        normal agent verification path before DNS is written.
        """
        selected = sorted({str(value) for value in zone_ids if str(value)})
        if not selected:
            return {}
        current_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        placeholders = ",".join("?" for _ in selected)
        with self.connect() as db:
            zones = {
                str(row["zone_id"]): dict(row) for row in db.execute(
                    f"""SELECT zone_id,name,role,last_heartbeat_at,lifecycle_state
                        FROM o3_zones WHERE zone_id IN ({placeholders})""",
                    tuple(selected),
                ).fetchall()
            }
            currents = {
                str(row["zone_id"]): dict(row) for row in db.execute(
                    f"""SELECT zone_id,collected_at_ms,status,payload_json
                        FROM controller_zone_current
                        WHERE zone_id IN ({placeholders})""",
                    tuple(selected),
                ).fetchall()
            }
            plan_states = {
                str(row["zone_id"]): dict(row) for row in db.execute(
                    f"""SELECT * FROM zone_plan_state
                        WHERE zone_id IN ({placeholders})""",
                    tuple(selected),
                ).fetchall()
            }
            # zone_reachability is intentionally only the primary vantage's
            # hysteresis state. Keep it as a compatibility fallback, but use
            # the durable per-vantage reports below for multi-vantage gates.
            reachability: dict[str, list[dict[str, Any]]] = {}
            for row in db.execute(
                f"""SELECT r.* FROM zone_reachability r
                    LEFT JOIN probe_vantages v ON v.vantage_id=r.vantage_id
                    WHERE r.zone_id IN ({placeholders})
                      AND (v.vantage_id IS NULL OR v.enabled=1)""",
                tuple(selected),
            ).fetchall():
                reachability.setdefault(str(row["zone_id"]), []).append(dict(row))
            registration_counts = {
                str(row["zone_id"]): int(row["amount"])
                for row in db.execute(
                    f"""SELECT zone_id,count(*) AS amount
                        FROM o3_panel_node_registrations
                        WHERE zone_id IN ({placeholders}) GROUP BY zone_id""",
                    tuple(selected),
                ).fetchall()
            }
            promotions = {
                str(row["zone_id"]): dict(row) for row in db.execute(
                    f"""SELECT * FROM edge_promotions
                        WHERE zone_id IN ({placeholders})""",
                    tuple(selected),
                ).fetchall()
            }
            candidate_evidence: dict[str, dict[str, list[dict[str, Any]]]] = {}
            for row in db.execute(
                f"""SELECT * FROM edge_promotion_evidence
                    WHERE zone_id IN ({placeholders})
                      AND gate_name='customer_path'
                      AND observed_at_ms>=?
                    ORDER BY observed_at_ms DESC,id DESC""",
                (*selected, current_ms - 600_000),
            ).fetchall():
                item = dict(row)
                promotion = promotions.get(str(item["zone_id"])) or {}
                if (int(item.get("generation") or 0)
                        != int(promotion.get("generation") or -1)):
                    continue
                vantage_id = str(item.get("vantage_id") or "")
                if not vantage_id:
                    continue
                candidate_evidence.setdefault(str(item["zone_id"]), {}).setdefault(
                    vantage_id, []
                ).append(item)
        vantage_evidence: dict[str, dict[str, dict[str, Any]]] = {}
        for report in self.recent_probe_vantage_reports(current_ms - 180_000):
            vantage_id = str(report.get("vantage_id") or "")
            if not vantage_id or not report.get("authoritative"):
                continue
            payload = report.get("payload") or {}
            for item in payload.get("results") or []:
                zone_id = str(item.get("zone_id") or "")
                if zone_id not in selected or not item.get("path_authoritative"):
                    continue
                # Reports arrive newest first. One vantage contributes at most
                # one vote to any edge readiness decision.
                vantage_evidence.setdefault(zone_id, {}).setdefault(
                    vantage_id, item,
                )
        result: dict[str, dict[str, Any]] = {}
        for zone_id in selected:
            zone = zones.get(zone_id) or {}
            current_row = currents.get(zone_id) or {}
            try:
                payload = json.loads(current_row.get("payload_json") or "{}")
            except (TypeError, json.JSONDecodeError):
                payload = {}
            heartbeat_age = None
            try:
                stamp = datetime.fromisoformat(
                    str(zone.get("last_heartbeat_at") or "").replace("Z", "+00:00")
                )
                if stamp.tzinfo is None:
                    stamp = stamp.replace(tzinfo=timezone.utc)
                heartbeat_age = max(
                    0, (datetime.now(timezone.utc) - stamp.astimezone(timezone.utc)).total_seconds()
                )
            except (TypeError, ValueError):
                pass
            telemetry_age_ms = (
                current_ms - int(current_row.get("collected_at_ms") or 0)
                if current_row.get("collected_at_ms") else None
            )
            evidence_by_vantage = vantage_evidence.get(zone_id) or {}
            candidate_rounds = candidate_evidence.get(zone_id) or {}
            candidate_pass_vantages = []
            candidate_fail_vantages = []
            candidate_round_counts: dict[str, dict[str, int]] = {}
            for vantage_id, rows in candidate_rounds.items():
                latest = rows[:3]
                passed = sum(row.get("status") == "passed" for row in latest)
                failed = sum(row.get("status") == "failed" for row in latest)
                candidate_round_counts[vantage_id] = {
                    "observed": len(latest), "passed": passed, "failed": failed,
                }
                if len(latest) == 3 and passed == 3:
                    candidate_pass_vantages.append(vantage_id)
                if len(latest) == 3 and failed == 3:
                    candidate_fail_vantages.append(vantage_id)
            if candidate_rounds:
                fresh_authoritative = []
                path_passes = len(candidate_pass_vantages)
                path_failures = len(candidate_fail_vantages)
                authoritative_vantages = sorted(
                    set(candidate_pass_vantages + candidate_fail_vantages)
                )
            elif evidence_by_vantage:
                fresh_authoritative = [
                    {**item, "vantage_id": vantage_id}
                    for vantage_id, item in evidence_by_vantage.items()
                ]
            else:
                fresh_authoritative = [
                    row for row in reachability.get(zone_id, [])
                    if int(row.get("path_authoritative") or 0) == 1
                    and current_ms - int(row.get("checked_at_ms") or 0) <= 180_000
                ]
            if not candidate_rounds:
                path_passes = sum(
                    row.get("path_ok") in (1, True) for row in fresh_authoritative
                )
                path_failures = sum(
                    row.get("path_ok") in (0, False) for row in fresh_authoritative
                )
                authoritative_vantages = sorted(
                    str(row.get("vantage_id")) for row in fresh_authoritative
                )
            state = plan_states.get(zone_id) or {}
            result[zone_id] = {
                "zone_id": zone_id,
                "zone_name": zone.get("name") or zone_id,
                "role": zone.get("role"),
                "lifecycle_state": zone.get("lifecycle_state") or "active",
                "heartbeat_age_seconds": heartbeat_age,
                "agent_online": bool(
                    heartbeat_age is not None and heartbeat_age <= 180
                    and current_row.get("status") == "connected"
                    and telemetry_age_ms is not None and telemetry_age_ms <= 120_000
                ),
                "telemetry_age_ms": telemetry_age_ms,
                "configuration_match": payload.get("configuration_match"),
                "routing_map_health": payload.get("routing_map_health"),
                "data_plane_health": payload.get("data_plane_health"),
                "reported_plan_id": payload.get("plan_id"),
                "controller_plan_id": state.get("plan_id"),
                "candidate_plan_acknowledged": bool(
                    plan_id is not None
                    and int(state.get("plan_id") or 0) == int(plan_id)
                    and int(payload.get("plan_id") or 0) == int(plan_id)
                ),
                "authoritative_path_passes": path_passes,
                "authoritative_path_failures": path_failures,
                "authoritative_vantages": authoritative_vantages,
                "candidate_probe_rounds": candidate_round_counts,
                "panel_registrations": registration_counts.get(zone_id, 0),
            }
        return result

    def latest_inventory_scan_id(self) -> int | None:
        if not self._has_table("scans"):
            return None
        with self.connect() as db:
            row = db.execute(
                """SELECT id FROM scans WHERE status IN ('ok','degraded','partial')
                   ORDER BY id DESC LIMIT 1"""
            ).fetchone()
        return int(row[0]) if row else None

    def zone_reconcile_inputs_current(self, zone_id: str, plan_id: int) -> bool:
        """Whether controller inputs are unchanged since this zone's ack."""
        if not self._has_table("scans"):
            return False
        with self.connect() as db:
            state = db.execute(
                "SELECT plan_id,source_scan_id FROM zone_plan_state WHERE zone_id=?",
                (zone_id,),
            ).fetchone()
            latest = db.execute(
                """SELECT id FROM scans WHERE status IN ('ok','degraded','partial')
                   ORDER BY id DESC LIMIT 1"""
            ).fetchone()
            if not state or not latest or state["source_scan_id"] is None:
                return False
            if int(state["plan_id"]) != int(plan_id):
                return False
            return db.execute(
                """SELECT 1 FROM changes
                   WHERE scan_id > ? AND scan_id <= ?
                     AND (
                       kind IN ('inbound','host')
                       OR (kind='node' AND action IN ('added','removed'))
                       OR (kind='node' AND action='changed' AND (
                         json_extract(before_payload,'$.core_config_id') IS NOT
                           json_extract(after_payload,'$.core_config_id')
                       ))
                     ) LIMIT 1""",
                (int(state["source_scan_id"]), int(latest["id"])),
            ).fetchone() is None

    def mark_zone_plan_current(self, zone_id: str, plan_id: int,
                               generation: int | None, *,
                               desired_hash: str | None = None,
                               agent_hash: str | None = None,
                               registration_hash: str | None = None,
                               source_scan_id: int | None = None,
                               verified: bool = False) -> None:
        with self.connect() as db:
            db.execute(
                """INSERT INTO zone_plan_state
                   (zone_id,plan_id,generation,desired_hash,agent_hash,
                    registration_hash,source_scan_id,last_verified_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(zone_id) DO UPDATE SET
                   plan_id=excluded.plan_id,generation=excluded.generation,
                   desired_hash=coalesce(excluded.desired_hash,zone_plan_state.desired_hash),
                   agent_hash=coalesce(excluded.agent_hash,zone_plan_state.agent_hash),
                   registration_hash=coalesce(
                       excluded.registration_hash,zone_plan_state.registration_hash
                   ),
                   source_scan_id=coalesce(
                       excluded.source_scan_id,zone_plan_state.source_scan_id
                   ),
                   last_verified_at=coalesce(
                       excluded.last_verified_at,zone_plan_state.last_verified_at
                   ),
                   updated_at=excluded.updated_at""",
                (zone_id, int(plan_id), generation, desired_hash, agent_hash,
                 registration_hash, source_scan_id,
                 utc_now() if verified else None, utc_now()),
            )

    def panel_registry(self) -> list[dict[str, Any]]:
        if not self._has_table("panel_registry"):
            return []
        registration_health = self.panel_node_registration_health()
        with self.connect() as db:
            rows = db.execute("SELECT * FROM panel_registry ORDER BY panel_number").fetchall()
            version_rows = db.execute("SELECT * FROM panel_version_state").fetchall()
            backend_version_rows = db.execute(
                "SELECT * FROM panel_backend_version_state"
            ).fetchall()
            profiles = db.execute(
                "SELECT * FROM panel_node_profiles WHERE enabled=1 ORDER BY panel_id,is_default DESC,profile_id"
            ).fetchall()
            node_rows = db.execute(
                """SELECT n.panel_id,n.node_id,n.status
                   FROM panel_inventory_heads h
                   JOIN nodes n ON n.scan_id=h.source_scan_id
                     AND n.panel_id=h.panel_id"""
            ).fetchall()
            registrations = db.execute(
                """SELECT r.zone_id,r.panel_id,r.remote_node_id,r.container_name
                   FROM o3_panel_node_registrations r
                   JOIN o3_zones z ON z.zone_id=r.zone_id AND z.enabled=1
                   JOIN panel_registry p ON p.panel_id=r.panel_id
                   WHERE p.enabled=1 AND p.deleted=0 AND p.o3_enabled=1"""
            ).fetchall()
            current_zones = db.execute(
                "SELECT zone_id,collected_at_ms,status,payload_json FROM controller_zone_current"
            ).fetchall()
            latest_plan = db.execute(
                "SELECT id FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            plan_rows = db.execute("SELECT zone_id,plan_id FROM zone_plan_state").fetchall()
            node_incident_rows = db.execute(
                """SELECT panel_id,entity_id,event_type,state,severity,summary,
                          consecutive_observations,required_observations,last_observed_at_ms
                   FROM panel_inventory_incidents
                   WHERE state!='resolved' AND event_type LIKE 'node.health.%'
                   ORDER BY last_observed_at_ms DESC"""
            ).fetchall()
            node_repair_rows = db.execute(
                """SELECT scope_id,status,phase,attempts,max_attempts,error,updated_at
                   FROM reconciliation_jobs
                   WHERE kind='panel.node-repair'
                     AND status IN ('pending','running','dead','blocked')
                   ORDER BY updated_at DESC"""
            ).fetchall()
        by_panel: dict[str, list[dict[str, Any]]] = {}
        for row in profiles:
            item = dict(row)
            item["inbound_tags"] = json.loads(item["inbound_tags"])
            item["is_default"] = bool(item["is_default"])
            item["enabled"] = bool(item["enabled"])
            by_panel.setdefault(item["panel_id"], []).append(item)
        result = []
        version_by_panel = {str(row["panel_id"]): dict(row) for row in version_rows}
        backend_version_by_panel = {
            str(row["panel_id"]): dict(row) for row in backend_version_rows
        }
        reported = {
            (str(row["panel_id"]), str(row["node_id"])): str(row["status"] or "").lower()
            for row in node_rows
        }
        zone_current = {}
        for row in current_zones:
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, ValueError):
                payload = {}
            payload["_collected_at_ms"] = int(row["collected_at_ms"] or 0)
            payload["_controller_status"] = str(row["status"] or "")
            zone_current[str(row["zone_id"])] = payload
        plan_by_zone = {str(row["zone_id"]): int(row["plan_id"] or 0) for row in plan_rows}
        latest_plan_id = int(latest_plan["id"]) if latest_plan else 0
        recovery_by_panel: dict[str, dict[str, Any]] = {}
        for row in node_incident_rows:
            recovery_by_panel.setdefault(str(row["panel_id"]), {
                "incidents": [], "repairs": [],
            })["incidents"].append({
                "entity_id": str(row["entity_id"]),
                "diagnosis": str(row["event_type"]).removeprefix("node.health."),
                "state": str(row["state"]), "severity": str(row["severity"]),
                "summary": str(row["summary"]),
                "observations": int(row["consecutive_observations"] or 0),
                "required_observations": int(row["required_observations"] or 0),
                "last_observed_at_ms": int(row["last_observed_at_ms"] or 0),
            })
        for row in node_repair_rows:
            parts = str(row["scope_id"] or "").split(":", 2)
            if not parts:
                continue
            recovery_by_panel.setdefault(parts[0], {
                "incidents": [], "repairs": [],
            })["repairs"].append(dict(row))
        now_ms = int(time.time() * 1000)
        health_by_panel: dict[str, dict[str, Any]] = {}
        native_registered_by_panel: dict[str, set[str]] = {}
        registration_counts: dict[tuple[str, str], int] = {}
        for registration in registrations:
            native_registered_by_panel.setdefault(
                str(registration["panel_id"]), set()
            ).add(str(registration["zone_id"]))
            current = zone_current.get(str(registration["zone_id"])) or {}
            zone_alive = bool(
                current.get("_controller_status") == "connected" and
                now_ms - int(current.get("_collected_at_ms") or 0) <= 120_000
            )
            if not zone_alive:
                continue
            key = (str(registration["panel_id"]), str(registration["zone_id"]))
            registration_counts[key] = registration_counts.get(key, 0) + 1
        for registration in registrations:
            panel_id = str(registration["panel_id"])
            zone_id = str(registration["zone_id"])
            current = zone_current.get(zone_id) or {}
            # Historical registrations can remain while a server is retired,
            # unreachable, or awaiting cleanup.  They are not part of the
            # active O3 fleet and must not inflate the panel denominator.
            zone_alive = bool(
                current.get("_controller_status") == "connected" and
                now_ms - int(current.get("_collected_at_ms") or 0) <= 120_000
            )
            if not zone_alive:
                continue
            health = health_by_panel.setdefault(panel_id, {
                "expected": 0, "connected": 0, "reported_connected": 0,
                "stale_plan": 0, "data_plane_failed": 0, "unavailable": 0,
            })
            health["expected"] += 1
            panel_connected = reported.get(
                (panel_id, str(registration["remote_node_id"])), ""
            ) in {"connected", "healthy", "online"}
            if panel_connected:
                health["reported_connected"] += 1
            plan_current = bool(latest_plan_id and
                                plan_by_zone.get(zone_id) == latest_plan_id and
                                int(current.get("plan_id") or 0) == latest_plan_id)
            failed_panels = {str(value) for value in current.get("data_plane_failed_panels") or []}
            data_plane_known = isinstance(current.get("data_plane_health"), bool)
            data_plane_ok = data_plane_known and panel_id not in failed_panels
            panel_summary = next((
                value for value in ((current.get("observability") or {}).get("panels") or [])
                if str(value.get("panel_id") or "") == panel_id
            ), {})
            expected_here = registration_counts.get((panel_id, zone_id), 0)
            container_ok = (
                int(panel_summary.get("running") or 0) >= expected_here and
                int(panel_summary.get("healthy") or 0) >= expected_here and
                int(panel_summary.get("missing") or 0) == 0
            )
            control_ok = all(current.get(key) is True for key in (
                "configuration_match", "routing_map_health",
            ))
            if not plan_current:
                health["stale_plan"] += 1
            elif not data_plane_ok:
                health["data_plane_failed"] += 1
            if (panel_connected and plan_current and data_plane_ok and
                    container_ok and control_ok):
                health["connected"] += 1
        for row in rows:
            item = self._public_panel(row)
            item["node_profiles"] = by_panel.get(item["panel_id"], [])
            item["version_state"] = version_by_panel.get(item["panel_id"])
            item["backend_version_state"] = backend_version_by_panel.get(item["panel_id"])
            node_health = health_by_panel.get(item["panel_id"], {
                "expected": 0, "connected": 0, "reported_connected": 0,
                "stale_plan": 0, "data_plane_failed": 0, "unavailable": 0,
            })
            desired = registration_health.get(item["panel_id"], {})
            desired_expected = int(desired.get("expected") or 0)
            desired_registered = int(desired.get("registered") or 0)
            if desired_expected:
                node_health["expected"] = desired_expected
                node_health["unavailable"] = max(
                    int(node_health.get("unavailable") or 0),
                    desired_expected - desired_registered,
                )
                node_health["missing_zone_ids"] = list(
                    desired.get("missing_zone_ids") or []
                )
                node_health["disconnected_zone_ids"] = list(
                    desired.get("disconnected_zone_ids") or []
                )
            node_health["healthy"] = bool(
                node_health["expected"] > 0 and
                node_health["connected"] == node_health["expected"]
            )
            recovery = recovery_by_panel.get(item["panel_id"], {
                "incidents": [], "repairs": [],
            })
            recovery["state"] = (
                "repairing" if any(
                    row.get("status") in {"pending", "running"}
                    for row in recovery["repairs"]
                ) else "failed" if any(
                    row.get("status") in {"dead", "blocked"}
                    for row in recovery["repairs"]
                ) else "degraded" if recovery["incidents"] else "healthy"
            )
            node_health["recovery"] = recovery
            # Panel adapters keep their native ``node`` vocabulary.  The
            # additional canonical key describes the O³ server fleet without
            # breaking older controller and panel clients.
            item["o3_node_health"] = node_health
            item["o3_server_health"] = node_health
            if item.get("panel_type") == "xui":
                selected = set(item.get("xui_node_zone_ids") or [])
                registered = native_registered_by_panel.get(item["panel_id"], set()) & selected
                alive = {
                    zone_id for zone_id in selected
                    if (current := zone_current.get(zone_id))
                    and current.get("_controller_status") == "connected"
                    and now_ms - int(current.get("_collected_at_ms") or 0) <= 120_000
                }
                item["xui_native_state"] = {
                    "mode": item.get("xui_node_mode") or "external",
                    "selected": len(selected), "registered": len(registered),
                    "alive": len(alive),
                    "ready": bool(selected and selected <= registered and selected <= alive),
                    "pending_zone_ids": sorted(selected - registered),
                    "offline_zone_ids": sorted(selected - alive),
                }
            result.append(item)
        return result

    def panel_node_registration_health(
        self, panel_id: str | None = None, *, alive_window_ms: int = 120_000,
    ) -> dict[str, dict[str, Any]]:
        """Compare desired physical placement with panel node registrations.

        Registration rows are applied state, not desired state.  Deriving the
        denominator from those rows hides the most important failure mode: a
        panel losing every O3 server registration. Desired containers come from retained
        management-port allocations, with active physical-zone placement as a
        fallback while a missing zone is being rebuilt.
        """
        now_ms = int(time.time() * 1000)
        args: tuple[Any, ...] = ()
        panel_filter = ""
        if panel_id is not None:
            panel_filter = " AND p.panel_id=?"
            args = (str(panel_id),)
        with self.connect() as db:
            panels = db.execute(
                """SELECT p.panel_id,p.panel_type,p.xui_node_mode,
                          p.xui_node_zone_ids,p.o3_cell_id,h.source_scan_id,
                          ps.status AS snapshot_status
                   FROM panel_registry p
                   LEFT JOIN panel_inventory_heads h ON h.panel_id=p.panel_id
                   LEFT JOIN panel_snapshots ps ON ps.panel_id=p.panel_id
                     AND ps.scan_id=h.source_scan_id
                   WHERE p.enabled=1 AND p.deleted=0 AND p.o3_enabled=1"""
                + panel_filter,
                args,
            ).fetchall()
            if not panels:
                return {}
            panel_ids = [str(row["panel_id"]) for row in panels]
            placeholders = ",".join("?" for _ in panel_ids)
            zones = db.execute(
                """SELECT z.zone_id,z.cell_id,c.status,c.collected_at_ms,c.payload_json
                   FROM o3_zones z
                   LEFT JOIN controller_zone_current c ON c.zone_id=z.zone_id
                   WHERE z.enabled=1 AND z.role='physical'
                     AND coalesce(z.lifecycle_state,'active')='active'"""
            ).fetchall()
            allocations = db.execute(
                f"""SELECT zone_id,panel_id,container_name
                    FROM o3_management_port_allocations
                    WHERE channel='service' AND panel_id IN ({placeholders})""",
                tuple(panel_ids),
            ).fetchall()
            registrations = db.execute(
                f"""SELECT zone_id,panel_id,container_name,remote_node_id
                    FROM o3_panel_node_registrations
                    WHERE panel_id IN ({placeholders})""",
                tuple(panel_ids),
            ).fetchall()
            nodes = db.execute(
                f"""SELECT n.panel_id,n.node_id,n.status
                    FROM panel_inventory_heads h
                    JOIN nodes n ON n.scan_id=h.source_scan_id
                      AND n.panel_id=h.panel_id
                    WHERE n.panel_id IN ({placeholders})""",
                tuple(panel_ids),
            ).fetchall()
            inbound_counts = {
                str(row["panel_id"]): int(row["amount"] or 0)
                for row in db.execute(
                    f"""SELECT i.panel_id,count(*) AS amount
                        FROM panel_inventory_heads h
                        JOIN inbounds i ON i.scan_id=h.source_scan_id
                          AND i.panel_id=h.panel_id
                        WHERE i.panel_id IN ({placeholders})
                        GROUP BY i.panel_id""",
                    tuple(panel_ids),
                ).fetchall()
            }

        active_zones = {
            str(row["zone_id"]): str(row["cell_id"] or DEFAULT_CELL_ID)
            for row in zones
        }
        alive_zones = {
            str(row["zone_id"]): str(row["cell_id"] or DEFAULT_CELL_ID)
            for row in zones
            if str(row["status"] or "") == "connected"
            and now_ms - int(row["collected_at_ms"] or 0) <= int(alive_window_ms)
        }
        zone_runtime: dict[str, dict[str, Any]] = {}
        for row in zones:
            try:
                payload = json.loads(row["payload_json"] or "{}")
            except (TypeError, json.JSONDecodeError):
                payload = {}
            payload["agent_online"] = str(row["zone_id"]) in alive_zones
            payload["telemetry_age_ms"] = (
                now_ms - int(row["collected_at_ms"] or 0)
                if row["collected_at_ms"] else None
            )
            zone_runtime[str(row["zone_id"])] = payload
        allocations_by_panel: dict[str, list[tuple[str, str]]] = {}
        for row in allocations:
            zone_id = str(row["zone_id"])
            if zone_id in active_zones:
                allocations_by_panel.setdefault(str(row["panel_id"]), []).append(
                    (zone_id, str(row["container_name"]))
                )
        registrations_by_panel = {
            (str(row["panel_id"]), str(row["zone_id"]), str(row["container_name"])):
                str(row["remote_node_id"])
            for row in registrations
        }
        node_status = {
            (str(row["panel_id"]), str(row["node_id"])):
                str(row["status"] or "").lower()
            for row in nodes
        }
        positive = {"connected", "healthy", "online", "ready", "active"}
        negative = {"disconnected", "offline", "error", "failed", "disabled", "down"}
        result: dict[str, dict[str, Any]] = {}
        for panel in panels:
            pid = str(panel["panel_id"])
            authoritative = str(panel["snapshot_status"] or "") == "ok"
            mode = str(panel["xui_node_mode"] or "external")
            if str(panel["panel_type"] or "managed") == "xui":
                if mode == "external":
                    selected_zones: set[str] = set()
                else:
                    try:
                        selected_zones = {
                            str(value) for value in
                            json.loads(panel["xui_node_zone_ids"] or "[]")
                        }
                    except (TypeError, json.JSONDecodeError):
                        selected_zones = set()
            else:
                cell_id = str(panel["o3_cell_id"] or DEFAULT_CELL_ID)
                selected_zones = {
                    zone_id for zone_id, zone_cell in active_zones.items()
                    if zone_cell == cell_id
                }

            expected = [
                item for item in allocations_by_panel.get(pid, [])
                if item[0] in selected_zones
            ]
            allocated_zones = {zone_id for zone_id, _ in expected}
            # A clean panel with routable inventory belongs on every selected
            # physical zone.  This fallback catches complete ledger loss and
            # newly activated zones before their first allocation is rendered.
            if authoritative and inbound_counts.get(pid, 0) > 0:
                expected.extend(
                    (zone_id, "") for zone_id in sorted(selected_zones - allocated_zones)
                )

            registered = 0
            connected = 0
            missing_zones: set[str] = set()
            disconnected_zones: set[str] = set()
            agent_offline_zones: set[str] = set()
            container_failed_zones: set[str] = set()
            data_plane_failed_zones: set[str] = set()
            stale_generation_zones: set[str] = set()
            evidence: list[dict[str, Any]] = []
            for zone_id, container_name in expected:
                runtime = zone_runtime.get(zone_id) or {}
                agent_online = bool(runtime.get("agent_online"))
                if container_name:
                    remote_id = registrations_by_panel.get(
                        (pid, zone_id, container_name)
                    )
                else:
                    candidates = [
                        remote for (reg_panel, reg_zone, _), remote
                        in registrations_by_panel.items()
                        if reg_panel == pid and reg_zone == zone_id
                    ]
                    remote_id = candidates[0] if candidates else None
                if remote_id is None:
                    missing_zones.add(zone_id)
                    evidence.append({
                        "zone_id": zone_id, "container_name": container_name,
                        "remote_node_id": None, "master_state": "missing",
                        "agent_state": "online" if agent_online else "offline",
                        "diagnosis": "panel_registration_missing",
                    })
                    continue
                registered += 1
                master_status = node_status.get((pid, remote_id), "")
                master_connected = master_status in positive
                master_disconnected = master_status in negative
                if master_connected:
                    connected += 1
                elif master_disconnected:
                    disconnected_zones.add(zone_id)
                if not agent_online:
                    agent_offline_zones.add(zone_id)
                panel_summary = next((
                    item for item in ((runtime.get("observability") or {}).get("panels") or [])
                    if str(item.get("panel_id") or "") == pid
                ), {})
                container_ok = bool(
                    int(panel_summary.get("running") or 0) >= 1
                    and int(panel_summary.get("healthy") or 0) >= 1
                    and int(panel_summary.get("missing") or 0) == 0
                )
                if agent_online and not container_ok:
                    container_failed_zones.add(zone_id)
                failed_panels = {
                    str(value) for value in runtime.get("data_plane_failed_panels") or []
                }
                data_plane_known = isinstance(runtime.get("data_plane_health"), bool)
                data_plane_ok = bool(data_plane_known and pid not in failed_panels)
                if agent_online and not data_plane_ok:
                    data_plane_failed_zones.add(zone_id)
                generation_ok = bool(
                    runtime.get("configuration_match") is True
                    and runtime.get("routing_map_health") is True
                )
                if agent_online and not generation_ok:
                    stale_generation_zones.add(zone_id)
                if not agent_online:
                    diagnosis = "agent_offline"
                elif not container_ok:
                    diagnosis = "container_runtime_unhealthy"
                elif not data_plane_ok:
                    diagnosis = "local_data_plane_unhealthy"
                elif not generation_ok:
                    diagnosis = "agent_configuration_stale"
                elif master_disconnected:
                    diagnosis = "panel_node_disconnected"
                elif str(panel["panel_type"] or "managed") == "xui":
                    # 3x-ui frequently omits or returns an unknown node state.
                    # Absence of a positive state is not evidence of failure.
                    diagnosis = "panel_state_inconclusive"
                elif not master_connected:
                    diagnosis = "panel_node_disconnected"
                else:
                    diagnosis = "healthy"
                evidence.append({
                    "zone_id": zone_id, "container_name": container_name,
                    "remote_node_id": remote_id,
                    "master_state": master_status or "unknown",
                    "agent_state": "online" if agent_online else "offline",
                    "container_healthy": container_ok if agent_online else None,
                    "data_plane_healthy": data_plane_ok if agent_online else None,
                    "generation_current": generation_ok if agent_online else None,
                    "telemetry_age_ms": runtime.get("telemetry_age_ms"),
                    "diagnosis": diagnosis,
                })
            result[pid] = {
                "panel_type": str(panel["panel_type"] or "managed"),
                "authoritative": authoritative,
                "expected": len(expected),
                "registered": registered,
                "connected": connected,
                "missing_zone_ids": sorted(missing_zones),
                "disconnected_zone_ids": sorted(disconnected_zones),
                "agent_offline_zone_ids": sorted(agent_offline_zones),
                "container_failed_zone_ids": sorted(container_failed_zones),
                "data_plane_failed_zone_ids": sorted(data_plane_failed_zones),
                "stale_generation_zone_ids": sorted(stale_generation_zones),
                # An offline agent is evidence, but not an actionable repair
                # target.  Queueing reconciliation against it only creates
                # noise and can obscure the actual heartbeat outage.
                "repair_zone_ids": sorted({
                    str(item["zone_id"]) for item in evidence
                    if item.get("diagnosis") in {
                        "panel_registration_missing", "panel_node_disconnected",
                    } and item.get("agent_state") == "online"
                }),
                "evidence": evidence,
            }
        return result

    def record_panel_node_health_evidence(
        self, panel_id: str, health: dict[str, Any], *, scan_id: int | None = None,
    ) -> dict[str, Any]:
        """Persist correlated master/agent node evidence from a panel scan.

        A node problem is confirmed only after two matching observations.  A
        healthy observation resolves every prior node-health diagnosis for the
        same panel/zone/container, preserving the complete incident timeline.
        """
        current: set[str] = set()
        observed: list[dict[str, Any]] = []
        with self.connect() as db:
            active = db.execute(
                """SELECT * FROM panel_inventory_incidents
                   WHERE panel_id=? AND state!='resolved'
                     AND event_type LIKE 'node.health.%'""",
                (str(panel_id),),
            ).fetchall()
            for item in health.get("evidence") or []:
                zone_id = str(item.get("zone_id") or "unknown")
                container = str(item.get("container_name") or "default")
                entity_id = f"{zone_id}:{container}"
                diagnosis = str(item.get("diagnosis") or "unknown")
                if diagnosis == "healthy":
                    continue
                event_type = f"node.health.{diagnosis}"
                key = self._panel_incident_key(
                    str(panel_id), event_type, "node", entity_id,
                )
                current.add(key)
                result = self._observe_panel_incident_db(
                    db, panel_id=str(panel_id), event_type=event_type,
                    entity_type="node", entity_id=entity_id,
                    severity=("critical" if diagnosis in {
                        "panel_registration_missing", "agent_offline",
                        "container_runtime_unhealthy", "local_data_plane_unhealthy",
                    } else "warning"),
                    summary=(
                        f"O3 server {zone_id} for panel {panel_id} is unhealthy: "
                        f"{diagnosis.replace('_', ' ')}."
                    ),
                    evidence={**item, "scan_id": scan_id},
                    required_observations=2, authoritative=bool(
                        health.get("authoritative")
                    ),
                    candidate_key=json.dumps({
                        key: item.get(key) for key in (
                            "zone_id", "container_name", "remote_node_id",
                            "master_state", "agent_state", "container_healthy",
                            "data_plane_healthy", "generation_current", "diagnosis",
                        )
                    }, sort_keys=True, default=str),
                )
                observed.append(result)
            for row in active:
                if str(row["incident_key"]) in current:
                    continue
                self._resolve_panel_incident_db(
                    db, row,
                    summary=(
                        f"O3 server {row['entity_id']} recovered on both panel-master "
                        "and agent-side evidence."
                    ),
                    evidence={"scan_id": scan_id, "health": "healthy"},
                )
        return {
            "observed": len(observed),
            "confirmed": sum(bool(item.get("confirmed")) for item in observed),
            "incidents": observed,
        }

    def node_profiles(self, panel_id: str) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM panel_node_profiles
                   WHERE panel_id=? AND enabled=1
                   ORDER BY is_default DESC,profile_id""",
                (panel_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["inbound_tags"] = json.loads(item["inbound_tags"])
            item["is_default"] = bool(item["is_default"])
            item["enabled"] = bool(item["enabled"])
            result.append(item)
        return result

    def upsert_node_profile(self, panel_id: str, data: dict[str, Any],
                            profile_id: str | None = None) -> dict[str, Any]:
        import re

        pid = str(profile_id or data.get("id") or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,23}", pid):
            raise ValueError("profile ID must be 1-24 lowercase letters, numbers, or hyphens")
        name = str(data.get("name") or "").strip()
        if not name:
            raise ValueError("profile name is required")
        try:
            coefficient = float(data.get("usage_coefficient", 1))
        except (TypeError, ValueError) as exc:
            raise ValueError("usage coefficient must be a number") from exc
        if not 0 < coefficient <= 100:
            raise ValueError("usage coefficient must be greater than 0 and at most 100")
        tags = data.get("inbound_tags") or []
        if not isinstance(tags, list) or any(not isinstance(tag, str) or not tag.strip() for tag in tags):
            raise ValueError("inbound_tags must be a list of non-empty strings")
        tags = sorted(set(tag.strip() for tag in tags))
        is_default = bool(data.get("is_default", False))
        now = utc_now()
        with self.connect() as db:
            panel = db.execute(
                "SELECT 1 FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0",
                (panel_id,),
            ).fetchone()
            if not panel:
                raise KeyError(panel_id)
            existing = db.execute(
                "SELECT profile_id FROM panel_node_profiles WHERE panel_id=? AND profile_id=?",
                (panel_id, pid),
            ).fetchone()
            count = db.execute(
                "SELECT count(*) FROM panel_node_profiles WHERE panel_id=? AND enabled=1",
                (panel_id,),
            ).fetchone()[0]
            if not existing and count >= 5:
                raise ValueError("Marzban supports at most five O3 ratio-node profiles per panel")
            placeholders = ",".join("?" for _ in tags)
            if tags:
                collision = db.execute(
                    f"""SELECT profile_id FROM panel_node_profiles
                        WHERE panel_id=? AND enabled=1 AND profile_id<>?
                          AND EXISTS (
                            SELECT 1 FROM json_each(inbound_tags)
                            WHERE value IN ({placeholders})
                          ) LIMIT 1""",
                    (panel_id, pid, *tags),
                ).fetchone()
                if collision:
                    raise ValueError(f"inbound tag is already assigned to profile {collision[0]}")
            if is_default:
                db.execute(
                    "UPDATE panel_node_profiles SET is_default=0,updated_at=? WHERE panel_id=? AND profile_id<>?",
                    (now, panel_id, pid),
                )
            db.execute(
                """INSERT INTO panel_node_profiles
                   (panel_id,profile_id,name,usage_coefficient,inbound_tags,is_default,enabled,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,1,?,?)
                   ON CONFLICT(panel_id,profile_id) DO UPDATE SET
                    name=excluded.name,usage_coefficient=excluded.usage_coefficient,
                    inbound_tags=excluded.inbound_tags,is_default=excluded.is_default,
                    enabled=1,updated_at=excluded.updated_at""",
                (panel_id, pid, name, coefficient, json.dumps(tags), int(is_default), now, now),
            )
        return next(item for item in self.node_profiles(panel_id) if item["profile_id"] == pid)

    def delete_node_profile(self, panel_id: str, profile_id: str) -> None:
        with self.connect() as db:
            row = db.execute(
                "SELECT is_default FROM panel_node_profiles WHERE panel_id=? AND profile_id=? AND enabled=1",
                (panel_id, profile_id),
            ).fetchone()
            if not row:
                raise KeyError(profile_id)
            if row["is_default"]:
                raise ValueError("assign another default profile before deleting this one")
            db.execute(
                "UPDATE panel_node_profiles SET enabled=0,updated_at=? WHERE panel_id=? AND profile_id=?",
                (utc_now(), panel_id, profile_id),
            )

    @staticmethod
    def _public_panel(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["managed_core_ids"] = (
            json.loads(result["managed_core_ids"])
            if result.get("managed_core_ids") is not None else None
        )
        result["xui_node_zone_ids"] = (
            json.loads(result["xui_node_zone_ids"])
            if result.get("xui_node_zone_ids") is not None else []
        )
        result["password"] = bool(result.get("password"))
        result["api_token"] = bool(result.get("api_token"))
        raw_proxy = result.pop("proxy_url", None)
        result["proxy_configured"] = bool(raw_proxy)
        result["proxy_hint"] = proxy_hint(raw_proxy)
        result["dns_token_configured"] = bool(result.pop("dns_api_token", None))
        result["monitored_subscription_configured"] = bool(
            result.pop("monitored_subscription_url", None)
        )
        result["o3_enabled"] = bool(result.get("o3_enabled", 1))
        result["o3_slot"] = result.get("o3_cluster_slot", result.get("o3_slot"))
        return result

    @staticmethod
    def _free_o3_slot(db: sqlite3.Connection, exclude_panel_id: str | None = None, *,
                      cell_id: str = DEFAULT_CELL_ID,
                      cluster_id: str = DEFAULT_CLUSTER_ID) -> int | None:
        sql = (
            "SELECT coalesce(o3_cluster_slot,o3_slot,panel_number) FROM panel_registry "
            "WHERE o3_enabled=1 AND deleted=0 AND o3_cell_id=? AND o3_cluster_id=?"
        )
        args: tuple[Any, ...] = (cell_id, cluster_id)
        if exclude_panel_id is not None:
            sql += " AND panel_id<>?"
            args += (exclude_panel_id,)
        used = {
            int(row[0]) for row in db.execute(sql, args)
            if row[0] is not None and 0 <= int(row[0]) <= 9
        }
        return next((number for number in range(10) if number not in used), None)

    @classmethod
    def _free_o3_placement(cls, db: sqlite3.Connection,
                           exclude_panel_id: str | None = None) -> tuple[str, str, int] | None:
        rows = db.execute(
            """SELECT c.cell_id,c.cluster_id FROM o3_clusters c
               JOIN o3_cells d ON d.cell_id=c.cell_id
               WHERE c.enabled=1 AND d.enabled=1
               ORDER BY d.priority,c.priority,c.cluster_id"""
        ).fetchall()
        for row in rows:
            slot = cls._free_o3_slot(
                db, exclude_panel_id, cell_id=str(row["cell_id"]),
                cluster_id=str(row["cluster_id"]),
            )
            if slot is not None:
                return str(row["cell_id"]), str(row["cluster_id"]), slot
        return None

    def panel_o3_scope(self, panel_id: str) -> dict[str, Any]:
        with self.connect() as db:
            panel = db.execute(
                """SELECT panel_id,panel_number,o3_slot,o3_cluster_slot,o3_cell_id,
                          o3_cluster_id,o3_enabled,o3_state,
                          CASE WHEN o3_enabled=1 OR o3_state='disabling' THEN
                            coalesce(o3_cluster_slot,o3_slot,panel_number)
                          END AS active_o3_slot
                   FROM panel_registry """
                "WHERE panel_id=? AND enabled=1 AND deleted=0", (panel_id,),
            ).fetchone()
            if not panel:
                raise KeyError(panel_id)
            return {
                "scope": "panel", "panel_id": panel["panel_id"],
                "panel_number": int(panel["panel_number"]),
                "o3_slot": panel["active_o3_slot"],
                "enabled": bool(panel["o3_enabled"]),
                "effective_enabled": bool(panel["o3_enabled"]),
                "state": panel["o3_state"],
            }

    def core_o3_scope(self, panel_id: str, core_id: str) -> dict[str, Any]:
        panel = self.panel_o3_scope(panel_id)
        with self.connect() as db:
            row = db.execute(
                "SELECT enabled,state FROM o3_core_settings WHERE panel_id=? AND core_id=?",
                (panel_id, str(core_id)),
            ).fetchone()
        enabled = bool(row["enabled"]) if row else True
        return {
            "scope": "core", "panel_id": panel_id, "core_id": str(core_id),
            "enabled": enabled,
            "effective_enabled": bool(panel["enabled"] and enabled),
            "panel_o3_enabled": bool(panel["enabled"]),
            "state": row["state"] if row else "enabled",
        }

    def inbound_o3_scope(self, panel_id: str, core_id: str, tag: str) -> dict[str, Any]:
        core = self.core_o3_scope(panel_id, core_id)
        with self.connect() as db:
            exists = db.execute(
                "SELECT 1 FROM inbound_registry WHERE panel_id=? AND core_id=? AND tag=?",
                (panel_id, str(core_id), str(tag)),
            ).fetchone()
            if not exists:
                raise KeyError(f"{panel_id}/{core_id}/{tag}")
            row = db.execute(
                "SELECT enabled,state FROM o3_inbound_settings WHERE panel_id=? AND core_id=? AND tag=?",
                (panel_id, str(core_id), str(tag)),
            ).fetchone()
        enabled = bool(row["enabled"]) if row else True
        return {
            "scope": "inbound", "panel_id": panel_id, "core_id": str(core_id),
            "tag": str(tag), "enabled": enabled,
            "effective_enabled": bool(core["effective_enabled"] and enabled),
            "core_o3_enabled": bool(core["enabled"]),
            "panel_o3_enabled": bool(core["panel_o3_enabled"]),
            "state": row["state"] if row else "enabled",
        }

    def begin_panel_o3_change(self, panel_id: str, enabled: bool) -> dict[str, Any]:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0",
                (panel_id,),
            ).fetchone()
            if not row:
                raise KeyError(panel_id)
            if enabled:
                slot = row["o3_cluster_slot"] if row["o3_cluster_slot"] is not None else row["o3_slot"]
                cell_id = str(row["o3_cell_id"] or DEFAULT_CELL_ID)
                cluster_id = str(row["o3_cluster_id"] or DEFAULT_CLUSTER_ID)
                if slot is None:
                    placement = self._free_o3_placement(db, panel_id)
                    if placement is None:
                        raise ValueError("no free O3 cluster slots remain")
                    cell_id, cluster_id, slot = placement
                db.execute(
                    """UPDATE panel_registry SET o3_enabled=1,o3_cluster_slot=?,
                       o3_cell_id=?,o3_cluster_id=?,o3_state='enabling',updated_at=?
                       WHERE panel_id=?""",
                    (int(slot), cell_id, cluster_id, utc_now(), panel_id),
                )
            else:
                db.execute(
                    "UPDATE panel_registry SET o3_enabled=0,o3_state='disabling',updated_at=? WHERE panel_id=?",
                    (utc_now(), panel_id),
                )
        return self.panel_o3_scope(panel_id)

    def finish_panel_o3_change(self, panel_id: str, enabled: bool, error: bool = False) -> dict[str, Any]:
        with self.connect() as db:
            if error:
                db.execute(
                    "UPDATE panel_registry SET o3_state='error',updated_at=? WHERE panel_id=?",
                    (utc_now(), panel_id),
                )
            elif enabled:
                db.execute(
                    "UPDATE panel_registry SET o3_enabled=1,o3_state='enabled',updated_at=? WHERE panel_id=?",
                    (utc_now(), panel_id),
                )
            else:
                db.execute(
                    """UPDATE panel_registry SET o3_enabled=0,o3_slot=NULL,
                       o3_cluster_slot=NULL,o3_state='disabled',updated_at=? WHERE panel_id=?""",
                    (utc_now(), panel_id),
                )
        return self.panel_o3_scope(panel_id)

    def set_core_o3_enabled(self, panel_id: str, core_id: str, enabled: bool) -> dict[str, Any]:
        self.panel_o3_scope(panel_id)
        now = utc_now()
        with self.connect() as db:
            if not db.execute(
                "SELECT 1 FROM inbound_registry WHERE panel_id=? AND core_id=? LIMIT 1",
                (panel_id, str(core_id)),
            ).fetchone():
                raise KeyError(f"{panel_id}/{core_id}")
            db.execute(
                """INSERT INTO o3_core_settings(panel_id,core_id,enabled,state,created_at,updated_at)
                   VALUES (?,?,?,?,?,?) ON CONFLICT(panel_id,core_id) DO UPDATE SET
                   enabled=excluded.enabled,state=excluded.state,updated_at=excluded.updated_at""",
                (panel_id, str(core_id), int(enabled), "enabling" if enabled else "disabling", now, now),
            )
        return self.core_o3_scope(panel_id, core_id)

    def finish_core_o3_change(self, panel_id: str, core_id: str, enabled: bool,
                              error: bool = False) -> dict[str, Any]:
        with self.connect() as db:
            db.execute(
                "UPDATE o3_core_settings SET state=?,updated_at=? WHERE panel_id=? AND core_id=?",
                ("error" if error else ("enabled" if enabled else "disabled"),
                 utc_now(), panel_id, str(core_id)),
            )
        return self.core_o3_scope(panel_id, core_id)

    def set_inbound_o3_enabled(self, panel_id: str, core_id: str, tag: str,
                               enabled: bool) -> dict[str, Any]:
        self.inbound_o3_scope(panel_id, core_id, tag)
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO o3_inbound_settings(panel_id,core_id,tag,enabled,state,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?) ON CONFLICT(panel_id,core_id,tag) DO UPDATE SET
                   enabled=excluded.enabled,state=excluded.state,updated_at=excluded.updated_at""",
                (panel_id, str(core_id), str(tag), int(enabled),
                 "enabling" if enabled else "disabling", now, now),
            )
        return self.inbound_o3_scope(panel_id, core_id, tag)

    def finish_inbound_o3_change(self, panel_id: str, core_id: str, tag: str,
                                 enabled: bool, error: bool = False) -> dict[str, Any]:
        with self.connect() as db:
            db.execute(
                """UPDATE o3_inbound_settings SET state=?,updated_at=?
                   WHERE panel_id=? AND core_id=? AND tag=?""",
                ("error" if error else ("enabled" if enabled else "disabled"),
                 utc_now(), panel_id, str(core_id), str(tag)),
            )
        return self.inbound_o3_scope(panel_id, core_id, tag)

    def managed_hosts_in_scope(self, panel_id: str, core_id: str | None = None,
                               tag: str | None = None) -> list[dict[str, Any]]:
        managed = self.managed_hosts()
        if not managed:
            return []
        if not self._has_table("scans"):
            return []
        with self.connect() as db:
            scan = db.execute(
                "SELECT id FROM scans WHERE status IN ('ok','degraded') ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if not scan:
                return []
            sql = (
                "SELECT DISTINCT h.host_id FROM inventory_hosts h JOIN inbounds i "
                "ON i.scan_id=h.scan_id AND i.panel_id=h.panel_id AND i.tag=h.inbound_tag "
                "WHERE h.scan_id=? AND h.panel_id=?"
            )
            args: list[Any] = [int(scan[0]), panel_id]
            if core_id is not None:
                sql += " AND i.core_id=?"
                args.append(str(core_id))
            if tag is not None:
                sql += " AND i.tag=?"
                args.append(str(tag))
            host_ids = {str(row[0]) for row in db.execute(sql, tuple(args))}
        return [row for row in managed if row["panel_id"] == panel_id and str(row["host_id"]) in host_ids]

    @staticmethod
    def _dns_values(data: dict[str, Any], old: sqlite3.Row | None) -> tuple[str | None, str | None, str | None]:
        old_provider = old["dns_provider"] if old else None
        old_account_id = old["dns_account_id"] if old else None
        old_token = old["dns_api_token"] if old else None
        if data.get("clear_dns_credentials"):
            return None, None, None
        if "dns_provider" not in data:
            return old_provider, old_account_id, old_token
        provider = str(data.get("dns_provider") or "").strip().lower() or None
        if provider is None:
            return None, None, None
        if provider != "cloudflare":
            raise ValueError(f"unsupported DNS provider: {provider}")
        account_id = str(data.get("dns_account_id", old_account_id) or "").strip()
        token = str(data.get("dns_api_token") or old_token or "").strip()
        if len(account_id) != 32 or any(char not in "0123456789abcdefABCDEF" for char in account_id):
            raise ValueError("Cloudflare account ID must be 32 hexadecimal characters")
        if not token:
            raise ValueError("Cloudflare API token is required")
        return provider, account_id, token

    def upsert_panel(self, data: dict[str, Any], panel_id: str | None = None) -> dict[str, Any]:
        pid = panel_id or str(data["id"])
        with self.connect() as db:
            old = db.execute("SELECT * FROM panel_registry WHERE panel_id=?", (pid,)).fetchone()
            panel_proxy_url = proxy_value(data, old["proxy_url"] if old else None)
            dns_provider, dns_account_id, dns_api_token = self._dns_values(data, old)
            panel_type = str(data.get("panel_type", old["panel_type"] if old else "managed")).strip().lower()
            if panel_type not in {"managed", "xui"}:
                raise ValueError("panel type must be managed or xui")
            external_target = str(data.get("external_target", old["external_target"] if old else "") or "").strip() or None
            raw_slot = data.get("external_slot", old["external_slot"] if old else None)
            external_slot = int(raw_slot) if raw_slot not in (None, "") else None
            xui_node_mode = str(data.get(
                "xui_node_mode", old["xui_node_mode"] if old else "external"
            ) or "external").strip().lower()
            if xui_node_mode not in {"external", "native-canary", "native"}:
                raise ValueError("3x-ui node mode must be external, native-canary, or native")
            old_xui_zone_ids = old["xui_node_zone_ids"] if old else None
            if "xui_node_zone_ids" in data:
                raw_xui_zone_ids = data.get("xui_node_zone_ids")
                if raw_xui_zone_ids in (None, ""):
                    normalized_xui_zone_ids: list[str] = []
                else:
                    if isinstance(raw_xui_zone_ids, str):
                        raw_xui_zone_ids = raw_xui_zone_ids.split(",")
                    if not isinstance(raw_xui_zone_ids, (list, tuple)):
                        raise ValueError("3x-ui node zone IDs must be a list")
                    normalized_xui_zone_ids = list(dict.fromkeys(
                        str(value).strip() for value in raw_xui_zone_ids
                        if str(value).strip()
                    ))
                xui_node_zone_ids = json.dumps(normalized_xui_zone_ids)
            else:
                xui_node_zone_ids = old_xui_zone_ids or json.dumps([])
                try:
                    normalized_xui_zone_ids = list(json.loads(xui_node_zone_ids))
                except (TypeError, json.JSONDecodeError):
                    normalized_xui_zone_ids = []
            old_core_ids = old["managed_core_ids"] if old else None
            if "managed_core_ids" in data:
                raw_core_ids = data.get("managed_core_ids")
                if raw_core_ids in (None, ""):
                    managed_core_ids = None
                else:
                    if isinstance(raw_core_ids, str):
                        raw_core_ids = raw_core_ids.split(",")
                    if not isinstance(raw_core_ids, (list, tuple)):
                        raise ValueError("managed core IDs must be a list")
                    normalized = [str(value).strip() for value in raw_core_ids if str(value).strip()]
                    managed_core_ids = json.dumps(list(dict.fromkeys(normalized)))
            else:
                managed_core_ids = old_core_ids
            old_version_host_id = old["version_host_id"] if old else None
            if "version_host_id" in data:
                version_host_id = str(data.get("version_host_id") or "").strip() or None
                if version_host_id is not None:
                    if not self._version_target_exists(db, pid, version_host_id):
                        raise ValueError("version target is not present in the latest panel inventory")
            else:
                version_host_id = old_version_host_id
            old_monitored_subscription = old["monitored_subscription_url"] if old else None
            if data.get("clear_monitored_subscription"):
                monitored_subscription_url = None
            elif "monitored_subscription_url" in data:
                monitored_subscription_url = (
                    str(data.get("monitored_subscription_url") or "").strip()
                    or old_monitored_subscription
                )
                if monitored_subscription_url and not monitored_subscription_url.startswith(("http://", "https://")):
                    raise ValueError("monitored subscription URL must use http or https")
            else:
                monitored_subscription_url = old_monitored_subscription
            if panel_type == "xui":
                if xui_node_mode in {"external", "native-canary"} and not external_target:
                    raise ValueError("external panels require a destination hostname or IPv4 address")
                if xui_node_mode in {"external", "native-canary"} and (
                    external_slot is None or not 0 <= external_slot <= 9
                ):
                    raise ValueError("external panel destination slot must be between 0 and 9")
                if xui_node_mode in {"native-canary", "native"}:
                    if not normalized_xui_zone_ids:
                        raise ValueError("native 3x-ui mode requires at least one physical zone")
                    placeholders = ",".join("?" for _ in normalized_xui_zone_ids)
                    selected_zones = db.execute(
                        f"""SELECT zone_id,role,enabled,cell_id,lifecycle_state
                            FROM o3_zones WHERE zone_id IN ({placeholders})""",
                        tuple(normalized_xui_zone_ids),
                    ).fetchall()
                    selected_by_id = {str(row["zone_id"]): row for row in selected_zones}
                    unavailable = [
                        zone_id for zone_id in normalized_xui_zone_ids
                        if zone_id not in selected_by_id
                        or selected_by_id[zone_id]["role"] != "physical"
                        or not bool(selected_by_id[zone_id]["enabled"])
                        or str(selected_by_id[zone_id]["lifecycle_state"] or "active") != "active"
                    ]
                    if unavailable:
                        raise ValueError(
                            "3x-ui workers require active physical zones: " + ", ".join(unavailable)
                        )
                    if old:
                        wrong_cell = [
                            zone_id for zone_id in normalized_xui_zone_ids
                            if str(selected_by_id[zone_id]["cell_id"] or "cell-1")
                            != str(old["o3_cell_id"] or "cell-1")
                        ]
                        if wrong_cell:
                            raise ValueError(
                                "3x-ui worker zones must belong to the panel cell: "
                                + ", ".join(wrong_cell)
                            )
                    if xui_node_mode == "native":
                        registered = {
                            str(row[0]) for row in db.execute(
                                f"""SELECT DISTINCT zone_id FROM o3_panel_node_registrations
                                    WHERE panel_id=? AND zone_id IN ({placeholders})""",
                                (pid, *normalized_xui_zone_ids),
                            ).fetchall()
                        }
                        missing = [
                            zone_id for zone_id in normalized_xui_zone_ids
                            if zone_id not in registered
                        ]
                        if missing:
                            raise ValueError(
                                "3x-ui workers must be registered before promotion: "
                                + ", ".join(missing)
                            )
                        current_rows = db.execute(
                            f"""SELECT zone_id,status,collected_at_ms,payload_json
                                FROM controller_zone_current
                                WHERE zone_id IN ({placeholders})""",
                            tuple(normalized_xui_zone_ids),
                        ).fetchall()
                        current_by_zone = {str(row["zone_id"]): row for row in current_rows}
                        unhealthy = []
                        now_ms = int(time.time() * 1000)
                        for zone_id in normalized_xui_zone_ids:
                            current = current_by_zone.get(zone_id)
                            if (current is None or current["status"] != "connected"
                                    or now_ms - int(current["collected_at_ms"] or 0) > 120_000):
                                unhealthy.append(zone_id)
                                continue
                            try:
                                payload = json.loads(current["payload_json"] or "{}")
                            except (TypeError, json.JSONDecodeError):
                                payload = {}
                            panel_status = next((
                                value for value in
                                ((payload.get("observability") or {}).get("panels") or [])
                                if str(value.get("panel_id") or "") == pid
                            ), {})
                            if (int(panel_status.get("running") or 0) < 1
                                    or int(panel_status.get("healthy") or 0) < 1
                                    or int(panel_status.get("missing") or 0) > 0):
                                unhealthy.append(zone_id)
                        if unhealthy:
                            raise ValueError(
                                "3x-ui workers must be online and healthy before promotion: "
                                + ", ".join(unhealthy)
                            )
            else:
                external_target = None
                external_slot = None
                xui_node_mode = "external"
                xui_node_zone_ids = json.dumps([])
            if old:
                values = {
                    "name": data.get("name", old["name"]), "base_url": data.get("base_url", old["base_url"]),
                    "username": data.get("username", old["username"]), "password": data.get("password", old["password"]),
                    "api_token": data.get("api_token", old["api_token"]), "verify_tls": int(data.get("verify_tls", old["verify_tls"])),
                    "timeout_seconds": float(data.get("timeout_seconds", old["timeout_seconds"])),
                }
                db.execute("""UPDATE panel_registry SET
                            name=?,base_url=?,username=?,password=?,api_token=?,
                            proxy_url=?,
                            dns_provider=?,dns_account_id=?,dns_api_token=?,
                            verify_tls=?,timeout_seconds=?,panel_type=?,external_target=?,external_slot=?,xui_node_mode=?,xui_node_zone_ids=?,managed_core_ids=?,version_host_id=?,monitored_subscription_url=?,
                            enabled=1,deleted=0,updated_at=?
                            WHERE panel_id=?""",
                           (values["name"], values["base_url"], values["username"], values["password"],
                            values["api_token"], panel_proxy_url, dns_provider, dns_account_id, dns_api_token,
                            values["verify_tls"], values["timeout_seconds"], panel_type,
                            external_target, external_slot, xui_node_mode, xui_node_zone_ids, managed_core_ids, version_host_id,
                            monitored_subscription_url, utc_now(), pid))
            else:
                number = int(db.execute(
                    "SELECT coalesce(max(panel_number),-1)+1 FROM panel_registry"
                ).fetchone()[0])
                placement = self._free_o3_placement(db)
                if placement is None:
                    raise ValueError("no free O3 cluster slots remain")
                cell_id, cluster_id, slot = placement
                now = utc_now()
                db.execute("""INSERT INTO panel_registry
                           (panel_id,short_id,panel_number,o3_slot,o3_cell_id,o3_cluster_id,o3_cluster_slot,
                            o3_enabled,o3_state,name,base_url,username,password,api_token,
                            proxy_url,dns_provider,dns_account_id,dns_api_token,verify_tls,timeout_seconds,
                            panel_type,external_target,external_slot,xui_node_mode,xui_node_zone_ids,managed_core_ids,version_host_id,
                            monitored_subscription_url,enabled,deleted,created_at,updated_at)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                           (pid, allocate_public_id(db, "panel_registry"), number, slot if cluster_id == "C" else None,
                            cell_id, cluster_id, slot, 1, "enabled", data["name"],
                            data["base_url"].rstrip("/"), data.get("username"), data.get("password"),
                            data.get("api_token"), panel_proxy_url, dns_provider, dns_account_id, dns_api_token,
                            int(data.get("verify_tls", True)), float(data.get("timeout_seconds", 15)),
                            panel_type, external_target, external_slot, xui_node_mode, xui_node_zone_ids, managed_core_ids, version_host_id,
                            monitored_subscription_url, 1, 0, now, now))
            if old_version_host_id != version_host_id:
                db.execute(
                    """INSERT INTO panel_version_state(panel_id,status,updated_at)
                       VALUES (?,'idle',?) ON CONFLICT(panel_id) DO UPDATE SET
                       pending_since_ms=NULL,last_change_at_ms=NULL,due_at_ms=NULL,
                       status='idle',reason=NULL,trigger_scan_id=NULL,
                       last_acknowledged_scan_id=NULL,last_bumped_at_ms=NULL,
                       last_version=NULL,last_error=NULL,
                       updated_at=excluded.updated_at""",
                    (pid, utc_now()),
                )
            row = db.execute("SELECT * FROM panel_registry WHERE panel_id=?", (pid,)).fetchone()
        return self._public_panel(row)

    def delete_panel(self, panel_id: str) -> None:
        with self.connect() as db:
            db.execute("UPDATE panel_registry SET enabled=0,deleted=1,updated_at=? WHERE panel_id=?", (utc_now(), panel_id))

    def panel_number(self, panel_id: str) -> int:
        with self.connect() as db:
            row = db.execute("SELECT panel_number FROM panel_registry WHERE panel_id=?", (panel_id,)).fetchone()
        if not row:
            raise KeyError(panel_id)
        return int(row[0])

    def release_container_allocations(self, zone_id: str, names: list[str]) -> None:
        if not names:
            return
        with self.connect() as db:
            placeholders = ",".join("?" for _ in names)
            # The table is created lazily by the physical-state compiler.
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='container_ip_allocations'"
            ).fetchone():
                return
            db.execute(
                f"DELETE FROM container_ip_allocations WHERE zone_id=? AND container_name IN ({placeholders})",
                (zone_id, *names),
            )

    def _inbound_number(self, db: sqlite3.Connection, panel_id: str, core_id: str, tag: str) -> int:
        row = db.execute("SELECT inbound_number FROM inbound_registry WHERE panel_id=? AND core_id=? AND tag=?", (panel_id, core_id, tag)).fetchone()
        if row:
            return int(row[0])
        used = {int(r[0]) for r in db.execute("SELECT inbound_number FROM inbound_registry WHERE panel_id=?", (panel_id,))}
        number = next((n for n in range(100) if n not in used), None)
        if number is None:
            raise ValueError(f"no free inbound numbers remain for {panel_id}")
        now = utc_now()
        db.execute("INSERT INTO inbound_registry VALUES (?,?,?,?,?,?)", (panel_id, core_id, tag, number, now, now))
        return number

    def inbound_number(self, panel_id: str, core_id: str, tag: str) -> int:
        with self.connect() as db:
            return self._inbound_number(db, panel_id, core_id, tag)

    def begin_scan(self, *, _db: Any = None) -> int:
        with (nullcontext(_db) if _db is not None else self.connect()) as db:
            cursor = db.execute("INSERT INTO scans(started_at,status) VALUES (?,?)", (utc_now(), "running"))
            return int(cursor.lastrowid)

    def recover_interrupted_scans(self) -> int:
        """Close scan rows whose owning controller process no longer exists."""
        with self.connect() as db:
            if not db.execute(
                "SELECT 1 FROM information_schema.tables "
                "WHERE table_schema=current_schema() AND table_name='scans'"
            ).fetchone():
                return 0
            return int(db.execute(
                """UPDATE scans SET finished_at=?,status='failed',
                   error=coalesce(error,'controller restarted during inventory scan')
                   WHERE status='running' AND finished_at IS NULL""",
                (utc_now(),),
            ).rowcount)

    def seed_scan_from_latest(self, scan_id: int, *, exclude_panel_id: str | None,
                              _db: Any = None) -> int | None:
        """Copy unaffected inventory into a targeted scan generation.

        A manual revision only needs a fresh read of its own panel.  Retaining
        the latest completed rows for every other panel keeps the generation
        structurally complete, so normal change detection and routing logic do
        not mistake an intentionally narrow scan for mass inventory removal.
        """
        tables = (
            "panel_snapshots", "nodes", "inbounds",
            "egress_outbounds", "egress_targets", "inbound_egress_bindings",
        )
        with (nullcontext(_db) if _db is not None else self.connect()) as db:
            if _db is None:
                host_inventory.serialize_writes(db, postgres=self.is_postgres)
            previous_id = host_inventory.previous_scan(db, scan_id)
            if previous_id is None:
                return None
            if host_inventory.writes_deltas(db, postgres=self.is_postgres):
                host_inventory.carry(db, scan_id, previous_id, exclude_panel_id)
            else:
                statement = """
                    INSERT INTO hosts(scan_id,panel_id,host_id,remark,address,port,inbound_tag,payload)
                    SELECT ?,panel_id,host_id,remark,address,port,inbound_tag,payload
                    FROM inventory_hosts WHERE scan_id=?
                """
                if exclude_panel_id is None:
                    db.execute(statement, (scan_id, previous_id))
                else:
                    db.execute(statement + " AND panel_id<>?",
                               (scan_id, previous_id, exclude_panel_id))
            for table in tables:
                columns = [str(row["name"]) for row in db.execute(
                    f"PRAGMA table_info({table})"
                )]
                if "scan_id" not in columns or "panel_id" not in columns:
                    continue
                projection = ",".join(
                    "?" if column == "scan_id" else column for column in columns
                )
                statement = (f"INSERT INTO {table} ({','.join(columns)}) "
                             f"SELECT {projection} FROM {table} WHERE scan_id=?")
                if exclude_panel_id is None:
                    db.execute(statement, (scan_id, previous_id))
                else:
                    db.execute(statement + " AND panel_id<>?", (scan_id, previous_id, exclude_panel_id))
            return previous_id

    @staticmethod
    def _schedule_version_bump_db(db: sqlite3.Connection, panel_id: str, reason: str,
                                  scan_id: int | None = None,
                                  debounce_seconds: int = 120) -> bool:
        configured = db.execute(
            """SELECT 1 FROM panel_registry WHERE panel_id=? AND version_host_id IS NOT NULL
               AND enabled=1 AND deleted=0""", (panel_id,),
        ).fetchone()
        if not configured:
            return False
        now_ms = int(time.time() * 1000)
        due_ms = now_ms + int(debounce_seconds) * 1000
        db.execute(
            """INSERT INTO panel_version_state
               (panel_id,pending_since_ms,last_change_at_ms,due_at_ms,status,reason,
                trigger_scan_id,updated_at)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(panel_id) DO UPDATE SET
                pending_since_ms=coalesce(panel_version_state.pending_since_ms,excluded.pending_since_ms),
                last_change_at_ms=excluded.last_change_at_ms,due_at_ms=excluded.due_at_ms,
                status='pending',reason=excluded.reason,trigger_scan_id=excluded.trigger_scan_id,
                last_error=NULL,updated_at=excluded.updated_at""",
            (panel_id, now_ms, now_ms, due_ms, "pending", reason, scan_id, utc_now()),
        )
        return True

    def schedule_version_bump(self, panel_id: str, reason: str,
                              scan_id: int | None = None,
                              debounce_seconds: int = 120) -> bool:
        with self.connect() as db:
            return self._schedule_version_bump_db(
                db, panel_id, reason, scan_id, debounce_seconds
            )

    def claim_due_version_bumps(self, now_ms: int | None = None,
                                limit: int = 10,
                                panel_id: str | None = None) -> list[dict[str, Any]]:
        current = int(now_ms if now_ms is not None else time.time() * 1000)
        claimed: list[dict[str, Any]] = []
        with self.connect() as db:
            panel_filter = " AND s.panel_id=?" if panel_id is not None else ""
            parameters: tuple[Any, ...] = (
                (current, str(panel_id), int(limit)) if panel_id is not None
                else (current, int(limit))
            )
            rows = db.execute(
                f"""SELECT s.*,p.version_host_id FROM panel_version_state s
                   JOIN panel_registry p ON p.panel_id=s.panel_id
                   WHERE s.status IN ('pending','error') AND s.due_at_ms<=?
                     AND p.version_host_id IS NOT NULL AND p.enabled=1 AND p.deleted=0
                     {panel_filter}
                   ORDER BY s.due_at_ms LIMIT ?""",
                parameters,
            ).fetchall()
            for row in rows:
                changed = db.execute(
                    """UPDATE panel_version_state SET status='applying',updated_at=?
                       WHERE panel_id=? AND last_change_at_ms=?
                         AND status IN ('pending','error')""",
                    (utc_now(), row["panel_id"], row["last_change_at_ms"]),
                ).rowcount
                if changed:
                    claimed.append(dict(row))
        return claimed

    def complete_version_bump(self, panel_id: str, expected_change_ms: int,
                              version: str) -> bool:
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            return bool(db.execute(
                """UPDATE panel_version_state SET pending_since_ms=NULL,due_at_ms=NULL,
                   status='idle',reason=NULL,trigger_scan_id=NULL,last_bumped_at_ms=?,
                   last_acknowledged_scan_id=coalesce(
                       trigger_scan_id,last_acknowledged_scan_id
                   ),
                   last_version=?,last_error=NULL,updated_at=?
                   WHERE panel_id=? AND last_change_at_ms=? AND status='applying'""",
                (now_ms, version, utc_now(), panel_id, int(expected_change_ms)),
            ).rowcount)

    def fail_version_bump(self, panel_id: str, expected_change_ms: int,
                          error: str, retry_seconds: int = 60) -> bool:
        due_ms = int(time.time() * 1000) + int(retry_seconds) * 1000
        with self.connect() as db:
            return bool(db.execute(
                """UPDATE panel_version_state SET status='error',due_at_ms=?,last_error=?,updated_at=?
                   WHERE panel_id=? AND last_change_at_ms=? AND status='applying'""",
                (due_ms, str(error)[:1000], utc_now(), panel_id, int(expected_change_ms)),
            ).rowcount)

    def suspend_version_bump(self, panel_id: str, expected_change_ms: int,
                             reason: str) -> bool:
        """Stop retrying a revision that requires operator configuration."""
        with self.connect() as db:
            return bool(db.execute(
                """UPDATE panel_version_state SET status='blocked',due_at_ms=NULL,
                   last_error=?,updated_at=?
                   WHERE panel_id=? AND last_change_at_ms=? AND status='applying'""",
                (str(reason)[:1000], utc_now(), panel_id, int(expected_change_ms)),
            ).rowcount)

    def version_event_changes(self, panel_id: str, through_scan_id: int | None,
                              reason: str | None = None) -> list[str]:
        """Describe changes not covered by the panel's previous revision."""
        with self.connect() as db:
            state = db.execute(
                "SELECT last_acknowledged_scan_id FROM panel_version_state WHERE panel_id=?",
                (panel_id,),
            ).fetchone()
            acknowledged = int(state[0]) if state and state[0] is not None else 0
            if through_scan_id is None:
                rows: list[sqlite3.Row] = []
            else:
                rows = db.execute(
                    """SELECT scan_id,kind,action,resource_id FROM changes
                       WHERE panel_id=? AND scan_id>? AND scan_id<=?
                         AND kind IN ('host','inbound')
                       ORDER BY scan_id,id LIMIT 100""",
                    (panel_id, acknowledged, int(through_scan_id)),
                ).fetchall()
        changes = [
            f"{row['action']} {row['kind']} {str(row['resource_id']).split(':', 1)[-1]}"
            for row in rows
        ]
        clean_reason = str(reason or "").strip()
        if clean_reason and not clean_reason.startswith("inventory scan"):
            changes.append(clean_reason)
        return list(dict.fromkeys(changes))

    def backend_version_state(self, panel_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM panel_backend_version_state WHERE panel_id=?",
                (panel_id,),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        for key in ("observed_snapshot", "applied_snapshot"):
            try:
                item[key] = json.loads(item[key] or "{}")
            except json.JSONDecodeError:
                item[key] = {}
        return item

    def observe_backend_version(self, panel_id: str, fingerprint: str,
                                snapshot: dict[str, Any],
                                debounce_seconds: int = 120) -> str:
        """Persist an effective backend state and debounce only real changes."""
        now_ms = int(time.time() * 1000)
        encoded = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
        with self.connect() as db:
            panel = db.execute(
                """SELECT 1 FROM panel_registry
                   WHERE panel_id=? AND enabled=1 AND deleted=0 AND o3_enabled=1""",
                (panel_id,),
            ).fetchone()
            if not panel:
                return "disabled"
            old = db.execute(
                "SELECT * FROM panel_backend_version_state WHERE panel_id=?",
                (panel_id,),
            ).fetchone()
            if old is None:
                db.execute(
                    """INSERT INTO panel_backend_version_state
                       (panel_id,observed_fingerprint,applied_fingerprint,
                        observed_snapshot,applied_snapshot,status,last_version,updated_at)
                       VALUES (?,?,?,?,?,'idle','v1.0',?)""",
                    (panel_id, fingerprint, fingerprint, encoded, encoded, utc_now()),
                )
                return "baseline"
            try:
                applied_snapshot = json.loads(old["applied_snapshot"] or "{}")
            except json.JSONDecodeError:
                applied_snapshot = {}
            # Fingerprint schema changes describe controller semantics, not a
            # live infrastructure release. Adopt the new representation as a
            # silent baseline so deployments cannot emit mass false updates.
            if applied_snapshot.get("schema") != snapshot.get("schema"):
                db.execute(
                    """UPDATE panel_backend_version_state SET
                       observed_fingerprint=?,applied_fingerprint=?,
                       observed_snapshot=?,applied_snapshot=?,pending_since_ms=NULL,
                       last_change_at_ms=NULL,due_at_ms=NULL,status='idle',last_error=NULL,
                       updated_at=? WHERE panel_id=?""",
                    (fingerprint, fingerprint, encoded, encoded, utc_now(), panel_id),
                )
                return "rebaseline"
            if str(old["observed_fingerprint"] or "") == fingerprint:
                return str(old["status"] or "idle")
            if str(old["applied_fingerprint"] or "") == fingerprint:
                db.execute(
                    """UPDATE panel_backend_version_state SET
                       observed_fingerprint=?,observed_snapshot=?,pending_since_ms=NULL,
                       last_change_at_ms=NULL,due_at_ms=NULL,status='idle',last_error=NULL,
                       updated_at=? WHERE panel_id=?""",
                    (fingerprint, encoded, utc_now(), panel_id),
                )
                return "reverted"
            due_ms = now_ms + max(0, int(debounce_seconds)) * 1000
            db.execute(
                """UPDATE panel_backend_version_state SET
                   observed_fingerprint=?,observed_snapshot=?,
                   pending_since_ms=coalesce(pending_since_ms,?),last_change_at_ms=?,
                   due_at_ms=?,status='pending',last_error=NULL,updated_at=?
                   WHERE panel_id=?""",
                (fingerprint, encoded, now_ms, now_ms, due_ms, utc_now(), panel_id),
            )
        return "pending"

    def claim_due_backend_versions(self, now_ms: int | None = None,
                                   limit: int = 20) -> list[dict[str, Any]]:
        current = int(now_ms if now_ms is not None else time.time() * 1000)
        claimed: list[dict[str, Any]] = []
        with self.connect() as db:
            rows = db.execute(
                """SELECT s.*,p.name AS panel_name FROM panel_backend_version_state s
                   JOIN panel_registry p ON p.panel_id=s.panel_id
                   WHERE s.status IN ('pending','error') AND s.due_at_ms<=?
                     AND p.enabled=1 AND p.deleted=0 AND p.o3_enabled=1
                   ORDER BY s.due_at_ms LIMIT ?""",
                (current, int(limit)),
            ).fetchall()
            for row in rows:
                changed = db.execute(
                    """UPDATE panel_backend_version_state SET status='applying',updated_at=?
                       WHERE panel_id=? AND last_change_at_ms=?
                         AND status IN ('pending','error')""",
                    (utc_now(), row["panel_id"], row["last_change_at_ms"]),
                ).rowcount
                if changed:
                    item = dict(row)
                    for key in ("observed_snapshot", "applied_snapshot"):
                        try:
                            item[key] = json.loads(item[key] or "{}")
                        except json.JSONDecodeError:
                            item[key] = {}
                    claimed.append(item)
        return claimed

    def complete_backend_version(self, panel_id: str, expected_change_ms: int,
                                 version: str) -> bool:
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            return bool(db.execute(
                """UPDATE panel_backend_version_state SET
                   applied_fingerprint=observed_fingerprint,
                   applied_snapshot=observed_snapshot,pending_since_ms=NULL,due_at_ms=NULL,
                   status='idle',last_bumped_at_ms=?,last_version=?,last_error=NULL,updated_at=?
                   WHERE panel_id=? AND last_change_at_ms=? AND status='applying'""",
                (now_ms, version, utc_now(), panel_id, int(expected_change_ms)),
            ).rowcount)

    def fail_backend_version(self, panel_id: str, expected_change_ms: int,
                             error: str, retry_seconds: int = 60) -> bool:
        due_ms = int(time.time() * 1000) + int(retry_seconds) * 1000
        with self.connect() as db:
            return bool(db.execute(
                """UPDATE panel_backend_version_state SET status='error',due_at_ms=?,
                   last_error=?,updated_at=? WHERE panel_id=? AND last_change_at_ms=?
                   AND status='applying'""",
                (due_ms, str(error)[:1000], utc_now(), panel_id, int(expected_change_ms)),
            ).rowcount)

    @staticmethod
    def _public_notification_destination(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        item = dict(row)
        secret = item.pop("secret", "")
        item["token_configured"] = bool(secret)
        item["enabled"] = bool(item.get("enabled"))
        item["event_scope"] = {
            "*": "all",
            "subscription.version.updated": "subscription",
            "backend.provision.updated": "backend",
            "system.*": "system",
        }.get(str(item.get("event_type") or ""), "subscription")
        try:
            item["config"] = json.loads(item.pop("config_json", "{}") or "{}")
        except json.JSONDecodeError:
            item["config"] = {}
        item["message_thread_id"] = item["config"].get("message_thread_id")
        return item

    def enqueue_reconciliation(self, work_key: str, kind: str, *,
                               scope_type: str, scope_id: str,
                               trigger: str, payload: dict[str, Any] | None = None,
                               reason: str | None = None, priority: int = 0,
                               max_attempts: int = 5,
                               depends_on: list[str] | None = None,
                               lane: str | None = None,
                               exclusion_key: str | None = None) -> dict[str, Any]:
        """Persist and coalesce desired reconciliation work by stable key.

        Enqueuing while a worker owns the key increments its generation. The
        worker can finish its current snapshot, but completion atomically puts
        the key back into pending state so the newer desired state is not lost.
        """
        key = str(work_key).strip()
        if not key:
            raise ValueError("reconciliation work_key is required")
        selected_lane = str(lane or reconciliation_lane(kind))
        if selected_lane not in RECONCILIATION_LANES:
            raise ValueError(f"invalid reconciliation lane: {selected_lane}")
        selected_exclusion = str(
            exclusion_key or f"{scope_type}:{scope_id}"
        ).strip()
        if not selected_exclusion:
            raise ValueError("reconciliation exclusion_key is required")
        now, now_ms = utc_now(), int(time.time() * 1000)
        with self.connect() as db:
            automatic_repair = kind == "panel.node-repair" and trigger == "panel.node-health"
            if automatic_repair:
                if self.is_postgres:
                    db.execute("SELECT pg_advisory_xact_lock(hashtext(?))", (key,))
                else:
                    db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT * FROM reconciliation_jobs WHERE work_key=?", (key,)
            ).fetchone()
            merged_payload = dict(payload or {})
            if automatic_repair and existing:
                previous = json.loads(existing["payload_json"] or "{}")
                evidence = merged_payload.get("repair_evidence")
                if (existing["status"] in {"pending", "running"} or not evidence
                        or previous.get("repair_evidence") == evidence):
                    return self._reconciliation_job(existing)
            reasons: list[str] = []
            active_existing = bool(
                existing and str(existing["status"]) in {"pending", "running"}
            )
            if active_existing:
                try:
                    previous = json.loads(existing["payload_json"] or "{}")
                    if isinstance(previous, dict):
                        incoming = merged_payload
                        merged_payload = {**previous, **incoming}
                        # Provider-scoped jobs coalesce many resource signals.
                        # Preserve every requested owner instead of allowing
                        # the latest heartbeat to replace the previous list.
                        for name, value in incoming.items():
                            if (name.endswith("_ids") or name.endswith("_numbers")) \
                                    and isinstance(value, list):
                                prior = previous.get(name)
                                prior = prior if isinstance(prior, list) else []
                                merged_payload[name] = sorted(
                                    {*prior, *value}, key=lambda item: str(item)
                                )
                except json.JSONDecodeError:
                    pass
                try:
                    reasons = list(json.loads(existing["reasons_json"] or "[]"))
                except (json.JSONDecodeError, TypeError):
                    reasons = []
            if reason and str(reason) not in reasons:
                reasons.append(str(reason))
            reasons = reasons[-20:]
            dependencies = sorted({str(value) for value in depends_on or [] if str(value)})
            if existing:
                running = str(existing["status"]) == "running"
                # A heartbeat can observe the same stale agent state many
                # times while its reconciliation is still in flight.  Such
                # duplicate evidence may enrich reasons or raise priority,
                # but it is not a newer desired state.  Incrementing the
                # generation for every duplicate prevents the current claim
                # from ever completing and can starve unrelated panel jobs.
                try:
                    existing_payload = json.loads(existing["payload_json"] or "{}")
                except json.JSONDecodeError:
                    existing_payload = {}
                try:
                    existing_dependencies = sorted(
                        str(value) for value in
                        json.loads(existing["depends_on_json"] or "[]")
                    )
                except (json.JSONDecodeError, TypeError):
                    existing_dependencies = []
                desired_changed = not active_existing or any((
                    str(existing["kind"]) != str(kind),
                    str(existing["scope_type"]) != str(scope_type),
                    str(existing["scope_id"]) != str(scope_id),
                    existing_payload != redact(merged_payload),
                    existing_dependencies != dependencies,
                ))
                db.execute(
                    """UPDATE reconciliation_jobs SET kind=?,lane=?,scope_type=?,scope_id=?,
                       trigger=?,payload_json=?,reasons_json=?,depends_on_json=?,exclusion_key=?,
                       status=?,generation=generation+?,priority=max(priority,?),
                       attempts=CASE WHEN status='running' THEN attempts ELSE 0 END,
                       max_attempts=?,available_at_ms=?,updated_at=?,finished_at=NULL,
                       error=NULL,cancelled_at=NULL,
                       checkpoint_json=CASE WHEN status IN ('pending','running')
                         THEN checkpoint_json ELSE '{}' END,
                       phase=CASE WHEN status IN ('pending','running') THEN phase ELSE NULL END
                       WHERE work_key=?""",
                    (str(kind), selected_lane, str(scope_type), str(scope_id), str(trigger),
                     json.dumps(redact(merged_payload), ensure_ascii=False),
                     json.dumps(reasons, ensure_ascii=False),
                     json.dumps(dependencies, ensure_ascii=False),
                     selected_exclusion,
                     "running" if running else "pending", int(desired_changed),
                     int(priority),
                     max(1, int(max_attempts)), now_ms, now, key),
                )
            else:
                db.execute(
                    """INSERT INTO reconciliation_jobs
                       (work_key,kind,lane,scope_type,scope_id,trigger,payload_json,
                        reasons_json,depends_on_json,exclusion_key,status,generation,priority,attempts,max_attempts,
                        available_at_ms,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,'pending',1,?,0,?,?,?,?)""",
                    (key, str(kind), selected_lane, str(scope_type), str(scope_id), str(trigger),
                     json.dumps(redact(merged_payload), ensure_ascii=False),
                     json.dumps(reasons, ensure_ascii=False),
                     json.dumps(dependencies, ensure_ascii=False), selected_exclusion,
                     int(priority),
                     max(1, int(max_attempts)), now_ms, now, now),
                )
            row = db.execute(
                "SELECT * FROM reconciliation_jobs WHERE work_key=?", (key,)
            ).fetchone()
        return self._reconciliation_job(row)

    @staticmethod
    def _reconciliation_job(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        for source, target, fallback in (
            ("payload_json", "payload", {}), ("reasons_json", "reasons", []),
            ("depends_on_json", "depends_on", []),
            ("checkpoint_json", "checkpoint", {}),
        ):
            try:
                item[target] = json.loads(item.pop(source) or json.dumps(fallback))
            except json.JSONDecodeError:
                item[target] = fallback
        return item

    def claim_reconciliation_job(self, lane: str | None = None, *,
                                 owner: str | None = None) -> dict[str, Any] | None:
        if lane is not None and lane not in RECONCILIATION_LANES:
            raise ValueError(f"invalid reconciliation lane: {lane}")
        now, now_ms = utc_now(), int(time.time() * 1000)
        db = self.connect()
        try:
            expired = db.execute(
                """SELECT 1 FROM reconciliation_jobs WHERE status='running'
                   AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms<? LIMIT 1""",
                (now_ms,),
            ).fetchone()
            if expired:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """UPDATE reconciliation_jobs SET status='pending',available_at_ms=?,
                       updated_at=?,claimed_at=NULL,error='job lease expired',
                       claim_token=NULL,claim_owner=NULL,last_lease_renewed_at_ms=NULL
                       WHERE status='running' AND lease_expires_at_ms IS NOT NULL
                         AND lease_expires_at_ms<?""",
                    (now_ms, now, now_ms),
                )
                db.commit()
            # Idle polling must not take SQLite's only writer lock. Acquire an
            # immediate transaction only after a read observes eligible work.
            lane_sql = " AND pending.lane=?" if lane is not None else ""
            candidate_params: tuple[Any, ...] = (
                (now_ms, lane, now_ms - 300_000) if lane is not None
                else (now_ms, now_ms - 300_000)
            )
            repair_capacity = """ AND (pending.kind<>'panel.node-repair'
                OR pending.trigger<>'panel.node-health' OR (
                    SELECT count(*) FROM reconciliation_jobs
                    WHERE kind='panel.node-repair' AND trigger='panel.node-health'
                      AND status='running') < 2) """
            candidates = db.execute(
                """SELECT pending.work_key,pending.depends_on_json
                   FROM reconciliation_jobs AS pending
                   WHERE pending.status='pending' AND pending.available_at_ms<=?"""
                + lane_sql + repair_capacity + """
                   AND NOT EXISTS (
                     SELECT 1 FROM reconciliation_jobs AS active
                     WHERE active.status='running'
                       AND active.exclusion_key=pending.exclusion_key
                   )
                   ORDER BY CASE WHEN pending.available_at_ms<=? THEN 1 ELSE 0 END DESC,
                            pending.priority DESC,pending.available_at_ms,
                            pending.updated_at LIMIT 20""",
                candidate_params,
            ).fetchall()
            candidate = None
            for value in candidates:
                try:
                    dependencies = json.loads(value["depends_on_json"] or "[]")
                except json.JSONDecodeError:
                    dependencies = []
                states = []
                for key in dependencies:
                    dependency = db.execute(
                        "SELECT status FROM reconciliation_jobs WHERE work_key=?",
                        (str(key),),
                    ).fetchone()
                    states.append(str(dependency["status"]) if dependency else "missing")
                terminal = [
                    f"{key}:{state}" for key, state in zip(dependencies, states)
                    if state in {"dead", "cancelled", "missing", "blocked"}
                ]
                if terminal:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute(
                        """UPDATE reconciliation_jobs SET status='blocked',updated_at=?,
                           finished_at=?,error=? WHERE work_key=? AND status='pending'""",
                        (now, now, "dependency unavailable: " + ", ".join(terminal),
                         str(value["work_key"])),
                    )
                    db.commit()
                    continue
                if all(state == "succeeded" for state in states):
                    candidate = value
                    break
            if candidate is None:
                return None
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT * FROM reconciliation_jobs
                   WHERE work_key=? AND status='pending' AND available_at_ms<=?""",
                (str(candidate["work_key"]), now_ms),
            ).fetchone()
            if row is None:
                db.commit()
                return None
            if row["kind"] == "panel.node-repair" and row["trigger"] == "panel.node-health":
                if self.is_postgres:
                    db.execute("SELECT pg_advisory_xact_lock(hashtext('automatic-panel-repair-claims'))")
                running = db.execute("""SELECT count(*) AS n FROM reconciliation_jobs
                    WHERE kind='panel.node-repair' AND trigger='panel.node-health'
                      AND status='running'""").fetchone()
                if running["n"] >= 2:
                    db.commit()
                    return None
            generation = int(row["generation"])
            claim_token = secrets.token_urlsafe(24)
            claim_owner = str(owner or f"pid:{os.getpid()}")[:200]
            updated = db.execute(
                """UPDATE reconciliation_jobs SET status='running',
                   claimed_generation=?,attempts=attempts+1,claimed_at=?,
                   updated_at=?,operation_id=NULL,error=NULL,lease_expires_at_ms=?,
                   claim_token=?,claim_owner=?,lease_epoch=lease_epoch+1,
                   last_lease_renewed_at_ms=?
                   WHERE work_key=? AND status='pending'""",
                (generation, now, now, now_ms + 15 * 60 * 1000,
                 claim_token, claim_owner, now_ms, row["work_key"]),
            )
            if not updated.rowcount:
                db.commit()
                return None
            claimed = db.execute(
                "SELECT * FROM reconciliation_jobs WHERE work_key=?",
                (row["work_key"],),
            ).fetchone()
            db.commit()
            return self._reconciliation_job(claimed)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def attach_reconciliation_operation(self, work_key: str,
                                        operation_id: str, *,
                                        claim_token: str,
                                        lease_epoch: int) -> None:
        with self.connect() as db:
            cursor = db.execute(
                """UPDATE reconciliation_jobs SET operation_id=?,updated_at=?
                   WHERE work_key=? AND status='running' AND claim_token=?
                     AND lease_epoch=?""",
                (str(operation_id), utc_now(), str(work_key), str(claim_token),
                 int(lease_epoch)),
            )
            if not cursor.rowcount:
                raise LostJobLease(f"reconciliation lease lost for {work_key}")

    def finish_reconciliation_job(self, work_key: str, claimed_generation: int,
                                  *, claim_token: str, lease_epoch: int,
                                  error: str | None = None,
                                  transient_retry_ms: int | None = None) -> str:
        """Finish one claim, preserving events coalesced during execution."""
        now, now_ms = utc_now(), int(time.time() * 1000)
        with self.connect() as db:
            row = db.execute(
                """SELECT * FROM reconciliation_jobs WHERE work_key=?
                   AND status='running' AND claim_token=? AND lease_epoch=?""",
                (str(work_key), str(claim_token), int(lease_epoch)),
            ).fetchone()
            if not row:
                raise LostJobLease(f"reconciliation lease lost for {work_key}")
            changed = int(row["generation"]) > int(claimed_generation)
            if transient_retry_ms is not None and not changed:
                status = "pending"
                available = now_ms + max(250, int(transient_retry_ms))
                attempts = max(0, int(row["attempts"]) - 1)
                final_error = str(error or "transient external conflict")[:2000]
                finished = None
            elif error is None and not changed:
                status, available, attempts, final_error = "succeeded", now_ms, 0, None
                finished = now
            elif changed:
                status, available, attempts, final_error = "pending", now_ms, 0, None
                finished = None
            else:
                attempts = int(row["attempts"])
                maximum = int(row["max_attempts"])
                if attempts >= maximum:
                    status, available, finished = "dead", now_ms, now
                else:
                    status, finished = "pending", None
                    delay = min(300, 5 * (3 ** max(0, attempts - 1)))
                    available = now_ms + delay * 1000
                final_error = str(error)[:2000]
            cursor = db.execute(
                """UPDATE reconciliation_jobs SET status=?,available_at_ms=?,
                   attempts=?,updated_at=?,finished_at=?,error=?,lease_expires_at_ms=NULL,
                   claim_token=NULL,claim_owner=NULL,last_lease_renewed_at_ms=NULL
                   WHERE work_key=? AND status='running' AND claim_token=?
                     AND lease_epoch=?""",
                (status, available, attempts, now, finished, final_error, str(work_key),
                 str(claim_token), int(lease_epoch)),
            )
            if not cursor.rowcount:
                raise LostJobLease(f"reconciliation lease lost for {work_key}")
        return status

    def checkpoint_reconciliation_job(self, work_key: str, phase: str,
                                      checkpoint: dict[str, Any], *,
                                      claim_token: str, lease_epoch: int) -> None:
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            cursor = db.execute(
                """UPDATE reconciliation_jobs SET phase=?,checkpoint_json=?,updated_at=?,
                   lease_expires_at_ms=?,last_lease_renewed_at_ms=?
                   WHERE work_key=? AND status='running' AND claim_token=?
                     AND lease_epoch=?""",
                (str(phase), json.dumps(redact(checkpoint), ensure_ascii=False), utc_now(),
                 now_ms + 15 * 60 * 1000, now_ms, str(work_key), str(claim_token),
                 int(lease_epoch)),
            )
            if not cursor.rowcount:
                raise LostJobLease(f"reconciliation lease lost for {work_key}")

    def renew_reconciliation_job_lease(self, work_key: str, *,
                                        claim_token: str, lease_epoch: int) -> None:
        """Extend a live job lease without changing its visible checkpoint.

        Reconciliation can legitimately spend many minutes waiting for an
        agent, provider, or staged container drain.  Correctness must not rely
        on every individual implementation remembering to call checkpoint().
        The worker loop owns this lightweight heartbeat for the whole claim.
        """
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            cursor = db.execute(
                """UPDATE reconciliation_jobs SET lease_expires_at_ms=?,
                   last_lease_renewed_at_ms=?,updated_at=?
                   WHERE work_key=? AND status='running' AND claim_token=?
                     AND lease_epoch=?""",
                (now_ms + 15 * 60 * 1000, now_ms, utc_now(), str(work_key),
                 str(claim_token), int(lease_epoch)),
            )
            if not cursor.rowcount:
                raise LostJobLease(f"reconciliation lease lost for {work_key}")

    def cancel_reconciliation_job(self, work_key: str) -> dict[str, Any]:
        now = utc_now()
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM reconciliation_jobs WHERE work_key=?", (str(work_key),)
            ).fetchone()
            if row is None:
                raise KeyError(work_key)
            if str(row["status"]) == "running":
                # A running job may already have staged an agent/DNS/provider
                # mutation. Marking it cancelled would only hide that fact;
                # it cannot safely interrupt the external side effect. Let the
                # bounded operation finish and use retry/rollback afterwards.
                raise ValueError("running jobs cannot be cancelled safely")
            db.execute(
                """UPDATE reconciliation_jobs SET status='cancelled',cancelled_at=?,
                   finished_at=?,updated_at=?,lease_expires_at_ms=NULL,
                   error='cancelled by operator' WHERE work_key=?""",
                (now, now, now, str(work_key)),
            )
            updated = db.execute(
                "SELECT * FROM reconciliation_jobs WHERE work_key=?", (str(work_key),)
            ).fetchone()
        return self._reconciliation_job(updated)

    def retry_reconciliation_job(self, work_key: str) -> dict[str, Any]:
        now, now_ms = utc_now(), int(time.time() * 1000)
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM reconciliation_jobs WHERE work_key=?", (str(work_key),)
            ).fetchone()
            if row is None:
                raise KeyError(work_key)
            if str(row["status"]) == "running":
                raise ValueError("running jobs cannot be retried")
            payload = json.loads(row["payload_json"] or "{}")
            if row["kind"] == "panel.node-repair":
                payload["deadline_at_ms"] = now_ms + 10 * 60_000
            db.execute(
                """UPDATE reconciliation_jobs SET status='pending',attempts=0,
                   trigger=CASE WHEN kind='panel.node-repair' THEN 'operator.retry' ELSE trigger END,
                   payload_json=?,
                   available_at_ms=?,updated_at=?,finished_at=NULL,cancelled_at=NULL,
                   error=NULL,lease_expires_at_ms=NULL WHERE work_key=?""",
                (json.dumps(payload, ensure_ascii=False), now_ms, now, str(work_key)),
            )
            # A repaired prerequisite makes directly dependent jobs eligible
            # again without requiring the operator to discover and retry each.
            db.execute(
                """UPDATE reconciliation_jobs SET status='pending',available_at_ms=?,
                   updated_at=?,finished_at=NULL,error=NULL
                   WHERE status='blocked' AND EXISTS (
                     SELECT 1 FROM json_each(reconciliation_jobs.depends_on_json)
                     WHERE json_each.value=?
                   )""",
                (now_ms, now, str(work_key)),
            )
            updated = db.execute(
                "SELECT * FROM reconciliation_jobs WHERE work_key=?", (str(work_key),)
            ).fetchone()
        return self._reconciliation_job(updated)

    def prune_reconciliation_jobs(self, *, retention_days: int = 7,
                                  keep_latest: int = 500) -> int:
        cutoff = (
            datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))
        ).isoformat()
        with self.connect() as db:
            cursor = db.execute(
                """DELETE FROM reconciliation_jobs WHERE status IN ('succeeded','cancelled')
                   AND updated_at<? AND work_key NOT IN (
                     SELECT work_key FROM reconciliation_jobs ORDER BY updated_at DESC LIMIT ?
                   )""",
                (cutoff, max(100, int(keep_latest))),
            )
            return int(cursor.rowcount)

    def recover_reconciliation_jobs(self) -> int:
        now, now_ms = utc_now(), int(time.time() * 1000)
        with self.connect() as db:
            cursor = db.execute(
                """UPDATE reconciliation_jobs SET status='pending',
                   available_at_ms=?,updated_at=?,claimed_at=NULL,
                   lease_expires_at_ms=NULL,claim_token=NULL,claim_owner=NULL,
                   last_lease_renewed_at_ms=NULL,
                   error='controller restarted while job was running'
                   WHERE status='running'""",
                (now_ms, now),
            )
            return int(cursor.rowcount)

    def reconciliation_jobs(self, limit: int = 100, *, status: str | None = None,
                            kind: str | None = None, lane: str | None = None,
                            scope_id: str | None = None,
                            actor: str | None = None, reason: str | None = None,
                            since: str | None = None, until: str | None = None,
                            cursor: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        values: list[Any] = []
        for column, value in (("status", status), ("kind", kind), ("lane", lane),
                              ("scope_id", scope_id)):
            if value:
                clauses.append(f"{column}=?")
                values.append(str(value))
        if actor:
            clauses.append(
                "operation_id IN (SELECT id FROM controller_operations "
                "WHERE actor_id=? OR actor_role=?)"
            )
            values.extend((str(actor), str(actor)))
        if reason:
            clauses.append("reason LIKE ?")
            values.append("%" + str(reason) + "%")
        if since:
            clauses.append("created_at>=?")
            values.append(str(since))
        if until:
            clauses.append("created_at<=?")
            values.append(str(until))
        if cursor:
            clauses.append("updated_at<?")
            values.append(str(cursor))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        values.append(max(1, min(int(limit), 500)))
        with self.connect() as db:
            rows = db.execute(
                """SELECT reconciliation_jobs.*,
                          (SELECT actor_id FROM controller_operations operation
                           WHERE operation.id=reconciliation_jobs.operation_id) AS actor_id,
                          (SELECT actor_role FROM controller_operations operation
                           WHERE operation.id=reconciliation_jobs.operation_id) AS actor_role
                   FROM reconciliation_jobs""" + where +
                """ ORDER BY CASE status WHEN 'running' THEN 0 WHEN 'pending' THEN 1
                            WHEN 'dead' THEN 2 ELSE 3 END,
                            priority DESC,updated_at DESC LIMIT ?""",
                tuple(values),
            ).fetchall()
        return [self._reconciliation_job(row) for row in rows]

    def reconciliation_jobs_page(self, limit: int = 100, **filters: Any) -> dict[str, Any]:
        items = self.reconciliation_jobs(limit=limit, **filters)
        clauses: list[str] = []
        values: list[Any] = []
        for column in ("status", "kind", "lane", "scope_id"):
            value = filters.get(column)
            if value:
                clauses.append(f"{column}=?")
                values.append(str(value))
        actor = filters.get("actor")
        if actor:
            clauses.append(
                "operation_id IN (SELECT id FROM controller_operations "
                "WHERE actor_id=? OR actor_role=?)"
            )
            values.extend((str(actor), str(actor)))
        reason = filters.get("reason")
        if reason:
            clauses.append("reason LIKE ?")
            values.append("%" + str(reason) + "%")
        for key, operator, column in (
            ("since", ">=", "created_at"), ("until", "<=", "created_at"),
            ("cursor", "<", "updated_at"),
        ):
            value = filters.get(key)
            if value:
                clauses.append(f"{column}{operator}?")
                values.append(str(value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.connect() as db:
            count = int(db.execute(
                "SELECT count(*) FROM reconciliation_jobs" + where, tuple(values)
            ).fetchone()[0])
            summary = {
                str(row["status"]): int(row["total"])
                for row in db.execute(
                    "SELECT status,count(*) AS total FROM reconciliation_jobs" + where
                    + " GROUP BY status", tuple(values),
                )
            }
        return {
            "jobs": items, "count": count, "summary": {"counts": summary},
            "next_cursor": items[-1]["updated_at"] if len(items) == limit else None,
        }

    def reconciliation_job(self, work_key: str) -> dict[str, Any] | None:
        """Read one durable job, including its final checkpoint/result metadata."""
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM reconciliation_jobs WHERE work_key=?", (str(work_key),)
            ).fetchone()
        return self._reconciliation_job(row) if row is not None else None

    def reconciliation_job_status(self, work_key: str) -> str | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT status FROM reconciliation_jobs WHERE work_key=?",
                (str(work_key),),
            ).fetchone()
        return str(row["status"]) if row else None

    def reconciliation_queue_summary(self) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            counts = {
                str(row["status"]): int(row["total"])
                for row in db.execute(
                    "SELECT status,count(*) AS total FROM reconciliation_jobs GROUP BY status"
                )
            }
            oldest = db.execute(
                """SELECT min(available_at_ms) FROM reconciliation_jobs
                   WHERE status='pending'"""
            ).fetchone()[0]
        return {
            "counts": counts,
            "oldest_pending_age_ms": max(0, now_ms - int(oldest)) if oldest else 0,
        }

    def panel_queue_summary(self) -> list[dict[str, Any]]:
        """Compact per-panel queue state for root operational visibility."""
        now_ms = int(time.time() * 1000)
        with self.connect() as db:
            rows = db.execute(
                """SELECT scope_id AS panel_id,
                          sum(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending,
                          sum(CASE WHEN status='running' THEN 1 ELSE 0 END) AS running,
                          sum(CASE WHEN status IN ('dead','blocked') THEN 1 ELSE 0 END) AS failed,
                          min(CASE WHEN status='pending' THEN available_at_ms END) AS oldest_pending_at_ms
                   FROM reconciliation_jobs
                   WHERE scope_type='panel'
                   GROUP BY scope_id ORDER BY scope_id"""
            ).fetchall()
        return [{
            **dict(row),
            "pending": int(row["pending"] or 0), "running": int(row["running"] or 0),
            "failed": int(row["failed"] or 0),
            "oldest_pending_age_ms": max(0, now_ms - int(row["oldest_pending_at_ms"]))
            if row["oldest_pending_at_ms"] else 0,
        } for row in rows]

    def claim_panel_node_mutation(
        self, panel_id: str, zone_id: str, core_key: str, *,
        generation: int, idempotency_key: str, desired_hash: str,
        operation_id: str | None = None, owner: str | None = None,
        lease_seconds: int = 900,
    ) -> dict[str, Any] | None:
        """Claim a fenced mutation lease for one panel/node/core tuple.

        The tuple is the serialization boundary. A claim token and monotonic
        lease epoch fence a worker that resumes after losing its lease. The
        idempotency key makes replay of an already committed generation a
        read-only acknowledgement instead of a second remote mutation.
        """
        panel_id, zone_id, core_key = map(str, (panel_id, zone_id, core_key))
        mutation_key = f"{panel_id}:{zone_id}:{core_key}"
        now, now_ms = utc_now(), int(time.time() * 1000)
        token = secrets.token_hex(16)
        expiry = now_ms + max(30, int(lease_seconds)) * 1000
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("""SELECT 1 FROM reconciliation_jobs WHERE exclusion_key=?
                          AND status='running' AND claim_owner='manual-policy'
                          AND lease_expires_at_ms>?""", ('zone:'+zone_id, now_ms)).fetchone():
                return None
            row = db.execute(
                "SELECT * FROM panel_node_mutations WHERE mutation_key=?",
                (mutation_key,),
            ).fetchone()
            if row and str(row["status"]) == "committed" and str(
                row["idempotency_key"]
            ) == str(idempotency_key):
                db.commit()
                return {**dict(row), "replayed": True}
            if row and row["lease_expires_at_ms"] and int(
                row["lease_expires_at_ms"]
            ) > now_ms and str(row["claim_token"] or ""):
                db.rollback()
                return None
            epoch = int(row["lease_epoch"] or 0) + 1 if row else 1
            if row:
                db.execute(
                    """UPDATE panel_node_mutations SET generation=?,idempotency_key=?,
                       desired_hash=?,status='running',phase='detected',operation_id=?,
                       remote_node_id=NULL,acknowledged_generation=NULL,
                       acknowledged_hash=NULL,verification_json='{}',claim_token=?,
                       claim_owner=?,lease_epoch=?,lease_expires_at_ms=?,error=NULL,
                       updated_at=? WHERE mutation_key=?""",
                    (int(generation), str(idempotency_key), str(desired_hash), operation_id,
                     token, str(owner or "controller"), epoch, expiry, now, mutation_key),
                )
            else:
                db.execute(
                    """INSERT INTO panel_node_mutations
                       (mutation_key,panel_id,zone_id,core_key,generation,idempotency_key,
                        desired_hash,status,phase,operation_id,claim_token,claim_owner,
                        lease_epoch,lease_expires_at_ms,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,'running','detected',?,?,?,?,?,?,?)""",
                    (mutation_key, panel_id, zone_id, core_key, int(generation),
                     str(idempotency_key), str(desired_hash), operation_id, token,
                     str(owner or "controller"), epoch, expiry, now, now),
                )
            claimed = db.execute(
                "SELECT * FROM panel_node_mutations WHERE mutation_key=?",
                (mutation_key,),
            ).fetchone()
            db.commit()
        return dict(claimed)

    def transition_panel_node_mutation(
        self, mutation_key: str, claim_token: str, lease_epoch: int,
        phase: str, *, status: str = "running", remote_node_id: str | None = None,
        acknowledged_generation: int | None = None,
        acknowledged_hash: str | None = None,
        verification: dict[str, Any] | None = None, error: str | None = None,
        release: bool = False,
    ) -> bool:
        """Advance a mutation only while the caller still owns its fence."""
        now = utc_now()
        with self.connect() as db:
            changed = db.execute(
                """UPDATE panel_node_mutations SET phase=?,status=?,
                   remote_node_id=coalesce(?,remote_node_id),
                   acknowledged_generation=coalesce(?,acknowledged_generation),
                   acknowledged_hash=coalesce(?,acknowledged_hash),
                   verification_json=?,error=?,updated_at=?,
                   claim_token=CASE WHEN ? THEN NULL ELSE claim_token END,
                   claim_owner=CASE WHEN ? THEN NULL ELSE claim_owner END,
                   lease_expires_at_ms=CASE WHEN ? THEN NULL ELSE lease_expires_at_ms END
                   WHERE mutation_key=? AND claim_token=? AND lease_epoch=?""",
                (str(phase), str(status), remote_node_id, acknowledged_generation,
                 acknowledged_hash, json.dumps(redact(verification or {}), ensure_ascii=False),
                 str(error)[:2000] if error else None, now,
                 bool(release), bool(release), bool(release), str(mutation_key),
                 str(claim_token), int(lease_epoch)),
            ).rowcount
        return bool(changed)

    def finalize_panel_node_mutation(
        self, mutation_key: str, generation: int, desired_hash: str, *,
        remote_node_id: str | None = None,
        verification: dict[str, Any] | None = None,
    ) -> bool:
        """Commit deferred verification only for the exact staged generation."""
        with self.connect() as db:
            changed = db.execute(
                """UPDATE panel_node_mutations SET phase='recovered',status='committed',
                   remote_node_id=coalesce(?,remote_node_id),verification_json=?,
                   error=NULL,updated_at=?
                   WHERE mutation_key=? AND generation=? AND desired_hash=?
                     AND status='awaiting_verification'""",
                (remote_node_id,
                 json.dumps(redact(verification or {}), ensure_ascii=False), utc_now(),
                 str(mutation_key), int(generation), str(desired_hash)),
            ).rowcount
        return bool(changed)

    def start_operation(self, kind: str, *, trigger: str = "internal",
                        panel_id: str | None = None,
                        resource_id: str | None = None,
                        correlation_id: str | None = None,
                        parent_id: str | None = None,
                        actor_id: str | None = None,
                        actor_role: str | None = None,
                        reason: str | None = None) -> str:
        operation_id = "op-" + secrets.token_hex(8)
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO controller_operations
                   (id,kind,trigger,panel_id,resource_id,correlation_id,parent_id,
                    actor_id,actor_role,reason,status,current_stage,requested_at,
                    started_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,'running','requested',?,?,?)""",
                (operation_id, str(kind), str(trigger), panel_id, resource_id,
                 correlation_id or operation_id, parent_id, actor_id, actor_role,
                 reason, now, now, now),
            )
            db.execute(
                """INSERT INTO controller_operation_events
                   (operation_id,sequence,level,stage,message,details_json,created_at)
                   VALUES (?,1,'info','requested','Operation accepted','{}',?)""",
                (operation_id, now),
            )
            if actor_id:
                db.execute(
                    """INSERT INTO controller_audit_events
                       (actor_id,actor_role,action,resource_type,resource_id,reason,
                        details_json,created_at) VALUES (?,?,?,?,?,?,?,?)""",
                    (str(actor_id), str(actor_role or "user"), "operation.accepted",
                     "operation", operation_id, reason,
                     json.dumps(redact({"kind": kind, "panel_id": panel_id,
                                        "resource_id": resource_id}), ensure_ascii=False), now),
                )
        return operation_id

    def record_agent_repair_transition(
        self, zone_id: str, generation: int, container: str, panel_id: str,
        phase: str, *, error: str | None = None,
    ) -> str:
        """Project one agent repair state change into the Admin timeline."""
        correlation = f"agent-repair:{zone_id}:{generation}:{container}"
        operation_id = "op-repair-" + hashlib.sha256(correlation.encode()).hexdigest()[:16]
        now = utc_now()
        terminal = phase in {"recovered", "failed"}
        status = phase if terminal else "running"
        level = "error" if phase == "failed" else "info"
        with self.connect() as db:
            db.execute(
                """INSERT OR IGNORE INTO controller_operations
                   (id,kind,trigger,panel_id,resource_id,correlation_id,status,
                    current_stage,requested_at,started_at,updated_at,next_event_sequence)
                   VALUES (?,'agent.data-plane.repair','agent.telemetry',?,?,?,
                           'running','detected',?,?,?,1)""",
                (operation_id, panel_id or None, zone_id, correlation, now, now, now),
            )
            row = db.execute(
                "SELECT current_stage,next_event_sequence FROM controller_operations WHERE id=?",
                (operation_id,),
            ).fetchone()
            if row and str(row["current_stage"] or "") != str(phase):
                sequence = int(row["next_event_sequence"] or 1) + 1
                db.execute(
                    """INSERT INTO controller_operation_events
                       (operation_id,sequence,level,stage,message,details_json,created_at)
                       VALUES (?,?,?,?,?,?,?)""",
                    (operation_id, sequence, level, str(phase),
                     f"Customer listener repair {phase}",
                     json.dumps(redact({"zone_id": zone_id, "container": container,
                                        "generation": generation, "error": error}),
                                ensure_ascii=False), now),
                )
                db.execute(
                    """UPDATE controller_operations SET status=?,current_stage=?,updated_at=?,
                       finished_at=CASE WHEN ? THEN ? ELSE finished_at END,
                       error=?,next_event_sequence=? WHERE id=?""",
                    (status, str(phase), now, terminal, now,
                     str(error)[:2000] if error else None, sequence, operation_id),
                )
        return operation_id

    @staticmethod
    def _next_operation_sequence(db: Any, operation_id: str) -> int:
        row = db.execute(
            """UPDATE controller_operations
               SET next_event_sequence=next_event_sequence+1
               WHERE id=? RETURNING next_event_sequence""",
            (str(operation_id),),
        ).fetchone()
        if row is None:
            raise KeyError(operation_id)
        return int(row[0])

    def record_operation_event(self, operation_id: str, stage: str, message: str,
                               *, level: str = "info",
                               details: dict[str, Any] | None = None) -> None:
        now = utc_now()
        with self.connect() as db:
            sequence = self._next_operation_sequence(db, operation_id)
            db.execute(
                """INSERT INTO controller_operation_events
                   (operation_id,sequence,level,stage,message,details_json,created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (str(operation_id), sequence, str(level), str(stage), str(message)[:1000],
                 json.dumps(redact(details or {}), ensure_ascii=False), now),
            )
            db.execute(
                """UPDATE controller_operations SET current_stage=?,updated_at=?
                   WHERE id=?""",
                (str(stage), now, str(operation_id)),
            )

    def finish_operation(self, operation_id: str, status: str, *,
                         result: dict[str, Any] | None = None,
                         error: str | None = None) -> None:
        now = utc_now()
        terminal = str(status)
        level = "error" if terminal == "failed" else "warning" if "warning" in terminal else "info"
        message = "Operation failed" if terminal == "failed" else "Operation completed"
        with self.connect() as db:
            row = db.execute(
                """SELECT started_at,actor_id,actor_role,reason,kind,panel_id,resource_id
                   FROM controller_operations WHERE id=?""",
                (str(operation_id),),
            ).fetchone()
            if not row:
                return
            try:
                started = datetime.fromisoformat(str(row["started_at"]))
                duration_ms = max(0, round(
                    (datetime.now(timezone.utc) - started).total_seconds() * 1000
                ))
            except (TypeError, ValueError):
                duration_ms = None
            sequence = self._next_operation_sequence(db, operation_id)
            db.execute(
                """INSERT INTO controller_operation_events
                   (operation_id,sequence,level,stage,message,details_json,created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (str(operation_id), sequence, level, "complete", message,
                 json.dumps(redact(result or {}), ensure_ascii=False), now),
            )
            db.execute(
                """UPDATE controller_operations SET status=?,current_stage='complete',
                   finished_at=?,updated_at=?,duration_ms=?,error=?,result_json=?
                   WHERE id=?""",
                (terminal, now, now, duration_ms, str(error)[:2000] if error else None,
                 json.dumps(redact(result or {}), ensure_ascii=False), str(operation_id)),
            )
            if row["actor_id"]:
                db.execute(
                    """INSERT INTO controller_audit_events
                       (actor_id,actor_role,action,resource_type,resource_id,reason,
                        details_json,created_at) VALUES (?,?,?,?,?,?,?,?)""",
                    (str(row["actor_id"]), str(row["actor_role"] or "user"),
                     f"operation.{terminal}", "operation", str(operation_id),
                     row["reason"], json.dumps(redact({
                         "kind": row["kind"], "panel_id": row["panel_id"],
                         "resource_id": row["resource_id"], "error": error,
                     }), ensure_ascii=False), now),
                )

    def recover_interrupted_operations(self) -> int:
        now = utc_now()
        with self.connect() as db:
            rows = db.execute(
                "SELECT id FROM controller_operations WHERE status='running'"
            ).fetchall()
            for row in rows:
                operation_id = str(row["id"])
                sequence = self._next_operation_sequence(db, operation_id)
                db.execute(
                    """INSERT INTO controller_operation_events
                       (operation_id,sequence,level,stage,message,details_json,created_at)
                       VALUES (?,?,'error','interrupted',
                               'Controller restarted before completion','{}',?)""",
                    (operation_id, sequence, now),
                )
            db.execute(
                """UPDATE controller_operations SET status='interrupted',
                   current_stage='interrupted',finished_at=?,updated_at=?,
                   error=coalesce(error,'controller restarted before completion')
                   WHERE status='running'""",
                (now, now),
            )
        return len(rows)

    def operations(self, limit: int = 100, *, include_events: bool = True,
                   panel_id: str | None = None, status: str | None = None,
                   kind: str | None = None, actor: str | None = None,
                   reason: str | None = None, since: str | None = None,
                   until: str | None = None, cursor: str | None = None
                   ) -> list[dict[str, Any]]:
        with self.connect() as db:
            clauses: list[str] = []
            values: list[Any] = []
            for column, value in (("panel_id", panel_id), ("status", status),
                                  ("kind", kind)):
                if value:
                    clauses.append(f"{column}=?")
                    values.append(str(value))
            if actor:
                clauses.append("(actor_id=? OR actor_role=?)")
                values.extend((str(actor), str(actor)))
            if reason:
                clauses.append("reason LIKE ?")
                values.append("%" + str(reason) + "%")
            if since:
                clauses.append("requested_at>=?")
                values.append(str(since))
            if until:
                clauses.append("requested_at<=?")
                values.append(str(until))
            if cursor:
                clauses.append("requested_at<?")
                values.append(str(cursor))
            where = " WHERE " + " AND ".join(clauses) if clauses else ""
            values.append(max(1, min(int(limit), 500)))
            rows = db.execute(
                "SELECT * FROM controller_operations" + where
                + " ORDER BY requested_at DESC LIMIT ?",
                tuple(values),
            ).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                try:
                    item["result"] = json.loads(item.pop("result_json") or "{}")
                except json.JSONDecodeError:
                    item["result"] = {}
                item["events"] = []
                if include_events:
                    for event in db.execute(
                        """SELECT sequence,level,stage,message,details_json,created_at
                           FROM controller_operation_events
                           WHERE operation_id=? ORDER BY sequence""",
                        (item["id"],),
                    ):
                        value = dict(event)
                        try:
                            value["details"] = json.loads(value.pop("details_json") or "{}")
                        except json.JSONDecodeError:
                            value["details"] = {}
                        item["events"].append(value)
                result.append(item)
        return result

    def operations_page(self, limit: int = 100, *, include_events: bool = True,
                        **filters: Any) -> dict[str, Any]:
        items = self.operations(limit=limit, include_events=include_events, **filters)
        clauses: list[str] = []
        values: list[Any] = []
        for column in ("panel_id", "status", "kind"):
            value = filters.get(column)
            if value:
                clauses.append(f"{column}=?")
                values.append(str(value))
        actor = filters.get("actor")
        if actor:
            clauses.append("(actor_id=? OR actor_role=?)")
            values.extend((str(actor), str(actor)))
        reason = filters.get("reason")
        if reason:
            clauses.append("reason LIKE ?")
            values.append("%" + str(reason) + "%")
        for key, operator in (("since", ">="), ("until", "<="), ("cursor", "<")):
            value = filters.get(key)
            if value:
                clauses.append(f"requested_at{operator}?")
                values.append(str(value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.connect() as db:
            count = int(db.execute(
                "SELECT count(*) FROM controller_operations" + where, tuple(values)
            ).fetchone()[0])
            summary = {
                str(row["status"]): int(row["total"])
                for row in db.execute(
                    "SELECT status,count(*) AS total FROM controller_operations" + where
                    + " GROUP BY status", tuple(values),
                )
            }
        return {
            "operations": items, "count": count, "summary": {"statuses": summary},
            "next_cursor": items[-1]["requested_at"] if len(items) == limit else None,
        }

    def operation(self, operation_id: str) -> dict[str, Any] | None:
        """Return one operation with its complete, ordered event timeline."""
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM controller_operations WHERE id=?",
                (str(operation_id),),
            ).fetchone()
            if row is None:
                return None
            item = dict(row)
            try:
                item["result"] = json.loads(item.pop("result_json") or "{}")
            except json.JSONDecodeError:
                item["result"] = {}
            item["events"] = []
            for event in db.execute(
                """SELECT sequence,level,stage,message,details_json,created_at
                   FROM controller_operation_events
                   WHERE operation_id=? ORDER BY sequence""",
                (str(operation_id),),
            ):
                value = dict(event)
                try:
                    value["details"] = json.loads(value.pop("details_json") or "{}")
                except json.JSONDecodeError:
                    value["details"] = {}
                item["events"].append(value)
            return item

    def prune_operations(self, *, retention_days: int = 30,
                         keep_latest: int = 2000) -> int:
        """Bound the operation journal without touching active work."""
        cutoff = (
            datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))
        ).isoformat()
        with self.connect() as db:
            rows = db.execute(
                """SELECT id FROM controller_operations
                   WHERE status!='running' AND requested_at<? AND id NOT IN (
                       SELECT id FROM controller_operations
                       ORDER BY requested_at DESC LIMIT ?
                   ) ORDER BY requested_at LIMIT 1000""",
                (cutoff, max(100, int(keep_latest))),
            ).fetchall()
            ids = [str(row[0]) for row in rows]
            if not ids:
                return 0
            placeholders = ",".join("?" for _ in ids)
            # SQLite foreign keys were historically disabled on controller
            # connections. Delete children explicitly so old event payloads
            # cannot become an invisible storage leak.
            db.execute(
                f"DELETE FROM controller_operation_events "
                f"WHERE operation_id IN ({placeholders})", ids,
            )
            db.execute(
                f"DELETE FROM controller_operations WHERE id IN ({placeholders})", ids,
            )
            return len(ids)

    def notification_destinations(self, panel_id: str,
                                  event_type: str | None = None,
                                  include_secret: bool = False,
                                  enabled_only: bool = False,
                                  include_wildcard: bool = False) -> list[dict[str, Any]]:
        clauses = ["panel_id=?"]
        parameters: list[Any] = [panel_id]
        if event_type is not None:
            if include_wildcard:
                clauses.append("event_type IN (?,'*','system.*')")
            else:
                clauses.append("event_type=?")
            parameters.append(event_type)
        if enabled_only:
            clauses.append("enabled=1")
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM notification_destinations WHERE "
                + " AND ".join(clauses) + " ORDER BY id",
                tuple(parameters),
            ).fetchall()
        if include_secret:
            result = []
            for row in rows:
                item = dict(row)
                item["enabled"] = bool(item["enabled"])
                item["config"] = json.loads(item.pop("config_json") or "{}")
                item["event_scope"] = {
                    "*": "all",
                    "subscription.version.updated": "subscription",
                    "backend.provision.updated": "backend",
                    "system.*": "system",
                }.get(str(item.get("event_type") or ""), "subscription")
                result.append(item)
            return result
        return [self._public_notification_destination(row) for row in rows]

    def notification_destination(self, panel_id: str, destination_id: int,
                                 include_secret: bool = False) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM notification_destinations WHERE panel_id=? AND id=?",
                (panel_id, int(destination_id)),
            ).fetchone()
        if not row:
            return None
        if include_secret:
            item = dict(row)
            item["enabled"] = bool(item["enabled"])
            item["config"] = json.loads(item.pop("config_json") or "{}")
            item["event_scope"] = {
                "*": "all",
                "subscription.version.updated": "subscription",
                "backend.provision.updated": "backend",
                "system.*": "system",
            }.get(str(item.get("event_type") or ""), "subscription")
            return item
        return self._public_notification_destination(row)

    def save_notification_destination(self, panel_id: str, data: dict[str, Any],
                                      destination_id: int | None = None) -> dict[str, Any]:
        now = utc_now()
        with self.connect() as db:
            if panel_id != "__system__":
                panel = db.execute(
                    "SELECT 1 FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0",
                    (panel_id,),
                ).fetchone()
                if not panel:
                    raise KeyError(panel_id)
            old = None
            if destination_id is not None:
                old = db.execute(
                    "SELECT * FROM notification_destinations WHERE panel_id=? AND id=?",
                    (panel_id, int(destination_id)),
                ).fetchone()
                if not old:
                    raise KeyError(destination_id)
            secret = str(data.get("secret") or "").strip() or (old["secret"] if old else "")
            if not secret:
                raise ValueError("sender bot token is required")
            values = (
                str(data.get("event_type") or (old["event_type"] if old else "subscription.version.updated")),
                str(data.get("provider") or (old["provider"] if old else "telegram")),
                str(data.get("label") or "").strip(),
                str(data.get("recipient") or "").strip(),
                secret,
                str(data.get("template") or ""),
                json.dumps(data.get("config") or {}),
                int(bool(data.get("enabled", True))),
            )
            if old:
                db.execute(
                    """UPDATE notification_destinations SET
                       event_type=?,provider=?,label=?,recipient=?,secret=?,template=?,
                       config_json=?,enabled=?,updated_at=? WHERE panel_id=? AND id=?""",
                    (*values, now, panel_id, int(destination_id)),
                )
                saved_id = int(destination_id)
            else:
                cursor = db.execute(
                    """INSERT INTO notification_destinations
                       (panel_id,event_type,provider,label,recipient,secret,template,
                        config_json,enabled,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (panel_id, *values, now, now),
                )
                saved_id = int(cursor.lastrowid)
            row = db.execute(
                "SELECT * FROM notification_destinations WHERE id=?", (saved_id,)
            ).fetchone()
        return self._public_notification_destination(row)

    def delete_notification_destination(self, panel_id: str, destination_id: int) -> bool:
        with self.connect() as db:
            return bool(db.execute(
                "DELETE FROM notification_destinations WHERE panel_id=? AND id=?",
                (panel_id, int(destination_id)),
            ).rowcount)

    def record_notification_delivery(self, destination: dict[str, Any], event_type: str,
                                     status: str, payload: dict[str, Any], *,
                                     error: str | None = None,
                                     provider_message_id: str | None = None,
                                     message_deleted: bool | None = None,
                                     is_test: bool = False) -> dict[str, Any]:
        now = utc_now()
        with self.connect() as db:
            cursor = db.execute(
                """INSERT INTO notification_delivery_logs
                   (destination_id,panel_id,provider,recipient,event_type,status,error,
                    provider_message_id,message_deleted,event_payload,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (destination["id"], destination["panel_id"], destination["provider"],
                 destination["recipient"], event_type, status, str(error)[:1000] if error else None,
                 provider_message_id, None if message_deleted is None else int(message_deleted),
                 json.dumps(payload, ensure_ascii=False), now),
            )
            if is_test:
                db.execute(
                    """UPDATE notification_destinations SET last_test_status=?,last_test_at=?,
                       last_error=?,updated_at=? WHERE id=?""",
                    (status, now, str(error)[:1000] if error else None, now, destination["id"]),
                )
            else:
                db.execute(
                    """UPDATE notification_destinations SET last_delivery_status=?,last_delivery_at=?,
                       last_error=?,updated_at=? WHERE id=?""",
                    (status, now, str(error)[:1000] if error else None, now, destination["id"]),
                )
            row = db.execute(
                "SELECT * FROM notification_delivery_logs WHERE id=?", (cursor.lastrowid,)
            ).fetchone()
        item = dict(row)
        item["message_deleted"] = (
            None if item["message_deleted"] is None else bool(item["message_deleted"])
        )
        item.pop("event_payload", None)
        return item

    def operation_by_correlation(self, correlation_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                """SELECT id FROM controller_operations WHERE correlation_id=?
                   ORDER BY requested_at DESC LIMIT 1""",
                (str(correlation_id),),
            ).fetchone()
        return self.operation(str(row["id"])) if row else None

    def record_audit_event(self, *, actor_id: str, actor_role: str, action: str,
                           resource_type: str, resource_id: str,
                           reason: str | None = None,
                           details: dict[str, Any] | None = None) -> dict[str, Any]:
        now = utc_now()
        with self.connect() as db:
            row = db.execute(
                """INSERT INTO controller_audit_events
                   (actor_id,actor_role,action,resource_type,resource_id,reason,
                    details_json,created_at) VALUES (?,?,?,?,?,?,?,?) RETURNING *""",
                (str(actor_id), str(actor_role), str(action), str(resource_type),
                 str(resource_id), str(reason)[:1000] if reason else None,
                 json.dumps(redact(details or {}), ensure_ascii=False), now),
            ).fetchone()
        return self._audit_event(row)

    @staticmethod
    def _audit_event(row: Any) -> dict[str, Any]:
        item = dict(row)
        try:
            item["details"] = json.loads(item.pop("details_json") or "{}")
        except json.JSONDecodeError:
            item["details"] = {}
        return item

    def audit_events(self, *, limit: int = 100, actor_id: str | None = None,
                     action: str | None = None, resource_type: str | None = None,
                     resource_id: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        values: list[Any] = []
        for column, value in (
            ("actor_id", actor_id), ("action", action),
            ("resource_type", resource_type), ("resource_id", resource_id),
        ):
            if value:
                clauses.append(f"{column}=?")
                values.append(str(value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        values.append(max(1, min(int(limit), 500)))
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM controller_audit_events" + where
                + " ORDER BY created_at DESC,id DESC LIMIT ?", tuple(values),
            ).fetchall()
        return [self._audit_event(row) for row in rows]

    def notification_delivery_logs(self, panel_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT l.*,d.label AS destination_label FROM notification_delivery_logs l
                   LEFT JOIN notification_destinations d ON d.id=l.destination_id
                   WHERE l.panel_id=? ORDER BY l.id DESC LIMIT ?""",
                (panel_id, max(1, min(int(limit), 500))),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["message_deleted"] = (
                None if item["message_deleted"] is None else bool(item["message_deleted"])
            )
            item["replayable"] = bool(
                item.get("destination_id") and item.get("destination_label")
                and not str(item.get("event_type") or "").endswith(".test")
            )
            item.pop("event_payload", None)
            result.append(item)
        return result

    def notification_delivery(self, panel_id: str, delivery_id: int, *,
                              include_payload: bool = False) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                """SELECT * FROM notification_delivery_logs
                   WHERE panel_id=? AND id=?""",
                (panel_id, int(delivery_id)),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["message_deleted"] = (
            None if item["message_deleted"] is None else bool(item["message_deleted"])
        )
        raw_payload = item.pop("event_payload", "{}")
        if include_payload:
            try:
                payload = json.loads(raw_payload or "{}")
            except json.JSONDecodeError as exc:
                raise ValueError("stored announcement payload is invalid") from exc
            if not isinstance(payload, dict):
                raise ValueError("stored announcement payload is invalid")
            item["event_payload"] = payload
        return item

    @staticmethod
    def _public_certificate(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        item = dict(row)
        item["managed"] = bool(item.get("managed"))
        item["include_apex"] = bool(item.get("include_apex"))
        item["include_wildcard"] = bool(item.get("include_wildcard"))
        # Filesystem locations are controller implementation details. Clients
        # receive authenticated download routes instead.
        item.pop("fullchain_path", None)
        item.pop("privkey_path", None)
        return item

    def managed_certificates(self, panel_id: str | None = None,
                             *, include_paths: bool = False) -> list[dict[str, Any]]:
        with self.connect() as db:
            if panel_id is None:
                rows = db.execute(
                    "SELECT * FROM managed_certificates ORDER BY panel_id,domain"
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM managed_certificates WHERE panel_id=? ORDER BY domain",
                    (panel_id,),
                ).fetchall()
        if include_paths:
            return [dict(row) for row in rows]
        return [self._public_certificate(row) for row in rows]

    def managed_certificate(self, panel_id: str, domain: str,
                            *, include_paths: bool = False) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM managed_certificates WHERE panel_id=? AND domain=?",
                (panel_id, domain),
            ).fetchone()
        if row is None:
            return None
        return dict(row) if include_paths else self._public_certificate(row)

    def set_managed_certificate(self, panel_id: str, domain: str, *, managed: bool,
                                include_apex: bool = True,
                                include_wildcard: bool = True,
                                cert_name: str) -> dict[str, Any]:
        if not include_apex and not include_wildcard:
            raise ValueError("at least one certificate identifier must be enabled")
        now = utc_now()
        with self.connect() as db:
            panel = db.execute(
                "SELECT 1 FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0",
                (panel_id,),
            ).fetchone()
            if panel is None:
                raise KeyError(panel_id)
            old = db.execute(
                "SELECT * FROM managed_certificates WHERE panel_id=? AND domain=?",
                (panel_id, domain),
            ).fetchone()
            if managed:
                status = (
                    "active" if old and old["not_after"] and old["fullchain_path"]
                    and str(old["not_after"]) > now else "pending"
                )
                next_renewal = old["next_renewal_at"] if old and status == "active" else now
            else:
                status = "disabled"
                next_renewal = old["next_renewal_at"] if old else None
            db.execute(
                """INSERT INTO managed_certificates
                   (panel_id,domain,managed,include_apex,include_wildcard,cert_name,status,
                    generation,next_renewal_at,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,0,?,?,?)
                   ON CONFLICT(panel_id,domain) DO UPDATE SET
                    managed=excluded.managed,include_apex=excluded.include_apex,
                    include_wildcard=excluded.include_wildcard,cert_name=excluded.cert_name,
                    status=excluded.status,next_renewal_at=excluded.next_renewal_at,
                    last_error=NULL,updated_at=excluded.updated_at""",
                (panel_id, domain, int(managed), int(include_apex), int(include_wildcard),
                 cert_name, status, next_renewal, now, now),
            )
            db.execute(
                """INSERT INTO certificate_events
                   (panel_id,domain,generation,action,status,detail,created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (panel_id, domain, int(old["generation"]) if old else 0,
                 "enabled" if managed else "disabled", status, None, now),
            )
        return self.managed_certificate(panel_id, domain) or {}

    def begin_certificate_issuance(self, panel_id: str, domain: str,
                                   *, force: bool = False) -> dict[str, Any] | None:
        now = utc_now()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM managed_certificates WHERE panel_id=? AND domain=?",
                (panel_id, domain),
            ).fetchone()
            if row is None or not row["managed"] or row["status"] in {"issuing", "renewing"}:
                return None
            renewal = bool(row["generation"])
            if not force and row["next_renewal_at"] and str(row["next_renewal_at"]) > now:
                return None
            status = "renewing" if renewal else "issuing"
            db.execute(
                """UPDATE managed_certificates SET status=?,last_attempt_at=?,last_error=NULL,
                   updated_at=? WHERE panel_id=? AND domain=?""",
                (status, now, now, panel_id, domain),
            )
            db.execute(
                """INSERT INTO certificate_events
                   (panel_id,domain,generation,action,status,detail,created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (panel_id, domain, int(row["generation"]),
                 "manual-renewal" if force else ("renewal" if renewal else "issuance"),
                 status, None, now),
            )
            updated = db.execute(
                "SELECT * FROM managed_certificates WHERE panel_id=? AND domain=?",
                (panel_id, domain),
            ).fetchone()
        return dict(updated) if updated else None

    def queue_certificate_renewal(self, panel_id: str, domain: str) -> dict[str, Any]:
        now = utc_now()
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM managed_certificates WHERE panel_id=? AND domain=?",
                (panel_id, domain),
            ).fetchone()
            if row is None:
                raise KeyError((panel_id, domain))
            if not row["managed"]:
                raise ValueError("managed TLS is disabled for this domain")
            if row["status"] in {"issuing", "renewing"}:
                raise ValueError("certificate issuance is already running")
            db.execute(
                """UPDATE managed_certificates SET status='pending',next_renewal_at=?,
                   last_error=NULL,updated_at=? WHERE panel_id=? AND domain=?""",
                (now, now, panel_id, domain),
            )
            db.execute(
                """INSERT INTO certificate_events
                   (panel_id,domain,generation,action,status,detail,created_at)
                   VALUES (?,?,?,'renewal-queued','pending',NULL,?)""",
                (panel_id, domain, int(row["generation"]), now),
            )
        return self.managed_certificate(panel_id, domain) or {}

    def complete_certificate_issuance(self, panel_id: str, domain: str, *,
                                      fullchain_path: str, privkey_path: str,
                                      fingerprint: str, serial_number: str,
                                      not_before: str, not_after: str,
                                      next_renewal_at: str) -> dict[str, Any]:
        now = utc_now()
        with self.connect() as db:
            row = db.execute(
                "SELECT generation FROM managed_certificates WHERE panel_id=? AND domain=?",
                (panel_id, domain),
            ).fetchone()
            if row is None:
                raise KeyError((panel_id, domain))
            generation = int(row["generation"]) + 1
            db.execute(
                """UPDATE managed_certificates SET status='active',generation=?,
                   fullchain_path=?,privkey_path=?,fingerprint=?,serial_number=?,
                   not_before=?,not_after=?,next_renewal_at=?,last_success_at=?,
                   last_error=NULL,updated_at=? WHERE panel_id=? AND domain=?""",
                (generation, fullchain_path, privkey_path, fingerprint, serial_number,
                 not_before, not_after, next_renewal_at, now, now, panel_id, domain),
            )
            db.execute(
                """INSERT INTO certificate_events
                   (panel_id,domain,generation,action,status,detail,created_at)
                   VALUES (?,?,?,'activated','active',NULL,?)""",
                (panel_id, domain, generation, now),
            )
        return self.managed_certificate(panel_id, domain) or {}

    def fail_certificate_issuance(self, panel_id: str, domain: str, error: str,
                                  retry_at: str) -> dict[str, Any]:
        now = utc_now()
        detail = str(error)[:2000]
        with self.connect() as db:
            row = db.execute(
                "SELECT generation FROM managed_certificates WHERE panel_id=? AND domain=?",
                (panel_id, domain),
            ).fetchone()
            if row is None:
                raise KeyError((panel_id, domain))
            db.execute(
                """UPDATE managed_certificates SET status='error',last_error=?,
                   next_renewal_at=?,updated_at=? WHERE panel_id=? AND domain=?""",
                (detail, retry_at, now, panel_id, domain),
            )
            db.execute(
                """INSERT INTO certificate_events
                   (panel_id,domain,generation,action,status,detail,created_at)
                   VALUES (?,?,?,'issuance','error',?,?)""",
                (panel_id, domain, int(row["generation"]), detail, now),
            )
        return self.managed_certificate(panel_id, domain) or {}

    def due_certificates(self, limit: int = 1) -> list[dict[str, Any]]:
        now = utc_now()
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM managed_certificates
                   WHERE managed=1 AND status NOT IN ('issuing','renewing')
                     AND (next_renewal_at IS NULL OR next_renewal_at<=?)
                   ORDER BY coalesce(next_renewal_at,created_at),panel_id,domain LIMIT ?""",
                (now, max(1, min(int(limit), 10))),
            ).fetchall()
        return [dict(row) for row in rows]

    def certificate_events(self, panel_id: str, domain: str,
                           limit: int = 30) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM certificate_events WHERE panel_id=? AND domain=?
                   ORDER BY id DESC LIMIT ?""",
                (panel_id, domain, max(1, min(int(limit), 200))),
            ).fetchall()
        return [dict(row) for row in rows]

    def panel_hostnames(self, panel_id: str) -> list[str]:
        """Return current and preserved original DNS names for a panel."""
        names: set[str] = set()
        with self.connect() as db:
            latest = host_inventory.latest_scan(db, panel_id)
            if latest is not None:
                for row in db.execute(
                    "SELECT address,payload FROM inventory_hosts WHERE scan_id=? AND panel_id=?",
                    (latest, panel_id),
                ):
                    values: list[Any] = [row["address"]]
                    payload = _decoded_payload(row["payload"])
                    values.append(payload.get("address"))
                    for value in values:
                        if isinstance(value, list):
                            names.update(str(item).strip() for item in value if str(item).strip())
                        elif value:
                            names.update(item.strip() for item in str(value).split(",") if item.strip())
            for row in db.execute(
                "SELECT original_payload FROM managed_hosts WHERE panel_id=?", (panel_id,)
            ):
                value = _decoded_payload(row["original_payload"]).get("address")
                if isinstance(value, list):
                    names.update(str(item).strip() for item in value if str(item).strip())
                elif value:
                    names.update(item.strip() for item in str(value).split(",") if item.strip())
        return sorted(names)

    def save_panel(self, scan_id: int, panel: dict[str, Any], result: dict[str, Any],
                   *, _db: Any = None) -> None:
        panel_id = panel["id"]
        panel_number = self.panel_number(panel_id)
        raw_panel = result.get("panel") or {}
        errors = result.get("errors") or []
        status = "ok" if not errors else "degraded"
        with (nullcontext(_db) if _db is not None else self.connect()) as db:
            if _db is None:
                host_inventory.serialize_writes(db, postgres=self.is_postgres)
            db.execute(
                "INSERT OR REPLACE INTO panel_snapshots VALUES (?,?,?,?,?,?)",
                (scan_id, panel_id, panel["name"], status, json.dumps(compact_panel_snapshot(result, panel_number)), "\n".join(errors) or None),
            )
            nodes = result.get("nodes") or []
            # Be defensive for snapshots produced by PasarGuard clients that
            # have not normalized its paginated /api/nodes response yet.
            if isinstance(nodes, dict):
                nodes = nodes.get("nodes") or []
            for node in nodes:
                if not isinstance(node, dict):
                    continue
                node_id = str(node.get("id", node.get("name", "unknown")))
                db.execute(
                    "INSERT OR REPLACE INTO nodes VALUES (?,?,?,?,?,?,?,?)",
                    (scan_id, panel_id, node_id, node.get("name"), node.get("address"), node.get("port"), node.get("status"), json.dumps(redact(node))),
                )
            for core in result.get("cores") or []:
                if not isinstance(core, dict):
                    continue
                core_id = str(core.get("id", core.get("name", "unknown")))
                config = core.get("config") or {}
                egress = normalize_egress(core.get("egress"))
                for outbound in egress["outbounds"]:
                    protocol = outbound["protocol"]
                    targets = outbound["targets"]
                    kind = ("freedom" if protocol == "freedom" else
                            "blocked" if protocol in {"blackhole", "block"} else
                            "endpoint" if targets else "unknown")
                    db.execute(
                        "INSERT OR REPLACE INTO egress_outbounds VALUES (?,?,?,?,?,?)",
                        (scan_id, panel_id, core_id, outbound["tag"], protocol, kind),
                    )
                    for index, target in enumerate(targets):
                        db.execute(
                            "INSERT OR REPLACE INTO egress_targets VALUES (?,?,?,?,?,?,?,?)",
                            (scan_id, panel_id, core_id, outbound["tag"], index,
                             target["address"], target["port"], target["network"]),
                        )
                inbound_tags = [
                    str(inbound.get("tag")) for inbound in config.get("inbounds") or []
                    if isinstance(inbound, dict) and inbound.get("tag") is not None
                ]
                for binding in resolve_bindings(inbound_tags, egress):
                    db.execute(
                        "INSERT OR REPLACE INTO inbound_egress_bindings VALUES (?,?,?,?,?,?,?,?)",
                        (scan_id, panel_id, core_id, binding["inbound_tag"],
                         binding["resolution"], binding["primary_outbound_tag"],
                         json.dumps(binding["candidate_outbound_tags"]), binding["reason"]),
                    )
                for inbound in config.get("inbounds") or []:
                    if not isinstance(inbound, dict):
                        continue
                    stream = inbound.get("streamSettings") or {}
                    inbound_number = self._inbound_number(db, panel_id, core_id, str(inbound.get("tag", "unknown")))
                    inbound = compact_inbound(inbound, panel_number, inbound_number)
                    settings_network = (inbound.get("settings") or {}).get("network")
                    network = settings_network or stream.get("network")
                    db.execute(
                        "INSERT OR REPLACE INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (scan_id, panel_id, core_id, core.get("name"), inbound.get("tag"), inbound.get("listen"), inbound.get("port"), inbound.get("protocol"), network, stream.get("security"), json.dumps(redact(inbound))),
                    )
            hosts = {}
            for host in result.get("hosts") or []:
                if not isinstance(host, dict):
                    continue
                host_id = str(host.get("id", f"{host.get('remark','unknown')}:{host.get('port','')}"))
                address = host.get("address")
                if isinstance(address, list):
                    address = ",".join(map(str, address))
                hosts[host_id] = (host.get("remark"), address, host.get("port"),
                                  host.get("inbound_tag"), json.dumps(redact(host)))
            if host_inventory.writes_deltas(db, postgres=self.is_postgres):
                parent = host_inventory.previous_scan(db, scan_id)
                if parent is not None:
                    host_inventory.ensure_legacy_refs(db, parent)
                host_inventory.save(db, scan_id, panel_id, hosts, parent)
            elif hosts:
                db.executemany(
                    "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(scan_id,panel_id,host_id) DO UPDATE SET "
                    "remark=excluded.remark,address=excluded.address,port=excluded.port,"
                    "inbound_tag=excluded.inbound_tag,payload=excluded.payload",
                    [(scan_id, panel_id, key, *values) for key, values in hosts.items()],
                )

    def finish_scan(self, scan_id: int, status: str, error: str | None = None,
                    *, _db: Any = None) -> None:
        with (nullcontext(_db) if _db is not None else self.connect()) as db:
            impacted_panels: set[str] = set()
            previous = db.execute(
                """SELECT id FROM scans
                   WHERE id < ? AND finished_at IS NOT NULL
                     AND status IN ('ok','degraded','partial')
                   ORDER BY id DESC LIMIT 1""",
                (scan_id,),
            ).fetchone()
            if previous:
                previous_id = int(previous[0])
                current_health = {
                    str(row["panel_id"]): str(row["status"])
                    for row in db.execute(
                        "SELECT panel_id,status FROM panel_snapshots WHERE scan_id=?", (scan_id,)
                    )
                }
                previous_health = {
                    str(row["panel_id"]): str(row["status"])
                    for row in db.execute(
                        "SELECT panel_id,status FROM panel_snapshots WHERE scan_id=?", (previous_id,)
                    )
                }
                healthy_panels = {
                    panel_id for panel_id, panel_status in current_health.items()
                    if panel_status == "ok" and previous_health.get(panel_id) == "ok"
                }
                for kind, table, keys in (("panel", "panel_snapshots", ("panel_id",)), ("node", "nodes", ("panel_id", "node_id")), ("inbound", "inbounds", ("panel_id", "core_id", "tag")), ("host", "inventory_hosts", ("panel_id", "host_id"))):
                    current_rows = db.execute(f"SELECT * FROM {table} WHERE scan_id=?", (scan_id,)).fetchall()
                    old_rows = db.execute(f"SELECT * FROM {table} WHERE scan_id=?", (previous_id,)).fetchall()
                    current = {tuple(row[key] for key in keys): row for row in current_rows}
                    old = {tuple(row[key] for key in keys): row for row in old_rows}
                    renamed_added: set[tuple[Any, ...]] = set()
                    renamed_removed: set[tuple[Any, ...]] = set()
                    if kind == "inbound":
                        # A tag/display-name rename appears as remove+add due to
                        # identity keys. Pair identical client configurations
                        # within the same panel/core and suppress a version bump.
                        removed_by_shape: dict[tuple[str, str, str], list[tuple[Any, ...]]] = {}
                        for identity in old.keys() - current.keys():
                            shape = (
                                str(identity[0]), str(identity[1]),
                                inbound_client_fingerprint(old[identity]),
                            )
                            removed_by_shape.setdefault(shape, []).append(identity)
                        for identity in current.keys() - old.keys():
                            shape = (
                                str(identity[0]), str(identity[1]),
                                inbound_client_fingerprint(current[identity]),
                            )
                            candidates = removed_by_shape.get(shape) or []
                            if candidates:
                                renamed_added.add(identity)
                                renamed_removed.add(candidates.pop())
                    for identity in sorted(current.keys() - old.keys(), key=str):
                        db.execute("INSERT INTO changes(scan_id,kind,action,panel_id,resource_id,after_payload,created_at) VALUES (?,?,?,?,?,?,?)", (scan_id, kind, "added", str(identity[0]), ":".join(map(str, identity)), current[identity]["payload"], utc_now()))
                        if (kind in {"host", "inbound"} and str(identity[0]) in healthy_panels
                                and identity not in renamed_added):
                            impacted_panels.add(str(identity[0]))
                    for identity in sorted(old.keys() - current.keys(), key=str):
                        db.execute("INSERT INTO changes(scan_id,kind,action,panel_id,resource_id,before_payload,created_at) VALUES (?,?,?,?,?,?,?)", (scan_id, kind, "removed", str(identity[0]), ":".join(map(str, identity)), old[identity]["payload"], utc_now()))
                        if (kind in {"host", "inbound"} and str(identity[0]) in healthy_panels
                                and identity not in renamed_removed):
                            impacted_panels.add(str(identity[0]))
                    for identity in sorted(current.keys() & old.keys(), key=str):
                        # Inbound topology is fully represented by normalized
                        # columns. Comparing historical raw payloads would turn
                        # removed client arrays into giant false-positive
                        # changes during the transition to compact inventory.
                        if kind == "inbound":
                            changed = any(
                                current[identity][field] != old[identity][field]
                                for field in ("core_name", "listen", "port", "protocol", "network", "security")
                            )
                            old_payload = _decoded_payload(old[identity]["payload"])
                            if old_payload.get("client_fields_version") == 1:
                                changed = changed or (
                                    inbound_client_fingerprint(current[identity])
                                    != inbound_client_fingerprint(old[identity])
                                )
                        else:
                            changed = comparable_payload(current[identity]["payload"]) != comparable_payload(old[identity]["payload"])
                        if changed:
                            db.execute("INSERT INTO changes(scan_id,kind,action,panel_id,resource_id,before_payload,after_payload,created_at) VALUES (?,?,?,?,?,?,?,?)", (scan_id, kind, "changed", str(identity[0]), ":".join(map(str, identity)), old[identity]["payload"], current[identity]["payload"], utc_now()))
                            panel_id = str(identity[0])
                            if panel_id not in healthy_panels:
                                continue
                            if kind == "host" and host_client_fingerprint(current[identity]) != host_client_fingerprint(old[identity]):
                                impacted_panels.add(panel_id)
                            elif kind == "inbound":
                                old_payload = _decoded_payload(old[identity]["payload"])
                                old_columns_changed = any(
                                    current[identity][field] != old[identity][field]
                                    for field in ("port", "protocol", "network", "security")
                                )
                                fingerprint_changed = (
                                    old_payload.get("client_fields_version") == 1
                                    and inbound_client_fingerprint(current[identity])
                                    != inbound_client_fingerprint(old[identity])
                                )
                                if old_columns_changed or fingerprint_changed:
                                    impacted_panels.add(panel_id)
                for panel_id in impacted_panels:
                    self._schedule_version_bump_db(
                        db, panel_id,
                        f"inventory scan {scan_id}: subscription-impacting change",
                        scan_id,
                    )
            db.execute("UPDATE scans SET finished_at=?,status=?,error=? WHERE id=?", (utc_now(), status, error, scan_id))

    def history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))]

    def inventory_snapshot(self, scan_id: int) -> dict[str, Any]:
        """Reconstruct a retained scan using the inventory recorded at that version."""
        with self.connect() as db:
            if self.is_postgres:
                db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            else:
                db.execute("BEGIN")
            scan = db.execute(
                "SELECT * FROM scans WHERE id=? AND finished_at IS NOT NULL", (scan_id,),
            ).fetchone()
            if scan is None:
                raise KeyError(scan_id)
            result: dict[str, Any] = {"scan": dict(scan)}
            for name, table, keys in (
                ("panels", "panel_snapshots", "panel_id"),
                ("nodes", "nodes", "panel_id,node_id"),
                ("inbounds", "inbounds", "panel_id,core_id,tag"),
                ("hosts", "inventory_hosts", "panel_id,host_id"),
                ("egress_outbounds", "egress_outbounds", "panel_id,core_id,outbound_tag"),
                ("egress_targets", "egress_targets", "panel_id,core_id,outbound_tag,target_index"),
                ("inbound_egress_bindings", "inbound_egress_bindings", "panel_id,core_id,inbound_tag"),
            ):
                result[name] = [dict(row) for row in db.execute(
                    f"SELECT * FROM {table} WHERE scan_id=? ORDER BY {keys}", (scan_id,),
                )]
            return result

    def panel_scan_status(self, scan_id: int, panel_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                """SELECT scan_id,panel_id,status,error FROM panel_snapshots
                   WHERE scan_id=? AND panel_id=?""",
                (int(scan_id), str(panel_id)),
            ).fetchone()
        return dict(row) if row else None

    def changes(self, limit: int = 200) -> list[dict[str, Any]]:
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM changes ORDER BY id DESC LIMIT ?", (limit,))]

    def route_plan_needs_refresh(self, scan_id: int) -> bool:
        """Return whether inventory topology changed since the active route plan.

        Ordinary scans should not create a new plan (and make every agent look
        stale) when only user/account data changed. Hosts and inbounds are the
        inventory objects that affect forwarding assignments.
        """
        with self.connect() as db:
            latest = db.execute(
                """SELECT coalesce(last_evaluated_scan_id,scan_id) AS scan_id
                   FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"""
            ).fetchone()
            if latest is None:
                return True
            return db.execute(
                """SELECT 1 FROM changes
                   WHERE scan_id > ? AND scan_id <= ?
                     AND kind IN ('host','inbound')
                   LIMIT 1""",
                (int(latest["scan_id"]), int(scan_id)),
            ).fetchone() is not None

    def route_plan_changed_panels(self, scan_id: int) -> list[str]:
        """Return panels with forwarding changes since the active plan."""
        with self.connect() as db:
            latest = db.execute(
                """SELECT coalesce(last_evaluated_scan_id,scan_id) AS scan_id
                   FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"""
            ).fetchone()
            if latest is None:
                return [
                    str(row["panel_id"])
                    for row in db.execute(
                        """SELECT panel_id FROM panel_snapshots
                           WHERE scan_id=? AND status != 'failed'
                           ORDER BY panel_id""",
                        (int(scan_id),),
                    )
                ]
            lower_bound = int(latest["scan_id"])
            return [
                str(row["panel_id"])
                for row in db.execute(
                    """SELECT DISTINCT panel_id FROM changes
                       WHERE scan_id > ? AND scan_id <= ?
                         AND kind IN ('host','inbound')
                         AND panel_id IS NOT NULL
                       ORDER BY panel_id""",
                    (lower_bound, int(scan_id)),
                )
            ]

    def overview(self) -> dict[str, Any]:
        profile_started = time.monotonic()
        with self.connect() as db:
            # Inventory rows are written panel-by-panel while a scan is running.
            # Serving that generation makes the dashboard temporarily lose every
            # panel that has not been visited yet.  Keep the last fully published
            # generation visible until the next usable scan is finished.
            scan = db.execute(
                """SELECT * FROM scans
                   WHERE finished_at IS NOT NULL AND status IN ('ok','degraded')
                   ORDER BY id DESC LIMIT 1"""
            ).fetchone()
            if not scan:
                return {"last_scan": None, "panels": [], "nodes": [], "inbounds": [], "hosts": []}
            sid = scan["id"]
            panels = [dict(row) for row in db.execute("SELECT * FROM panel_snapshots WHERE scan_id=?", (sid,))]
            for panel in panels:
                panel["panel_number"] = json.loads(panel["payload"]).get("panel_number")
            inbounds = [dict(row) for row in db.execute("SELECT * FROM inbounds WHERE scan_id=?", (sid,))]
            inventory_loaded_at = time.monotonic()
            panel_o3 = {
                row["panel_id"]: {
                    "enabled": bool(row["o3_enabled"]),
                    "slot": row["o3_slot"],
                    "state": row["o3_state"],
                }
                for row in db.execute(
                    "SELECT panel_id,o3_enabled,o3_slot,o3_state FROM panel_registry"
                )
            }
            core_o3 = {
                (row["panel_id"], row["core_id"]): {
                    "enabled": bool(row["enabled"]), "state": row["state"],
                }
                for row in db.execute("SELECT panel_id,core_id,enabled,state FROM o3_core_settings")
            }
            inbound_o3 = {
                (row["panel_id"], row["core_id"], row["tag"]): {
                    "enabled": bool(row["enabled"]), "state": row["state"],
                }
                for row in db.execute(
                    "SELECT panel_id,core_id,tag,enabled,state FROM o3_inbound_settings"
                )
            }
            profile_rows = db.execute(
                """SELECT panel_id,profile_id,name,usage_coefficient,inbound_tags,is_default
                   FROM panel_node_profiles WHERE enabled=1
                   ORDER BY panel_id,is_default DESC,profile_id"""
            ).fetchall()
            profiles_by_panel: dict[str, list[dict[str, Any]]] = {}
            for row in profile_rows:
                profile = dict(row)
                profile["inbound_tags"] = json.loads(profile["inbound_tags"])
                profiles_by_panel.setdefault(profile["panel_id"], []).append(profile)
            for inbound in inbounds:
                payload = json.loads(inbound["payload"])
                inbound["panel_number"] = payload.get("panel_number")
                inbound["inbound_number"] = payload.get("inbound_number")
                inbound["source_inbound_id"] = payload.get("source_inbound_id")
                inbound["source_remark"] = payload.get("source_remark")
                profiles = profiles_by_panel.get(inbound["panel_id"], [])
                explicit = next(
                    (profile for profile in profiles if inbound["tag"] in profile["inbound_tags"]),
                    None,
                )
                profile = explicit or next(
                    (profile for profile in profiles if profile["is_default"]),
                    None,
                )
                panel_scope = panel_o3.get(inbound["panel_id"], {
                    "enabled": False, "slot": None, "state": "disabled",
                })
                core_scope = core_o3.get(
                    (inbound["panel_id"], str(inbound["core_id"])),
                    {"enabled": True, "state": "enabled"},
                )
                inbound_scope = inbound_o3.get(
                    (inbound["panel_id"], str(inbound["core_id"]), str(inbound["tag"])),
                    {"enabled": True, "state": "enabled"},
                )
                core_enabled = core_scope["enabled"]
                inbound_enabled = inbound_scope["enabled"]
                inbound.update({
                    "profile_id": profile["profile_id"] if profile else None,
                    "profile_name": profile["name"] if profile else None,
                    "usage_coefficient": profile["usage_coefficient"] if profile else None,
                    "profile_is_default": bool(profile["is_default"]) if profile else False,
                    "profile_explicit": explicit is not None,
                    "panel_o3_enabled": panel_scope["enabled"],
                    "core_o3_enabled": core_enabled,
                    "o3_enabled": inbound_enabled,
                    "o3_effective_enabled": bool(
                        panel_scope["enabled"] and core_enabled and inbound_enabled
                    ),
                    "o3_slot": panel_scope["slot"],
                    "panel_o3_state": panel_scope["state"],
                    "core_o3_state": core_scope["state"],
                    "o3_state": inbound_scope["state"],
                })
            enrichment_finished_at = time.monotonic()
            nodes = [dict(row) for row in db.execute(
                "SELECT * FROM nodes WHERE scan_id=?", (sid,)
            )]
            hosts = self._hosts_with_management(db, sid)
            auxiliary_started_at = time.monotonic()
            result = {
                "last_scan": dict(scan),
                "panels": panels,
                "nodes": nodes,
                "inbounds": inbounds,
                "hosts": hosts,
                "changes": self.changes(),
                "scan_history": self.history(),
                "zones": self.zones(),
            }
            finished_at = time.monotonic()
            if finished_at - self._last_inventory_profile_flush >= 30:
                payload_bytes = len(json.dumps(
                    result, separators=(",", ":"), default=str,
                ).encode())
                duration_ms = (finished_at - profile_started) * 1000
                details = {
                    "scan_id": int(sid),
                    "phase_ms": {
                        "inventory_load": round((inventory_loaded_at - profile_started) * 1000, 2),
                        "enrichment": round((enrichment_finished_at - inventory_loaded_at) * 1000, 2),
                        "hosts": round((auxiliary_started_at - enrichment_finished_at) * 1000, 2),
                        "auxiliary": round((finished_at - auxiliary_started_at) * 1000, 2),
                    },
                    "rows": {
                        "panels": len(panels), "nodes": len(nodes),
                        "inbounds": len(inbounds), "hosts": len(hosts),
                        "changes": len(result["changes"]),
                        "scan_history": len(result["scan_history"]),
                        "zones": len(result["zones"]),
                    },
                }
                now = utc_now()
                db.execute(
                    """INSERT INTO operational_profiles
                       (profile_key,sample_count,total_duration_ms,max_duration_ms,
                        last_duration_ms,last_payload_bytes,max_payload_bytes,
                        details_json,updated_at)
                       VALUES ('inventory.overview',1,?,?,?,?,?,?,?)
                       ON CONFLICT(profile_key) DO UPDATE SET
                         sample_count=operational_profiles.sample_count+1,
                         total_duration_ms=operational_profiles.total_duration_ms+excluded.last_duration_ms,
                         max_duration_ms=max(operational_profiles.max_duration_ms,excluded.last_duration_ms),
                         last_duration_ms=excluded.last_duration_ms,
                         last_payload_bytes=excluded.last_payload_bytes,
                         max_payload_bytes=max(operational_profiles.max_payload_bytes,excluded.last_payload_bytes),
                         details_json=excluded.details_json,updated_at=excluded.updated_at""",
                    (duration_ms, duration_ms, duration_ms, payload_bytes,
                     payload_bytes, json.dumps(details, separators=(",", ":")), now),
                )
                self._last_inventory_profile_flush = finished_at
            return result

    def operational_profiles(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM operational_profiles ORDER BY profile_key"
            ).fetchall()
        values = []
        for row in rows:
            item = dict(row)
            item["average_duration_ms"] = round(
                float(item["total_duration_ms"] or 0)
                / max(1, int(item["sample_count"] or 0)), 2,
            )
            try:
                item["details"] = json.loads(item.pop("details_json") or "{}")
            except (TypeError, json.JSONDecodeError):
                item["details"] = {}
            values.append(item)
        return values

    def _hosts_with_management(self, db: sqlite3.Connection, scan_id: int) -> list[dict[str, Any]]:
        managed = {
            (row["panel_id"], str(row["host_id"])): row
            for row in db.execute("SELECT * FROM managed_hosts")
        }
        latest_plan = db.execute(
            "SELECT id FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assigned = set()
        if latest_plan:
            assigned = {
                (row["panel_id"], str(row["host_id"]))
                for row in db.execute(
                    "SELECT panel_id,host_id FROM route_assignments WHERE plan_id=?",
                    (latest_plan["id"],),
                )
            }
        dns_ready = {
            row["panel_id"]: bool(row["dns_provider"] and row["dns_account_id"] and row["dns_api_token"])
            for row in db.execute(
                "SELECT panel_id,dns_provider,dns_account_id,dns_api_token FROM panel_registry"
            )
        }
        hosts = []
        for row in db.execute("SELECT * FROM inventory_hosts WHERE scan_id=?", (scan_id,)):
            item = dict(row)
            try:
                inventory_payload = json.loads(item.get("payload") or "{}")
            except (TypeError, json.JSONDecodeError):
                inventory_payload = {}
            item["host_backend"] = inventory_payload.get("_host_backend") or "panel"
            item["associated_inbound_ids"] = inventory_payload.get("_xui_inbound_ids") or []
            item["associated_inbound_tags"] = inventory_payload.get("_xui_inbound_tags") or []
            item["host_kind"] = (
                "3x-ui informational host"
                if item["host_backend"] == "xui" and inventory_payload.get("_xui_routable") is False
                else "3x-ui custom host"
                if item["host_backend"] == "xui"
                else "Panel host"
            )
            item["o3_disposition"] = (
                "skipped"
                if item["host_backend"] == "xui" and inventory_payload.get("_xui_routable") is False
                else "eligible"
            )
            if item["o3_disposition"] == "skipped":
                item["status"] = "skipped"
            current = managed.get((item["panel_id"], str(item["host_id"])))
            item["o3_managed"] = bool(current and current["status"] == "managed")
            item["o3_status"] = current["status"] if current else "unmanaged"
            item["o3_routable"] = (item["panel_id"], str(item["host_id"])) in assigned
            item["o3_manageable"] = item["o3_routable"] and dns_ready.get(item["panel_id"], False)
            if item["o3_disposition"] == "skipped":
                item["o3_unavailable_reason"] = "Skipped: informational or loopback subscription entry"
            elif not item["o3_routable"]:
                item["o3_unavailable_reason"] = "Not routable in the latest O3 plan"
            elif not dns_ready.get(item["panel_id"], False):
                item["o3_unavailable_reason"] = "Panel has no DNS credentials"
            else:
                item["o3_unavailable_reason"] = None
            if current:
                original_payload = json.loads(current["original_payload"])
                managed_payload = json.loads(current["managed_payload"])
                original_address = original_payload.get("address")
                managed_address = managed_payload.get("address")
                item["original_address"] = (
                    ",".join(map(str, original_address))
                    if isinstance(original_address, list) else original_address
                )
                item["original_port"] = original_payload.get("port")
                item["managed_address"] = (
                    ",".join(map(str, managed_address))
                    if isinstance(managed_address, list) else managed_address
                )
                item["managed_port"] = managed_payload.get("port")
                address = managed_address
                item["address"] = ",".join(map(str, address)) if isinstance(address, list) else address
                item["port"] = managed_payload.get("port")
            else:
                item["original_address"] = item.get("address")
                item["original_port"] = item.get("port")
                item["managed_address"] = None
                item["managed_port"] = None
            hosts.append(item)
        return hosts
