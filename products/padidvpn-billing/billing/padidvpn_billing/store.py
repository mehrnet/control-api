"""Minimal PadidVPN billing store.

Only reads used by the billing runtime are implemented. Control fleet, DNS,
agent, telemetry and route storage are intentionally absent.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import PanelConfig
from .postgres_compat import PostgresConnection, create_pool


DEFAULT_CONTROL_ACCOUNT_CAPABILITIES = (
    "panels", "operations", "flows", "flows:admin",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, path: Path, *, database_url: str = "",
                 initialize_schema: bool = False,
                 expected_traffic_interval_ms: int = 30_000,
                 traffic_max_bytes_per_second: int = 12_500_000_000,
                 traffic_max_packets_per_second: int = 20_000_000) -> None:
        self.path = Path(path)
        self.database_url = database_url.strip()
        self.is_postgres = self.database_url.startswith(("postgres://", "postgresql://"))
        self._postgres_pool = create_pool(self.database_url) if self.is_postgres else None
        self.expected_traffic_interval_ms = max(1, int(expected_traffic_interval_ms))
        self.traffic_max_bytes_per_second = max(1, int(traffic_max_bytes_per_second))
        self.traffic_max_packets_per_second = max(1, int(traffic_max_packets_per_second))
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def connect(self, *, autocommit: bool = False) -> sqlite3.Connection:
        if self.is_postgres:
            return PostgresConnection(  # type: ignore[return-value]
                self._postgres_pool, autocommit=autocommit,
            )
        connection = sqlite3.connect(
            self.path, isolation_level=None if autocommit else "",
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA synchronous=NORMAL")
        connection.execute("PRAGMA wal_autocheckpoint=2000")
        return connection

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

    def panel_config(self, panel_id: str) -> PanelConfig | None:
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
        with self.connect() as db:
            if account_id is None:
                rows = db.execute(
                    """SELECT p.panel_id,p.name,p.panel_type,p.enabled,p.deleted,
                              'admin' AS access_level,NULL AS assigned_at
                       FROM panel_registry p
                       WHERE p.enabled=1 AND p.deleted=0
                       ORDER BY p.panel_number,p.panel_id"""
                ).fetchall()
            else:
                rows = db.execute(
                    """SELECT a.panel_id,a.access_level,a.created_at AS assigned_at,
                              p.name,p.panel_type,p.enabled,p.deleted
                       FROM control_account_panels a
                       LEFT JOIN panel_registry p ON p.panel_id=a.panel_id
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

    def live_traffic(self, now_ms: int, window_ms: int = 120_000,
                     expected_interval_ms: int = 30_000) -> dict[str, Any]:
        """PadidVPN no longer ingests controller live-traffic samples."""
        return {"samples": [], "stale_sample_count": 0, "stale_after_ms": 0,
                "anomalies": {"last_24h": 0, "latest_at_ms": None}}

    def latest_panel_snapshot(self, panel_id: str) -> dict[str, Any]:
        """PadidVPN no longer stores controller panel snapshots."""
        return {}
