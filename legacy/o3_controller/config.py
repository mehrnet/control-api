from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class PanelConfig:
    id: str
    name: str
    base_url: str
    username: str | None = None
    password: str | None = None
    api_token: str | None = None
    verify_tls: bool = True
    timeout_seconds: float = 15.0
    panel_type: str = "managed"
    external_target: str | None = None
    external_slot: int | None = None
    xui_node_mode: str = "external"
    xui_node_zone_ids: tuple[str, ...] | None = None
    managed_core_ids: tuple[str, ...] | None = None
    proxy_url: str | None = None


@dataclass(frozen=True)
class Settings:
    root_uuid: str
    database_path: Path
    scan_interval_seconds: int
    panels: tuple[PanelConfig, ...]
    public_url: str
    controller_cidrs: str
    telemetry_interval_seconds: int = 30
    telemetry_retention_days: int = 7
    maintenance_interval_seconds: int = 900
    deep_audit_interval_seconds: int = 3600
    inventory_detailed_hours: int = 72
    inventory_archive_days: int = 30
    account_id: str = ""
    account_secret: str = ""
    deployment_token: str = ""
    process_role: str = "all"
    process_slot: str = "legacy"
    build_id: str = "development"
    listen_host: str = "127.0.0.1"
    listen_port: int = 30000
    traffic_max_bytes_per_second: int = 12_500_000_000
    traffic_max_packets_per_second: int = 20_000_000
    coordination_database_url: str = ""
    database_url: str = ""
    edge_promotion_enforced: bool = False
    edge_promotion_mode: str = "dry-run"
    panel_slow_threshold_ms: int = 5_000
    panel_slow_cooldown_seconds: int = 120
    telegram_proxy_url: str = ""
    observation_only: bool = False


def load_settings(path: str | Path | None = None) -> Settings:
    config_path = Path(path or os.getenv("O3_CONFIG", "ops/config/o3.yaml"))
    raw = yaml.safe_load(config_path.read_text()) if config_path.exists() else {}
    def expand(value):
        if isinstance(value, str):
            return os.path.expandvars(value)
        if isinstance(value, dict):
            return {key: expand(item) for key, item in value.items()}
        if isinstance(value, list):
            return [expand(item) for item in value]
        return value

    raw = expand(raw)
    def env_bool(name: str, fallback: bool = False) -> bool:
        value = os.getenv(name)
        if value is None:
            return bool(fallback)
        return value.strip().lower() in {"1", "true", "yes", "on"}
    server = raw.get("server", {})
    root_uuid = os.getenv("O3_ROOT_UUID", server.get("root_uuid", ""))
    if not root_uuid:
        raise RuntimeError("O3_ROOT_UUID or server.root_uuid is required")
    try:
        root_uuid = str(uuid.UUID(root_uuid))
    except ValueError as exc:
        raise RuntimeError("O3_ROOT_UUID must be a UUID") from exc

    account_id = str(os.getenv("O3_ACCOUNT_ID", server.get("account_id", ""))).strip().lower()
    account_secret = str(os.getenv("O3_ACCOUNT_SECRET", server.get("account_secret", ""))).strip()
    if bool(account_id) != bool(account_secret):
        raise RuntimeError("O3_ACCOUNT_ID and O3_ACCOUNT_SECRET must be configured together")
    if account_id and (not 6 <= len(account_id) <= 12
                       or any(ch not in "0123456789abcdefghijklmnopqrstuvwxyz" for ch in account_id)):
        raise RuntimeError("O3_ACCOUNT_ID must be 6-12 lowercase Base36 characters")
    base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    if account_secret and (len(account_secret) != 43 or any(ch not in base62 for ch in account_secret)):
        raise RuntimeError("O3_ACCOUNT_SECRET must be exactly 43 Base62 characters")

    process_role = str(os.getenv("O3_PROCESS_ROLE", server.get("process_role", "all"))).lower()
    if process_role not in {"all", "web", "worker"}:
        raise RuntimeError("O3_PROCESS_ROLE must be all, web, or worker")

    database = os.getenv("O3_DATABASE", raw.get("database", "data/o3.sqlite3"))
    panels: list[PanelConfig] = []
    for item in raw.get("panels", []):
        panels.append(
            PanelConfig(
                id=str(item["id"]),
                name=str(item.get("name", item["id"])),
                base_url=str(item["base_url"]).rstrip("/"),
                username=item.get("username"),
                password=item.get("password"),
                api_token=item.get("api_token"),
                verify_tls=bool(item.get("verify_tls", True)),
                timeout_seconds=float(item.get("timeout_seconds", 15)),
                panel_type=str(item.get("panel_type", "managed")),
                external_target=item.get("external_target"),
                external_slot=(int(item["external_slot"]) if item.get("external_slot") is not None else None),
                xui_node_mode=str(item.get("xui_node_mode", "external")),
                xui_node_zone_ids=(
                    tuple(str(value) for value in item["xui_node_zone_ids"])
                    if item.get("xui_node_zone_ids") is not None else None
                ),
                managed_core_ids=(
                    tuple(str(value) for value in item["managed_core_ids"])
                    if item.get("managed_core_ids") is not None else None
                ),
                proxy_url=item.get("proxy_url"),
            )
        )
    return Settings(
        root_uuid=root_uuid,
        database_path=Path(database),
        scan_interval_seconds=int(raw.get("scan_interval_seconds", 300)),
        panels=tuple(panels),
        public_url=os.getenv(
            "O3_PUBLIC_URL",
            server.get("public_url", "https://control-api.mehrnet.com"),
        ).rstrip("/"),
        controller_cidrs=os.getenv("O3_CONTROLLER_CIDRS", server.get("controller_cidrs", "195.234.126.201/32")),
        telemetry_interval_seconds=max(1, int(os.getenv(
            "O3_TELEMETRY_INTERVAL_SECONDS", raw.get("telemetry_interval_seconds", 30)
        ))),
        telemetry_retention_days=max(1, int(os.getenv(
            "O3_TELEMETRY_RETENTION_DAYS", raw.get("telemetry_retention_days", 7)
        ))),
        maintenance_interval_seconds=max(0, int(os.getenv(
            "O3_MAINTENANCE_INTERVAL_SECONDS", raw.get("maintenance_interval_seconds", 900)
        ))),
        deep_audit_interval_seconds=max(300, int(os.getenv(
            "O3_DEEP_AUDIT_INTERVAL_SECONDS", raw.get("deep_audit_interval_seconds", 3600)
        ))),
        inventory_detailed_hours=max(24, int(os.getenv(
            "O3_INVENTORY_DETAILED_HOURS", raw.get("inventory_detailed_hours", 72)
        ))),
        inventory_archive_days=max(1, int(os.getenv(
            "O3_INVENTORY_ARCHIVE_DAYS", raw.get("inventory_archive_days", 30)
        ))),
        account_id=account_id,
        account_secret=account_secret,
        deployment_token=str(os.getenv(
            "O3_DEPLOY_TOKEN", server.get("deployment_token", "")
        )).strip(),
        process_role=process_role,
        process_slot=str(os.getenv("O3_SLOT", server.get("slot", "legacy"))),
        build_id=str(os.getenv("O3_BUILD_ID", server.get("build_id", "development"))),
        listen_host=str(os.getenv("O3_LISTEN_HOST", server.get("listen_host", "127.0.0.1"))),
        listen_port=max(1, min(65535, int(os.getenv(
            "O3_LISTEN_PORT", server.get("listen_port", 30000)
        )))),
        traffic_max_bytes_per_second=max(1, int(os.getenv(
            "O3_TRAFFIC_MAX_BYTES_PER_SECOND",
            raw.get("traffic_max_bytes_per_second", 12_500_000_000),
        ))),
        traffic_max_packets_per_second=max(1, int(os.getenv(
            "O3_TRAFFIC_MAX_PACKETS_PER_SECOND",
            raw.get("traffic_max_packets_per_second", 20_000_000),
        ))),
        coordination_database_url=str(os.getenv(
            "O3_COORDINATION_DATABASE_URL",
            raw.get("coordination_database_url", ""),
        )).strip(),
        database_url=str(os.getenv(
            "O3_STORAGE_DATABASE_URL", raw.get("database_url", ""),
        )).strip(),
        edge_promotion_enforced=env_bool(
            "O3_EDGE_PROMOTION_ENFORCE",
            bool(raw.get("edge_promotion_enforced", False)),
        ),
        edge_promotion_mode=str(os.getenv(
            "O3_EDGE_PROMOTION_MODE", raw.get("edge_promotion_mode", "dry-run")
        )).strip().lower().replace("_", "-"),
        panel_slow_threshold_ms=max(250, int(os.getenv(
            "O3_PANEL_SLOW_THRESHOLD_MS", raw.get("panel_slow_threshold_ms", 5_000)
        ))),
        panel_slow_cooldown_seconds=max(0, int(os.getenv(
            "O3_PANEL_SLOW_COOLDOWN_SECONDS", raw.get("panel_slow_cooldown_seconds", 120)
        ))),
        telegram_proxy_url=str(os.getenv(
            "O3_TELEGRAM_PROXY_URL", raw.get("telegram_proxy_url", "")
        )).strip(),
        observation_only=env_bool(
            "O3_OBSERVATION_ONLY",
            bool(raw.get("observation_only", False)),
        ),
    )
