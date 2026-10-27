from __future__ import annotations

import asyncio
import hashlib
import base64
import gzip
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import shlex
import sqlite3
import subprocess
import threading
import time
import urllib.parse
import urllib.error
import urllib.request
from contextlib import asynccontextmanager
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from .client import PanelError, panel_client
from .config import Settings, load_settings
from .dns import CloudflareError, DNSPreviewService
from .management import HostManagementError, ManagedHostService
from .maintenance import cleanup_orphan_panel_nodes
from .notifications import (
    SYSTEM_PANEL_ID, NotificationError, NotificationService, TelegramClient,
    validate_destination,
)
from .reconcile import (
    _node_connect_ipv4, ensure_fleet_manifest_current, reconcile_zone, refresh_fleet_manifest,
    refresh_node_registrations, retire_node_registrations, suspend_zone_runtime,
    verify_node_registrations, verify_zone_current,
)
from .routing import RoutingOrchestrator
from .promotion_notifications import publish_promotion_decision
from .store import RECONCILIATION_LANES, Store
from .telemetry import (
    TelemetryCollector, _attach_access_log_health, _normalize_observability,
)
from .versioning import VersionBumpService
from .backend_versioning import BackendVersionService
from .certificates import CertificateError, CertificateService
from .zone_dns import ZoneDNSError, ZoneDNSManager
from .providers import ProviderRegistry
from .server_providers import (
    ServerProviderConflictError, ServerProviderError, ServerProviderRegistry,
    ServerProviderValidationError,
)
from .reality import RealityMutationError, RealityMutationService
from .runtime import CrossProcessLock, WorkerLeadership
from .ports import AGENT_API_PORT, LEGACY_AGENT_API_PORT, agent_api_url
from .probes import (
    PRIMARY_VANTAGE_ID, MASS_CONFIRMATION_WINDOW_MS, active_ingress_zone_ids,
    advance_notice_state, classify_vantage, confirming_vantages, correlated_path_failure,
    partition_reachability_transitions, path_evidence, report_age_error,
)
from . import bedrock
from .agent_release import load_agent_release
from .host_stats import ControllerHostSampler
from .incarnations import (
    IncarnationError, IncarnationService, identity_from_headers, valid_boot_id,
)
from .panel_contracts import build_panel_contract
from .panel_adapters import PanelResourceAdapter
from .panel_mutations import execute_panel_action
from .edge_lifecycle import EdgeLifecycleService
from .retained_inventory import RetainedPanelInventory
from .host_management_workflow import HostManagementWorkflow
from .job_runner import execute_claimed_job
from .operation_api import job_filters, operation_filters
from .public_api import public_health, public_panels, public_plans
from .admin_read_models import build_intent_divergence
from .drill_monitor import monitor_recovery_drills
from .admin_system import build_admin_system
from .monitoring_image import render_monitoring_html, screenshot_monitoring_html
from .radar import (
    RadarClient,
    RadarError,
    current_subscription_config_probes,
    subscription_config_metadata,
)
from control_api.flows import (
    FlowExecutor, FlowRepository, FlowService, OperationRegistry,
    build_module_catalog, create_flow_router, register_controller_operations,
)


logger = logging.getLogger("o3.controller")


def _monitoring_edge_details(
        row: dict[str, Any], zones: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """Describe the ingress edge attributed by a retained probe result.

    This deliberately uses only retained route and zone metadata.  Monitoring
    reads must stay local and must never turn into DNS or provider lookups.
    """
    zone_id = str(row.get("relay_zone") or row.get("physical_zone") or "").strip()
    if not zone_id:
        return None
    zone = zones.get(zone_id) or {}
    node_alias = str(zone.get("node_alias") or "").strip()
    alias = node_alias or str(zone.get("name") or "").strip() or zone_id
    domain = str(zone.get("node_fqdn") or "").strip().rstrip(".")
    if domain.lower() in {"n-none.o3.w4r.app", "n-null.o3.w4r.app"}:
        domain = ""
    if not domain and node_alias:
        domain = f"n-{node_alias}.o3.w4r.app"
    if not domain:
        route_host = str(row.get("route_host") or row.get("backend_alias") or "").strip()
        try:
            ipaddress.ip_address(route_host)
        except ValueError:
            domain = route_host.rstrip(".")

    ipv4 = None
    # Monitoring describes the customer-facing edge address.  A floating or
    # replacement address can be advertised in DNS while the agent continues
    # to report its primary interface as observed_ipv4, so advertised_ipv4 is
    # authoritative here.
    for value in (
        zone.get("advertised_ipv4"), zone.get("observed_ipv4"), zone.get("address"),
    ):
        candidate = str(value or "").strip()
        try:
            if ipaddress.ip_address(candidate).version == 4:
                ipv4 = candidate
                break
        except ValueError:
            continue

    port = row.get("endpoint_port")
    if port in (None, ""):
        port = row.get("public_port")
    return {
        "zone_id": zone_id,
        "alias": alias,
        "domain": domain or None,
        "ipv4": ipv4,
        "port": port if port not in (None, "") else None,
    }


def evaluate_worker_freshness(
    worker_rows: list[dict[str, Any]], *, required_workers: set[str],
    cadence: dict[str, int], now: datetime,
) -> tuple[bool, list[str]]:
    """Annotate worker history while gating only active worker contracts."""
    observed_workers: set[str] = set()
    workers_fresh = True
    for row in worker_rows:
        worker = str(row.get("worker") or "")
        observed_workers.add(worker)
        stamp = row.get("last_started_at") or row.get("last_success_at")
        try:
            age = max(0.0, (now - datetime.fromisoformat(str(stamp))).total_seconds())
        except (TypeError, ValueError):
            age = None
        maximum = cadence.get(worker, 300)
        row["age_seconds"] = age
        row["max_age_seconds"] = maximum
        row["fresh"] = age is not None and age <= maximum
        row["readiness_critical"] = worker in required_workers
        if row["readiness_critical"] and not row["fresh"]:
            workers_fresh = False
    missing_workers = sorted(required_workers - observed_workers)
    return workers_fresh and not missing_workers, missing_workers


def resolve_probe_endpoint(candidates: list[dict[str, Any]]) -> tuple[dict[str, Any], str, list[dict[str, Any]]]:
    """Resolve endpoint attribution only when every candidate agrees."""
    signatures: dict[tuple[Any, ...], dict[str, Any]] = {}
    for candidate in candidates:
        signature = tuple(candidate.get(key) for key in (
            "backend_alias", "relay_zone", "physical_zone", "path_mode",
        ))
        signatures.setdefault(signature, candidate)
    route = next(iter(signatures.values())) if len(signatures) == 1 else {}
    state = "matched" if route else "ambiguous" if candidates else "unmatched"
    return route, state, list(signatures.values())


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    agent_dist_root = Path(os.getenv("O3_AGENT_DIST", "/app/agent_dist"))
    agent_install_root = Path(os.getenv("O3_AGENT_INSTALL", "/app/agent_install"))
    bedrock_root = Path(os.getenv("O3_BEDROCK_ROOT", "/app/source/o3-bedrock"))
    probe_dist_root = Path(os.getenv(
        "O3_PROBE_DIST", "/app/source/tools/xray-probe-go/dist",
    ))
    drill_data_root = Path(os.getenv(
        "O3_DRILL_DATA", str(settings.database_path.parent),
    ))
    store = Store(
        settings.database_path,
        expected_traffic_interval_ms=settings.telemetry_interval_seconds * 1000,
        traffic_max_bytes_per_second=settings.traffic_max_bytes_per_second,
        traffic_max_packets_per_second=settings.traffic_max_packets_per_second,
        database_url=settings.database_url,
    )
    incarnations = IncarnationService(store)
    controller_host = ControllerHostSampler(settings.database_path.parent)
    providers = ProviderRegistry(store)
    server_providers = ServerProviderRegistry(store)
    edge_lifecycle = EdgeLifecycleService(
        store, default_mode=settings.edge_promotion_mode,
    )
    edge_lifecycle.bootstrap()
    routing = RoutingOrchestrator(
        store, edge_promotion_enforced=settings.edge_promotion_enforced,
    )
    dns_preview = DNSPreviewService(store)
    job_context = threading.local()
    panel_budget_lock = threading.Lock()
    fleet_manifest_lock = threading.Lock()
    panel_budget: dict[str, dict[str, Any]] = {}

    def panel_budget_state(panel_id: str) -> dict[str, Any]:
        with panel_budget_lock:
            cached = panel_budget.get(panel_id)
        if cached is not None:
            return dict(cached)
        # A worker takeover starts with no process memory.  Persisted circuit
        # state prevents it from immediately resuming background reads against
        # a panel that the former leader had already identified as slow.
        saved = store.controller_setting(f"panel_api_budget:{panel_id}", {})
        value = dict(saved) if isinstance(saved, dict) else {}
        with panel_budget_lock:
            panel_budget[panel_id] = value
        return value

    def record_panel_budget(panel_id: str, operation: str, duration_ms: int,
                            *, success: bool, deferred: bool = False) -> dict[str, Any]:
        """Track upstream cost separately from panel inventory freshness.

        The latest state is stored in the shared controller database.  Local
        memory is only a short-lived cache, so a newly elected worker observes
        an existing cooldown before it schedules optional panel reads.
        """
        now_ms = int(time.time() * 1000)
        with panel_budget_lock:
            row = panel_budget.setdefault(panel_id, {
                "scan_count": 0, "fingerprint_count": 0, "deferred_count": 0,
                "last_duration_ms": 0, "last_operation": None,
                "last_success": None, "cooldown_until_ms": 0,
            })
            row[f"{operation}_count"] = int(row.get(f"{operation}_count") or 0) + 1
            row["last_duration_ms"] = int(duration_ms)
            row["last_operation"] = operation
            row["last_success"] = bool(success)
            if deferred:
                row["deferred_count"] = int(row.get("deferred_count") or 0) + 1
            if success and duration_ms >= settings.panel_slow_threshold_ms:
                row["cooldown_until_ms"] = max(
                    int(row.get("cooldown_until_ms") or 0),
                    now_ms + settings.panel_slow_cooldown_seconds * 1000,
                )
            row["cooldown_remaining_ms"] = max(
                0, int(row.get("cooldown_until_ms") or 0) - now_ms,
            )
            row["updated_at_ms"] = now_ms
            value = dict(row)
        try:
            store.save_controller_setting(f"panel_api_budget:{panel_id}", value)
        except Exception:
            # Budget persistence improves takeover behavior, but a transient
            # database error must never make the upstream operation fail.
            pass
        return value

    def panel_nonessential_deferred(panel_id: str) -> int:
        state = panel_budget_state(panel_id)
        return max(0, int(state.get("cooldown_until_ms") or 0) - int(time.time() * 1000))
    telemetry = TelemetryCollector(
        store,
        interval_seconds=settings.telemetry_interval_seconds,
        retention_days=settings.telemetry_retention_days,
        inventory_detailed_hours=settings.inventory_detailed_hours,
        inventory_archive_days=settings.inventory_archive_days,
        read_only=settings.process_role == "web",
    )
    def prepare_host_routes(assignments: list[dict[str, Any]]) -> dict[str, float]:
        plan_id = store.latest_route_plan_id()
        physical = sorted({
            str(row["physical_zone"]) for row in assignments
            if row.get("destination_type", "physical") == "physical"
        })
        relays = sorted({
            str(row["relay_zone"]) for row in assignments
            if row.get("path_mode", "relay") != "direct"
        })
        if physical:
            refresh_fleet_manifest(settings)
        def stage(zone_ids: list[str]) -> float:
            started = time.perf_counter()
            pending = [
                zone_id for zone_id in zone_ids
                if plan_id is None or not store.zone_plan_is_current(zone_id, plan_id)
            ]
            if not pending:
                return 0.0
            work_key = getattr(job_context, "work_key", None)
            phase = getattr(job_context, "phase", "route-staging")
            if work_key:
                store.checkpoint_reconciliation_job(
                    work_key, phase,
                    {"pending_zone_ids": pending, "completed_zone_ids": []},
                    claim_token=str(job_context.claim_token),
                    lease_epoch=int(job_context.lease_epoch),
                )
            errors: list[tuple[str, Exception]] = []
            completed: list[str] = []
            # Agents are independent control-plane endpoints. A small bound
            # gives most of the latency win without creating a synchronized
            # CPU/network spike across the fleet.
            with ThreadPoolExecutor(max_workers=min(4, len(pending))) as executor:
                futures = {
                    executor.submit(
                        reconcile_zone, settings, store, zone_id,
                        register_nodes=False,
                    ): zone_id
                    for zone_id in pending
                }
                for future in as_completed(futures):
                    try:
                        future.result()
                        completed.append(futures[future])
                        if work_key:
                            store.checkpoint_reconciliation_job(
                                work_key, phase,
                                {"pending_zone_ids": sorted(set(pending) - set(completed)),
                                 "completed_zone_ids": sorted(completed)},
                                claim_token=str(job_context.claim_token),
                                lease_epoch=int(job_context.lease_epoch),
                            )
                    except Exception as exc:
                        errors.append((futures[future], exc))
            if errors:
                raise RuntimeError("; ".join(
                    f"{zone_id}: {exc}" for zone_id, exc in errors
                ))
            return round((time.perf_counter() - started) * 1000, 2)

        # Relays may only advertise a generation after every physical target
        # has acknowledged it. Within each dependency tier, stage in parallel.
        job_context.phase = "physical-staging"
        physical_ms = stage(physical)
        job_context.phase = "relay-staging"
        relay_ms = stage(relays)
        return {"physical_staging": physical_ms, "relay_staging": relay_ms}

    managed_hosts = ManagedHostService(store, prepare_routes=prepare_host_routes)
    retained_inventory = RetainedPanelInventory(store)
    notification_service = NotificationService(
        store,
        telegram_factory=lambda token: TelegramClient(
            token, proxy_url=settings.telegram_proxy_url
        ),
    )
    versioning = VersionBumpService(store, notifier=notification_service)
    backend_versioning = BackendVersionService(store, notifier=notification_service)
    certificates = CertificateService(store, settings.database_path.parent)
    zone_dns = ZoneDNSManager(store)
    reality = RealityMutationService(
        store, settings.database_path.parent / "core-backups" / "reality-mutations"
    )
    store.sync_panels(settings.panels)
    lock = threading.Lock()
    routing_lock = threading.Lock()
    host_management_lock = threading.Lock()
    version_lock = threading.Lock()
    reconcile_locks: dict[str, threading.Lock] = {}
    reconcile_locks_guard = threading.Lock()
    auto_classifications: set[str] = set()
    auto_classification_guard = threading.Lock()
    scope_lock = threading.Lock()
    maintenance_lock = threading.Lock()
    system_remediation_lock = threading.Lock()
    certificate_worker_lock = threading.Lock()
    # SQLite has one durable writer and therefore retains a fleet-wide gate.
    # PostgreSQL can safely ingest different nodes concurrently; use a small
    # per-node gate there so retries for one cursor stay ordered without a busy
    # edge blocking every other node's access logs and telemetry.
    access_ingest_lock = asyncio.Lock()
    telemetry_ingest_lock = asyncio.Lock()
    access_ingest_locks: dict[str, asyncio.Lock] = {}
    telemetry_ingest_locks: dict[str, asyncio.Lock] = {}

    def node_ingest_lock(*, zone_id: str, telemetry: bool) -> asyncio.Lock:
        if not store.is_postgres:
            return telemetry_ingest_lock if telemetry else access_ingest_lock
        locks = telemetry_ingest_locks if telemetry else access_ingest_locks
        return locks.setdefault(zone_id, asyncio.Lock())
    stop_event = threading.Event()
    background_workers: list[threading.Thread] = []
    worker_supervisor: threading.Thread | None = None
    persisted_audit_ms = int(store.controller_setting("last_deep_audit_ms", 0) or 0)
    persisted_audit_age = max(0.0, time.time() - persisted_audit_ms / 1000)
    last_deep_audit = (
        time.monotonic() - persisted_audit_age if persisted_audit_ms else 0.0
    )
    app = FastAPI(title="O3 Controller", version="0.1.0", docs_url=None, redoc_url=None)
    process_started_at = time.time()
    leadership = WorkerLeadership(
        settings.database_path.parent,
        slot=settings.process_slot,
        build_id=settings.build_id,
        postgres_dsn=settings.coordination_database_url,
    )
    inventory_scan_guard = CrossProcessLock(
        settings.database_path.parent,
        name="inventory-scan",
        postgres_dsn=settings.coordination_database_url,
    )
    app.state.o3_ready = False
    app.state.o3_draining = False
    app.state.o3_active_requests = 0
    app.state.o3_leadership = leadership
    app.state.o3_worker_state = "starting" if settings.process_role in {"all", "worker"} else "web"
    request_count_guard = threading.Lock()
    prefix = f"/{settings.root_uuid}"
    session_cookie = "o3_session"
    session_ttl_seconds = 12 * 60 * 60
    login_attempts: dict[str, list[float]] = {}
    login_attempt_guard = threading.Lock()
    agent_release_cache: dict[str, Any] | None = None

    @app.middleware("http")
    async def deployment_drain_middleware(request: Request, call_next):
        exempt = request.url.path in {
            "/livez", "/readyz", "/healthz", "/leaderz",
            "/internal/deployment/drain",
        } or request.url.path == "/health" or request.url.path.startswith("/public/")
        with request_count_guard:
            if app.state.o3_draining and not exempt:
                return JSONResponse(
                    {"detail": "controller replica is draining"},
                    status_code=503,
                    headers={"Retry-After": "1"},
                )
            if not exempt:
                app.state.o3_active_requests += 1
        try:
            return await call_next(request)
        finally:
            if not exempt:
                with request_count_guard:
                    app.state.o3_active_requests = max(
                        0, int(app.state.o3_active_requests) - 1
                    )

    def root_credentials_valid(account_id: str, account_secret: str) -> bool:
        if not settings.account_id or not settings.account_secret:
            return False
        id_ok = len(account_id) == len(settings.account_id) and secrets.compare_digest(
            account_id.encode(), settings.account_id.encode()
        )
        secret_ok = len(account_secret) == len(settings.account_secret) and secrets.compare_digest(
            account_secret.encode(), settings.account_secret.encode()
        )
        return id_ok and secret_ok

    def scoped_secret_hash(account_id: str, account_secret: str) -> str:
        return hmac.new(
            settings.account_secret.encode(),
            f"{account_id}:{account_secret}".encode(), hashlib.sha256,
        ).hexdigest()

    def root_principal() -> dict[str, Any]:
        return {
            "authenticated": True, "account_id": settings.account_id,
            "account_name": "Root", "role": "root",
            "capabilities": ["admin"], "panel_ids": None,
        }

    def authenticate_account(account_id: str, account_secret: str,
                             *, touch_login: bool = False) -> dict[str, Any] | None:
        if root_credentials_valid(account_id, account_secret):
            return root_principal()
        if not account_id or not account_secret or not settings.account_secret:
            return None
        account = store.control_account(account_id, include_secret_hash=True)
        if account is None:
            return None
        supplied = scoped_secret_hash(account_id, account_secret)
        expected = str(account.get("secret_hash") or "")
        if len(supplied) != len(expected) or not secrets.compare_digest(supplied, expected):
            return None
        if touch_login:
            store.control_account(account_id, touch_login=True)
        return {
            "authenticated": True, "account_id": account_id,
            "account_name": account.get("name"), "role": account.get("role"),
            "capabilities": list(account.get("capabilities") or ["panels", "flows"]),
            "panel_ids": list(account.get("panel_ids") or []),
        }

    def create_session_cookie(account_id: str) -> str:
        expires = int(time.time()) + session_ttl_seconds
        payload = f"{account_id}.{expires}".encode()
        encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode()
        signature = hmac.new(settings.account_secret.encode(), encoded.encode(), hashlib.sha256).hexdigest()
        return f"{encoded}.{signature}"

    def session_account_id(value: str | None) -> str | None:
        if not value or not settings.account_secret:
            return None
        try:
            encoded, signature = value.rsplit(".", 1)
            expected = hmac.new(
                settings.account_secret.encode(), encoded.encode(), hashlib.sha256
            ).hexdigest()
            if len(signature) != len(expected) or not secrets.compare_digest(signature, expected):
                return None
            padded = encoded + "=" * (-len(encoded) % 4)
            account_id, expires = base64.urlsafe_b64decode(padded).decode().rsplit(".", 1)
            return account_id if int(expires) >= int(time.time()) else None
        except (ValueError, UnicodeDecodeError):
            return None

    def session_principal(value: str | None) -> dict[str, Any] | None:
        account_id = session_account_id(value)
        if not account_id:
            return None
        if settings.account_id and secrets.compare_digest(account_id, settings.account_id):
            return root_principal()
        account = store.control_account(account_id)
        if account is None:
            return None
        return {
            "authenticated": True, "account_id": account_id,
            "account_name": account.get("name"), "role": account.get("role"),
            "capabilities": list(account.get("capabilities") or ["panels", "flows"]),
            "panel_ids": list(account.get("panel_ids") or []),
        }

    def bearer_principal(request: Request) -> dict[str, Any] | None:
        supplied = request.headers.get("authorization", "")
        if not supplied.startswith("Bearer "):
            return None
        token = supplied.removeprefix("Bearer ").strip()
        if ":" not in token:
            return None
        account_id, account_secret = token.split(":", 1)
        return authenticate_account(account_id, account_secret)

    def request_principal(request: Request) -> dict[str, Any] | None:
        cached = getattr(request.state, "o3_principal", None)
        if cached:
            return cached
        return (
            session_principal(request.cookies.get(session_cookie))
            or bearer_principal(request)
        )

    def valid_session_cookie(value: str | None) -> bool:
        return session_principal(value) is not None

    def authorize_app_path(path: str, principal: dict[str, Any]) -> None:
        if principal.get("role") == "root" or path == "/app/":
            return
        allowed_panels = set(principal.get("panel_ids") or [])
        if path in {
            "/app/api/v1/account", "/app/api/v1/overview", "/app/api/v1/panels",
            "/app/api/v1/routing", "/app/api/v1/traffic/live",
        }:
            return
        if path == "/app/api/v1/flow-modules" or path.startswith("/app/api/v1/flows"):
            return
        marker = "/app/api/v1/panels/"
        if path.startswith(marker):
            panel_id = path[len(marker):].split("/", 1)[0]
            if panel_id in allowed_panels:
                return
        raise HTTPException(status_code=403, detail="account is not authorized for this resource")

    def login_client_key(request: Request) -> str:
        forwarded = request.headers.get("x-forwarded-for", "").split(",", 1)[0].strip()
        return forwarded or (request.client.host if request.client else "unknown")

    @app.middleware("http")
    async def account_session_alias(request: Request, call_next):
        path = request.scope.get("path", "")
        if (
            request.method == "OPTIONS"
            and request.headers.get("origin")
            and request.headers.get("access-control-request-method")
        ):
            return await call_next(request)
        if path.startswith("/app/"):
            principal = request_principal(request)
            if not principal:
                return JSONResponse({"detail": "authentication required"}, status_code=401)
            try:
                authorize_app_path(path, principal)
            except HTTPException as exc:
                return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
            request.state.o3_principal = principal
            rewritten = prefix + path[4:]
            request.scope["path"] = rewritten
            request.scope["raw_path"] = rewritten.encode()
        response = await call_next(request)
        if path == "/" or path.startswith("/auth/") or path.startswith("/app/"):
            if "no-store" not in response.headers.get("Cache-Control", ""):
                response.headers["Cache-Control"] = "no-store"
        return response

    def queue_o3_scope_change(*, enabled: bool, scope_name: str,
                              panel_id: str, core_id: str | None = None,
                              tag: str | None = None) -> dict[str, Any]:
        """Persist scope convergence; the queue worker owns completion."""
        job = store.enqueue_reconciliation(
            f"scope:{scope_name}", "scope.change", scope_type="panel",
            scope_id=panel_id, trigger="o3.scope.changed", priority=95,
            payload={"enabled": enabled, "scope_name": scope_name,
                     "panel_id": panel_id, "core_id": core_id, "tag": tag},
            reason=f"{scope_name} desired state changed",
        )
        scope_lock.release()
        return job

    def ensure_scope_has_no_managed_hosts(panel_id: str, core_id: str | None = None,
                                          tag: str | None = None) -> None:
        affected = store.managed_hosts_in_scope(panel_id, core_id, tag)
        if affected:
            labels = ", ".join(
                f"{row['panel_id']}/{row['host_id']}" for row in affected[:8]
            )
            suffix = "" if len(affected) <= 8 else f" and {len(affected) - 8} more"
            raise HTTPException(
                status_code=409,
                detail=("Unmanage affected hosts before disabling this O3 scope: "
                        + labels + suffix),
            )

    def bootstrap_command(zone_id: str) -> str:
        return f"curl -fsSL {settings.public_url}{prefix}/agent/install/{zone_id} | sudo sh"

    def account_token_valid(request: Request) -> bool:
        if not settings.account_id or not settings.account_secret:
            return False
        supplied = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        expected = f"{settings.account_id}:{settings.account_secret}"
        return len(supplied) == len(expected) and secrets.compare_digest(supplied, expected)

    def require_probe_vantage(request: Request) -> dict[str, Any] | None:
        """Authenticate a reporter while allowing a one-time legacy migration.

        Existing installations predate per-vantage credentials. They remain
        accepted only until the first explicit vantage identity is created;
        from that point every config fetch and report must carry its own token.
        """
        if store.probe_vantage_count() == 0:
            return None
        supplied = request.headers.get("authorization", "")
        if not supplied.startswith("Bearer "):
            raise HTTPException(
                status_code=401, detail="probe credentials required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        token = supplied.removeprefix("Bearer ").strip()
        if ":" not in token:
            raise HTTPException(status_code=401, detail="invalid probe credentials")
        vantage_id, secret = token.split(":", 1)
        identity = store.authenticate_probe_vantage(vantage_id, secret)
        if not identity:
            raise HTTPException(status_code=401, detail="invalid probe credentials")
        return identity

    def render_agent_installer(zone: dict[str, Any]) -> str:
        base = f"{settings.public_url}{prefix}/agent/assets"
        reconcile_url = f"{settings.public_url}{prefix}/agent/reconcile/{zone['zone_id']}"
        heartbeat_url = f"{settings.public_url}{prefix}/agent/heartbeat/{zone['zone_id']}"
        files = "install.sh 99-o3-network.conf o3-agent.service o3-zram o3-zram.service docker-o3.conf"
        bedrock_env = "\n".join((
            f"O3_BEDROCK_NODE_ID={zone['bedrock_id']}",
            f"O3_BEDROCK_NODE_SECRET={zone['bedrock_secret']}",
            "O3_BEDROCK_LISTEN=0.0.0.0:63002",
            f"O3_BEDROCK_ALLOWED_CIDRS={settings.controller_cidrs}",
            "O3_BEDROCK_STATE_DIR=/var/lib/o3-bedrock",
            "",
        ))
        bootstrap_body = f"""#!/bin/sh
set -eu
stage=/var/lib/o3-bedrock/bootstrap
chmod 0700 "$stage/install.sh" "$stage/o3-agent"
O3_NODE_ID={shlex.quote(str(zone['zone_id']))} \\
O3_ROLE={shlex.quote(str(zone['role']))} \\
O3_API_TOKEN={shlex.quote(str(zone['api_token']))} \\
O3_ALLOWED_CIDRS={shlex.quote(settings.controller_cidrs)} \\
O3_CONTROLLER_URL={shlex.quote(heartbeat_url)} \\
O3_APPLY=true \\
O3_AGENT_BINARY="$stage/o3-agent" \\
"$stage/install.sh"
if [ {shlex.quote(str(zone['role']))} = auto ]; then
  echo "Agent enrolled; controller classification is now running."
else
  echo "Requesting desired state from O3 controller..."
  curl -fsS --retry 8 --retry-delay 2 --retry-all-errors -X POST {shlex.quote(reconcile_url)}
fi
systemctl disable o3-bootstrap.service >/dev/null 2>&1 || true
rm -f "$stage/bootstrap.sh"
"""
        return f"""#!/bin/sh
set -eu
[ "$(uname -s)" = Linux ] || {{ echo "o3 requires Linux" >&2; exit 2; }}
for command in curl python3 systemctl install; do
  command -v "$command" >/dev/null 2>&1 || {{ echo "$command is required" >&2; exit 3; }}
done
arch=$(uname -m)
case "$arch" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo "unsupported architecture: $arch" >&2; exit 2;; esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
base={shlex.quote(base)}
curl -fsSL --retry 3 "$base/o3_bedrock.py" -o "$tmp/o3_bedrock.py"
curl -fsSL --retry 3 "$base/o3-bedrock.service" -o "$tmp/o3-bedrock.service"
curl -fsSL --retry 3 "$base/o3-bootstrap.service" -o "$tmp/o3-bootstrap.service"
install -d -m 0700 /usr/local/lib/o3-bedrock /var/lib/o3-bedrock
install -m 0700 "$tmp/o3_bedrock.py" /usr/local/lib/o3-bedrock/o3_bedrock.py
install -m 0644 "$tmp/o3-bedrock.service" /etc/systemd/system/o3-bedrock.service
umask 077
printf %s {shlex.quote(bedrock_env)} > /etc/o3-bedrock.env
systemctl daemon-reload
systemctl enable --now o3-bedrock.service
for attempt in 1 2 3 4 5; do
  systemctl is-active --quiet o3-bedrock.service && break
  [ "$attempt" -lt 5 ] || {{ journalctl -u o3-bedrock.service -n 30 --no-pager >&2; exit 5; }}
  sleep 1
done
echo "O3 Bedrock recovery service is ready on port 63002."
stage=/var/lib/o3-bedrock/bootstrap
install -d -m 0700 "$stage"
for file in {files}; do curl -fsSL --retry 3 "$base/$file" -o "$stage/$file"; done
curl -fsSL --retry 3 "$base/o3-agent-linux-$arch" -o "$stage/o3-agent"
printf %s {shlex.quote(bootstrap_body)} > "$stage/bootstrap.sh"
chmod 0700 "$stage/bootstrap.sh"
install -m 0644 "$tmp/o3-bootstrap.service" /etc/systemd/system/o3-bootstrap.service
systemctl daemon-reload
systemctl enable --now --no-block o3-bootstrap.service
echo "O3 agent installation is running as o3-bootstrap.service."
echo "Progress: journalctl -fu o3-bootstrap.service"
"""

    def classify_auto_zone(zone_id: str) -> dict[str, Any]:
        """Classify a newly enrolled node inside its durable node-lane job."""
        try:
            zone = store.zone_connection(zone_id)
            if not zone or zone.get("role_mode") != "auto" or zone.get("role") != "auto":
                return {"zone_id": zone_id, "status": "not-applicable"}
            observed = None
            started = time.monotonic()
            for _ in range(12):
                observed = telemetry.probe_zone(store.zone_connection(zone_id) or zone)
                if observed.get("status") == "connected" and observed.get("observability"):
                    break
                time.sleep(2)
            if not observed or not observed.get("observability"):
                diagnostic: dict[str, Any] = {
                    "error": (observed or {}).get("last_error", "agent telemetry unavailable")
                }
                try:
                    diagnostic["bedrock"] = bedrock.status(store.zone_connection(zone_id) or zone)
                    store.save_bedrock_probe(zone_id, ok=True)
                except bedrock.BedrockError as exc:
                    diagnostic["bedrock_error"] = str(exc)
                    store.save_bedrock_probe(zone_id, ok=False, error=str(exc))
                store.upsert_zone({**zone, "id": zone_id, "provision_state": "probe_failed",
                    "classification_reason": json.dumps(diagnostic)}, zone_id)
                return {"zone_id": zone_id, "status": "probe-failed", "diagnostic": diagnostic}
            host = observed["observability"].get("host") or {}
            hardware = host.get("hardware") or {}
            cpu_count = int(hardware.get("cpu_logical_count") or (host.get("load") or {}).get("cpu_count") or 0)
            memory_bytes = int(host.get("memory_total_bytes") or 0)
            peers = [item for item in store.zone_connections()
                     if item["zone_id"] != zone_id and item["role"] == "physical"
                     and item.get("provision_state", "ready") == "ready"][:3]
            network = {"targets": len(peers), "received": 0, "loss_percent": None, "p95_ms": None}
            if peers:
                targets = []
                for peer in peers:
                    parsed = urllib.parse.urlsplit(str(peer["api_url"]))
                    targets.append({"id": peer["zone_id"], "address": _node_connect_ipv4(peer),
                                    "port": parsed.port or AGENT_API_PORT})
                body = json.dumps({"job_id": f"classify-{zone_id}", "samples": 3,
                                   "timeout_ms": 1200, "parallelism": 3, "targets": targets}).encode()
                request = urllib.request.Request(str(zone["api_url"]).rstrip("/") + "/v1/probes",
                    data=body, method="POST", headers={"Authorization": "Bearer " + str(zone["api_token"]),
                    "Content-Type": "application/json"})
                try:
                    with urllib.request.urlopen(request, timeout=12) as response:
                        results = json.load(response).get("results") or []
                    received = sum(int(item.get("received") or 0) for item in results)
                    sent = sum(int(item.get("sent") or 0) for item in results)
                    p95 = [float(item.get("p95_ms") or 0) for item in results if item.get("received")]
                    network = {"targets": len(results), "received": received,
                               "loss_percent": ((sent - received) * 100 / sent) if sent else None,
                               "p95_ms": max(p95) if p95 else None}
                except Exception as exc:
                    network["error"] = str(exc)
            capacity_ok = cpu_count >= 4 and memory_bytes >= 6 * 1024**3
            number = store.claim_node_number(zone_id) if capacity_ok else None
            effective_role = "physical" if capacity_ok and number is not None else "relay"
            if effective_role == "relay":
                number = None
            reason = {"policy": "capacity-v1", "cpu_logical_count": cpu_count,
                      "memory_bytes": memory_bytes, "network": network,
                      "classification_seconds": round(time.monotonic() - started, 3)}
            current = store.zone_connection(zone_id) or zone
            classified = store.upsert_zone({**current, "id": zone_id, "role": effective_role,
                "node_number": number, "provision_state": "configuring",
                "classification_reason": json.dumps(reason, separators=(",", ":"))}, zone_id)
            zone_dns.sync(classified)
            reconcile_zone(settings, store, zone_id, force_node_refresh=(effective_role == "physical"))
            ready = store.zone_connection(zone_id) or classified
            store.upsert_zone({**ready, "id": zone_id, "provision_state": "ready"}, zone_id)
            return {"zone_id": zone_id, "status": "ready", "role": effective_role,
                    "node_number": number, "reason": reason}
        except Exception as exc:
            current = store.zone_connection(zone_id)
            if current:
                store.upsert_zone({**current, "id": zone_id, "provision_state": "error",
                    "classification_reason": json.dumps({"error": str(exc)})}, zone_id)
            raise

    def start_auto_classification(zone_id: str) -> dict[str, Any]:
        """Persist auto enrollment classification instead of spawning a thread.

        Duplicate heartbeats coalesce on the zone key, survive worker handoff,
        and expose progress/error state in the normal reconciliation timeline.
        """
        return store.enqueue_reconciliation(
            f"zone-classify:{zone_id}", "zone.classify", scope_type="zone",
            scope_id=zone_id, trigger="agent.enrollment", priority=90,
            payload={"zone_id": zone_id},
            reason="new auto-provisioned edge requires classification", max_attempts=8,
        )

    def upgrade_command(zone_id: str) -> str:
        zone = store.zone_connection(zone_id)
        if zone is None:
            raise KeyError(zone_id)
        url = f"{settings.public_url}{prefix}/agent/upgrade/{urllib.parse.quote(zone_id, safe='')}"
        headers = [
            ("Authorization", f"Bearer {zone['api_token']}"),
            ("X-O3-Node-ID", zone_id),
            ("X-O3-Instance-ID", str(zone.get("active_instance_id") or zone.get("instance_id") or "")),
            ("X-O3-Boot-ID", str(zone.get("active_boot_id") or zone.get("boot_id") or "")),
            ("X-O3-Lease-Generation", str(zone.get("lease_generation") or 0)),
        ]
        arguments = " ".join(
            f"-H {shlex.quote(name + ': ' + value)}" for name, value in headers
        )
        return f"curl -fsSL {arguments} {shlex.quote(url)} | sudo sh"

    def current_agent_release() -> dict[str, Any]:
        nonlocal agent_release_cache
        if agent_release_cache is None:
            agent_release_cache = load_agent_release(agent_dist_root, agent_install_root)
        return agent_release_cache

    def render_upgrade_launcher(zone_id: str) -> str:
        base = f"{settings.public_url}{prefix}/agent/assets"
        release = current_agent_release()
        binaries = release.get("binaries") or {}
        assets = release.get("assets") or {}
        if not binaries.get("amd64") or not binaries.get("arm64"):
            raise RuntimeError("agent release checksums are unavailable")
        upgrade_sha = str(assets.get("upgrade.sh") or release.get("upgrade_sha256") or "")
        if len(upgrade_sha) != 64:
            raise RuntimeError("agent upgrade checksum is unavailable")
        return f"""#!/bin/sh
set -eu
[ "$(id -u)" -eq 0 ] || {{ echo 'run with sudo' >&2; exit 1; }}
arch=$(uname -m)
case "$arch" in
  x86_64) arch=amd64; sha256={binaries['amd64']};;
  aarch64|arm64) arch=arm64; sha256={binaries['arm64']};;
  *) echo "unsupported architecture: $arch" >&2; exit 2;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
base={shlex.quote(base)}
curl -fsSL --retry 3 "$base/upgrade.sh" -o "$tmp/upgrade.sh"
printf '%s  %s\n' {shlex.quote(upgrade_sha)} "$tmp/upgrade.sh" | sha256sum -c - >/dev/null
chmod 0700 "$tmp/upgrade.sh"
O3_AGENT_URL="$base/o3-agent-linux-$arch" \
O3_AGENT_SHA256="$sha256" \
O3_EXPECTED_NODE_ID={shlex.quote(zone_id)} \
O3_CONTROLLER_URL={shlex.quote(f"{settings.public_url}{prefix}/agent/heartbeat/{zone_id}")} \
O3_TARGET_LISTEN=0.0.0.0:{AGENT_API_PORT} \
"$tmp/upgrade.sh"
"""

    def agent_update_payload(zone_id: str) -> dict[str, str]:
        release = current_agent_release()
        launcher = render_upgrade_launcher(zone_id).encode()
        return {
            "release": str(release["release"]),
            "launcher_sha256": hashlib.sha256(launcher).hexdigest(),
        }

    def dispatch_agent_update(zone_id: str, wanted_release: str) -> dict[str, Any]:
        zone = store.zone_connection(zone_id)
        if zone is None:
            return {"zone_id": zone_id, "status": "retired"}
        payload = agent_update_payload(zone_id)
        if payload["release"] != wanted_release:
            return {"zone_id": zone_id, "status": "superseded",
                    "release": payload["release"]}
        body = json.dumps(payload, separators=(",", ":")).encode()
        request = urllib.request.Request(
            str(zone["api_url"]).rstrip("/") + "/v1/update",
            data=body, method="POST", headers={
                "Authorization": f"Bearer {zone['api_token']}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=12) as response:
                result = json.load(response)
            return {"zone_id": zone_id, "release": wanted_release,
                    "transport": "agent-webhook", **result}
        except urllib.error.HTTPError as exc:
            if exc.code not in {404, 405}:
                raise RuntimeError(f"agent update webhook returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            # An offline agent will receive the desired release through its
            # first successful heartbeat. Do not turn a network failure into
            # a long Bedrock call which blocks healthy fleet work.
            raise RuntimeError(f"agent update webhook failed: {exc}") from exc
        # Bedrock is deliberately independent from the agent and is used only
        # as the one-time bootstrap for a reachable pre-webhook agent.
        if not zone.get("bedrock_id") or not zone.get("bedrock_secret"):
            raise RuntimeError("legacy agent has no Bedrock bootstrap credentials")
        upgrade_url = (
            f"{settings.public_url}{prefix}/agent/upgrade/"
            f"{urllib.parse.quote(zone_id, safe='')}?"
            + urllib.parse.urlencode({"release": wanted_release})
        )
        active_boot = str(zone.get("active_boot_id") or zone.get("boot_id") or "")
        active_instance = str(zone.get("active_instance_id") or zone.get("instance_id") or "")
        curl_headers = " ".join(
            f"-H {shlex.quote(name + ': ' + value)}" for name, value in (
                ("Authorization", f"Bearer {zone['api_token']}"),
                ("X-O3-Node-ID", zone_id),
                ("X-O3-Instance-ID", active_instance),
                ("X-O3-Boot-ID", active_boot),
                ("X-O3-Lease-Generation", str(zone.get("lease_generation") or 0)),
            )
        )
        command = "set -eu; tmp=$(mktemp); trap 'rm -f \"$tmp\"' EXIT; " \
            + f"curl -fsSL --retry 3 {curl_headers} {shlex.quote(upgrade_url)} -o \"$tmp\"; /bin/sh \"$tmp\""
        result = bedrock.execute(zone, {
            "argv": ["/bin/sh", "-c", command], "cwd": "/",
            "timeout_seconds": 240,
        })
        if result.get("status") != "completed" or int(result.get("exit_code") or 0) != 0:
            raise RuntimeError("legacy agent upgrade failed through Bedrock")
        return {"zone_id": zone_id, "release": wanted_release,
                "transport": "bedrock-bootstrap", "status": "upgraded"}

    def enqueue_agent_release() -> dict[str, Any]:
        release = current_agent_release()
        release_id = str(release["release"])
        setting_key = "agent_release_queued"
        now = datetime.now(timezone.utc)
        recent: list[dict[str, Any]] = []
        skipped = []
        for zone in store.zone_connections():
            zone_id = str(zone["zone_id"])
            heartbeat = str(zone.get("last_heartbeat_at") or "")
            try:
                heartbeat_age = (now - datetime.fromisoformat(
                    heartbeat.replace("Z", "+00:00")
                )).total_seconds()
            except (TypeError, ValueError):
                heartbeat_age = float("inf")
            if heartbeat_age > 5 * 60:
                skipped.append(zone_id)
                continue
            recent.append(zone)
        recent_ids = {str(zone["zone_id"]) for zone in recent}
        rollout_rows = {
            str(row["zone_id"]): row
            for row in store.agent_release_overview(release_id).get("zones") or []
        }
        jobs_by_zone = {
            str(job.get("scope_id") or ""): job
            for job in store.reconciliation_jobs(limit=500)
            if job.get("kind") == "agent.release"
        }
        cancelled = []
        for job in jobs_by_zone.values():
            if (job.get("kind") == "agent.release"
                    and job.get("status") in {"pending", "running", "dead"}
                    and str(job.get("scope_id") or "") not in recent_ids):
                store.cancel_reconciliation_job(str(job["work_key"]))
                cancelled.append(str(job["work_key"]))
        queued = []
        for zone_id in skipped:
            current = rollout_rows.get(zone_id) or {}
            if str(current.get("state") or "") != "confirmed":
                store.set_agent_rollout(release_id, zone_id, "deferred")
        for zone in recent:
            zone_id = str(zone["zone_id"])
            if str(zone.get("agent_version") or "") == release_id:
                store.set_agent_rollout(
                    release_id, zone_id, "confirmed",
                    observed_version=release_id,
                )
                continue
            active_job = jobs_by_zone.get(zone_id) or {}
            if str(active_job.get("status") or "") in {"pending", "running"}:
                continue
            store.set_agent_rollout(release_id, zone_id, "queued")
            queued.append(store.enqueue_reconciliation(
                f"agent-release:{zone_id}", "agent.release",
                scope_type="zone", scope_id=zone_id,
                trigger="controller.release", priority=110, max_attempts=20,
                payload={"zone_id": zone_id, "release": release_id},
                reason=f"agent release {release_id[:12]} is available",
            )["work_key"])
        store.save_controller_setting(setting_key, release_id)
        return {"release": release_id, "queued": queued,
                "unchanged": not queued,
                "heartbeat_deferred": skipped, "cancelled": cancelled}

    def heartbeat_ipv4(request: Request, *, fallback: str | None = None) -> str:
        candidates = [request.client.host] if request.client else []
        if candidates and candidates[0] in {"127.0.0.1", "::1"}:
            candidates = [request.headers.get("x-forwarded-for", "").split(",")[0].strip()]
        saw_global_ipv6 = False
        for raw in candidates:
            try:
                address = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if address.version == 4 and address.is_global:
                return str(address)
            saw_global_ipv6 = saw_global_ipv6 or (address.version == 6 and address.is_global)
        # Agents may prefer the controller's AAAA record even though their
        # customer-facing and management endpoint is still IPv4.  An IPv6
        # heartbeat cannot prove an IPv4 move, but it can safely confirm the
        # already authenticated zone at its last verified IPv4 endpoint.
        if saw_global_ipv6 and fallback:
            try:
                previous = ipaddress.ip_address(fallback)
            except ValueError:
                previous = None
            if previous is not None and previous.version == 4 and previous.is_global:
                return str(previous)
        raise HTTPException(status_code=400, detail="heartbeat has no public IPv4 source")

    def apply_reported_endpoint(zone_id: str, address: str, management_port: int,
                                identity: dict[str, str]) -> None:
        zone = store.zone_connection(zone_id)
        # Relays and physical servers use the same authenticated agent
        # identity and may both be re-addressed by their provider. Auto zones
        # are included because their role may change after enrollment.
        if not zone or zone["role"] not in {"physical", "relay", "auto"}:
            return
        if management_port not in {LEGACY_AGENT_API_PORT, AGENT_API_PORT}:
            raise RuntimeError(f"unsupported agent management port {management_port}")
        old_address = _node_connect_ipv4(zone)
        candidate_url = agent_api_url(address, management_port)
        check = urllib.request.Request(
            candidate_url + "/v1/status",
            headers={"Authorization": "Bearer " + str(zone["api_token"])},
        )
        with urllib.request.urlopen(check, timeout=8) as response:
            reported = json.load(response)
        if str(reported.get("node_id")) != zone_id:
            raise RuntimeError("reported IPv4 belongs to a different O3 agent")
        verification_keys = (
            ("boot_id",) if valid_boot_id(str(identity.get("boot_id") or ""))
            else ("machine_id_hash", "instance_id")
        )
        for key in verification_keys:
            if str(reported.get(key) or "") != identity[key]:
                raise RuntimeError(f"reported IPv4 changed {key} during verification")
        old = dict(zone)
        store.upsert_zone({**zone, "id": zone_id, "address": address,
                           "api_url": candidate_url}, zone_id)
        try:
            store.observe_zone_identity(
                zone_id, ipv4=address, state="online",
                machine_id_hash=identity["machine_id_hash"],
                instance_id=identity["instance_id"], boot_id=identity["boot_id"],
            )
        except Exception:
            store.upsert_zone({**old, "id": zone_id}, zone_id)
            raise

        # Downstream work is durable and ordered by priority. Repeated
        # heartbeats or route events coalesce by key instead of spawning more
        # fleet-wide threads.
        if address == old_address:
            return

        # Identity verification above is intentionally synchronous: it is the
        # security boundary for accepting a new advertised endpoint.  All
        # state-changing convergence follows through the leased node lane.
        store.enqueue_reconciliation(
            f"zone:{zone_id}", "zone.reconcile", scope_type="zone",
            scope_id=zone_id, trigger="heartbeat.ip-change", priority=105,
            payload={"zone_id": zone_id, "force_node_refresh": True},
            reason=f"zone endpoint changed from {old_address} to {address}",
        )

        assignments = store.routing_overview().get("assignments") or []
        dependent_relays = sorted({
            str(row.get("relay_zone")) for row in assignments
            if str(row.get("physical_zone")) == zone_id
            and row.get("relay_zone")
            and str(row.get("relay_zone")) != zone_id
        })
        for relay_id in dependent_relays:
            store.enqueue_reconciliation(
                f"zone:{relay_id}", "zone.reconcile", scope_type="zone",
                scope_id=relay_id, trigger="dependency",
                payload={"zone_id": relay_id},
                reason=f"backend {zone_id} changed endpoint", priority=80,
            )
        route_numbers = [
            int(route["route_number"])
            for route in store.routes_targeting_zone(zone_id)
        ]
        enqueue_infrastructure_dns(
            zone_ids=[zone_id], route_numbers=route_numbers, trigger="heartbeat",
            reason=f"zone {zone_id} endpoint changed",
        )

    def run_reconciliation_job(job: dict[str, Any], operation_id: str) -> dict[str, Any]:
        kind = str(job["kind"])
        payload = job.get("payload") or {}
        def checkpoint(phase: str, value: dict[str, Any]) -> None:
            store.checkpoint_reconciliation_job(
                str(job["work_key"]), phase, value,
                claim_token=str(job["claim_token"]),
                lease_epoch=int(job["lease_epoch"]),
            )
        operation_event(
            operation_id, "reconcile.started", f"Applying {kind}",
            details={"work_key": job["work_key"], "generation": job["claimed_generation"],
                     "scope_type": job["scope_type"], "scope_id": job["scope_id"]},
        )
        flow_handled, flow_result = flow_executor.dispatch_job(
            job, operation_id, checkpoint,
        )
        if flow_handled:
            return flow_result or {}
        if kind == "zone.ip-change":
            zone_id = str(payload["zone_id"])
            identity = {
                key: str(payload.get(key) or "")
                for key in ("machine_id_hash", "instance_id", "boot_id")
            }
            checkpoint("zone-apply", {"zone_id": zone_id})
            management_port = int(payload.get("management_port") or AGENT_API_PORT)
            apply_reported_endpoint(
                zone_id, str(payload["address"]), management_port, identity
            )
            return {
                "zone_id": zone_id, "address": payload["address"],
                "management_port": management_port,
            }
        if kind == "zone.classify":
            zone_id = str(payload.get("zone_id") or job.get("scope_id") or "")
            if not zone_id:
                raise ValueError("auto classification job has no zone id")
            checkpoint("agent-readiness", {"zone_id": zone_id})
            result = classify_auto_zone(zone_id)
            checkpoint("classification-complete", {
                "zone_id": zone_id, "status": result.get("status"),
            })
            return result
        if kind == "agent.release":
            zone_id = str(payload.get("zone_id") or job.get("scope_id") or "")
            release = str(payload.get("release") or "")
            if not zone_id or not release:
                raise ValueError("agent release job is incomplete")
            checkpoint("agent-webhook", {"zone_id": zone_id, "release": release})
            try:
                result = dispatch_agent_update(zone_id, release)
                result_state = str(result.get("status") or "accepted")
                if result_state == "current":
                    store.set_agent_rollout(
                        release, zone_id, "confirmed",
                        transport=str(result.get("transport") or "agent-webhook"),
                        observed_version=release,
                    )
                elif result_state == "superseded":
                    store.set_agent_rollout(release, zone_id, "superseded")
                else:
                    store.set_agent_rollout(
                        release, zone_id, "accepted",
                        transport=str(result.get("transport") or "agent-webhook"),
                    )
                return result
            except Exception as exc:
                store.set_agent_rollout(release, zone_id, "failed", error=str(exc))
                raise
        if kind == "panel.scan":
            panel_id = str(payload.get("panel_id") or job.get("scope_id") or "")
            if not panel_id:
                raise ValueError("panel scan job has no panel id")
            nonessential = str(job.get("trigger") or "") in {
                "scheduled.deep-audit", "panel.freshness.due",
            }
            cooldown_ms = panel_nonessential_deferred(panel_id) if nonessential else 0
            if cooldown_ms:
                record_panel_budget(panel_id, "scan", 0, success=True, deferred=True)
                return {"panel_id": panel_id, "status": "deferred",
                        "reason": "panel-api-cooldown", "retry_after_ms": cooldown_ms}
            checkpoint("inventory-read", {"panel_id": panel_id})
            scan_id = scan_panel_inventory(
                wait_seconds=120, panel_id=panel_id, operation_id=operation_id
            )
            checkpoint("inventory-complete", {"panel_id": panel_id, "scan_id": scan_id})
            return {"panel_id": panel_id, "scan_id": scan_id}
        if kind == "panel.node-audit":
            panel_id = str(payload.get("panel_id") or job.get("scope_id") or "")
            if not panel_id:
                raise ValueError("panel node audit job has no panel id")
            return run_panel_node_audit(panel_id, operation_id=operation_id)
        if kind == "panel.node-repair":
            panel_id = str(payload.get("panel_id") or "")
            zone_id = str(payload.get("zone_id") or "")
            container_name = str(payload.get("container_name") or "")
            if not panel_id or not zone_id:
                raise ValueError("targeted panel node repair is incomplete")
            deadline_at_ms = int(payload.get("deadline_at_ms") or 0)
            if deadline_at_ms and int(time.time() * 1000) > deadline_at_ms:
                raise RuntimeError(
                    "targeted panel node repair deadline expired; fresh evidence required"
                )
            fresh_health = store.panel_node_registration_health(panel_id).get(panel_id, {})
            target = next((
                item for item in fresh_health.get("evidence") or []
                if str(item.get("zone_id") or "") == zone_id
                and (not container_name or str(item.get("container_name") or "") == container_name)
            ), {})
            if target.get("diagnosis") not in {
                "panel_registration_missing", "panel_node_disconnected",
                "local_data_plane_unhealthy",
            } or target.get("agent_state") != "online":
                return {
                    "panel_id": panel_id, "zone_id": zone_id,
                    "container_name": container_name, "status": "superseded",
                    "reason": "fresh evidence no longer authorizes registration mutation",
                    "evidence": target,
                }
            # Rendering is local and cheap, but the shared manifest can roll
            # forward when a panel scan commits. Refresh it once under a small
            # process lock; remote panel mutations remain fully parallel.
            with fleet_manifest_lock:
                ensure_fleet_manifest_current(settings, store)
            checkpoint("targeted-registration", {
                "panel_id": panel_id, "zone_id": zone_id,
                "container_name": container_name,
            })
            result = refresh_node_registrations(
                settings, store, zone_id, force_existing=True,
                panel_id=panel_id, container_name=container_name or None,
                operation_id=operation_id,
                defer_verification=True,
            )
            verification = result.get("verification") or {}
            verification_job = store.enqueue_reconciliation(
                f"panel-node-verify:{panel_id}:{zone_id}:{container_name or 'default'}",
                "panel.node-verify", scope_type="panel-node-verification",
                scope_id=f"{panel_id}:{zone_id}:{container_name}",
                trigger="panel.node-repair", priority=70, max_attempts=8,
                lane="recovery",
                exclusion_key=f"panel-node-verify:{panel_id}:{zone_id}:{container_name}",
                payload={
                    "panel_id": panel_id, "zone_id": zone_id,
                    "container_name": container_name,
                    "deadline_at_ms": deadline_at_ms,
                    **verification,
                },
                reason="verify staged panel node registration without blocking mutation workers",
            )
            checkpoint("verification-queued", {
                "panel_id": panel_id, "zone_id": zone_id,
                "registrations": result.get("registrations", 0),
                "verification_work_key": verification_job["work_key"],
            })
            return {
                **result, "status": "staged",
                "verification_work_key": verification_job["work_key"],
            }
        if kind == "panel.node-verify":
            panel_id = str(payload.get("panel_id") or "")
            zone_id = str(payload.get("zone_id") or "")
            deadline_at_ms = int(payload.get("deadline_at_ms") or 0)
            if not panel_id or not zone_id:
                raise ValueError("panel node verification is incomplete")
            if deadline_at_ms and int(time.time() * 1000) > deadline_at_ms:
                raise RuntimeError("panel node verification deadline expired")
            checkpoint("listener-verification", {
                "panel_id": panel_id, "zone_id": zone_id,
                "registrations": len(payload.get("items") or []),
            })
            return verify_node_registrations(
                settings, store, zone_id,
                expected_generation=int(payload.get("expected_generation") or 0),
                expected_plan_id=int(payload.get("expected_plan_id") or 0),
                items=list(payload.get("items") or []),
                operation_id=operation_id,
            )
        if kind == "panel.version-bump":
            panel_id = str(payload.get("panel_id") or job.get("scope_id") or "")
            panel = store.panel_config(panel_id)
            if panel is None:
                raise RuntimeError(f"panel {panel_id} no longer exists")
            if not panel.version_host_id:
                raise RuntimeError("configure a subscription revision host first")
            # The dependent inventory job has completed before this claim.  A
            # short artificial due time keeps the ordinary debounce worker
            # from racing this explicit operator request; this job owns the
            # immediate claim by advancing the logical clock locally.
            scan_job_key = str(payload.get("scan_work_key") or "")
            scan_job = store.reconciliation_job(scan_job_key) if scan_job_key else None
            scan_id = (scan_job or {}).get("checkpoint", {}).get("scan_id")
            if scan_id is None:
                raise RuntimeError("manual revision requires its completed inventory scan")
            scan_id = int(scan_id)
            checkpoint("version-schedule", {"panel_id": panel_id, "scan_id": scan_id})
            if not store.schedule_version_bump(
                panel_id,
                "manual revision update after fresh inventory scan",
                scan_id=scan_id,
                debounce_seconds=60,
            ):
                raise RuntimeError("subscription revision is disabled")
            checkpoint("version-apply", {"panel_id": panel_id, "scan_id": scan_id})
            processed = versioning.process_due(
                now_ms=int(time.time() * 1000) + 61_000,
                panel_id=panel_id,
                operation_id=operation_id,
            )
            result = next(
                (row for row in processed["results"] if row["panel_id"] == panel_id),
                None,
            )
            if not result:
                raise RuntimeError("manual revision claim was superseded")
            if result.get("status") in {"error", "blocked"}:
                raise RuntimeError(str(result.get("error") or result.get("reason")
                                       or "version update failed"))
            return {"panel_id": panel_id, "scan_id": scan_id, **result}
        if kind == "panel.fingerprint":
            panel_id = str(payload.get("panel_id") or job.get("scope_id") or "")
            panel = store.panel_config(panel_id)
            if panel is None:
                raise RuntimeError(f"panel {panel_id} no longer exists")
            cooldown_ms = panel_nonessential_deferred(panel_id)
            if cooldown_ms:
                record_panel_budget(panel_id, "fingerprint", 0, success=True, deferred=True)
                return {"panel_id": panel_id, "changed": False, "status": "deferred",
                        "reason": "panel-api-cooldown", "retry_after_ms": cooldown_ms}
            checkpoint("fingerprint-read", {"panel_id": panel_id})
            started = time.monotonic()
            try:
                fingerprint = panel_client(panel).fingerprint()
            except Exception:
                record_panel_budget(
                    panel_id, "fingerprint", round((time.monotonic() - started) * 1000),
                    success=False,
                )
                raise
            record_panel_budget(
                panel_id, "fingerprint", round((time.monotonic() - started) * 1000),
                success=True,
            )
            setting_key = f"panel_fingerprint:{panel_id}"
            previous = str(store.controller_setting(setting_key, "") or "")
            store.save_controller_setting(setting_key, fingerprint)
            changed = not previous or previous != fingerprint
            scan_job = None
            if changed:
                scan_job = enqueue_panel_scan(
                    panel_id, trigger="panel.fingerprint.changed",
                    reason=("initial external-change baseline" if not previous
                            else "external panel inventory changed"),
                    priority=55,
                )
            return {
                "panel_id": panel_id, "changed": changed,
                "scan_job": scan_job["work_key"] if scan_job else None,
            }
        if kind == "panel.xui-client-audit":
            panel_id = str(payload.get("panel_id") or job.get("scope_id") or "")
            panel = store.panel_config(panel_id)
            if panel is None:
                raise RuntimeError(f"panel {panel_id} no longer exists")
            if panel.panel_type != "xui":
                return {"panel_id": panel_id, "status": "not-applicable"}
            client = panel_client(panel)
            checkpoint("native-client-drift", {"panel_id": panel_id})
            result = client.audit_native_inbound_clients()
            if result.get("errors"):
                raise RuntimeError("; ".join(map(str, result["errors"])))
            return {"panel_id": panel_id, **result}
        if kind == "host.manage":
            panel_id = str(payload.get("panel_id") or job.get("scope_id") or "")
            if not panel_id:
                raise ValueError("host management job has no panel id")
            checkpoint("host-intent", {"panel_id": panel_id})
            operation_event(
                operation_id, "host.intent.apply",
                "Applying retained O3 host intent",
                details={"panel_id": panel_id},
            )
            result = host_workflow.run(panel_id, operation_id)
            checkpoint("host-verify", {
                "panel_id": panel_id,
                "hosts": len(result.get("results") or []),
            })
            return result
        if kind == "panel.action":
            return execute_panel_action(
                store=store, job=job, payload=payload, checkpoint=checkpoint,
                enqueue_panel_scan=enqueue_panel_scan,
            )
        if kind == "routing.plan":
            trigger_panels = sorted({
                str(value) for value in payload.get("panel_ids") or [] if str(value)
            })
            panel_id = trigger_panels[0] if trigger_panels else "inventory"
            operation_event(
                operation_id, "routing.plan", "Rebuilding the route plan",
                details={"panel_ids": trigger_panels,
                         "scan_ids": payload.get("scan_ids") or []},
            )
            active_before = store.routing_overview()
            before_rows = active_before.get("assignments") or []
            checkpoint("route-plan", {"panel_id": panel_id})
            with routing_lock:
                plan = routing.build_plan()
            after_rows = plan.get("assignments") or []
            before = {
                (str(row.get("panel_id")), str(row.get("host_id"))): (
                    row.get("route_host"), row.get("relay_zone"),
                    row.get("physical_zone"), row.get("public_port"),
                    row.get("path_mode"),
                )
                for row in before_rows
            }
            after = {
                (str(row.get("panel_id")), str(row.get("host_id"))): (
                    row.get("route_host"), row.get("relay_zone"),
                    row.get("physical_zone"), row.get("public_port"),
                    row.get("path_mode"),
                )
                for row in after_rows
            }
            affected_panels = {
                key[0] for key in set(before) | set(after)
                if before.get(key) != after.get(key)
            }
            affected_panels.update(trigger_panels)
            route_changes = {
                key for key in set(before) | set(after)
                if before.get(key) != after.get(key)
            }
            if route_changes:
                candidate_plan = plan.get("plan") or {}
                retained_decision = (
                    store.edge_promotion_decision_for_candidate(int(candidate_plan["id"]))
                    if candidate_plan.get("status") == "observed" else None
                )
                if retained_decision:
                    return {
                        "plan": plan, "decision": retained_decision,
                        "hosts": {
                            "status": "deferred",
                            "reason": "candidate remains retained for observation",
                        },
                        "affected_panel_ids": sorted(affected_panels),
                    }
                decision = edge_lifecycle.evaluate_candidate(
                    active_before, plan, trigger=f"panel-inventory:{panel_id}",
                    operation_id=operation_id,
                )
                allowed, disposition, override = edge_lifecycle.automation_disposition([])
                mode = str(decision.get("mode") or "dry-run")
                failed_gates = edge_lifecycle.failed_required_gates(decision)
                if mode != "guarded" or not allowed or failed_gates:
                    candidate_plan_id = int(decision.get("candidate_plan_id") or 0)
                    active_plan_id = int(decision.get("source_plan_id") or 0)
                    if candidate_plan_id and candidate_plan_id != active_plan_id:
                        store.hold_route_plan(
                            candidate_plan_id,
                            reason=edge_lifecycle.retention_reason(
                                mode=mode, automation_allowed=allowed,
                                disposition=disposition, failed_gates=failed_gates,
                            ),
                        )
                    status = (
                        "suppressed-by-override" if not allowed else
                        "blocked" if failed_gates else str(decision.get("status"))
                    )
                    if status != decision.get("status"):
                        decision = store.update_edge_promotion_decision(
                            str(decision["id"]), status,
                            rationale=(disposition if not allowed else
                                       f"{len(failed_gates)} readiness gate(s) failed"),
                            operation_id=operation_id, completed=not allowed or bool(failed_gates),
                        )
                    _publish_promotion_decision(
                        decision,
                        title="Panel-driven route promotion dry-run",
                        step="inventory plan", status=status,
                        disposition=disposition if override else None,
                    )
                    return {
                        "plan": plan, "decision": decision,
                        "hosts": {"status": "deferred", "reason": status},
                        "affected_panel_ids": sorted(affected_panels),
                    }
            checkpoint("panel-write", {
                "panel_id": panel_id,
                "affected_panel_ids": sorted(affected_panels),
                "plan_id": (plan.get("plan") or {}).get("id"),
            })
            operation_event(
                operation_id, "panel.reconcile",
                "Applying changed routes to affected panels",
                details={"trigger_panel_id": panel_id,
                         "affected_panel_ids": sorted(affected_panels)},
            )
            job_context.work_key = str(job["work_key"])
            try:
                with host_management_lock:
                    hosts = managed_hosts.reconcile_diversity(
                        panel_ids=affected_panels,
                        plan_id=int((plan.get("plan") or {})["id"]),
                    )
            finally:
                job_context.work_key = None
                job_context.phase = None
            checkpoint("verification", {
                "affected_panel_ids": sorted(affected_panels),
                "plan_id": (plan.get("plan") or {}).get("id"),
            })
            return {"plan": plan, "hosts": hosts,
                    "affected_panel_ids": sorted(affected_panels)}
        if kind == "routing.health":
            transitions = payload.get("transitions") or []
            if not isinstance(transitions, list):
                raise ValueError("routing health transitions must be a list")
            vantage_id = str(payload.get("vantage_id") or "unknown")
            return remediate_reachability(
                transitions, vantage_id, operation_id=operation_id,
            )
        if kind == "routing.promote":
            decision_id = str(payload.get("decision_id") or job.get("scope_id") or "")
            decision = store.edge_promotion_decision(decision_id)
            if decision is None:
                raise RuntimeError(f"promotion decision {decision_id} no longer exists")
            if str(decision.get("status")) in {"promoted", "forced"}:
                return {"status": "unchanged", "decision": decision}
            skip_gates = bool(payload.get("skip_gates"))
            locked = bool(payload.get("locked"))
            reason = str(payload.get("reason") or "").strip()
            if skip_gates and not reason:
                raise ValueError("a reason is required when readiness gates are skipped")
            checkpoint("operator-promotion", {
                "decision_id": decision_id, "skip_gates": skip_gates,
                "locked": locked,
            })
            active_override = store.active_operator_route_override()
            try:
                hosts = _apply_promotion_decision(
                    decision, skip_gates=skip_gates,
                    operator_override_id=(
                        str(active_override["id"]) if active_override else None
                    ),
                )
            except Exception as exc:
                store.update_edge_promotion_decision(
                    decision_id, "failed",
                    rationale=f"Operator promotion failed: {type(exc).__name__}: {str(exc)[:1000]}",
                    operation_id=operation_id, completed=True,
                )
                raise
            override = None
            status = "forced" if skip_gates else "promoted"
            if skip_gates:
                plan = decision.get("plan") or {}
                protected = sorted(set(map(str, plan.get("target_zones") or [])))
                override = store.create_operator_route_override(
                    decision_id=decision_id,
                    plan_id=int(decision["candidate_plan_id"]), locked=locked,
                    reason=reason, actor="root", protected_zones=protected,
                    baseline={
                        "decision_status": decision.get("status"),
                        "failed_gates": [
                            gate for gate in decision.get("gates") or []
                            if gate.get("status") == "failed"
                        ],
                        "created_from_plan": decision.get("source_plan_id"),
                    },
                )
            decision = store.update_edge_promotion_decision(
                decision_id, status,
                rationale=(
                    f"Root operator skipped readiness gates: {reason}" if skip_gates
                    else "Root operator approved the validated candidate."
                ),
                operation_id=operation_id,
                override_id=str(override["id"]) if override else None,
                completed=True,
            )
            _publish_promotion_decision(
                decision,
                title="Operator route promotion completed",
                step="human override" if skip_gates else "human approval",
                status=status,
                icon="⚡",
                disposition=(
                    f"override {override['id']} · "
                    f"{'locked' if override['locked'] else 'unlocked'}"
                    if override else None
                ),
            )
            return {"status": status, "decision": decision,
                    "override": override, "hosts": hosts}
        if kind == "routing.rollback":
            source_plan_id = int(payload.get("source_plan_id") or 0)
            if source_plan_id <= 0:
                raise ValueError("rollback job has no source plan")
            preview = store.rollback_plan_preview(source_plan_id)
            if not preview["healthy"]:
                raise RuntimeError(
                    f"route plan {source_plan_id} depends on unavailable zones"
                )
            checkpoint("rollback-candidate", {
                "source_plan_id": source_plan_id, "preview": preview,
            })
            operation_event(
                operation_id, "routing.rollback.candidate",
                f"Cloning retained plan #{source_plan_id}", details=preview,
            )
            with routing_lock:
                candidate_id = store.clone_route_plan_for_rollback(source_plan_id)
            checkpoint("route-staging", {
                "source_plan_id": source_plan_id, "candidate_plan_id": candidate_id,
            })
            job_context.work_key = str(job["work_key"])
            try:
                with host_management_lock:
                    hosts = managed_hosts.reconcile_diversity(plan_id=candidate_id)
            finally:
                job_context.work_key = None
                job_context.phase = None
            checkpoint("verification", {
                "source_plan_id": source_plan_id, "candidate_plan_id": candidate_id,
            })
            return {
                "source_plan_id": source_plan_id,
                "candidate_plan_id": candidate_id,
                "active_plan_id": store.active_route_plan_id(),
                "preview": preview,
                "hosts": hosts,
            }
        if kind == "routing.rollback-drill":
            source_plan_id = int(payload.get("source_plan_id") or 0)
            if source_plan_id <= 0:
                raise ValueError("rollback drill has no retained source plan")
            preview = store.rollback_plan_preview(source_plan_id)
            if preview.get("active_plan_id") == source_plan_id:
                raise ValueError("rollback drill requires a non-active retained plan")
            checkpoint("rollback-drill-archive", {
                "source_plan_id": source_plan_id, "preview": preview,
            })
            archive = store.route_plan_archive(source_plan_id)
            active = store.routing_overview()
            # ``clone_route_plan_for_rollback`` is deliberately not called:
            # it records a real candidate plan.  A drill must prove rollback
            # eligibility without adding a plan that an operator could mistake
            # for an actual staged remediation.
            candidate = store.routing_overview(source_plan_id)
            decision = edge_lifecycle.evaluate_candidate(
                active, candidate, trigger="scheduled.rollback-drill",
                operation_id=operation_id,
            )
            checkpoint("rollback-drill-gates", {
                "source_plan_id": source_plan_id,
                "decision_id": decision.get("id"),
                "healthy_source": bool(archive.get("healthy")),
            })
            ready = bool(preview.get("healthy")) and not any(
                gate.get("required") and gate.get("status") == "failed"
                for gate in decision.get("gates") or []
            )
            operation_event(
                operation_id, "routing.rollback.drill",
                "Retained route rollback drill completed",
                level="info" if ready else "warning",
                details={"source_plan_id": source_plan_id, "ready": ready,
                         "decision_id": decision.get("id"), "preview": preview},
            )
            return {
                "status": "ready" if ready else "attention",
                "dry_run": True,
                "source_plan_id": source_plan_id,
                "preview": preview,
                "decision": decision,
                "snapshot_sha256": archive.get("snapshot_sha256"),
                "would_mutate": [],
            }
        if kind == "routing.replan":
            checkpoint("route-plan", {"reason": payload.get("reason")})
            with routing_lock:
                plan = routing.build_plan(
                    rebalance=bool(payload.get("rebalance", False))
                )
            job_context.work_key = str(job["work_key"])
            try:
                with host_management_lock:
                    hosts = managed_hosts.reconcile_diversity(
                        plan_id=int((plan.get("plan") or {})["id"])
                    )
            finally:
                job_context.work_key = None
                job_context.phase = None
            checkpoint("verification", {
                "plan_id": (plan.get("plan") or {}).get("id"),
            })
            return {"plan": plan, "hosts": hosts}
        if kind == "routing.replace":
            replacements = payload.get("replacements") or {}
            if not isinstance(replacements, dict):
                raise ValueError("strict routing replacements must be an object")
            source_plan_id = payload.get("source_plan_id")
            checkpoint("replacement-plan", {
                "replacements": replacements, "source_plan_id": source_plan_id,
            })
            operation_event(
                operation_id, "routing.replace.plan",
                "Building strict edge replacement plan",
                details={"replacements": replacements, "source_plan_id": source_plan_id},
            )
            with routing_lock:
                plan = routing.build_replacement_plan(
                    replacements,
                    source_plan_id=(int(source_plan_id) if source_plan_id else None),
                )
            job_context.work_key = str(job["work_key"])
            try:
                with host_management_lock:
                    hosts = managed_hosts.reconcile_diversity(
                        plan_id=int((plan.get("plan") or {})["id"])
                    )
            finally:
                job_context.work_key = None
                job_context.phase = None
            checkpoint("verification", {
                "plan_id": (plan.get("plan") or {}).get("id"),
                "replacements": replacements,
            })
            return {"plan": plan, "hosts": hosts, "replacements": replacements}
        if kind == "zone.drain":
            zone_id = str(payload.get("zone_id") or job.get("scope_id") or "")
            zone = store.zone_record(zone_id)
            if zone is None:
                raise RuntimeError(f"zone {zone_id} no longer exists")
            try:
                store.set_zone_lifecycle(zone_id, "draining", "Moving active routes to healthy zones")
                candidates = [
                    item for item in store.routable_zone_connections()
                    if str(item["zone_id"]) != zone_id and item["role"] == zone["role"]
                ]
                reachability = store.reachability()
                candidates = [
                    item for item in candidates
                    if int((reachability.get(str(item["zone_id"])) or {}).get(
                        "consecutive_failures"
                    ) or 0) < 3
                ]
                bindings = store.routes_targeting_zone(zone_id)
                if bindings and not candidates:
                    raise RuntimeError(
                        f"no healthy {zone['role']} zone can receive route bindings"
                    )
                load = {str(item["zone_id"]): 0 for item in candidates}
                for binding in store.route_bindings():
                    target = str(binding.get("target_zone") or "")
                    if target in load:
                        load[target] += 1
                moved_routes: list[dict[str, Any]] = list(
                    (job.get("checkpoint") or {}).get("moved_routes") or []
                )
                for binding in bindings:
                    replacement = min(
                        candidates,
                        key=lambda item: (
                            load[str(item["zone_id"])],
                            item.get("node_number") is None,
                            int(item.get("node_number") or 99),
                            str(item["zone_id"]),
                        ),
                    )
                    target = str(replacement["zone_id"])
                    moved_routes.append(store.set_route_binding(
                        int(binding["route_number"]), target,
                    ))
                    load[target] += 1
                checkpoint("route-plan", {
                    "zone_id": zone_id, "moved_routes": moved_routes,
                })
                with routing_lock:
                    plan = routing.build_plan()
                job_context.work_key = str(job["work_key"])
                try:
                    with host_management_lock:
                        hosts = managed_hosts.reconcile_diversity(
                            plan_id=int((plan.get("plan") or {})["id"])
                        )
                finally:
                    job_context.work_key = None
                    job_context.phase = None
                route_numbers = [int(row["route_number"]) for row in moved_routes]
                if route_numbers:
                    replacement_ids = sorted({str(row["target_zone"]) for row in moved_routes})
                    replacement_zones = [
                        item for item in store.zone_connections()
                        if str(item["zone_id"]) in replacement_ids
                    ]
                    dns = zone_dns.sync_many(replacement_zones, route_numbers, workers=4)
                    if dns.get("failures"):
                        raise RuntimeError(f"route DNS update failed: {dns['failures']}")
                dependencies = store.active_zone_dependencies(zone_id)
                if dependencies["assignments"] or dependencies["route_bindings"]:
                    raise RuntimeError("zone still has active route dependencies after drain")
                drained = store.set_zone_lifecycle(
                    zone_id, "drained", "No active customer routes remain",
                )
                return {
                    "zone": drained, "plan_id": (plan.get("plan") or {}).get("id"),
                    "moved_routes": moved_routes, "hosts": hosts,
                    "dependencies": dependencies,
                }
            except Exception as exc:
                store.set_zone_lifecycle(zone_id, "draining", str(exc))
                raise
        if kind == "zone.retire":
            zone_id = str(payload.get("zone_id") or job.get("scope_id") or "")
            zone = store.zone_record(zone_id)
            if zone is None:
                raise RuntimeError(f"zone {zone_id} no longer exists")
            state = str(zone.get("lifecycle_state") or "active")
            try:
                dependencies = store.active_zone_dependencies(zone_id)
                if dependencies["assignments"] or dependencies["route_bindings"]:
                    raise RuntimeError("zone must be fully drained before retirement")
                runtime = None
                if state != "retiring":
                    if state != "drained":
                        raise RuntimeError("only a drained zone can be retired")
                    # A provider deletion can make an already-drained edge
                    # unreachable before the operator retires it.  There is no
                    # runtime left to stop in that case; continue with the
                    # controller-side panel registration cleanup.  Do not hide
                    # an authenticated agent/API error, since that could leave
                    # a live runtime serving stale traffic.
                    try:
                        runtime = suspend_zone_runtime(settings, store, zone_id)
                    except (urllib.error.URLError, TimeoutError, OSError) as exc:
                        runtime = {
                            "zone_id": zone_id,
                            "status": "unreachable",
                            "skipped": True,
                            "detail": str(exc)[:500],
                        }
                    store.set_zone_lifecycle(
                        zone_id, "retiring", "Removing managed panel registrations",
                    )
                panel_ids = {
                    str(row["panel_id"]) for row in dependencies["registrations"]
                }
                registration_cleanup = retire_node_registrations(
                    settings, store, zone_id,
                )
                cleanup = cleanup_orphan_panel_nodes(store, panel_ids)
                remaining = store.active_zone_dependencies(zone_id)
                if cleanup.get("failures") or remaining["registrations"]:
                    raise RuntimeError(
                        "panel-node cleanup incomplete; retry retirement after panel access recovers"
                    )
                retired = store.set_zone_lifecycle(
                    zone_id, "retired", "Runtime stopped and panel registrations removed",
                )
                return {
                    "zone": retired, "runtime": runtime,
                    "registration_cleanup": registration_cleanup,
                    "cleanup": cleanup,
                    "dependencies": remaining,
                }
            except Exception as exc:
                current = store.zone_record(zone_id)
                failure_state = "retiring" if str((current or {}).get(
                    "lifecycle_state") or "") == "retiring" else "drained"
                store.set_zone_lifecycle(zone_id, failure_state, str(exc))
                raise
        if kind == "provider.dns":
            zone_ids = {
                str(value) for value in payload.get("zone_ids") or [] if str(value)
            }
            route_numbers = {
                int(value) for value in payload.get("route_numbers") or []
            }
            zones = [
                zone for zone in store.zone_connections()
                if str(zone["zone_id"]) in zone_ids
            ]
            checkpoint("dns-batch", {
                "zone_ids": sorted(zone_ids),
                "route_numbers": sorted(route_numbers),
            })
            result = zone_dns.sync_many(
                zones, sorted(route_numbers), workers=4
            )
            if result.get("failures"):
                raise RuntimeError(
                    "; ".join(
                        f"{row.get('scope')}: {row.get('error')}"
                        for row in result["failures"]
                    )
                )
            return {
                "provider": "o3", "zone_ids": sorted(zone_ids),
                "route_numbers": sorted(route_numbers),
                "records": result.get("records") or [],
            }
        if kind == "scope.change":
            enabled = bool(payload.get("enabled"))
            panel_id = str(payload["panel_id"])
            active = {str(row.get("zone_id") or row.get("id")) for row in store.current_zones()
                      if str(row.get("status") or "").lower() == "connected"}
            zones = [row for row in store.zone_connections()
                     if str(row["zone_id"]) in active]
            physical_keys = []
            all_keys = []
            for zone in sorted(zones, key=lambda row: row["role"] != "physical"):
                zone_id = str(zone["zone_id"])
                dependencies = physical_keys if zone["role"] == "relay" else []
                child = store.enqueue_reconciliation(
                    f"zone-reconcile:{zone_id}", "zone.reconcile",
                    scope_type="zone", scope_id=zone_id,
                    trigger="o3.scope.changed", priority=100,
                    payload={"zone_id": zone_id},
                    reason=f"apply {payload.get('scope_name')} desired state",
                    depends_on=dependencies,
                )
                all_keys.append(child["work_key"])
                if zone["role"] == "physical":
                    physical_keys.append(child["work_key"])
            finalizer = store.enqueue_reconciliation(
                f"scope-finalize:{payload.get('scope_name')}", "scope.finalize",
                scope_type="panel", scope_id=panel_id,
                trigger="o3.scope.changed", priority=90, payload=payload,
                reason=f"verify {payload.get('scope_name')} convergence",
                depends_on=all_keys,
            )
            checkpoint("fleet-queued", {"zones": all_keys, "finalizer": finalizer["work_key"]})
            return {"status": "queued", "zones": all_keys,
                    "finalizer": finalizer["work_key"], "enabled": enabled}
        if kind == "scope.finalize":
            enabled = bool(payload.get("enabled"))
            panel_id = str(payload["panel_id"])
            core_id, tag = payload.get("core_id"), payload.get("tag")
            try:
                plan = routing.build_plan()
                hosts = managed_hosts.reconcile_diversity(
                    plan_id=int((plan.get("plan") or {})["id"])
                )
                cleanup = cleanup_orphan_panel_nodes(store, {panel_id}) if not enabled else None
                if core_id is None:
                    store.finish_panel_o3_change(panel_id, enabled, error=False)
                elif tag is None:
                    store.finish_core_o3_change(panel_id, str(core_id), enabled, error=False)
                else:
                    store.finish_inbound_o3_change(panel_id, str(core_id), str(tag), enabled, error=False)
                scan = enqueue_panel_scan(panel_id, trigger="o3.scope.changed",
                                          reason=f"{payload.get('scope_name')} converged",
                                          priority=65)
                return {"status": "converged", "hosts": hosts, "cleanup": cleanup,
                        "scan_work_key": scan["work_key"]}
            except Exception:
                if core_id is None:
                    store.finish_panel_o3_change(panel_id, enabled, error=True)
                elif tag is None:
                    store.finish_core_o3_change(panel_id, str(core_id), enabled, error=True)
                else:
                    store.finish_inbound_o3_change(panel_id, str(core_id), str(tag), enabled, error=True)
                raise
        if kind == "certificate.issue":
            panel_id = str(payload["panel_id"])
            domain = str(payload["domain"])
            checkpoint("acme-issuance", {
                "panel_id": panel_id, "domain": domain,
            })
            return certificates.issue(
                panel_id, domain, force=bool(payload.get("force"))
            )
        if kind == "cleanup.orphans":
            checkpoint("panel-cleanup", {})
            result = cleanup_orphan_panel_nodes(store)
            if result.get("failures"):
                raise RuntimeError(str(result["failures"][0].get("error")))
            return result
        if kind == "zone.reconcile":
            zone_id = str(payload["zone_id"])
            zone = store.zone_connection(zone_id)
            if zone is None:
                raise RuntimeError(f"zone {zone_id} no longer exists")
            if zone.get("role") == "physical":
                ensure_fleet_manifest_current(settings, store)
            return reconcile_zone(
                settings, store, zone_id,
                force_node_refresh=bool(payload.get("force_node_refresh")),
                operation_id=operation_id,
            )
        if kind == "zone.role-transition":
            zone_id = str(payload["zone_id"])
            role = str(payload["role"])
            old = store.zone_connection(zone_id)
            if old is None:
                raise RuntimeError(f"zone {zone_id} no longer exists")
            if role == "relay" and not any(
                zone["role"] == "physical" and zone["zone_id"] != zone_id
                for zone in store.zone_connections()
            ):
                raise RuntimeError("at least one physical backend must remain")
            number = routing_digit(payload, role, old.get("node_number"))
            checkpoint("role-registry", {"zone_id": zone_id, "role": role})
            try:
                updated = store.upsert_zone({
                    **old, **payload, "id": zone_id, "role": role,
                    "node_number": number, "api_token": old["api_token"],
                    "api_url": payload.get("api_url") or old["api_url"],
                }, zone_id)
                zone_dns.sync(updated)
                runtime = reconcile_zone(
                    settings, store, zone_id,
                    force_node_refresh=role == "physical",
                    operation_id=operation_id,
                )
                route_job = store.enqueue_reconciliation(
                    "routing:plan", "routing.plan", scope_type="routing",
                    scope_id="global", trigger="zone.role-transition",
                    priority=100, payload={"zone_ids": [zone_id]},
                    reason=f"zone {zone_id} changed role to {role}",
                    depends_on=[str(job["work_key"])], lane="edge",
                    exclusion_key="routing:global",
                )
                return {"status": "staged", "zone": updated, "runtime": runtime,
                        "routing_work_key": route_job["work_key"]}
            except Exception:
                store.upsert_zone({**old, "id": zone_id}, zone_id)
                try:
                    zone_dns.sync(old)
                except Exception:
                    pass
                raise
        if kind == "zone.dns":
            zone_id = str(payload["zone_id"])
            zone = store.zone_connection(zone_id)
            if zone is None:
                raise RuntimeError(f"zone {zone_id} no longer exists")
            return {"zone_id": zone_id, "records": zone_dns.sync(zone)}
        if kind == "route.dns":
            number = int(payload["route_number"])
            return {"route_number": number, "records": zone_dns.sync_route(number)}
        raise RuntimeError(f"unsupported reconciliation job kind: {kind}")

    def reconciliation_loop(lane: str) -> None:
        # Clear stale persisted health after the first successful queue read,
        # including a clean idle startup after a previous process failure.
        transient_failure = True
        last_idle_heartbeat = 0.0
        while not stop_event.is_set():
            try:
                job = store.claim_reconciliation_job(lane)
            except Exception as exc:
                store.record_worker_health(
                    f"reconciliation-{lane}", success=False, error=str(exc)
                )
                transient_failure = True
                if stop_event.wait(1):
                    return
                continue
            if job is None:
                if transient_failure or time.monotonic() - last_idle_heartbeat >= 30:
                    store.record_worker_health(
                        f"reconciliation-{lane}", success=True, duration_ms=0,
                        details={"status": "idle", "recovered": True, "lane": lane},
                    )
                    transient_failure = False
                    last_idle_heartbeat = time.monotonic()
                if stop_event.wait(0.5):
                    return
                continue
            def set_context(claimed: dict[str, Any]) -> None:
                job_context.claim_token = str(claimed["claim_token"])
                job_context.lease_epoch = int(claimed["lease_epoch"])

            def clear_context() -> None:
                job_context.work_key = None
                job_context.phase = None
                job_context.claim_token = None
                job_context.lease_epoch = None

            transient_failure = not execute_claimed_job(
                store, job, lane, run_reconciliation_job,
                on_claim=set_context, on_release=clear_context,
            )

    def routing_digit(data: dict[str, Any], role: str, fallback: Any = None) -> int | None:
        if role in {"relay", "auto"}:
            # A promoted server keeps its routing digit. Existing 3Yxxx ports
            # therefore remain stable and the digit can be reclaimed when the
            # same machine returns to backend duty. Purpose-built relays may
            # still have no digit.
            raw = data.get("node_number", fallback)
            return int(raw) if raw not in (None, "") else None
        raw = data.get("node_number", fallback)
        if raw is None or raw == "":
            raise HTTPException(status_code=400, detail="server zones require a routing digit")
        try:
            value = int(raw)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="routing digit must be between 0 and 9") from exc
        if not 0 <= value <= 9:
            raise HTTPException(status_code=400, detail="routing digit must be between 0 and 9")
        return value

    def operation_event(operation_id: str | None, stage: str, message: str,
                        *, level: str = "info",
                        details: dict[str, Any] | None = None) -> None:
        if not operation_id:
            return
        try:
            store.record_operation_event(
                operation_id, stage, message, level=level, details=details
            )
        except Exception:
            # A telemetry write must never interrupt a production operation.
            pass

    def enqueue_panel_scan(panel_id: str, *, trigger: str, reason: str,
                           priority: int = 50) -> dict[str, Any]:
        job = store.enqueue_reconciliation(
            f"panel-scan:{panel_id}", "panel.scan", scope_type="panel",
            scope_id=panel_id, trigger=trigger, priority=priority,
            payload={"panel_id": panel_id}, reason=reason,
        )
        store.request_panel_inventory(panel_id)
        return job

    def run_panel_node_audit(panel_id: str, *, scan_id: int | None = None,
                             allow_repair: bool = True,
                             operation_id: str | None = None) -> dict[str, Any]:
        """Correlate retained panel state with fresh agent telemetry.

        This read-only audit runs independently from inventory fetching. Only
        confirmed registration failures create a narrowly scoped mutation.
        Container/listener recovery remains owned by the affected agent.
        """
        health = store.panel_node_registration_health(panel_id).get(panel_id, {})
        audit = store.record_panel_node_health_evidence(
            panel_id, health, scan_id=scan_id,
        )
        queued: list[str] = []
        panel_type = str(health.get("panel_type") or "managed")
        repair_batch_id = f"{panel_id}:{int(time.time() * 1000)}"
        if allow_repair and health.get("authoritative"):
            for incident in audit.get("incidents") or []:
                if not incident.get("confirmed") or incident.get("event_type") not in {
                    "node.health.panel_registration_missing",
                    "node.health.panel_node_disconnected",
                    "node.health.local_data_plane_unhealthy",
                }:
                    continue
                evidence = incident.get("evidence") or {}
                if evidence.get("agent_state") != "online":
                    continue
                zone_id = str(evidence.get("zone_id") or "")
                container_name = str(evidence.get("container_name") or "")
                if not zone_id:
                    continue
                job = store.enqueue_reconciliation(
                    f"panel-node-repair:{panel_id}:{zone_id}:{container_name or 'default'}",
                    "panel.node-repair", scope_type="panel-node",
                    scope_id=f"{panel_id}:{zone_id}:{container_name}",
                    trigger="panel.node-health", priority=105, max_attempts=3,
                    lane="recovery", exclusion_key=(
                        f"panel-repair:{panel_id}" if panel_type == "xui"
                        else f"panel-node:{panel_id}:{zone_id}"
                    ),
                    payload={
                        "panel_id": panel_id, "zone_id": zone_id,
                        "container_name": container_name,
                        "panel_type": panel_type,
                        "repair_batch_id": repair_batch_id,
                        "repair_strategy": (
                            "serialized-panel" if panel_type == "xui"
                            else "parallel-independent-tuples"
                        ),
                        "incident_key": incident.get("incident_key"),
                        "deadline_at_ms": int(time.time() * 1000) + 10 * 60_000,
                    },
                    reason=(
                        f"confirmed targeted registration recovery for {panel_id}/"
                        f"{zone_id}/{container_name or 'default'}"
                    ),
                )
                queued.append(str(job["work_key"]))
        operation_event(
            operation_id, "panel.node-health",
            f"Correlated master and agent evidence for {panel_id}",
            level="warning" if audit.get("observed") else "info",
            details={
                "panel_id": panel_id, "scan_id": scan_id,
                "expected": health.get("expected", 0),
                "healthy": sum(
                    item.get("diagnosis") == "healthy"
                    for item in health.get("evidence", [])
                ),
                "observed_incidents": audit.get("observed", 0),
                "confirmed_incidents": audit.get("confirmed", 0),
                "queued_repairs": queued, "evidence": health.get("evidence", []),
            },
        )
        return {"panel_id": panel_id, "scan_id": scan_id, "health": health,
                "audit": audit, "queued_repairs": queued}

    def host_management_authority(panel_id: str) -> tuple[bool, str | None]:
        config = store.panel_config(panel_id)
        if config is None:
            return False, "panel no longer exists"
        contract = build_panel_contract(config, store.latest_panel_snapshot(panel_id))
        action = next(
            (item for item in contract.get("actions", []) if item.get("id") == "hosts.manage"),
            None,
        )
        permissions = contract.get("permissions") or {}
        allowed = bool(
            action and action.get("enabled") is True
            and action.get("authority") == "upstream"
            and permissions.get("authoritative") is True
        )
        return allowed, ((action or {}).get("reason") if not allowed else None)

    host_workflow = HostManagementWorkflow(
        store, managed_hosts, authorized=host_management_authority,
        enqueue_scan=enqueue_panel_scan,
    )

    def enqueue_infrastructure_dns(*, zone_ids: list[str] | None = None,
                                   route_numbers: list[int] | None = None,
                                   trigger: str, reason: str) -> dict[str, Any]:
        return store.enqueue_reconciliation(
            "dns-provider:o3", "provider.dns", scope_type="provider",
            scope_id="o3", trigger=trigger, priority=60,
            payload={
                "zone_ids": sorted(set(zone_ids or [])),
                "route_numbers": sorted({int(value) for value in route_numbers or []}),
            },
            reason=reason,
        )

    def enqueue_certificate(panel_id: str, domain: str, *, force: bool = False,
                            trigger: str = "certificate.due") -> dict[str, Any]:
        return store.enqueue_reconciliation(
            f"certificate:{panel_id}:{domain}", "certificate.issue",
            scope_type="certificate", scope_id=f"{panel_id}:{domain}",
            trigger=trigger, priority=40,
            payload={"panel_id": panel_id, "domain": domain, "force": force},
            reason=f"certificate issuance requested for {domain}", max_attempts=3,
        )

    def scan_panel_inventory(*, panel_id: str, wait_seconds: float = 0,
                             operation_id: str | None = None) -> int:
        """Fetch one panel independently, then commit a fleet snapshot briefly.

        Network I/O deliberately happens before the snapshot lock. An offline
        panel therefore cannot block another panel's fetch, DNS work, or edge
        remediation, and a failed fetch leaves the latest good snapshot intact.
        """
        panel = store.panel_config(panel_id)
        if panel is None:
            raise KeyError(panel_id)
        store.start_panel_inventory(panel_id)
        started = time.monotonic()
        operation_event(
            operation_id, "scan.panel", f"Scanning {panel.name}",
            details={"panel_id": panel.id, "phase": "fetch"},
        )
        try:
            result = panel_client(panel).scan()
        except Exception as exc:
            failure_duration_ms = round((time.monotonic() - started) * 1000)
            record_panel_budget(
                panel_id, "scan", failure_duration_ms,
                success=False,
            )
            store.fail_panel_inventory(panel_id, str(exc))
            store.record_panel_scan_failure_evidence(
                panel_id, str(exc), duration_ms=failure_duration_ms,
            )
            store.record_worker_health(
                f"inventory-{panel.id}", success=False,
                duration_ms=failure_duration_ms,
                error=str(exc), details={"panel_id": panel.id, "phase": "fetch"},
            )
            operation_event(
                operation_id, "scan.panel.failed",
                f"Inventory failed for {panel.name}", level="error",
                details={"panel_id": panel.id, "error": str(exc),
                         "preserved_last_good": True},
            )
            # The panel transport failed, but agent-side evidence remains
            # valuable. Correlate it with the retained last-good master
            # snapshot without scheduling mutations from stale inventory.
            run_panel_node_audit(
                panel_id, scan_id=None, allow_repair=False,
                operation_id=operation_id,
            )
            raise

        fetch_duration_ms = round((time.monotonic() - started) * 1000)
        record_panel_budget(
            panel_id, "scan", fetch_duration_ms,
            success=not bool(result.get("errors") or []),
        )

        wait_seconds = max(0.0, float(wait_seconds))
        wait_started = time.monotonic()
        acquired = (
            lock.acquire(timeout=wait_seconds)
            if wait_seconds else lock.acquire(blocking=False)
        )
        if not acquired:
            raise HTTPException(status_code=409, detail="snapshot commit busy")
        remaining_wait = max(0.0, wait_seconds - (time.monotonic() - wait_started))
        distributed_acquired = False
        scan_id: int | None = None
        try:
            distributed_acquired = inventory_scan_guard.acquire(timeout=remaining_wait)
            if not distributed_acquired:
                raise HTTPException(status_code=409, detail="snapshot commit busy")
            config = {
                "id": panel.id, "name": panel.name, "base_url": panel.base_url,
            }
            failures = [str(value) for value in result.get("errors") or []]
            canonical = json.dumps(result, sort_keys=True, separators=(",", ":"),
                                   ensure_ascii=False, default=str)
            routing_value = {
                key: result.get(key)
                for key in ("hosts", "inbounds", "nodes", "egress_outbounds",
                            "inbound_egress_bindings")
                if key in result
            }
            routing_canonical = json.dumps(
                routing_value, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, default=str,
            )
            publication = store.publish_panel_inventory(
                config, result,
                content_hash=hashlib.sha256(canonical.encode()).hexdigest(),
                routing_hash=hashlib.sha256(routing_canonical.encode()).hexdigest(),
                next_due_seconds=max(60, settings.scan_interval_seconds),
                duration_ms=fetch_duration_ms,
                slow_threshold_ms=settings.panel_slow_threshold_ms,
            )
            scan_id = int(publication["scan_id"])
            if not failures and publication["routing_changed"]:
                store.enqueue_reconciliation(
                    f"panel-inventory:{panel_id}", "panel.inventory",
                    scope_type="panel", scope_id=panel_id,
                    trigger="inventory.scan", priority=70,
                    payload={"panel_id": panel_id, "scan_id": scan_id},
                    reason=f"forwarding inventory changed in scan {scan_id}",
                )
            duration_ms = round((time.monotonic() - started) * 1000)
            store.record_worker_health(
                f"inventory-{panel.id}", success=not failures,
                duration_ms=duration_ms, error="\n".join(failures) or None,
                details={"panel_id": panel.id, "scan_id": scan_id,
                         "phase": "complete",
                         "status": "held" if publication.get("held") else (
                             "degraded" if failures else "ok"
                         ),
                         "evidence": publication.get("evidence", {})},
            )
            operation_event(
                operation_id, "scan.panel.complete",
                f"Inventory received from {panel.name}",
                level="warning" if failures or publication.get("held") else "info",
                details={"scan_id": scan_id, "panel_id": panel.id,
                         "warnings": len(failures),
                         "publication_held": bool(publication.get("held")),
                         "evidence": publication.get("evidence", {})},
            )
            resumable = []
            for intent in store.managed_host_intents(panel_id, actionable_only=True):
                host = store.published_panel_host(panel_id, str(intent["host_id"]))
                if host is None:
                    continue
                disabled = bool(host.get("is_disabled") or host.get("isDisabled"))
                if not bool(intent["desired_managed"]) or not disabled:
                    resumable.append(str(intent["host_id"]))
            if resumable:
                store.enqueue_reconciliation(
                    f"host-manage:{panel_id}", "host.manage",
                    scope_type="panel", scope_id=panel_id,
                    trigger="panel.inventory.published", priority=80,
                    payload={"panel_id": panel_id},
                    reason=("published inventory made managed-host intent actionable: "
                            + ", ".join(resumable[:20])),
                )
            run_panel_node_audit(
                panel_id, scan_id=scan_id, operation_id=operation_id,
            )
            return scan_id
        except Exception as exc:
            store.fail_panel_inventory(panel_id, str(exc))
            raise
        finally:
            if distributed_acquired:
                inventory_scan_guard.release()
            lock.release()

    def scan_all(*, wait_seconds: float = 0,
                 panel_id: str | None = None,
                 operation_id: str | None = None) -> int:
        """Compatibility wrapper over atomic per-panel publication.

        A fleet request is intentionally a sequence of independent retained
        generations. One unavailable panel cannot roll back or hide successful
        publications from the others, and no network request runs while the
        snapshot publication lock is held.
        """
        started = time.monotonic()
        panels = store.panel_configs()
        if panel_id is not None:
            panels = [panel for panel in panels if panel.id == panel_id]
            if not panels:
                raise KeyError(panel_id)
        failures: list[str] = []
        published: list[int] = []
        for panel in panels:
            try:
                published.append(scan_panel_inventory(
                    panel_id=panel.id, wait_seconds=wait_seconds,
                    operation_id=operation_id,
                ))
            except Exception as exc:
                failures.append(f"{panel.id}: {exc}")
                if panel_id is not None:
                    raise
        if not published:
            raise RuntimeError("no panel inventory generation was published")
        scan_id = published[-1]
        store.record_worker_health(
            "inventory", success=not failures,
            duration_ms=round((time.monotonic() - started) * 1000),
            error="\n".join(failures) or None,
            details={"scan_id": scan_id, "published_scan_ids": published,
                     "status": "degraded" if failures else "ok",
                     "scope": panel_id or "all"},
        )
        operation_event(
            operation_id, "scan.complete", "Fresh inventory scan completed",
            level="warning" if failures else "info",
            details={"scan_id": scan_id, "published_scan_ids": published,
                     "status": "degraded" if failures else "ok",
                     "failure_count": len(failures)},
        )
        return scan_id

    def scan_loop() -> None:
        # Known O3 mutations enqueue panel.scan immediately.  The slower audit
        # below catches direct edits in Marzban, PasarGuard, and 3x-ui.
        #
        # Do not call ``scan_all`` here.  That legacy path performs I/O
        # outside the panel lane and could therefore overlap an already queued
        # targeted scan/fingerprint for the same upstream panel.  A busy 3x-ui
        # master then receives duplicate inventory reads precisely while an
        # integration is creating clients.  One durable job per panel gives us
        # the same audit coverage while preserving the per-panel exclusion
        # lease, coalescing, retries and backoff.
        audit_interval = max(
            300, settings.deep_audit_interval_seconds,
            settings.scan_interval_seconds,
        )
        while not stop_event.wait(audit_interval):
            started = time.monotonic()
            scheduled: list[str] = []
            failures: list[dict[str, str]] = []
            try:
                for panel in store.panel_configs():
                    try:
                        job = enqueue_panel_scan(
                            panel.id,
                            trigger="scheduled.deep-audit",
                            reason="scheduled independent panel inventory audit",
                            # Leave operator repairs and externally observed
                            # changes ahead of this safety-net audit.
                            priority=15,
                        )
                        scheduled.append(str(job["work_key"]))
                    except Exception as exc:
                        failures.append({"panel_id": panel.id, "error": str(exc)})
                store.record_worker_health(
                    "scanner", success=not failures,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=failures[0]["error"] if failures else None,
                    details={
                        "mode": "queued-per-panel",
                        "scheduled": scheduled,
                        "failures": failures,
                    },
                )
            except Exception as exc:
                # A scheduling failure must never stop future audits. Existing
                # inventory generations and queued panel jobs remain intact.
                store.record_worker_health(
                    "scanner", success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc), details={"mode": "queued-per-panel"},
                )

    def fingerprint_loop() -> None:
        """Stagger cheap external-change probes across the configured interval."""
        if stop_event.wait(20):
            return
        while not stop_event.is_set():
            started = time.monotonic()
            panels = list(store.panel_configs())
            if not panels:
                if stop_event.wait(max(30, settings.scan_interval_seconds)):
                    return
                continue
            spacing = max(10.0, settings.scan_interval_seconds / len(panels))
            store.record_worker_health(
                "panel-fingerprints",
                started_at=datetime.now(timezone.utc).isoformat(),
                details={"panels_total": len(panels), "panels_scheduled": 0},
            )
            for index, panel in enumerate(panels, 1):
                try:
                    store.enqueue_reconciliation(
                        f"panel-fingerprint:{panel.id}", "panel.fingerprint",
                        scope_type="panel", scope_id=panel.id,
                        trigger="external.change.poll", priority=20,
                        payload={"panel_id": panel.id},
                        reason="scheduled lightweight external-change probe",
                        max_attempts=3,
                    )
                    store.record_worker_health(
                        "panel-fingerprints", success=True,
                        duration_ms=round((time.monotonic() - started) * 1000),
                        details={"panels_total": len(panels),
                                 "panels_scheduled": index,
                                 "last_panel_id": panel.id,
                                 "spacing_seconds": spacing},
                    )
                except sqlite3.Error as exc:
                    # A busy writer is transient. Record it and continue the
                    # durable scheduler instead of losing this worker forever.
                    try:
                        store.record_worker_health(
                            "panel-fingerprints", success=False, error=str(exc),
                            details={"last_panel_id": panel.id},
                        )
                    except sqlite3.Error:
                        pass
                if stop_event.wait(spacing):
                    return

    def panel_freshness_loop() -> None:
        """Turn persisted per-panel deadlines into isolated durable scans."""
        while not stop_event.is_set():
            started = time.monotonic()
            scheduled = []
            failures = []
            try:
                for head in store.due_panel_inventories(limit=100):
                    panel_id = str(head["panel_id"])
                    work_key = f"panel-scan:{panel_id}"
                    if store.reconciliation_job_status(work_key) in {"pending", "running"}:
                        continue
                    try:
                        job = enqueue_panel_scan(
                            panel_id, trigger="panel.freshness.due",
                            reason=(
                                "panel inventory has no published generation"
                                if head.get("state") == "missing"
                                else "panel inventory freshness deadline elapsed"
                            ),
                            priority=45,
                        )
                        scheduled.append(job["work_key"])
                    except Exception as exc:
                        failures.append({"panel_id": panel_id, "error": str(exc)})
                store.record_worker_health(
                    "panel-freshness", success=not failures,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=failures[0]["error"] if failures else None,
                    details={"scheduled": scheduled, "failures": failures},
                )
            except Exception as exc:
                store.record_worker_health(
                    "panel-freshness", success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                )
            if stop_event.wait(15):
                return

    def panel_node_health_loop() -> None:
        """Schedule control/data-plane audits independently of panel scans."""
        if stop_event.wait(20):
            return
        while not stop_event.is_set():
            started = time.monotonic()
            scheduled: list[str] = []
            failures: list[dict[str, str]] = []
            for panel in store.panel_configs():
                try:
                    job = store.enqueue_reconciliation(
                        f"panel-node-audit:{panel.id}", "panel.node-audit",
                        scope_type="panel", scope_id=panel.id,
                        trigger="scheduled.node-health", priority=75,
                        payload={"panel_id": panel.id}, max_attempts=3,
                        reason="scheduled independent master/agent node health audit",
                    )
                    scheduled.append(str(job["work_key"]))
                except Exception as exc:
                    failures.append({"panel_id": panel.id, "error": str(exc)})
            store.record_worker_health(
                "panel-node-health", success=not failures,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=failures[0]["error"] if failures else None,
                details={"scheduled": scheduled, "failures": failures},
            )
            if stop_event.wait(60):
                return

    def maintenance_once(*, force_deep: bool = False) -> dict[str, Any]:
        nonlocal last_deep_audit
        if not maintenance_lock.acquire(blocking=False):
            return {"status": "busy"}
        maintenance_started = time.monotonic()
        deep_audit = (
            force_deep
            or last_deep_audit == 0
            or maintenance_started - last_deep_audit >= settings.deep_audit_interval_seconds
        )
        store.record_worker_health(
            "maintenance", started_at=datetime.now(timezone.utc).isoformat(),
            details={"deep_audit": deep_audit},
        )
        report: dict[str, Any] = {
            "status": "ok", "zones": [], "dns": [], "failures": [],
            "warnings": [], "timings_ms": {},
        }
        try:
            report["operations_pruned"] = store.prune_operations(
                retention_days=30, keep_latest=2000
            )
            report["reconciliation_jobs_pruned"] = store.prune_reconciliation_jobs(
                retention_days=7, keep_latest=500
            )
            report["inventory_pruned"] = store.prune_inventory(
                detailed_hours=settings.inventory_detailed_hours,
                archive_days=settings.inventory_archive_days,
                batch_size=20,
            )
            report["event_journals_pruned"] = store.prune_event_journals()
            report["probe_observability_pruned"] = store.prune_probe_observability(
                retention_hours=24
            )
            retention_deletions = {
                "main.controller_operations": report["operations_pruned"],
                "main.reconciliation_jobs": report["reconciliation_jobs_pruned"],
                "main.scans": report["inventory_pruned"]["scans"],
                "main.inventory_resources": report["inventory_pruned"]["inventory_rows"],
                "main.notification_delivery_logs":
                    report["event_journals_pruned"]["notification_delivery_logs"],
                "main.certificate_events":
                    report["event_journals_pruned"]["certificate_events"],
                "main.probe_vantage_reports":
                    report["probe_observability_pruned"]["reports"],
                "main.probe_subscription_results":
                    report["probe_observability_pruned"]["subscription_results"],
                "main.probe_subscription_latest":
                    report["probe_observability_pruned"]["subscription_latest"],
            }
            store.record_storage_retention(retention_deletions)
            now_ms = int(time.time() * 1000)
            last_accounting_ms = int(
                store.controller_setting("storage_accounting_last_ms", 0) or 0
            )
            if now_ms - last_accounting_ms >= 60 * 60 * 1000:
                report["storage_accounting"] = store.refresh_storage_accounting()
                store.save_controller_setting("storage_accounting_last_ms", now_ms)
            else:
                report["storage_accounting"] = {"status": "cached"}
            # Event-triggered jobs own normal convergence. Between safety
            # audits, maintenance performs local housekeeping only; it must
            # not repeatedly walk every agent, panel and DNS zone while the
            # desired state is unchanged.
            if not deep_audit:
                report["audit"] = "deferred"
                report["finished_at"] = datetime.now(timezone.utc).isoformat()
                report["timings_ms"]["total"] = round(
                    (time.monotonic() - maintenance_started) * 1000
                )
                app.state.o3_last_maintenance = report
                store.record_worker_health(
                    "maintenance", success=True,
                    duration_ms=report["timings_ms"]["total"],
                    details={"deep_audit": False, "timings_ms": report["timings_ms"]},
                )
                return report
            # Re-evaluate direct route placement from the latest inventory so
            # newly added/removed servers are reflected without operator work.
            stage_started = time.monotonic()
            active_before_audit = store.routing_overview()
            if routing_lock.acquire(blocking=False):
                try:
                    report["plan"] = routing.build_plan()
                except Exception as exc:
                    report["failures"].append({"scope": "routing-plan", "error": str(exc)})
                finally:
                    routing_lock.release()
            else:
                report["failures"].append({"scope": "routing-plan", "error": "routing job busy"})
            report["timings_ms"]["routing_plan"] = round(
                (time.monotonic() - stage_started) * 1000
            )

            # Stage independent servers concurrently, then expose their
            # acknowledged state through relays. Healthy unchanged agents use
            # the verified no-op path, while changed servers retain the strict
            # physical-before-relay dependency barrier.
            zones = store.zone_connections()
            reachability = store.reachability()
            now_ms = int(time.time() * 1000)

            def offline_backoff(zone: dict[str, Any]) -> dict[str, Any] | None:
                zone_id = str(zone["zone_id"])
                report = reachability.get(zone_id)
                if not report or int(report.get("consecutive_failures") or 0) < 3:
                    return None
                checked_at = int(report.get("checked_at_ms") or 0)
                if now_ms - checked_at > 15 * 60 * 1000:
                    return None
                heartbeat = str(zone.get("last_heartbeat_at") or "")
                if heartbeat:
                    try:
                        heartbeat_ms = int(datetime.fromisoformat(
                            heartbeat.replace("Z", "+00:00")
                        ).timestamp() * 1000)
                        if heartbeat_ms > checked_at:
                            return None
                    except ValueError:
                        pass
                return {
                    "zone_id": zone_id,
                    "role": "server" if zone["role"] == "physical" else "relay",
                    "status": "unreachable", "agent_action": "backoff",
                    "registration_action": "skipped",
                    "error": "agent probe suppressed after repeated reachability failures",
                }

            stage_started = time.monotonic()
            clean_results: list[dict[str, Any]] = []
            dirty_zone_ids: set[str] = set()
            if zones:
                with ThreadPoolExecutor(max_workers=min(10, len(zones))) as executor:
                    checks = {}
                    for zone in zones:
                        skipped = offline_backoff(zone)
                        if skipped is not None:
                            clean_results.append(skipped)
                            report["warnings"].append({
                                "scope": str(zone["zone_id"]), "error": skipped["error"],
                            })
                            continue
                        checks[executor.submit(verify_zone_current, store, zone)] = zone
                    for future in as_completed(checks):
                        zone = checks[future]
                        try:
                            clean = future.result()
                        except Exception:
                            clean = None
                        if clean is None:
                            dirty_zone_ids.add(str(zone["zone_id"]))
                        elif clean.get("status") == "unreachable":
                            clean_results.append(clean)
                            report["failures"].append({
                                "scope": str(zone["zone_id"]),
                                "error": str(clean.get("error") or "agent unreachable"),
                            })
                        else:
                            clean_results.append(clean)
            report["zones"].extend(clean_results)
            report["verified_clean"] = sum(
                row.get("status") == "verified-clean" for row in clean_results
            )
            report["unreachable"] = sum(
                row.get("status") == "unreachable" for row in clean_results
            )
            report["timings_ms"]["agent_preflight"] = round(
                (time.monotonic() - stage_started) * 1000
            )

            def reconcile_phase(phase: list[dict[str, Any]]) -> list[dict[str, Any]]:
                completed: list[dict[str, Any]] = []
                for zone in phase:
                    zone_id = str(zone["zone_id"])
                    queued = store.enqueue_reconciliation(
                        f"zone-reconcile:{zone_id}", "zone.reconcile",
                        scope_type="zone", scope_id=zone_id,
                        trigger="maintenance.dirty-zone", priority=45,
                        payload={"zone_id": zone_id},
                        reason="maintenance detected local agent drift",
                    )
                    completed.append({
                        "zone_id": zone_id, "status": "queued",
                        "work_key": queued["work_key"],
                    })
                return completed

            physical = [
                zone for zone in zones
                if zone["role"] == "physical" and str(zone["zone_id"]) in dirty_zone_ids
            ]
            relays = [
                zone for zone in zones
                if zone["role"] == "relay" and str(zone["zone_id"]) in dirty_zone_ids
            ]
            manifest_ready = True
            stage_started = time.monotonic()
            if physical:
                try:
                    report["fleet_manifest"] = refresh_fleet_manifest(settings)
                except Exception as exc:
                    manifest_ready = False
                    report["failures"].append({
                        "scope": "fleet-manifest", "error": str(exc),
                    })
            report["timings_ms"]["fleet_manifest"] = round(
                (time.monotonic() - stage_started) * 1000
            )
            stage_started = time.monotonic()
            physical_results = reconcile_phase(physical) if manifest_ready else []
            report["timings_ms"]["physical_reconcile"] = round(
                (time.monotonic() - stage_started) * 1000
            )
            report["zones"].extend(physical_results)
            physical_failures = {
                str(row["scope"]) for row in report["failures"]
                if str(row.get("scope")) in {str(zone["zone_id"]) for zone in physical}
            }
            if not manifest_ready:
                report["failures"].append({
                    "scope": "relay-stage",
                    "error": "relay staging skipped because the fleet manifest failed",
                })
            else:
                dependencies = store.relay_route_dependencies()
                ready_relays = []
                for relay in relays:
                    relay_id = str(relay["zone_id"])
                    failed_dependencies = sorted(
                        dependencies.get(relay_id, set()) & physical_failures
                    )
                    if failed_dependencies:
                        report["failures"].append({
                            "scope": relay_id,
                            "error": (
                                "relay staging skipped; physical dependencies failed: "
                                + ", ".join(failed_dependencies)
                            ),
                        })
                    else:
                        ready_relays.append(relay)
                stage_started = time.monotonic()
                report["zones"].extend(reconcile_phase(ready_relays))
                report["timings_ms"]["relay_reconcile"] = round(
                    (time.monotonic() - stage_started) * 1000
                )

            # Repair the controller-owned node aliases and route aliases even
            # when Cloudflare records were edited or removed out of band.
            stage_started = time.monotonic()
            if deep_audit or dirty_zone_ids:
                dns_job = enqueue_infrastructure_dns(
                    zone_ids=[str(zone["zone_id"]) for zone in store.zone_connections()],
                    route_numbers=[
                        int(route["route_number"]) for route in store.route_bindings()
                    ],
                    trigger="maintenance.audit",
                    reason="scheduled infrastructure DNS drift audit",
                )
                report["dns_job"] = dns_job["work_key"]
            else:
                report["dns_audit"] = "deferred"
            report["timings_ms"]["infrastructure_dns"] = round(
                (time.monotonic() - stage_started) * 1000
            )

            stage_started = time.monotonic()
            candidate_plan = ((report.get("plan") or {}).get("plan") or {})
            managed_moves = int((candidate_plan.get("summary") or {}).get("managed_moves") or 0)
            promotion_deferred = False
            if candidate_plan.get("status") == "observed":
                promotion_deferred = True
                report["promotion_decision"] = (
                    store.edge_promotion_decision_for_candidate(
                        int(candidate_plan["id"])
                    ) if candidate_plan.get("id") else None
                )
            elif candidate_plan.get("status") == "preview":
                decision = edge_lifecycle.evaluate_candidate(
                    active_before_audit, report["plan"], trigger="maintenance.deep-audit",
                )
                report["promotion_decision"] = decision
                allowed, disposition, override = edge_lifecycle.automation_disposition([])
                mode = str(decision.get("mode") or "dry-run")
                failed_gates = edge_lifecycle.failed_required_gates(decision)
                if mode != "guarded" or not allowed or failed_gates:
                    candidate_id = int(decision.get("candidate_plan_id") or 0)
                    if candidate_id:
                        store.hold_route_plan(
                            candidate_id,
                            reason=edge_lifecycle.retention_reason(
                                mode=mode, automation_allowed=allowed,
                                disposition=disposition, failed_gates=failed_gates,
                            ),
                        )
                    promotion_deferred = True
                    _publish_promotion_decision(
                        decision,
                        title="Maintenance route promotion dry-run",
                        step="deep audit plan", status=str(decision.get("status")),
                        disposition=disposition if override else None,
                    )
            if promotion_deferred:
                report["hosts"] = {
                    "status": "deferred", "reason": "promotion policy retained candidate",
                }
            elif deep_audit or managed_moves or candidate_plan.get("status") == "preview":
                try:
                    report["hosts"] = managed_hosts.reconcile_diversity(
                        verify_live=deep_audit,
                        plan_id=(int(((report.get("plan") or {}).get("plan") or {})["id"])
                                 if ((report.get("plan") or {}).get("plan") or {}).get("id")
                                 else None),
                    )
                except Exception as exc:
                    report["failures"].append({"scope": "managed-hosts", "error": str(exc)})
            else:
                report["hosts"] = {"status": "deferred", "reason": "no routing changes"}
            report["timings_ms"]["managed_hosts"] = round(
                (time.monotonic() - stage_started) * 1000
            )
            stage_started = time.monotonic()
            if deep_audit:
                # Native 3x-ui installations own a PostgreSQL LISTEN/NOTIFY
                # synchronizer beside the panel. It already performs a
                # bounded full drift audit every 30 minutes. Scheduling the
                # controller's legacy fleet-wide audit as well duplicated the
                # same work and could submit one enormous bulkDetach request
                # while bots were creating users. Keep the durable job kind
                # for explicit operator recovery, but do not enqueue it from
                # routine maintenance.
                report["xui_client_audits"] = {
                    "status": "delegated",
                    "owner": "panel-local-o3-xui-client-sync",
                }
                cleanup_job = store.enqueue_reconciliation(
                    "cleanup:panel-nodes", "cleanup.orphans",
                    scope_type="fleet", scope_id="panels",
                    trigger="maintenance.audit", priority=10,
                    payload={}, reason="scheduled orphan-node audit",
                )
                report["cleanup"] = {
                    "status": "queued", "work_key": cleanup_job["work_key"]
                }
                # Exercise retained rollback eligibility weekly without
                # staging, promoting, or changing DNS. Coalescing keeps one
                # drill per source plan even across worker leadership changes.
                now_ms = int(time.time() * 1000)
                last_drill_ms = int(store.controller_setting(
                    "last_route_rollback_drill_ms", 0
                ) or 0)
                if now_ms - last_drill_ms >= 7 * 24 * 60 * 60 * 1000:
                    active_plan_id = store.active_route_plan_id()
                    source_plan = next((
                        row for row in store.route_plan_history(limit=20)["plans"]
                        if int(row["id"]) != int(active_plan_id or 0)
                        and bool(row.get("healthy"))
                    ), None)
                    if source_plan:
                        drill_job = store.enqueue_reconciliation(
                            f"routing:rollback-drill:{source_plan['id']}",
                            "routing.rollback-drill", scope_type="routing",
                            scope_id=str(source_plan["id"]),
                            trigger="scheduled.rollback-drill", priority=5,
                            payload={"source_plan_id": int(source_plan["id"])},
                            reason="weekly retained route rollback readiness drill",
                        )
                        report["rollback_drill"] = {
                            "status": "queued", "work_key": drill_job["work_key"],
                            "source_plan_id": int(source_plan["id"]),
                        }
                        store.save_controller_setting(
                            "last_route_rollback_drill_ms", now_ms
                        )
                    else:
                        report["rollback_drill"] = {
                            "status": "deferred",
                            "reason": "no healthy retained non-active plan",
                        }
                last_deep_audit = time.monotonic()
                store.save_controller_setting(
                    "last_deep_audit_ms", int(time.time() * 1000)
                )
            else:
                report["cleanup"] = {"status": "deferred"}
            report["timings_ms"]["cleanup"] = round(
                (time.monotonic() - stage_started) * 1000
            )
            report["status"] = "partial" if report["failures"] else "ok"
            report["finished_at"] = datetime.now(timezone.utc).isoformat()
            report["timings_ms"]["total"] = round(
                (time.monotonic() - maintenance_started) * 1000
            )
            app.state.o3_last_maintenance = report
            store.record_worker_health(
                "maintenance", success=not report["failures"],
                duration_ms=report["timings_ms"]["total"],
                error=(report["failures"][0]["error"] if report["failures"] else None),
                details={"deep_audit": deep_audit, "timings_ms": report["timings_ms"]},
            )
            return report
        except Exception as exc:
            store.record_worker_health(
                "maintenance", success=False,
                duration_ms=round((time.monotonic() - maintenance_started) * 1000),
                error=str(exc), details={"deep_audit": deep_audit},
            )
            raise
        finally:
            maintenance_lock.release()

    def reachability_remediation_once(
        transitions: list[dict[str, Any]] | None = None,
        *, apply: bool = True,
    ) -> dict[str, Any]:
        """Re-plan and move managed ingress without walking the whole fleet.

        A reachability transition is latency-sensitive.  The normal maintenance
        pass deliberately reconciles every zone one at a time and can therefore
        take several minutes when old or unreachable agents time out.  Route
        preparation is already scoped by ``reconcile_diversity`` to the changed
        assignments, so use that fast path here and leave unrelated container,
        alias and cleanup work to scheduled maintenance.
        """
        report: dict[str, Any] = {
            "status": "ok", "zones": [], "dns": [], "failures": [],
        }
        transitioned_zones = {
            str(row.get("zone_id")) for row in transitions or []
            if row.get("zone_id")
        }
        before = store.routing_overview()
        before_rows = before.get("assignments") or []
        # A newly blocked zone that owns no active assignment cannot affect
        # current traffic. Recovery remains eligible for planning because the
        # restored capacity may improve an existing route.
        if transitioned_zones and transitions and all(
            str(row.get("state")) == "blocked" for row in transitions
        ) and not any(
            str(row.get("relay_zone")) in transitioned_zones
            or str(row.get("physical_zone")) in transitioned_zones
            for row in before_rows
        ):
            return {
                **report, "status": "unchanged", "affected_panel_ids": [],
                "reason": "transitioned zones own no active assignments",
            }
        if not routing_lock.acquire(blocking=False):
            return {**report, "status": "busy", "failures": [
                {"scope": "routing-plan", "error": "routing job busy"},
            ]}
        try:
            report["plan"] = routing.build_plan()
        except Exception as exc:
            report["failures"].append({"scope": "routing-plan", "error": str(exc)})
            report["status"] = "partial"
            return report
        finally:
            routing_lock.release()

        after_rows = (report.get("plan") or {}).get("assignments") or []
        previous = _assignment_state(before_rows)
        current = _assignment_state(after_rows)
        changed = {
            key for key in set(previous) | set(current)
            if previous.get(key) != current.get(key)
        }
        affected_panels = {key[0] for key in changed}
        report["affected_panel_ids"] = sorted(affected_panels)
        report["changed_assignments"] = len(changed)
        if not affected_panels:
            report["status"] = "unchanged"
            report["finished_at"] = datetime.now(timezone.utc).isoformat()
            return report

        if not apply:
            report["status"] = "preview"
            report["finished_at"] = datetime.now(timezone.utc).isoformat()
            return report

        if not host_management_lock.acquire(blocking=False):
            report["failures"].append({
                "scope": "managed-hosts", "error": "host management job busy",
            })
        else:
            try:
                report["hosts"] = managed_hosts.reconcile_diversity(
                    panel_ids=affected_panels,
                    plan_id=int(((report.get("plan") or {}).get("plan") or {})["id"]),
                )
            except Exception as exc:
                report["failures"].append({"scope": "managed-hosts", "error": str(exc)})
            finally:
                host_management_lock.release()
        report["status"] = "partial" if report["failures"] else "ok"
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        return report

    def publish_system_step(event_type: str, *, title: str, step: str,
                            status: str, details: str, icon: str = "ℹ️",
                            zone_id: str = "", zone_name: str = "",
                            telegram_photo_png: bytes | None = None,
                            telegram_caption: str = "") -> dict[str, Any]:
        message = (
            f"{icon} O³ · {title}\n"
            f"Step: {step}\n"
            f"Status: {status}\n"
            f"{details.strip()}"
        ).strip()
        return notification_service.publish_system(event_type, {
            "event_title": title, "step": step, "status": status,
            "details": details.strip(), "message": message,
            "zone_id": zone_id, "zone_name": zone_name or zone_id,
            "_telegram_photo_png": telegram_photo_png,
            "_telegram_caption": telegram_caption,
        })

    def _assignment_state(rows: list[dict[str, Any]]) -> dict[tuple[str, str], tuple[Any, ...]]:
        return {
            (str(row.get("panel_id")), str(row.get("host_id"))): (
                row.get("route_host"), row.get("relay_zone"), row.get("physical_zone"),
                row.get("public_port"), row.get("path_mode"),
            )
            for row in rows
        }

    def _publish_promotion_decision(decision: dict[str, Any], *, title: str,
                                    step: str, status: str,
                                    disposition: str | None = None,
                                    icon: str = "🧭") -> dict[str, Any]:
        return publish_promotion_decision(
            store=store, publish_system_step=publish_system_step,
            decision=decision, title=title, step=step, status=status,
            disposition=disposition, icon=icon,
        )

    def _apply_promotion_decision(decision: dict[str, Any], *,
                                  skip_gates: bool = False,
                                  operator_override_id: str | None = None) -> dict[str, Any]:
        candidate_plan_id = int(decision.get("candidate_plan_id") or 0)
        if not candidate_plan_id:
            raise RuntimeError("promotion decision has no candidate plan")
        failures = edge_lifecycle.failed_required_gates(decision)
        if failures and not skip_gates:
            raise RuntimeError(
                f"candidate has {len(failures)} failed readiness gate(s)"
            )
        if not host_management_lock.acquire(blocking=False):
            raise RuntimeError("managed-host promotion lane is busy")
        try:
            store.stage_held_route_plan(candidate_plan_id)
            hosts = managed_hosts.reconcile_diversity(
                panel_ids=set(map(str, decision.get("affected_panels") or [])),
                plan_id=candidate_plan_id,
                operator_override_id=operator_override_id,
            )
        finally:
            host_management_lock.release()
        if store.active_route_plan_id() != candidate_plan_id:
            raise RuntimeError(
                f"candidate plan #{candidate_plan_id} did not become active"
            )
        return hosts

    def remediate_reachability(transitions: list[dict[str, Any]],
                               vantage_id: str, *,
                               operation_id: str | None = None) -> dict[str, Any]:
        blocked = [row for row in transitions if row["state"] == "blocked"]
        recovered = [row for row in transitions if row["state"] == "recovered"]
        if not system_remediation_lock.acquire(blocking=False):
            publish_system_step(
                "system.remediation.deferred", title="Route remediation queued",
                step="2/4 · planning", status="deferred",
                details="Another remediation is already running. The periodic reconciler will include this state.",
                icon="🕒",
            )
            return {"status": "busy", "transitions": len(transitions)}
        try:
            before = store.routing_overview()
            allowed, disposition, override = edge_lifecycle.automation_disposition(transitions)
            report = reachability_remediation_once(transitions, apply=False)
            if report.get("status") == "busy":
                publish_system_step(
                    "system.remediation.deferred", title="Route remediation deferred",
                    step="2/4 · planning", status="busy",
                    details="The scheduled maintenance pass already owns the reconciliation lock.",
                    icon="🕒",
                )
                return report
            after = report.get("plan") or store.routing_overview()
            decision = edge_lifecycle.evaluate_candidate(
                before, after, trigger=f"reachability:{vantage_id}",
                operation_id=operation_id,
            )
            report["decision"] = decision
            report["operator_override"] = override
            outcome_override, outcome_changed = edge_lifecycle.record_override_outcome(
                transitions
            )
            if outcome_changed and outcome_override:
                outcome = str(outcome_override.get("last_outcome") or "attention")
                publish_system_step(
                    "system.operator-override.outcome",
                    title="Operator route override reassessed",
                    step="stateful comparison", status=outcome,
                    details=(
                        f"Override: {outcome_override['id']}\n"
                        f"Plan: #{outcome_override['plan_id']}\n"
                        f"Outcome: {outcome}\n"
                        "Automation retained the operator-owned history and compared the "
                        "new path evidence with its previous outcome."
                    ), icon="⚠️" if outcome in {"broke", "issue-persists"} else "🟢",
                )

            mode = str(decision.get("mode") or "dry-run")
            should_apply = bool(
                allowed and mode == "guarded"
                and decision.get("status") not in {"unchanged", "blocked"}
                and int(decision.get("changed_assignments") or 0) > 0
            )
            candidate_plan_id = int(decision.get("candidate_plan_id") or 0)
            active_plan_id = int(decision.get("source_plan_id") or 0)
            if (candidate_plan_id and candidate_plan_id != active_plan_id
                    and not should_apply):
                store.hold_route_plan(
                    candidate_plan_id,
                    reason=edge_lifecycle.retention_reason(
                        mode=mode, automation_allowed=allowed,
                        disposition=disposition,
                        failed_gates=edge_lifecycle.failed_required_gates(decision),
                    ),
                )
            promoted = False
            if should_apply:
                try:
                    report["hosts"] = _apply_promotion_decision(
                        decision,
                        operator_override_id=(str(override["id"]) if override else None),
                    )
                    promoted = True
                    decision = store.update_edge_promotion_decision(
                        str(decision["id"]), "promoted",
                        rationale="Staging, verification, DNS write, panel verification, and atomic promotion succeeded.",
                        operation_id=operation_id, completed=True,
                    )
                    if override:
                        store.release_operator_route_override(
                            str(override["id"]), actor="automation:confirmed-protected-edge-failure"
                        )
                    report["decision"] = decision
                    report["status"] = "ok"
                except Exception as exc:
                    decision = store.update_edge_promotion_decision(
                        str(decision["id"]), "failed",
                        rationale=f"Guarded promotion failed: {type(exc).__name__}: {str(exc)[:1000]}",
                        operation_id=operation_id, completed=True,
                    )
                    report["decision"] = decision
                    report.setdefault("failures", []).append({
                        "scope": "guarded-promotion", "error": str(exc),
                    })
                    report["status"] = "partial"
            elif not allowed and int(decision.get("changed_assignments") or 0) > 0:
                decision = store.update_edge_promotion_decision(
                    str(decision["id"]), "suppressed-by-override",
                    rationale=disposition, operation_id=operation_id, completed=True,
                )
                report["decision"] = decision
                report["status"] = "suppressed"

            notification_title = (
                "Route promotion completed" if promoted else
                "Route promotion dry-run" if mode == "dry-run" else
                "Route promotion decision"
            )
            _publish_promotion_decision(
                decision,
                title=notification_title,
                step="plan and readiness", status=(
                    "healthy" if promoted else str(decision.get("status") or "observed")
                ),
                disposition=disposition if override else None,
                icon="✅" if promoted else "🧭",
            )
            return report
        except Exception as exc:
            publish_system_step(
                "system.remediation.failed", title="Route remediation failed",
                step="4/4 · reconcile", status="failed",
                details=f"{type(exc).__name__}: {str(exc)[:500]}", icon="❌",
            )
            raise
        finally:
            system_remediation_lock.release()

    def maintenance_loop() -> None:
        # Let startup scans and telemetry settle before the first repair pass.
        first_delay = min(60, settings.maintenance_interval_seconds)
        if stop_event.wait(first_delay):
            return
        while True:
            try:
                maintenance_once()
            except Exception:
                pass
            if stop_event.wait(settings.maintenance_interval_seconds):
                return

    def recovery_drill_monitor_loop() -> None:
        histories = {
            "api_failover": drill_data_root / "failure-drills.jsonl",
            "control_plane": drill_data_root / "control-plane-drills.jsonl",
        }
        while not stop_event.is_set():
            started = time.monotonic()
            try:
                report = monitor_recovery_drills(
                    store, notification_service, histories, now=time.time()
                )
                store.record_worker_health(
                    "recovery-drill-monitor", success=True,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    details={
                        "healthy": report["healthy"],
                        "notifications_sent": report["notifications_sent"],
                        "checks": {
                            key: {
                                "healthy": value["healthy"],
                                "reason": value["reason"],
                                "age_seconds": value["age_seconds"],
                            }
                            for key, value in report["checks"].items()
                        },
                    },
                )
            except Exception as exc:
                store.record_worker_health(
                    "recovery-drill-monitor", success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                )
            if stop_event.wait(15 * 60):
                return

    def server_provider_cache_loop() -> None:
        # Provider catalogs and metrics are never fetched by user-facing
        # requests. Poll due persistent entries; failed refreshes retain the
        # last good payload and each refresh path owns its own lease/TTL.
        while not stop_event.is_set():
            started = time.monotonic()
            store.record_worker_health(
                "server-provider-cache", started_at=datetime.now(timezone.utc).isoformat()
            )
            try:
                flavors = server_providers.refresh_due_openstack_flavors()
                metrics = server_providers.refresh_due_metrics()
                failures = [
                    *({"kind": "openstack-flavors", **item} for item in flavors.get("failures") or []),
                    *({"kind": "provider-metrics", **item} for item in metrics.get("failures") or []),
                ]
                store.record_worker_health(
                    "server-provider-cache", success=not failures,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    details={"flavors": flavors, "metrics": metrics},
                    error=json.dumps(failures, separators=(",", ":"))[:2000] if failures else None,
                )
            except Exception as exc:
                store.record_worker_health(
                    "server-provider-cache", success=False,
                    duration_ms=round((time.monotonic() - started) * 1000), error=str(exc),
                )
            if stop_event.wait(30):
                return

    def _human_elapsed(milliseconds: int) -> str:
        seconds = max(0, int(milliseconds) // 1000)
        if seconds < 60:
            return f"{seconds} seconds"
        minutes = seconds // 60
        if minutes < 60:
            return f"{minutes} minute{'s' if minutes != 1 else ''}"
        hours = minutes // 60
        if hours < 48:
            return f"{hours} hour{'s' if hours != 1 else ''}"
        days = hours // 24
        return f"{days} day{'s' if days != 1 else ''}"

    def probe_availability_loop() -> None:
        """Publish durable, rate-shaped probe outage and recovery notices."""
        while not stop_event.is_set():
            started = time.monotonic()
            failures: list[dict[str, str]] = []
            actions = []
            try:
                actions = store.claim_probe_vantage_notifications()
                for action in actions:
                    now_ms = int(time.time() * 1000)
                    elapsed = _human_elapsed(
                        now_ms - int(action["outage_started_at_ms"])
                    )
                    name = str(action["vantage_name"])
                    recovered = action["action"] == "recovered"
                    if recovered:
                        title = "Probe reporting restored"
                        status = "healthy"
                        icon = "🟢"
                        details = (
                            f"{name} is reporting again after {elapsed}.\n"
                            "Its new evidence will be evaluated normally; no route change "
                            "is implied by recovery alone."
                        )
                        event_type = "system.probe.reporting.recovered"
                    elif action["action"] == "offline":
                        title = "Probe stopped reporting"
                        status = "offline"
                        icon = "🔴"
                        details = (
                            f"No report has arrived from {name} for {elapsed}.\n"
                            "Evidence from this vantage is unavailable. Active routes remain "
                            "unchanged and this probe cannot authorize remediation while offline."
                        )
                        event_type = "system.probe.reporting.missing"
                    else:
                        title = "Probe is still offline"
                        status = "offline"
                        icon = "🟠"
                        details = (
                            f"{name} has shown no signs of life for {elapsed}.\n"
                            "Evidence remains suppressed; active routes remain unchanged."
                        )
                        event_type = "system.probe.reporting.reminder"
                    try:
                        report = publish_system_step(
                            event_type, title=title, step="probe availability",
                            status=status, details=details, icon=icon,
                        )
                        deliveries = report.get("deliveries") or []
                        delivered = any(row.get("status") == "success" for row in deliveries)
                        error = None if delivered else (
                            str((deliveries[0] if deliveries else {}).get("error")
                                or "no enabled system notification destination")
                        )
                        store.acknowledge_probe_vantage_notification(
                            str(action["incident_id"]), str(action["action"]),
                            delivered=delivered, error=error,
                        )
                        if not delivered:
                            failures.append({
                                "vantage_id": str(action["vantage_id"]),
                                "error": error,
                            })
                    except Exception as exc:
                        store.acknowledge_probe_vantage_notification(
                            str(action["incident_id"]), str(action["action"]),
                            delivered=False, error=str(exc),
                        )
                        failures.append({
                            "vantage_id": str(action["vantage_id"]),
                            "error": str(exc),
                        })
                store.record_worker_health(
                    "probe-availability", success=not failures,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=failures[0]["error"] if failures else None,
                    details={"actions": len(actions), "failures": failures},
                )
            except Exception as exc:
                store.record_worker_health(
                    "probe-availability", success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                )
            if stop_event.wait(30):
                return

    def version_loop() -> None:
        # Durable claims in SQLite make this safe across controller restarts.
        next_backend_observation = 0.0
        while not stop_event.wait(5):
            started = time.monotonic()
            store.record_worker_health(
                "versioning", started_at=datetime.now(timezone.utc).isoformat()
            )
            try:
                if version_lock.acquire(blocking=False):
                    try:
                        versioning.process_due()
                        if time.monotonic() >= next_backend_observation:
                            backend_versioning.observe_all()
                            next_backend_observation = time.monotonic() + 15
                        backend_versioning.process_due()
                    finally:
                        version_lock.release()
                store.record_worker_health(
                    "versioning", success=True,
                    duration_ms=round((time.monotonic() - started) * 1000),
                )
            except Exception as exc:
                store.record_worker_health(
                    "versioning", success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                )
                continue

    def process_certificates(limit: int = 10) -> None:
        if not certificate_worker_lock.acquire(blocking=False):
            return
        try:
            certificates.process_due(limit=limit)
        finally:
            certificate_worker_lock.release()

    def kick_certificate_worker() -> None:
        for row in store.due_certificates(10):
            enqueue_certificate(str(row["panel_id"]), str(row["domain"]))

    def certificate_loop() -> None:
        # Pending issuance is durable. A short initial delay lets migrations
        # and the HTTP listener finish before invoking the external ACME client.
        if stop_event.wait(10):
            return
        while True:
            started = time.monotonic()
            store.record_worker_health(
                "certificates", started_at=datetime.now(timezone.utc).isoformat()
            )
            try:
                queued = 0
                for row in store.due_certificates(3):
                    enqueue_certificate(str(row["panel_id"]), str(row["domain"]))
                    queued += 1
                store.record_worker_health(
                    "certificates", success=True,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    details={"queued": queued},
                )
            except Exception as exc:
                store.record_worker_health(
                    "certificates", success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                )
            if stop_event.wait(60):
                return

    def access_log_compiler_loop() -> None:
        # Minute rows are intentionally short-lived. The compiler is isolated
        # from request ingestion so a slow rollup never delays agent ACKs.
        if stop_event.wait(15):
            return
        # A full logical-size estimate scans every access row. Run it often
        # enough to enforce the hard quota with a small bounded overshoot, but
        # keep ordinary one-minute rollup/retention passes O(closed buckets).
        next_quota_check = time.monotonic() + 60
        while True:
            started = time.monotonic()
            store.record_worker_health(
                "access-log-compiler", started_at=datetime.now(timezone.utc).isoformat()
            )
            try:
                quota_check = time.monotonic() >= next_quota_check
                report = store.compile_access_logs(check_quota=quota_check)
                access_removed = int(report.get("removed_rows") or 0) + int(
                    report.get("quota_removed_rows") or 0
                )
                if access_removed:
                    store.record_storage_retention({
                        "main.access_logs": access_removed,
                    })
                if quota_check:
                    next_quota_check = time.monotonic() + (
                        10 if int(report.get("quota_removed_rows") or 0) else 10 * 60
                    )
                store.record_worker_health(
                    "access-log-compiler", success=True,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    details=report,
                )
            except Exception as exc:
                store.record_worker_health(
                    "access-log-compiler", success=False,
                    duration_ms=round((time.monotonic() - started) * 1000), error=str(exc),
                )
            # Leave writer slots available for heartbeats and ingestion even
            # while a historical backlog is being compacted.
            if stop_event.wait(5):
                return

    def start_scanner() -> None:
        # The controller currently runs one Uvicorn worker. Multiple workers
        # would each create a collector and duplicate telemetry samples.
        telemetry.start()
        def supervised(name: str, target) -> None:
            """Keep a failed background loop from silently disabling control-plane work."""
            while not stop_event.is_set():
                try:
                    target()
                    if stop_event.is_set():
                        return
                    raise RuntimeError("worker loop returned unexpectedly")
                except Exception as exc:
                    logger.exception("background worker %s failed; restarting", name)
                    try:
                        store.record_worker_health(name, success=False, error=str(exc))
                    except Exception:
                        logger.exception("could not persist %s worker failure", name)
                    if stop_event.wait(1):
                        return

        def start_worker(name: str, target) -> threading.Thread:
            worker = threading.Thread(
                target=supervised, args=(name, target),
                name=f"o3-{name}", daemon=True,
            )
            worker.start()
            background_workers.append(worker)
            return worker

        worker = start_worker("versioning", version_loop)
        app.state.o3_versioning = worker
        worker = start_worker("certificates", certificate_loop)
        app.state.o3_certificates = worker
        worker = start_worker("access-log-compiler", access_log_compiler_loop)
        app.state.o3_access_log_compiler = worker
        reconciliation_workers = {}
        for lane in RECONCILIATION_LANES:
            count = 4 if lane == "recovery" else 3 if lane == "panel" else 1
            workers = []
            for index in range(count):
                worker = start_worker(
                    f"reconciliation-{lane}-{index + 1}",
                    lambda selected=lane: reconciliation_loop(selected),
                )
                workers.append(worker)
            reconciliation_workers[lane] = tuple(workers)
        app.state.o3_reconciliation = reconciliation_workers
        worker = start_worker("server-provider-cache", server_provider_cache_loop)
        app.state.o3_server_provider_cache = worker
        worker = start_worker("probe-availability", probe_availability_loop)
        app.state.o3_probe_availability = worker
        worker = start_worker("radar-monitoring-import", radar_monitoring_import_loop)
        app.state.o3_radar_monitoring_import = worker
        worker = start_worker("recovery-drill-monitor", recovery_drill_monitor_loop)
        app.state.o3_recovery_drill_monitor = worker
        if settings.scan_interval_seconds > 0:
            worker = start_worker("scanner", scan_loop)
            app.state.o3_scanner = worker
            worker = start_worker("panel-fingerprints", fingerprint_loop)
            app.state.o3_panel_fingerprints = worker
            worker = start_worker("panel-freshness", panel_freshness_loop)
            app.state.o3_panel_freshness = worker
            worker = start_worker("panel-node-health", panel_node_health_loop)
            app.state.o3_panel_node_health = worker
        if settings.maintenance_interval_seconds > 0:
            worker = start_worker("maintenance", maintenance_loop)
            app.state.o3_maintenance = worker

    def stop_scanner() -> bool:
        app.state.o3_draining = True
        app.state.o3_ready = False
        leadership.write_state("draining")
        stop_event.set()
        # Use one process-wide drain budget. Sequential per-worker timeouts
        # previously multiplied into the full two-minute Docker stop window.
        # Durable reconciliation claims are recovered to pending on startup if
        # a long network operation cannot finish within this budget.
        deadline = time.monotonic() + 30
        telemetry.stop(timeout=min(5, max(0, deadline - time.monotonic())))
        for worker in background_workers:
            if worker is not threading.current_thread():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                worker.join(remaining)
        return all(not worker.is_alive() for worker in background_workers)

    def leadership_loop() -> None:
        """Keep a warm worker contender and promote it after flock is released."""
        app.state.o3_worker_state = "standby"
        if not leadership.wait_for_acquire(stop_event, initial_delay=4):
            app.state.o3_worker_state = "stopped"
            return
        if stop_event.is_set():
            leadership.release()
            app.state.o3_worker_state = "stopped"
            return
        app.state.o3_worker_state = "recovering"
        store.recover_interrupted_scans()
        store.recover_interrupted_operations()
        store.recover_reconciliation_jobs()
        try:
            enqueue_agent_release()
        except Exception:
            # A malformed/missing build artifact must remain observable, but
            # must never prevent the standby worker from taking leadership.
            logger.exception("could not enqueue the current agent release")
        start_scanner()
        app.state.o3_worker_state = "active"
        app.state.o3_ready = True
        failed_since: float | None = None
        while not stop_event.wait(2):
            if not leadership.refresh():
                # A lost PostgreSQL advisory-lock session means leadership is
                # no longer ours. Exiting releases all work immediately and
                # lets the warm standby acquire a fresh session safely.
                logger.critical("worker leadership lock was lost; exiting")
                os._exit(71)
            leadership.write_state("active")
            critical_ok = bool(background_workers) and all(
                worker.is_alive() for worker in background_workers
            )
            if critical_ok:
                failed_since = None
            elif failed_since is None:
                failed_since = time.monotonic()
            elif time.monotonic() - failed_since >= 10:
                # The kernel releases flock when the process exits, allowing
                # the warm contender to recover durable work immediately.
                logger.critical("critical worker threads stayed dead; exiting leader")
                os._exit(70)

    @app.get("/")
    def api_root() -> JSONResponse:
        return JSONResponse({
            "ok": True,
            "service": "control-api",
            "health": "/health",
            "frontend": "https://control.mehrnet.com",
        }, headers={"Cache-Control": "no-store"})

    @app.get("/auth/session")
    def account_session(request: Request) -> dict[str, Any]:
        principal = request_principal(request)
        if principal:
            public = {
                "authenticated": True, "account_id": principal["account_id"],
                "role": principal["role"],
                "capabilities": principal["capabilities"],
            }
            if principal.get("role") != "root":
                public["account_name"] = principal.get("account_name")
                public["panel_ids"] = list(principal.get("panel_ids") or [])
            return public
        return {"authenticated": False, "account_id": None,
                "role": None, "capabilities": []}

    @app.post("/auth/login")
    async def account_login_submit(request: Request):
        if not settings.account_id or not settings.account_secret:
            raise HTTPException(status_code=503, detail="account authentication is not configured")
        client = login_client_key(request)
        now = time.monotonic()
        with login_attempt_guard:
            recent = [stamp for stamp in login_attempts.get(client, []) if now - stamp < 300]
            login_attempts[client] = recent
            if len(recent) >= 5:
                raise HTTPException(status_code=429, detail="too many attempts; try again in a few minutes")
        try:
            data = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid login request") from exc
        account_id = str(data.get("account_id") or "").strip().lower()[:64]
        account_secret = str(data.get("account_secret") or "")[:256]
        principal = authenticate_account(account_id, account_secret, touch_login=True)
        if not principal:
            with login_attempt_guard:
                login_attempts.setdefault(client, []).append(now)
            raise HTTPException(status_code=401, detail="invalid account credentials")
        with login_attempt_guard:
            login_attempts.pop(client, None)
        response = JSONResponse({
            "authenticated": True, "account_id": account_id,
            "role": principal["role"], "redirect": "/",
        })
        response.set_cookie(
            session_cookie, create_session_cookie(account_id), max_age=session_ttl_seconds,
            httponly=True, secure=settings.public_url.startswith("https://"),
            samesite="strict", path="/",
        )
        return response

    @app.post("/auth/logout")
    def account_logout() -> JSONResponse:
        response = JSONResponse({"authenticated": False, "redirect": "/"})
        response.delete_cookie(session_cookie, path="/", samesite="strict")
        return response

    def runtime_health(*, detailed: bool) -> tuple[dict[str, Any], int]:
        now = datetime.now(timezone.utc)
        thread_rows = []
        if settings.process_role in {"all", "worker"}:
            telemetry_thread = getattr(telemetry, "_thread", None)
            thread_rows.append({
                "name": "telemetry",
                "alive": bool(telemetry_thread and telemetry_thread.is_alive()),
            })
            thread_rows.extend({"name": item.name, "alive": item.is_alive()}
                               for item in background_workers)
        database_ok = False
        error = None
        try:
            with store.connect() as db:
                db.execute("SELECT 1").fetchone()
                database_ok = True
                storage = store.database_storage()
                storage["accounting"] = store.storage_accounting()
        except Exception as exc:
            storage = None
            error = str(exc)
        worker_rows = store.worker_health() if database_ok else []
        cadence = {
            "telemetry": max(90, settings.telemetry_interval_seconds * 3),
            "versioning": 30,
            "certificates": 180,
            "access-log-compiler": 60,
            "server-provider-cache": 120,
            "recovery-drill-monitor": 30 * 60,
            "inventory": max(900, settings.scan_interval_seconds * 3),
            "panel-fingerprints": max(300, settings.scan_interval_seconds * 3),
            "maintenance": max(300, settings.maintenance_interval_seconds * 3),
        }
        cadence.update({f"reconciliation-{lane}": 90 for lane in RECONCILIATION_LANES})
        required_workers = {
            "telemetry", "versioning", "certificates",
            "access-log-compiler",
            "server-provider-cache",
            "recovery-drill-monitor",
            *(f"reconciliation-{lane}" for lane in RECONCILIATION_LANES),
        }
        if settings.scan_interval_seconds > 0:
            required_workers.add("panel-fingerprints")
        if settings.maintenance_interval_seconds > 0:
            required_workers.add("maintenance")
        worker_fresh, missing_workers = evaluate_worker_freshness(
            worker_rows, required_workers=required_workers,
            cadence=cadence, now=now,
        )
        leader_required = settings.process_role in {"all", "worker"}
        threads_ok = not leader_required or bool(thread_rows) and all(
            item["alive"] for item in thread_rows
        )
        ready = bool(
            app.state.o3_ready and not app.state.o3_draining and database_ok
            and (not leader_required or leadership.owned and threads_ok and worker_fresh)
        )
        value = {
            "status": "ok" if ready else "degraded", "ready": ready,
            "http_ready": bool(app.state.o3_ready and not app.state.o3_draining and database_ok),
            "checked_at": now.isoformat(), "process_role": settings.process_role,
            "slot": settings.process_slot, "build_id": settings.build_id,
            "uptime_seconds": round(time.time() - process_started_at, 3),
            "draining": bool(app.state.o3_draining),
            "leader": leadership.owned, "worker_state": app.state.o3_worker_state,
            "threads": thread_rows,
        }
        if detailed:
            value.update({
                "workers": worker_rows,
                "workers_fresh": worker_fresh,
                "missing_workers": missing_workers,
                "storage": storage,
                "last_maintenance": getattr(app.state, "o3_last_maintenance", None),
            })
        if error:
            value["error"] = error
        return value, 200 if ready else 503

    @app.get("/livez")
    def livez() -> dict[str, Any]:
        return {
            "status": "alive", "role": settings.process_role,
            "slot": settings.process_slot, "build_id": settings.build_id,
            "worker_state": app.state.o3_worker_state,
            "leader": leadership.owned,
            "uptime_seconds": round(time.time() - process_started_at, 3),
        }

    @app.get("/readyz")
    def readyz() -> JSONResponse:
        value, status = runtime_health(detailed=False)
        return JSONResponse(value, status_code=status)

    @app.get("/leaderz")
    def leaderz() -> JSONResponse:
        value = {
            "leader": leadership.owned, "role": settings.process_role,
            "slot": settings.process_slot, "build_id": settings.build_id,
            "worker_state": app.state.o3_worker_state,
        }
        return JSONResponse(value, status_code=200 if leadership.owned else 503)

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        value, status = runtime_health(detailed=True)
        return JSONResponse(value, status_code=status)

    @app.get("/health")
    @app.get("/public/health")
    def public_compatibility_health() -> JSONResponse:
        value, status = runtime_health(detailed=False)
        return JSONResponse(
            public_health(version=settings.build_id, ready=bool(value["ready"])),
            status_code=status,
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/public/plans")
    def public_compatibility_plans() -> JSONResponse:
        return JSONResponse(
            public_plans(store.controller_setting("public_plans_config", {})),
            headers={"Cache-Control": "public, max-age=60"},
        )

    @app.get("/public/panels")
    def public_compatibility_panels() -> JSONResponse:
        return JSONResponse(
            public_panels(), headers={"Cache-Control": "public, max-age=60"}
        )

    @app.post("/internal/deployment/drain")
    async def deployment_drain(request: Request, enabled: bool = True,
                               timeout_seconds: float = 30.0) -> JSONResponse:
        client_host = request.client.host if request.client else ""
        if client_host not in {"127.0.0.1", "::1"}:
            raise HTTPException(status_code=404, detail="Not found")
        configured = settings.deployment_token or settings.account_secret
        supplied = request.headers.get("x-o3-deploy-token", "")
        if not configured or not secrets.compare_digest(supplied, configured):
            raise HTTPException(status_code=401, detail="invalid deployment token")
        app.state.o3_draining = bool(enabled)
        if not enabled:
            return JSONResponse({
                "draining": False,
                "active_requests": int(app.state.o3_active_requests),
            })
        deadline = time.monotonic() + max(0.0, min(float(timeout_seconds), 30.0))
        while True:
            with request_count_guard:
                active = int(app.state.o3_active_requests)
            if active == 0 or time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.05)
        return JSONResponse({
            "draining": True, "active_requests": active,
            "drained": active == 0,
        }, status_code=200 if active == 0 else 202)

    @app.get("/agent/install", response_class=PlainTextResponse)
    def account_install() -> str:
        """Return a credential-agnostic first stage for unattended enrollment.

        Operators pass the controller URL and durable account token as shell
        flags. The token is exchanged once and never reaches the privileged
        installer, agent environment, zone record, or desired state.
        """
        return f"""#!/bin/sh
set -eu
role=auto
auto_provision=false
api_url=
api_token=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --auto-provision) auto_provision=true; shift ;;
    --api-url) [ "$#" -ge 2 ] || {{ echo '--api-url needs the O3 controller URL' >&2; exit 2; }}; api_url=$2; shift 2 ;;
    --api-url=*) api_url=${{1#--api-url=}}; shift ;;
    --api-token) [ "$#" -ge 2 ] || {{ echo '--api-token needs account-id:account-secret' >&2; exit 2; }}; api_token=$2; shift 2 ;;
    --api-token=*) api_token=${{1#--api-token=}}; shift ;;
    --role) [ "$#" -ge 2 ] || {{ echo '--role needs auto, server, or relay' >&2; exit 2; }}; role=$2; shift 2 ;;
    --role=*) role=${{1#--role=}}; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$role" in auto|server|physical|relay) ;; *) echo 'role must be auto, server, or relay' >&2; exit 2;; esac
[ "$role" != server ] || role=physical
[ -n "$api_url" ] || {{ echo '--api-url is required' >&2; exit 2; }}
[ -n "$api_token" ] || {{ echo '--api-token is required' >&2; exit 2; }}
case "$api_url" in https://*) ;; *) echo '--api-url must use https://' >&2; exit 2;; esac
[ "$auto_provision" = true ] || echo 'note: auto-provision is the default enrollment mode'
command -v curl >/dev/null 2>&1 || {{ echo 'curl is required' >&2; exit 3; }}
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
hostname=$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-63)
enroll_url=${{api_url%/}}/agent/enroll
curl -fsSL --retry 3 --retry-all-errors -X POST \
  -H "Authorization: Bearer $api_token" \
  -H "X-O3-Role: $role" -H "X-O3-Hostname: $hostname" \
  "$enroll_url" -o "$tmp"
api_token=
unset api_token
chmod 0700 "$tmp"
if [ "$(id -u)" -eq 0 ]; then
  exec "$tmp"
fi
command -v sudo >/dev/null 2>&1 || {{ echo 'sudo is required for non-root installation' >&2; exit 4; }}
exec sudo "$tmp"
"""

    def enroll_account_agent(request: Request) -> str:
        requested_role = request.headers.get("x-o3-role", "auto").strip().lower()
        if requested_role == "server":
            requested_role = "physical"
        if requested_role not in {"auto", "physical", "relay"}:
            raise HTTPException(status_code=400, detail="role must be auto, server, or relay")
        address = heartbeat_ipv4(request)
        hostname = request.headers.get("x-o3-hostname", "").strip()[:63]
        display_name = hostname or f"Auto · {address}"
        existing = store.reusable_enrollment(
            address=address, name=display_name, role=requested_role,
        )
        if existing is not None:
            return render_agent_installer(existing)
        zone_id = "node-" + secrets.token_hex(4)
        node_number = None
        if requested_role == "physical":
            node_number = store.next_free_node_number()
            if node_number is None:
                raise HTTPException(status_code=409, detail="no free physical routing digit; use role auto or relay")
        zone = store.upsert_zone({
            "id": zone_id,
            "node_number": node_number,
            "name": display_name,
            "role": requested_role,
            "role_mode": "auto" if requested_role == "auto" else "fixed",
            "provision_state": "pending" if requested_role == "auto" else "ready",
            "classification_reason": None,
            "address": address,
            "api_url": agent_api_url(address),
            "api_token": secrets.token_hex(32),
        })
        return render_agent_installer(zone)

    @app.post("/agent/enroll", response_class=PlainTextResponse)
    def account_token_enroll(request: Request) -> str:
        if not account_token_valid(request):
            raise HTTPException(status_code=401, detail="invalid account token")
        return enroll_account_agent(request)

    @app.post("/agent/enroll/{grant}", response_class=PlainTextResponse)
    def account_enroll(grant: str, request: Request) -> str:
        if not settings.account_id or not store.consume_enrollment_grant(grant, settings.account_id):
            raise HTTPException(status_code=401, detail="expired or already-used enrollment grant")
        return enroll_account_agent(request)

    def scoped_panel_ids(request: Request | None) -> set[str] | None:
        if request is None:
            return None
        principal = getattr(request.state, "o3_principal", None)
        if not principal or principal.get("role") == "root":
            return None
        return set(principal.get("panel_ids") or [])

    def filter_panel_rows(rows: Any, allowed: set[str]) -> list[dict[str, Any]]:
        return [
            row for row in (rows or [])
            if str(row.get("panel_id") or "") in allowed
        ]

    @app.get(prefix + "/api/v1/overview")
    def overview(request: Request, detail: bool = False) -> dict[str, Any]:
        value = store.overview()
        value["probe_health"] = store.probe_observability(compact=True)
        value["zones"] = telemetry.public_zones(detail=detail)
        value["servers"] = value["zones"]
        allowed = scoped_panel_ids(request)
        if allowed is not None:
            for key in ("panels", "nodes", "inbounds", "hosts", "changes"):
                value[key] = filter_panel_rows(value.get(key), allowed)
            routing_value = routing.store.routing_overview()
            assignments = filter_panel_rows(routing_value.get("assignments"), allowed)
            zone_ids = {
                str(zone_id) for row in assignments
                for zone_id in (
                    row.get("edge_zone"), row.get("backend_zone"),
                    row.get("relay_zone"), row.get("physical_zone"),
                ) if zone_id
            }
            value["zones"] = [
                row for row in value.get("zones", [])
                if str(row.get("zone_id") or row.get("id") or "") in zone_ids
            ]
            value["servers"] = value["zones"]
            value["probe_health"] = {}
            value["scan_history"] = []
        return value

    @app.get(prefix + "/api/v1/admin/system")
    def admin_system(request: Request) -> dict[str, Any]:
        require_root_session(request)
        value = build_admin_system(
            store=store, settings=settings, controller_host=controller_host,
            current_agent_release=current_agent_release,
            probe_dist_root=probe_dist_root,
            panel_budget_state=panel_budget_state,
            panel_nonessential_deferred=panel_nonessential_deferred,
            edge_lifecycle=edge_lifecycle, drill_data_root=drill_data_root,
        )
        provider_policies = []
        for provider in server_providers.list():
            provider_id = str(provider.get("id") or "")
            if not provider_id:
                continue
            provider_policies.append({
                "provider": provider,
                "policy": server_providers.ip_hold_policy(provider_id),
                "active_holds": server_providers.ip_holds(provider_id),
            })
        value["ip_recovery"] = {"providers": provider_policies}
        return value

    @app.get(prefix + "/api/v1/account")
    def current_account(request: Request) -> JSONResponse:
        principal = require_account_session(request)
        is_root = principal.get("role") == "root"
        stored = None if is_root else store.control_account(
            str(principal["account_id"])
        )
        # A scoped account can only authenticate while enabled.  Keep the
        # defensive check here so a concurrent disable cannot produce a
        # partially populated identity response.
        if not is_root and stored is None:
            raise HTTPException(status_code=401, detail="account is no longer active")
        assignments = store.control_account_panel_assignments(
            None if is_root else str(principal["account_id"])
        )
        account = {
            "account_id": str(principal["account_id"]),
            "name": "Root" if is_root else str(stored.get("name") or ""),
            "role": str(principal["role"]),
            "enabled": True if is_root else bool(stored.get("enabled")),
            "created_at": None if is_root else stored.get("created_at"),
            "updated_at": None if is_root else stored.get("updated_at"),
            "last_login_at": None if is_root else stored.get("last_login_at"),
        }
        return JSONResponse(
            {
                "account": account,
                "capabilities": list(principal.get("capabilities") or []),
                "panel_assignments": assignments,
                "resource_counts": store.control_account_resource_counts(
                    assignments, include_global=is_root,
                ),
            },
            headers={"Cache-Control": "no-store, private"},
        )

    @app.get(prefix + "/api/v1/admin/accounts")
    def admin_accounts(request: Request) -> dict[str, Any]:
        require_root_session(request)
        return {"accounts": store.control_accounts()}

    # Radar is the execution/history engine for subscription monitoring.
    # Keep this configuration root-only: a scoped MehrControl account may see
    # its own panel health, but never the shared Radar account credential.
    radar_setting_key = "radar.monitoring.integration.v1"
    radar_scope_defaults = (
        # Group names are customer identities.  The domain-provider label is
        # separate metadata used to link DNS ownership; it must never become
        # the customer name in Radar or the control UI.
        ("aex", "aex", ("aex", "aedark-tun"), "Cloudflare · aex"),
        ("fardad", "fardad", ("fardad", "premium"), "Cloudflare · fardad"),
        ("n9ne", "n9ne", ("n9ne",), "Cloudflare · n9ne"),
        ("kovira", "kovira", ("kovira",), "Cloudflare · kovira"),
        ("sanly", "sanly", ("sanly", "sanly-iramyusho"), "Cloudflare · sanly-iramyusho"),
        ("root", "netping", ("netping",), "Cloudflare · netping"),
    )

    def radar_monitoring_setting() -> dict[str, Any]:
        raw = store.controller_setting(radar_setting_key, {})
        value = dict(raw) if isinstance(raw, dict) else {}
        known = {str(row.get("scope_id") or "") for row in value.get("scopes") or [] if isinstance(row, dict)}
        scopes = [dict(row) for row in value.get("scopes") or [] if isinstance(row, dict)]
        defaults = {scope_id: (name, panels, provider_name)
                    for scope_id, name, panels, provider_name in radar_scope_defaults}
        for scope_id, name, panels, provider_name in radar_scope_defaults:
            if scope_id not in known:
                scopes.append({"scope_id": scope_id, "name": name,
                               "panel_ids": list(panels), "radar_group_id": "",
                               "probe_ids": {}, "domain_provider_name": provider_name})
        for scope in scopes:
            default = defaults.get(str(scope.get("scope_id") or ""))
            if default:
                # These are controller-defined ownership scopes, not user
                # editable Radar labels.  Migrate old Cloudflare-prefixed
                # names in place while retaining their Radar ids/probes.
                scope["name"], _panels, scope["domain_provider_name"] = default
            # A Radar group represents exactly one monitored subscription.
            # Keep its desired display name independent from the customer
            # scope name so legacy single-subscription groups can migrate
            # without a later sync renaming them back to the account label.
            scope["group_name"] = str(scope.get("group_name") or scope.get("name") or "")
            # Subscription is the durable monitoring unit.  Adopt the
            # short-lived `subscription_groups` spelling used by the first
            # rollout, then safely translate legacy one-group scopes without
            # guessing about panels that never had a source probe.
            subscriptions = scope.get("subscriptions")
            if not isinstance(subscriptions, dict):
                subscriptions = dict(scope.get("subscription_groups") or {})
            legacy_probe_ids = dict(scope.get("probe_ids") or {})
            for panel_id, probe_id in legacy_probe_ids.items():
                panel_key = str(panel_id)
                current = dict(subscriptions.get(panel_key) or {})
                current.setdefault("radar_group_id", str(scope.get("radar_group_id") or ""))
                current.setdefault("probe_id", str(probe_id or ""))
                current.setdefault("group_name", f"{scope.get('scope_id') or 'scope'} / {panel_key}")
                subscriptions[panel_key] = current
            scope["subscriptions"] = subscriptions
        value["api_url"] = str(value.get("api_url") or "https://radar-api.mehrnet.com").rstrip("/")
        value["mode"] = str(value.get("mode") or "authoritative")
        value["enabled"] = bool(value.get("enabled", False))
        # A monitoring group is intentionally placed on several independent
        # operators.  `node_id` was the original single-node setting; retain
        # it as a read-compatible alias but never let it collapse a durable
        # multi-node policy on a later sync.
        configured_node_ids = value.get("node_ids")
        if not isinstance(configured_node_ids, list):
            configured_node_ids = []
        legacy_node_id = str(value.get("node_id") or "").strip()
        node_ids: list[str] = []
        for candidate in [*configured_node_ids, legacy_node_id]:
            node_id = str(candidate or "").strip()
            if node_id and node_id not in node_ids:
                node_ids.append(node_id)
        value["node_ids"] = node_ids
        value["node_id"] = node_ids[0] if node_ids else ""
        value["scopes"] = scopes
        return value

    def radar_public_setting(value: dict[str, Any]) -> dict[str, Any]:
        return {
            "enabled": bool(value.get("enabled")), "mode": str(value.get("mode") or "authoritative"),
            "api_url": str(value.get("api_url") or ""),
            "token_configured": bool(value.get("api_token")),
            "node_id": str(value.get("node_id") or ""),  # legacy clients
            "node_ids": list(value.get("node_ids") or []),
            "scopes": [{
                "scope_id": str(scope.get("scope_id") or ""),
                "name": str(scope.get("name") or ""),
                "group_name": str(scope.get("group_name") or ""),
                "panel_ids": list(scope.get("panel_ids") or []),
                "domain_provider_name": str(scope.get("domain_provider_name") or ""),
                "radar_group_id": str(scope.get("radar_group_id") or ""),
                "probe_ids": dict(scope.get("probe_ids") or {}),
                "subscriptions": {
                    str(panel_id): {
                        "radar_group_id": str((entry or {}).get("radar_group_id") or ""),
                        "probe_id": str((entry or {}).get("probe_id") or ""),
                        "group_name": str((entry or {}).get("group_name") or ""),
                    }
                    for panel_id, entry in dict(scope.get("subscriptions") or {}).items()
                    if isinstance(entry, dict)
                },
            } for scope in value.get("scopes") or []],
        }

    def sync_radar_monitoring(value: dict[str, Any], *, dry_run: bool) -> dict[str, Any]:
        token = str(value.get("api_token") or "").strip()
        if not token:
            raise ValueError("Radar API token is not configured")
        client = RadarClient(str(value["api_url"]), token)
        identity = client.identity()
        if str(identity.get("role") or "") not in {"user", "root"}:
            raise ValueError("Radar credential cannot manage probe groups")
        # Preflight before the first mutation.  In particular, a group that
        # inherits all account nodes is useless for a subscription if none of
        # those nodes has Radar's fetch module.  This used to be discovered by
        # POST /v1/probes after a group was already created.
        node_ids = [str(item).strip() for item in value.get("node_ids") or [] if str(item).strip()]
        if node_ids:
            for node_id in node_ids:
                installed_probers = client.node_probers(node_id)
                missing = {"fetch", "xray"} - installed_probers
                if missing:
                    raise ValueError(
                        f"Radar node {node_id} cannot run this shadow group; missing installed "
                        + ", ".join(sorted(missing)) + " prober(s)"
                    )
        elif not client.nodes_with_prober("fetch"):
            raise ValueError(
                'Radar has no active node with the "fetch" prober; install it '
                "on at least one eligible Radar node before synchronizing subscriptions"
            )
        remote_groups = {str(group.get("id") or ""): group for group in client.groups()}
        groups_by_name: dict[str, list[str]] = {}
        for group_id, group in remote_groups.items():
            groups_by_name.setdefault(str(group.get("name") or ""), []).append(group_id)
        remote_probes = {str(probe.get("id") or ""): probe for probe in client.probes()}
        known_panels = {panel.id: panel for panel in store.panel_configs()}
        actions: list[dict[str, Any]] = []
        for scope in value["scopes"]:
            scope_id = str(scope.get("scope_id") or "")
            subscriptions = dict(scope.get("subscriptions") or {})
            for panel_id in scope.get("panel_ids") or []:
                panel = known_panels.get(str(panel_id))
                if panel is None:
                    actions.append({"action": "skip_missing_panel", "scope_id": scope_id, "panel_id": panel_id})
                    continue
                subscription_url = store.monitored_subscription_url(panel.id).strip()
                if not subscription_url:
                    actions.append({"action": "skip_no_subscription", "scope_id": scope_id, "panel_id": panel.id})
                    continue
                entry = dict(subscriptions.get(panel.id) or {})
                group_name = str(entry.get("group_name") or f"{scope_id} / {panel.id}")
                group_id = str(entry.get("radar_group_id") or "")
                probe_id = str(entry.get("probe_id") or "")
                if not group_id or group_id not in remote_groups:
                    matching = groups_by_name.get(group_name, [])
                    if len(matching) == 1:
                        group_id = matching[0]
                        actions.append({"action": "adopt_exact_named_group", "scope_id": scope_id,
                                        "panel_id": panel.id, "group_id": group_id})
                        if not dry_run and node_ids:
                            client.update_group_nodes(group_id, node_ids)
                    else:
                        actions.append({"action": "create_group", "scope_id": scope_id,
                                        "panel_id": panel.id, "name": group_name})
                        if not dry_run:
                            group_id = str(client.create_group(group_name, node_ids=node_ids or None).get("id") or "")
                            if not group_id:
                                raise RadarError(f"Radar did not return a group id for {scope_id}/{panel.id}")
                            remote_groups[group_id] = {"id": group_id, "name": group_name}
                if group_id:
                    group = remote_groups.get(group_id) or {}
                    if str(group.get("name") or "") != group_name:
                        actions.append({"action": "rename_group", "scope_id": scope_id, "panel_id": panel.id,
                                        "group_id": group_id, "name": group_name})
                        if not dry_run:
                            remote_groups[group_id] = client.rename_group(group_id, group_name) or {"id": group_id, "name": group_name}
                    group = remote_groups.get(group_id) or {}
                    current_node_ids = {str(item) for item in (group.get("node_ids") or group.get("nodeIds") or [])}
                    if node_ids and (bool(group.get("uses_all_nodes", False)) or current_node_ids != set(node_ids)):
                        actions.append({"action": "pin_group_nodes", "scope_id": scope_id, "panel_id": panel.id,
                                        "group_id": group_id, "node_ids": node_ids})
                        if not dry_run:
                            remote_groups[group_id] = client.update_group_nodes(group_id, node_ids) or {"id": group_id, "node_ids": node_ids}
                if probe_id and probe_id in remote_probes:
                    actions.append({"action": "update_subscription", "scope_id": scope_id, "panel_id": panel.id, "probe_id": probe_id})
                    if not dry_run:
                        client.update_subscription_probe(probe_id, group_id, panel.id, subscription_url, node_ids=node_ids or None)
                else:
                    actions.append({"action": "create_subscription", "scope_id": scope_id, "panel_id": panel.id})
                    if not dry_run:
                        probe_id = str(client.create_subscription_probe(group_id, panel.id, subscription_url, node_ids=node_ids or None).get("id") or "")
                        if not probe_id:
                            raise RadarError(f"Radar did not return a probe id for {panel.id}")
                # Only clean a duplicate we can prove this controller owns:
                # same subscription-specific group, fetch module, and the
                # managed panel marker. Human-created Radar probes remain
                # completely outside this reconciliation contract.
                duplicates = []
                for remote_probe in remote_probes.values():
                    params = remote_probe.get("params") or {}
                    managed = params.get("mehrcontrol") if isinstance(params, dict) else {}
                    if (
                        str(remote_probe.get("id") or "") != probe_id
                        and str(remote_probe.get("group_id") or "") == group_id
                        and str(remote_probe.get("prober") or "") == "fetch"
                        and isinstance(managed, dict) and managed.get("managed") is True
                        and str(managed.get("panel_id") or "") == panel.id
                        and str(remote_probe.get("status") or "") != "deactivated"
                    ):
                        duplicates.append(str(remote_probe.get("id") or ""))
                for duplicate_id in duplicates:
                    actions.append({"action": "deactivate_duplicate_subscription", "scope_id": scope_id,
                                    "panel_id": panel.id, "probe_id": duplicate_id,
                                    "retained_probe_id": probe_id})
                    if not dry_run:
                        client.set_probe_status(duplicate_id, "deactivated")
                entry.update({"radar_group_id": group_id, "probe_id": probe_id, "group_name": group_name})
                subscriptions[panel.id] = entry
            scope["subscriptions"] = subscriptions
            # Legacy scope-wide fields are read-compatible only. New state is
            # exclusively subscription-scoped so two subscriptions can never
            # share materialization provenance by accident.
            scope["probe_ids"] = {}
            scope["radar_group_id"] = ""
        if not dry_run:
            value["last_sync_at"] = datetime.now(timezone.utc).isoformat()
            value["last_sync_status"] = "ok"
            store.save_controller_setting(radar_setting_key, value)
        return {"identity": {"id": identity.get("id"), "name": identity.get("name"), "role": identity.get("role")},
                "dry_run": dry_run, "mode": value.get("mode"), "actions": actions,
                "configuration": radar_public_setting(value)}

    def import_radar_monitoring_results() -> dict[str, Any]:
        """Import Radar checks as monitoring evidence without touching routing.

        Radar remains the executor.  MehrControl merely materializes its
        account-owned Xray observations into the existing per-operator
        history tables, preserving one source subscription per Radar group.
        """
        value = radar_monitoring_setting()
        if not value.get("enabled"):
            return {"enabled": False, "imported": 0}
        token = str(value.get("api_token") or "").strip()
        if not token:
            return {"enabled": True, "imported": 0, "reason": "token_missing"}
        client = RadarClient(str(value["api_url"]), token)
        remote_probes = {str(item.get("id") or ""): item for item in client.probes()}
        subscriptions: dict[str, tuple[str, str]] = {}
        group_sources: dict[str, list[tuple[str, str]]] = {}
        for scope in value.get("scopes") or []:
            for panel_id, entry in dict(scope.get("subscriptions") or {}).items():
                if not isinstance(entry, dict):
                    continue
                group_id = str(entry.get("radar_group_id") or "")
                source_id = str(entry.get("probe_id") or "")
                if group_id and source_id:
                    subscriptions[source_id] = (str(panel_id), group_id)
                    group_sources.setdefault(group_id, []).append((source_id, str(panel_id)))
        if not subscriptions:
            return {"enabled": True, "imported": 0, "reason": "no_subscription_registry"}
        config_to_panel = current_subscription_config_probes(
            list(remote_probes.values()), subscriptions, group_sources,
        )
        if not config_to_panel:
            return {"enabled": True, "imported": 0, "reason": "no_materialized_configs"}
        cursor_key = "radar.monitoring.import.cursor.v1"
        cursor = store.controller_setting(cursor_key, {})
        since_ms = int((cursor or {}).get("received_at_ms") or 0)
        if since_ms <= 0:
            since_ms = int(time.time() * 1000) - 15 * 60_000
        checks = client.checks(list(config_to_panel), since_ms=max(0, since_ms - 1_000))
        node_names = {str(node.get("id") or ""): str(node.get("name") or "Radar node")
                      for node in client.nodes()}
        endpoint_map: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
        for endpoint in store.vantage_probe_config().get("endpoints") or []:
            key = (
                str(endpoint.get("panel_id") or ""),
                str(endpoint.get("host") or "").lower(),
                int(endpoint.get("port") or 0),
            )
            endpoint_map.setdefault(key, []).append(endpoint)
        configured = {str(row.get("vantage_id") or ""): row for row in store.probe_vantages()}
        operators = dict(value.get("radar_operator_vantages") or {})
        batches: dict[tuple[str, int], list[dict[str, Any]]] = {}
        newest = since_ms
        for check in checks:
            probe_id = str(check.get("probe_id") or "")
            panel_id = config_to_panel.get(probe_id)
            node_id = str(check.get("node_id") or "")
            received_at = int(check.get("received_at") or 0)
            if not panel_id or not node_id or received_at <= 0:
                continue
            newest = max(newest, received_at)
            vantage_id = str(operators.get(node_id) or "")
            if not vantage_id:
                vantage_id = "radar-" + hashlib.sha256(node_id.encode()).hexdigest()[:16]
                operators[node_id] = vantage_id
            if vantage_id not in configured:
                name = node_names.get(node_id, "Radar node")
                lower_name = name.lower()
                color = "blue" if "mci" in lower_name else "yellow" if "mtn" in lower_name or "irancell" in lower_name else "teal"
                store.create_probe_vantage(name=name, vantage_id=vantage_id, color=color)
                configured[vantage_id] = {"vantage_id": vantage_id}
            metadata = subscription_config_metadata(remote_probes.get(probe_id) or {})
            candidates = endpoint_map.get((
                panel_id, str(metadata.get("endpoint_host") or "").lower(),
                int(metadata.get("endpoint_port") or 0),
            )) or []
            route, attribution_state, route_candidates = resolve_probe_endpoint(candidates)
            metadata.update({
                "backend_alias": route.get("backend_alias"),
                "relay_zone": route.get("relay_zone"),
                "physical_zone": route.get("physical_zone"),
                "path_mode": route.get("path_mode"),
                "attribution_state": attribution_state,
                "route_candidates": [
                    {
                        key: candidate.get(key) for key in (
                            "backend_alias", "relay_zone", "physical_zone", "path_mode",
                        )
                    }
                    for candidate in route_candidates
                ][:10] if attribution_state == "ambiguous" else [],
            })
            latency = check.get("latency_ms")
            ok = check.get("ok") is True
            batches.setdefault((vantage_id, received_at), []).append({
                "panel_id": panel_id, **metadata,
                "status": "ok" if ok else "failed",
                "warm_ttfb_ms": float(latency) if isinstance(latency, (int, float)) else None,
                "cold_ttfb_ms": None,
                "error": str(check.get("error") or "") or None,
                "target_url": str(check.get("target") or "") or None,
                "radar": {
                    "check_id": str(check.get("id") or ""),
                    "node_id": node_id,
                    "probe_id": probe_id,
                    "source_probe_id": metadata.get("radar_source_probe_id"),
                    "content_hash": metadata.get("content_hash"),
                },
            })
        imported = 0
        for (vantage_id, checked_at_ms), rows in batches.items():
            # Radar groups may ask for more than one attempt. Collapse those
            # attempts into one observation using the same user-facing rule
            # as the native clients: any success wins and the lowest measured
            # latency is retained.
            collapsed: dict[str, dict[str, Any]] = {}
            for row in rows:
                key = str(row.get("config_id") or "")
                previous = collapsed.get(key)
                if previous is None:
                    collapsed[key] = row
                    continue
                row_ok = row.get("status") == "ok"
                previous_ok = previous.get("status") == "ok"
                if row_ok and not previous_ok:
                    collapsed[key] = row
                elif row_ok and previous_ok:
                    row_latency = row.get("warm_ttfb_ms")
                    previous_latency = previous.get("warm_ttfb_ms")
                    if (isinstance(row_latency, (int, float)) and
                            (not isinstance(previous_latency, (int, float))
                             or row_latency < previous_latency)):
                        collapsed[key] = row
            rows = list(collapsed.values())
            store.save_probe_vantage_report(
                vantage_id=vantage_id, checked_at_ms=checked_at_ms,
                # Receiving a Radar batch proves the operator is alive. Xray
                # failures belong to individual configurations and must not
                # misclassify the whole vantage as network-degraded.
                state="healthy",
                authoritative=True, suppressed_reason=None,
                duration_ms=None, controller_latency_ms=None,
                payload={"source": "radar", "xray_results": rows, "results": []},
                replace_snapshot=False,
            )
            imported += len(rows)
        if checks:
            value["radar_operator_vantages"] = operators
            store.save_controller_setting(radar_setting_key, value)
            store.save_controller_setting(cursor_key, {"received_at_ms": newest})
        return {"enabled": True, "imported": imported, "checks": len(checks), "through_ms": newest}

    def radar_monitoring_import_loop() -> None:
        while not stop_event.is_set():
            started = time.monotonic()
            try:
                report = import_radar_monitoring_results()
                store.record_worker_health("radar-monitoring-import", success=True,
                                           duration_ms=round((time.monotonic() - started) * 1000), details=report)
            except Exception as exc:
                logger.exception("Radar monitoring import failed")
                store.record_worker_health("radar-monitoring-import", success=False,
                                           duration_ms=round((time.monotonic() - started) * 1000), error=str(exc))
            if stop_event.wait(60):
                return

    @app.get(prefix + "/api/v1/admin/radar-monitoring")
    def admin_radar_monitoring(request: Request) -> dict[str, Any]:
        require_root_session(request)
        return radar_public_setting(radar_monitoring_setting())

    @app.post(prefix + "/api/v1/admin/radar-monitoring/import")
    def import_admin_radar_monitoring(request: Request) -> dict[str, Any]:
        principal = require_root_session(request)
        report = import_radar_monitoring_results()
        store.record_audit_event(
            actor_id=str(principal.get("account_id") or "root"), actor_role="root",
            action="radar.monitoring.import", resource_type="radar_monitoring",
            resource_id="integration", reason="root requested a Radar shadow-result import",
        )
        return report

    @app.put(prefix + "/api/v1/admin/radar-monitoring")
    async def update_admin_radar_monitoring(request: Request) -> dict[str, Any]:
        principal = require_root_session(request)
        data = await request.json()
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="Radar settings must be an object")
        value = radar_monitoring_setting()
        if "api_url" in data:
            api_url = str(data.get("api_url") or "").strip().rstrip("/")
            if not api_url.startswith("https://"):
                raise HTTPException(status_code=400, detail="Radar API URL must use HTTPS")
            value["api_url"] = api_url
        if "api_token" in data:
            token = str(data.get("api_token") or "").strip()
            if not token or ":" not in token:
                raise HTTPException(status_code=400, detail="Radar API token is invalid")
            value["api_token"] = token
        if "enabled" in data:
            value["enabled"] = bool(data["enabled"])
        if "mode" in data:
            mode = str(data["mode"] or "")
            if mode not in {"shadow", "authoritative"}:
                raise HTTPException(status_code=400, detail="Radar mode must be shadow or authoritative")
            value["mode"] = mode
        if "node_id" in data:
            value["node_id"] = str(data.get("node_id") or "").strip()
        if "node_ids" in data:
            raw_node_ids = data.get("node_ids")
            if not isinstance(raw_node_ids, list):
                raise HTTPException(status_code=400, detail="Radar node IDs must be a list")
            value["node_ids"] = [str(item).strip() for item in raw_node_ids if str(item).strip()]
        store.save_controller_setting(radar_setting_key, value)
        store.record_audit_event(actor_id=str(principal.get("account_id") or "root"), actor_role="root",
                                 action="radar.monitoring.configure", resource_type="radar_monitoring",
                                 resource_id="integration", reason="root updated Radar monitoring integration")
        return radar_public_setting(value)

    @app.post(prefix + "/api/v1/admin/radar-monitoring/reveal-token")
    def reveal_admin_radar_token(request: Request) -> JSONResponse:
        principal = require_root_session(request)
        reason = str(request.headers.get("x-o3-reason") or "").strip()
        if not reason:
            raise HTTPException(status_code=400, detail="a reveal reason is required")
        token = str(radar_monitoring_setting().get("api_token") or "")
        store.record_audit_event(actor_id=str(principal.get("account_id") or "root"), actor_role="root",
                                 action="secret.reveal", resource_type="radar_token",
                                 resource_id="integration", reason=reason)
        return JSONResponse({"api_token": token}, headers={"Cache-Control": "no-store, private", "Pragma": "no-cache"})

    @app.post(prefix + "/api/v1/admin/radar-monitoring/sync")
    async def sync_admin_radar_monitoring(request: Request) -> dict[str, Any]:
        principal = require_root_session(request)
        data = await request.json()
        dry_run = bool(data.get("dry_run", True)) if isinstance(data, dict) else True
        value = radar_monitoring_setting()
        try:
            result = await run_in_threadpool(sync_radar_monitoring, value, dry_run=dry_run)
        except (ValueError, RadarError) as exc:
            value["last_sync_status"] = "failed"
            value["last_sync_error"] = str(exc)
            store.save_controller_setting(radar_setting_key, value)
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        store.record_audit_event(actor_id=str(principal.get("account_id") or "root"), actor_role="root",
                                 action="radar.monitoring.sync", resource_type="radar_monitoring",
                                 resource_id="integration", reason="dry run" if dry_run else "synchronized Radar groups and subscriptions")
        return result

    @app.get(prefix + "/api/v1/admin/intent-divergence")
    def admin_intent_divergence(request: Request) -> dict[str, Any]:
        require_root_session(request)
        return build_intent_divergence(store)

    @app.post(prefix + "/api/v1/admin/accounts")
    async def create_admin_account(request: Request) -> JSONResponse:
        require_root_session(request)
        try:
            data = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid account request") from exc
        name = str(data.get("name") or "").strip()
        panel_ids = data.get("panel_ids")
        capabilities = data.get("capabilities")
        if not name:
            raise HTTPException(status_code=400, detail="name is required")
        if not isinstance(panel_ids, list):
            raise HTTPException(status_code=400, detail="panel_ids must be a list")
        if capabilities is not None and not isinstance(capabilities, list):
            raise HTTPException(status_code=400, detail="capabilities must be a list")
        alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
        for _ in range(10):
            account_id = "".join(secrets.choice(alphabet) for _ in range(8))
            if store.control_account(account_id) is None:
                break
        else:
            raise HTTPException(status_code=503, detail="could not allocate an account id")
        account_secret = "".join(
            secrets.choice("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
            for _ in range(43)
        )
        try:
            account = store.create_control_account(
                account_id=account_id, name=name, role="operator",
                secret_hash=scoped_secret_hash(account_id, account_secret),
                panel_ids=[str(value) for value in panel_ids],
                capabilities=(
                    [str(value) for value in capabilities]
                    if capabilities is not None else None
                ),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse(
            {"account": account, "token": f"{account_id}:{account_secret}"},
            headers={"Cache-Control": "no-store"},
        )

    @app.get(prefix + "/api/v1/admin/edge-incidents")
    def admin_edge_incidents(request: Request, limit: int = 100,
                             active_only: bool = False) -> dict[str, Any]:
        require_root_session(request)
        if limit < 1 or limit > 500:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
        incidents = store.edge_reachability_incidents(
            limit=limit, active_only=active_only, include_events=True,
        )
        return {
            "incidents": incidents,
            "summary": {
                "visible": len(incidents),
                "active": sum(bool(row.get("active")) for row in incidents),
                "suspected": sum(row.get("state") == "suspected" for row in incidents),
                "open": sum(row.get("state") == "open" for row in incidents),
                "recovering": sum(row.get("state") == "recovering" for row in incidents),
            },
        }

    @app.get(prefix + "/api/v1/admin/probe-incidents")
    def admin_probe_incidents(request: Request, limit: int = 100,
                              active_only: bool = False) -> dict[str, Any]:
        require_root_session(request)
        if limit < 1 or limit > 500:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
        incidents = store.probe_vantage_incidents(
            limit=limit, active_only=active_only,
        )
        return {
            "incidents": incidents,
            "summary": {
                "visible": len(incidents),
                "active": sum(bool(row.get("active")) for row in incidents),
                "resolved": sum(row.get("state") == "resolved" for row in incidents),
            },
        }

    @app.get(prefix + "/api/v1/admin/panels/freshness")
    def admin_panel_freshness(request: Request) -> dict[str, Any]:
        require_root_session(request)
        panels = store.panel_inventory_freshness()
        return {
            "panels": panels,
            "summary": {
                "total": len(panels),
                "stale": sum(bool(row.get("stale")) for row in panels),
                "failed": sum(row.get("state") == "failed" for row in panels),
                "queued": sum(row.get("state") == "queued" for row in panels),
                "fetching": sum(row.get("state") == "fetching" for row in panels),
            },
        }

    @app.get(prefix + "/api/v1/admin/panels/evidence")
    def admin_panel_evidence(request: Request, panel_id: str | None = None,
                             limit: int = 200,
                             active_only: bool = False) -> dict[str, Any]:
        """Expose the observations behind panel inventory decisions.

        This is intentionally root-only: evidence can include internal node,
        host and inbound identifiers that scoped operators do not need.
        """
        require_root_session(request)
        if limit < 1 or limit > 500:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
        if panel_id and store.panel_config(panel_id) is None:
            raise HTTPException(status_code=404, detail="panel not found")
        return store.panel_evidence(
            panel_id=panel_id, limit=limit, active_only=active_only,
        )

    @app.get(prefix + "/api/v1/admin/edges/{zone_id}/promotion")
    def admin_edge_promotion(zone_id: str, request: Request) -> dict[str, Any]:
        require_root_session(request)
        promotion = store.edge_promotion(zone_id)
        if promotion is None:
            raise HTTPException(status_code=404, detail="edge promotion not found")
        return {
            "promotion": promotion,
            "evidence": store.edge_promotion_evidence(zone_id),
            "enforced": settings.edge_promotion_enforced,
        }

    @app.get(prefix + "/api/v1/admin/edge-promotions")
    def admin_edge_promotions(request: Request, limit: int = 100) -> dict[str, Any]:
        require_root_session(request)
        if limit < 1 or limit > 500:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
        return {
            "policy": {
                "mode": edge_lifecycle.mode(),
                "available_modes": ["dry-run", "approval-required", "guarded"],
                "required_vantages": edge_lifecycle.policy.required_vantages,
                "required_rounds": edge_lifecycle.policy.required_rounds,
                "soak_seconds": edge_lifecycle.policy.soak_seconds,
                "evidence_ttl_seconds": edge_lifecycle.policy.evidence_ttl_seconds,
                "dry_run": edge_lifecycle.mode() == "dry-run",
            },
            "decisions": store.edge_promotion_decisions(limit=limit),
            "overrides": store.operator_route_overrides(limit=limit),
        }

    @app.put(prefix + "/api/v1/admin/edge-promotions/policy")
    async def update_edge_promotion_policy(request: Request) -> dict[str, Any]:
        require_root_session(request)
        data = await request.json()
        try:
            mode = edge_lifecycle.set_mode(str(data.get("mode") or ""))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        publish_system_step(
            "system.routing.policy", title="Route promotion policy changed",
            step="operator policy", status=mode,
            details=(
                f"Promotion mode: {mode}\n"
                + ("Candidates will be retained and reported without changing routes or DNS."
                   if mode == "dry-run" else
                   "Candidates require explicit root approval before promotion."
                   if mode == "approval-required" else
                   "Candidates may promote only after required readiness gates pass.")
            ), icon="🧭",
        )
        return {"mode": mode, "dry_run": mode == "dry-run"}

    @app.post(prefix + "/api/v1/admin/edge-promotions/{decision_id}/promote")
    async def promote_edge_decision(decision_id: str, request: Request) -> dict[str, Any]:
        require_root_session(request)
        data = await request.json()
        decision = store.edge_promotion_decision(decision_id)
        if decision is None:
            raise HTTPException(status_code=404, detail="promotion decision not found")
        skip_gates = bool(data.get("skip_gates", False))
        locked = bool(data.get("locked", False))
        reason = str(data.get("reason") or "").strip()
        if skip_gates and not reason:
            raise HTTPException(
                status_code=400,
                detail="a human-readable reason is required when readiness gates are skipped",
            )
        if locked and not skip_gates:
            raise HTTPException(
                status_code=400,
                detail="locking is available only for an explicit gate-skipping override",
            )
        job = store.enqueue_reconciliation(
            f"routing:promote:{decision_id}", "routing.promote",
            scope_type="routing", scope_id=decision_id,
            trigger="operator.promote", priority=125,
            payload={
                "decision_id": decision_id, "skip_gates": skip_gates,
                "locked": locked, "reason": reason,
            },
            reason=("root operator forced candidate promotion" if skip_gates
                    else "root operator approved candidate promotion"),
        )
        return {"status": "queued", "job": job, "decision": decision}

    @app.post(prefix + "/api/v1/admin/edge-promotions/overrides/{override_id}/release")
    def release_edge_override(override_id: str, request: Request) -> dict[str, Any]:
        require_root_session(request)
        try:
            override = store.release_operator_route_override(override_id, actor="root")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="operator override not found") from exc
        publish_system_step(
            "system.routing.override-released", title="Operator route override released",
            step="operator policy", status="released",
            details=(
                f"Override: {override_id}\nPlan: #{override['plan_id']}\n"
                "Normal promotion policy may manage this route again."
            ), icon="🟢",
        )
        return {"status": "released", "override": override}

    @app.get(prefix + "/api/v1/admin/telemetry")
    def admin_telemetry(request: Request, range: str = "1h") -> dict[str, Any]:
        require_root_session(request)
        try:
            return telemetry.history(range)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/admin/runs")
    def admin_runs(request: Request, limit: int = 100,
                   status: str | None = None, kind: str | None = None,
                   panel_id: str | None = None, actor: str | None = None,
                   reason: str | None = None, since: str | None = None,
                   until: str | None = None, cursor: str | None = None) -> dict[str, Any]:
        require_root_session(request)
        if limit < 1 or limit > 500:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
        try:
            filters = operation_filters(
                status=status, kind=kind, panel_id=panel_id, actor=actor,
                reason=reason, since=since, until=until, cursor=cursor,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        page = store.operations_page(
            limit=limit, include_events=False, **filters,
        )
        runs = page["operations"]
        terminal_durations = sorted(
            int(item["duration_ms"])
            for item in runs
            if item.get("duration_ms") is not None
        )
        p95_index = max(0, min(
            len(terminal_durations) - 1,
            (len(terminal_durations) * 95 + 99) // 100 - 1,
        )) if terminal_durations else None
        queue_summary = store.reconciliation_queue_summary()
        return {
            "runs": runs,
            "summary": {
                "statuses": page["summary"]["statuses"],
                "p95_duration_ms": (
                    terminal_durations[p95_index] if p95_index is not None else None
                ),
                "visible": len(runs), "count": page["count"],
            },
            "next_cursor": page["next_cursor"],
            "queue": {
                "summary": queue_summary,
                "jobs": store.reconciliation_jobs(limit=min(limit, 250)),
            },
        }

    @app.get(prefix + "/api/v1/admin/runs/{operation_id}")
    def admin_run(operation_id: str, request: Request) -> dict[str, Any]:
        require_root_session(request)
        operation = store.operation(operation_id)
        if operation is None:
            raise HTTPException(status_code=404, detail="operation not found")
        jobs = [
            job for job in store.reconciliation_jobs(limit=500)
            if str(job.get("operation_id") or "") == str(operation_id)
        ]
        return {"run": operation, "jobs": jobs}

    @app.get(prefix + "/api/v1/operations")
    def operations(request: Request, limit: int = 100,
                   status: str | None = None, kind: str | None = None,
                   panel_id: str | None = None, actor: str | None = None,
                   reason: str | None = None, since: str | None = None,
                   until: str | None = None, cursor: str | None = None) -> dict[str, Any]:
        require_account_session(request)
        if limit < 1 or limit > 500:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
        try:
            filters = operation_filters(
                status=status, kind=kind, panel_id=panel_id, actor=actor,
                reason=reason, since=since, until=until, cursor=cursor,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return store.operations_page(limit=limit, include_events=True, **filters)

    @app.get(prefix + "/api/v1/panels/{panel_id}/operations")
    def panel_operations(panel_id: str, request: Request,
                         limit: int = 100) -> dict[str, Any]:
        require_account_session(request)
        if store.panel_config(panel_id) is None:
            raise HTTPException(status_code=404, detail="panel not found")
        if limit < 1 or limit > 200:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 200")
        return {
            "panel_id": panel_id,
            "operations": store.operations(
                limit=limit, include_events=True, panel_id=panel_id,
            ),
        }

    @app.get(prefix + "/api/v1/reconciliation-jobs")
    def reconciliation_jobs(request: Request, limit: int = 100,
                            status: str | None = None, kind: str | None = None,
                            lane: str | None = None,
                            scope_id: str | None = None,
                            actor: str | None = None, reason: str | None = None,
                            since: str | None = None, until: str | None = None,
                            cursor: str | None = None) -> dict[str, Any]:
        require_root_session(request)
        if limit < 1 or limit > 500:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
        try:
            filters = job_filters(
                status=status, kind=kind, lane=lane, scope_id=scope_id,
                actor=actor, reason=reason, since=since, until=until,
                cursor=cursor,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        page = store.reconciliation_jobs_page(limit=limit, **filters)
        return {
            **page,
            "filters": {"status": status, "kind": kind, "lane": lane,
                        "scope_id": scope_id, "actor": actor, "reason": reason,
                        "since": since, "until": until, "cursor": cursor},
        }

    @app.get(prefix + "/api/v1/releases/current")
    def current_release_status(request: Request) -> dict[str, Any]:
        require_account_session(request)
        value = store.agent_release_overview()
        value["controller_revision"] = settings.build_id
        try:
            value["served_agent_release"] = current_agent_release()["release"]
        except RuntimeError as exc:
            value["served_agent_release"] = None
            value["release_error"] = str(exc)
        return value

    @app.get(prefix + "/api/v1/reconciliation-jobs/{work_key:path}")
    def reconciliation_job(work_key: str, request: Request) -> dict[str, Any]:
        require_root_session(request)
        job = store.reconciliation_job(work_key)
        if job is None:
            raise HTTPException(status_code=404, detail="job not found")
        return {"job": job}

    @app.post(prefix + "/api/v1/reconciliation-jobs/{work_key:path}/retry")
    def retry_reconciliation_job(work_key: str, request: Request) -> dict[str, Any]:
        principal = require_root_session(request)
        try:
            job = store.retry_reconciliation_job(work_key)
            store.record_audit_event(
                actor_id=str(principal.get("account_id") or "root"),
                actor_role="root", action="reconciliation.retry",
                resource_type="reconciliation_job", resource_id=work_key,
                reason=request.headers.get("x-o3-reason"),
                details={"kind": job.get("kind"), "generation": job.get("generation")},
            )
            return {"job": job}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="job not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/reconciliation-jobs/{work_key:path}/cancel")
    def cancel_reconciliation_job(work_key: str, request: Request) -> dict[str, Any]:
        principal = require_root_session(request)
        try:
            job = store.cancel_reconciliation_job(work_key)
            store.record_audit_event(
                actor_id=str(principal.get("account_id") or "root"),
                actor_role="root", action="reconciliation.cancel",
                resource_type="reconciliation_job", resource_id=work_key,
                reason=request.headers.get("x-o3-reason"),
                details={"kind": job.get("kind"), "generation": job.get("generation")},
            )
            return {"job": job}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="job not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/admin/audit-events")
    def audit_events(request: Request, limit: int = 100,
                     actor_id: str | None = None, action: str | None = None,
                     resource_type: str | None = None,
                     resource_id: str | None = None) -> dict[str, Any]:
        require_root_session(request)
        return {"events": store.audit_events(
            limit=limit, actor_id=actor_id, action=action,
            resource_type=resource_type, resource_id=resource_id,
        )}

    @app.get(prefix + "/api/v1/zones", deprecated=True)
    @app.get(prefix + "/api/v1/servers")
    def servers(detail: bool = False) -> dict[str, Any]:
        values = telemetry.public_zones(detail=detail)
        # ``zones`` remains a compatibility view of routing ownership.  The
        # canonical public inventory calls these agent-managed machines
        # servers, avoiding collision with panel-native nodes.
        return {"servers": values, "zones": values, "routes": store.route_bindings()}

    @app.post(prefix + "/api/v1/zones/{zone_id}/reconcile", deprecated=True)
    @app.post(prefix + "/api/v1/servers/{zone_id}/reconcile")
    def reconcile_server(zone_id: str, request: Request) -> dict[str, Any]:
        """Queue a single-server reconciliation; never perform it inline."""
        require_account_session(request)
        server = store.zone_connection(zone_id)
        if server is None:
            raise HTTPException(status_code=404, detail="server not found")
        job = store.enqueue_reconciliation(
            f"server:{zone_id}", "zone.reconcile", scope_type="zone",
            scope_id=zone_id, trigger="operator.server.reconcile", priority=100,
            payload={"zone_id": zone_id, "force_node_refresh": True},
            reason=f"operator requested server {zone_id} reconciliation",
        )
        return {"status": "queued", "server": server, "zone": server, "job": job}

    @app.get(prefix + "/api/v1/probe-vantages")
    def probe_vantages(request: Request) -> dict[str, Any]:
        require_account_session(request)
        return {"vantages": store.probe_vantages()}

    @app.post(prefix + "/api/v1/probe-vantages")
    async def create_probe_vantage(request: Request) -> dict[str, Any]:
        require_account_session(request)
        data = await request.json()
        try:
            return {"vantage": store.create_probe_vantage(
                name=str(data.get("name") or ""),
                vantage_id=str(data.get("vantage_id") or ""),
                primary=bool(data.get("primary")),
                color=str(data.get("color") or "blue"),
            )}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise HTTPException(status_code=409, detail="probe vantage already exists") from exc
            raise

    @app.put(prefix + "/api/v1/probe-vantages/{vantage_id}")
    async def update_probe_vantage(vantage_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        data = await request.json()
        try:
            return {"vantage": store.update_probe_vantage(
                vantage_id,
                name=data.get("name"),
                enabled=data.get("enabled") if "enabled" in data else None,
                primary=data.get("primary") if "primary" in data else None,
                color=data.get("color") if "color" in data else None,
            )}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="probe vantage not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/probe-vantages/{vantage_id}/rotate-secret")
    def rotate_probe_vantage_secret(vantage_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return {"credentials": store.rotate_probe_vantage_secret(vantage_id)}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="probe vantage not found") from exc

    @app.get(prefix + "/api/v1/probe/config")
    def vantage_probe_config(request: Request) -> dict[str, Any]:
        identity = require_probe_vantage(request)
        value = store.vantage_probe_config()
        value["zones"] = telemetry.public_zones(detail=False)
        if identity:
            value["vantage"] = identity
        return value

    @app.get(prefix + "/api/v1/probe-release")
    def probe_release_manifest(request: Request) -> dict[str, Any]:
        require_probe_vantage(request)
        path = probe_dist_root / "release.json"
        if not path.is_file():
            raise HTTPException(status_code=503, detail="probe release is unavailable")
        value = json.loads(path.read_text())
        authorization = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        probe_secret = authorization.partition(":")[2]
        arm_digest = str((value.get("binaries") or {}).get("armv7") or "")
        signed_payload = f'{value.get("release") or ""}\narmv7\n{arm_digest}'
        value["signature_algorithm"] = "hmac-sha256-v1"
        value["signatures"] = {
            "armv7": hmac.new(
                probe_secret.encode(), signed_payload.encode(), hashlib.sha256,
            ).hexdigest(),
        }
        value["current_reports"] = {
            row["vantage_id"]: (row.get("device") or {}).get("probe_version")
            for row in store.probe_observability().get("vantage_comparison") or []
        }
        return value

    @app.get(prefix + "/api/v1/probe-release/{architecture}")
    def probe_release_binary(architecture: str, request: Request) -> FileResponse:
        require_probe_vantage(request)
        allowed = {"armv7": probe_dist_root / "o3-cellular-probe-linux-armv7"}
        path = allowed.get(architecture)
        if path is None or not path.is_file():
            raise HTTPException(status_code=404, detail="probe architecture unavailable")
        return FileResponse(path, filename=path.name, media_type="application/octet-stream")

    @app.post(prefix + "/api/v1/reachability/report")
    async def reachability_report(request: Request) -> dict[str, Any]:
        identity = require_probe_vantage(request)
        data = await request.json()
        vantage_id = str(data.get("vantage_id") or "cellular-primary").strip()
        if identity and not secrets.compare_digest(vantage_id, str(identity["vantage_id"])):
            raise HTTPException(status_code=403, detail="report vantage does not match credentials")
        results = data.get("results")
        if not vantage_id or not isinstance(results, list) or len(results) > 64:
            raise HTTPException(status_code=400, detail="invalid reachability report")
        checked_at_ms = int(data.get("checked_at_ms") or 0)
        age_error = report_age_error(checked_at_ms, replayed=data.get("replayed") is True)
        if age_error:
            raise HTTPException(status_code=409, detail=age_error)
        recent = store.recent_probe_vantage_reports(
            checked_at_ms - MASS_CONFIRMATION_WINDOW_MS
        )
        classification = classify_vantage(data)
        cycle = {
            key: data.get(key) for key in (
                "probe_contract_version", "boot_id", "cycle_id", "cycle_sequence",
                "cycle_state", "cycle_started_wall_ms", "cycle_started_uptime_ms",
                "reported_wall_ms", "reported_uptime_ms", "completed_wall_ms",
                "completed_uptime_ms", "configs_expected", "configs_completed",
                "next_cycle_due_uptime_ms",
            )
        }
        cycle_result = store.record_probe_cycle(vantage_id, cycle)
        cycle_state = str(cycle.get("cycle_state") or "")
        if cycle_result.get("version") == 3 and (
            cycle_state != "completed" or not cycle_result.get("process_evidence")
        ):
            # Lifecycle reports make an in-progress cycle visible but can never
            # mutate path counters. Only one accepted completed cycle carries
            # authoritative customer-path evidence.
            progress_rows = data.get("xray_results") or []
            store.save_probe_vantage_report(
                vantage_id=vantage_id, checked_at_ms=checked_at_ms,
                state=str(classification["state"]), authoritative=False,
                suppressed_reason=(
                    "probe_cycle_in_progress" if cycle_state in {"started", "running"}
                    else "probe_cycle_aborted" if cycle_state == "aborted" else None
                ),
                duration_ms=classification.get("duration_ms"),
                controller_latency_ms=classification.get("controller_latency_ms"),
                payload={
                    "network": data.get("network") or {},
                    "classification": classification, "cycle": cycle,
                    "device": data.get("device") or {},
                    "xray_results": progress_rows, "results": [],
                    "xray_results_mode": str(data.get("xray_results_mode") or "delta"),
                },
                replace_snapshot=False,
                record_history=False,
            )
            return {
                "accepted": bool(cycle_result.get("accepted")),
                "vantage_id": vantage_id, "cycle_state": cycle_state,
                "cycle_sequence": cycle.get("cycle_sequence"),
                "evidence_processed": False,
                "reason": cycle_result.get("reason") or (
                    "duplicate" if cycle_result.get("duplicate") else None
                ),
            }
        zone_rows = store.zone_connections()
        known = {str(zone["zone_id"]) for zone in zone_rows}
        zone_names = {
            str(zone["zone_id"]): str(
                zone.get("node_alias") or zone.get("name") or zone["zone_id"]
            )
            for zone in zone_rows
        }

        probe_config = store.vantage_probe_config()
        endpoint_map: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
        for row in probe_config.get("endpoints") or []:
            key = (
                str(row.get("panel_id") or ""),
                str(row.get("host") or "").lower(), int(row.get("port") or 0),
            )
            endpoint_map.setdefault(key, []).append(row)
        xray_results = []
        xray_by_zone: dict[str, dict[str, bool]] = {}
        for raw in data.get("xray_results") or []:
            if not isinstance(raw, dict):
                continue
            panel_id = str(raw.get("panel_id") or "")[:100]
            endpoint_host = str(raw.get("endpoint_host") or "").lower()[:255]
            endpoint_port = int(raw.get("endpoint_port") or 0)
            candidates = endpoint_map.get((panel_id, endpoint_host, endpoint_port)) or []
            route, attribution_state, route_candidates = resolve_probe_endpoint(candidates)
            ingress_zone = str(
                route.get("relay_zone") or route.get("physical_zone") or ""
            )
            item = {
                "panel_id": panel_id,
                "config_id": str(raw.get("config_id") or "")[:128],
                "connection_id": str(
                    raw.get("connection_id") or raw.get("config_id") or ""
                )[:128],
                "remark": str(raw.get("remark") or route.get("remark") or "")[:300],
                "protocol": str(raw.get("protocol") or "")[:32],
                "transport": str(raw.get("transport") or "")[:32],
                "security": str(raw.get("security") or "")[:32],
                "endpoint_host": endpoint_host,
                "endpoint_port": endpoint_port,
                "backend_alias": route.get("backend_alias"),
                "relay_zone": route.get("relay_zone"),
                "physical_zone": route.get("physical_zone"),
                "path_mode": route.get("path_mode"),
                "status": str(raw.get("status") or "unknown")[:32],
                "cold_ttfb_ms": raw.get("cold_ttfb_ms"),
                "warm_ttfb_ms": raw.get("warm_ttfb_ms"),
                "native_delay_ms": raw.get("native_delay_ms"),
                "native_samples_ms": raw.get("native_samples_ms"),
                "warm_min_ttfb_ms": raw.get("warm_min_ttfb_ms"),
                "warm_samples_ms": raw.get("warm_samples_ms"),
                "target_url": str(raw.get("target_url") or "")[:500],
                "error": str(raw.get("error") or "")[:500] or None,
                "subscription_index": raw.get("subscription_index"),
                "display_state": str(raw.get("display_state") or "")[:32] or None,
                "ignore_reason": str(raw.get("ignore_reason") or "")[:128] or None,
                "attribution_state": attribution_state,
                "route_candidates": [
                    {
                        key: candidate.get(key) for key in (
                            "backend_alias", "relay_zone", "physical_zone", "path_mode",
                        )
                    }
                    for candidate in route_candidates
                ][:10] if attribution_state == "ambiguous" else [],
            }
            if item["panel_id"] and item["config_id"]:
                xray_results.append(item)
                if (ingress_zone and item.get("display_state") != "ignored"
                        and item["status"] in {"ok", "failed"}):
                    evidence_id = f'{item["panel_id"]}\0{item["connection_id"]}'
                    xray_by_zone.setdefault(ingress_zone, {})[
                        evidence_id
                    ] = item["status"] == "ok"

        expected_candidate_tests = {
            str(row.get("test_id") or ""): row
            for row in probe_config.get("candidate_xray_tests") or []
            if row.get("test_id")
        }
        candidate_xray_results = []
        candidate_by_zone: dict[str, list[dict[str, Any]]] = {}
        for raw in data.get("candidate_xray_results") or []:
            if not isinstance(raw, dict):
                continue
            test_id = str(raw.get("test_id") or "")[:100]
            expected = expected_candidate_tests.get(test_id)
            if not expected:
                continue
            zone_id = str(raw.get("zone_id") or "")
            address = str(raw.get("candidate_address") or "")
            generation = int(raw.get("generation") or 0)
            if (zone_id != str(expected.get("zone_id") or "")
                    or address != str(expected.get("candidate_address") or "")
                    or generation != int(expected.get("generation") or 0)):
                continue
            source_key = (
                str(raw.get("source_panel_id") or ""),
                str(raw.get("source_endpoint_host") or "").lower(),
                int(raw.get("source_endpoint_port") or 0),
            )
            allowed_sources = {
                (
                    str(selector.get("panel_id") or ""),
                    str(selector.get("endpoint_host") or "").lower(),
                    int(selector.get("endpoint_port") or 0),
                )
                for selector in expected.get("selectors") or []
            }
            if source_key not in allowed_sources or raw.get("control_status") != "ok":
                continue
            item = {
                "test_id": test_id, "zone_id": zone_id,
                "candidate_address": address, "generation": generation,
                "control_status": "ok",
                "source_panel_id": source_key[0],
                "source_connection_id": str(raw.get("source_connection_id") or "")[:128],
                "source_endpoint_host": source_key[1],
                "source_endpoint_port": source_key[2],
                "status": str(raw.get("status") or "unknown")[:32],
                "native_delay_ms": raw.get("native_delay_ms"),
                "warm_min_ttfb_ms": raw.get("warm_min_ttfb_ms"),
                "error": str(raw.get("error") or "")[:500] or None,
            }
            if item["status"] not in {"ok", "failed", "unavailable"}:
                continue
            candidate_xray_results.append(item)
            candidate_by_zone.setdefault(zone_id, []).append(item)

        clean_by_zone: dict[str, dict[str, Any]] = {}
        for item in results:
            if not isinstance(item, dict) or str(item.get("zone_id")) not in known:
                continue
            zone_id = str(item["zone_id"])
            xray_checks = list((xray_by_zone.get(zone_id) or {}).values())
            clean_by_zone[zone_id] = {
                "zone_id": zone_id,
                "ssh_ok": bool(item.get("ssh_ok")),
                "agent_ok": bool(item.get("agent_ok")),
                "latency_ms": item.get("latency_ms"),
                "icmp_ok": item.get("icmp_ok") if isinstance(item.get("icmp_ok"), bool) else None,
                "packet_loss_pct": item.get("packet_loss_pct"),
                "icmp_latency_ms": item.get("icmp_latency_ms"),
                "data_plane_ok": (
                    item.get("data_plane_ok")
                    if isinstance(item.get("data_plane_ok"), bool) else None
                ),
                "data_plane_targets": item.get("data_plane_targets") or [],
                "xray_ok": any(xray_checks) if xray_checks else None,
                "xray_checks": len(xray_checks),
                "xray_failure_authoritative": bool(
                    len(xray_checks) >= 2 and not any(xray_checks)
                ),
                "error": str(item.get("error") or "")[:300] or None,
            }
        # Current agents submit no direct node probes. Build active-edge rows
        # entirely from subscription-level Xray observations.
        for zone_id, checks in xray_by_zone.items():
            values = list(checks.values())
            row = clean_by_zone.setdefault(zone_id, {"zone_id": zone_id})
            row.update({
                "ssh_ok": False, "agent_ok": False, "latency_ms": None,
                "icmp_ok": None, "packet_loss_pct": None,
                "icmp_latency_ms": None, "data_plane_ok": None,
                "data_plane_targets": [], "xray_ok": any(values),
                "xray_checks": len(values),
                "xray_failure_authoritative": bool(
                    len(values) >= 2 and not any(values)
                ),
                "error": None, "node_probe_suppressed": True,
                "evidence_kind": "xray-only",
            })
        clean = list(clean_by_zone.values())
        responding_peers = 0
        canary_ok = data.get("vantage_canary_ok") is True
        icmp_authoritative = False
        for item in clean:
            item["icmp_authoritative"] = icmp_authoritative
            evidence = path_evidence(
                item, vantage_authoritative=bool(classification["authoritative"]),
            )
            item.update(evidence)
            item["path_observed_ok"] = evidence["path_ok"]
            item["path_observed_authoritative"] = evidence["path_authoritative"]

        active_zones = active_ingress_zone_ids(
            store.routing_overview().get("assignments") or []
        )
        circuit = correlated_path_failure(clean, active_zones)
        confirmations = confirming_vantages(
            recent, set(circuit["zone_ids"]), exclude_vantage=vantage_id,
            checked_at_ms=checked_at_ms,
        ) if circuit["open"] else []
        suppression_reason = None
        if not classification["authoritative"]:
            suppression_reason = "vantage_network_degraded"
        elif circuit["open"] and not confirmations:
            suppression_reason = "single_vantage_mass_failure"
        if suppression_reason:
            for item in clean:
                item["path_authoritative"] = False

        # Keep the measurement separate from its routing authority.  An Xray
        # request that executed and failed is still a failed observation and
        # must render as -1.  Suppression only prevents that observation from
        # mutating route-health counters; it must not rewrite measured data to
        # "inconclusive" (which the UI correctly presents as pending).
        if suppression_reason:
            for item in xray_results:
                if item.get("display_state") != "ignored" and item["status"] != "ok":
                    item["authority_state"] = "inconclusive"
                    item["authority_reason"] = suppression_reason

        circuit_payload = {
            **circuit,
            "reason": "single_vantage_mass_failure" if circuit["open"] else None,
            "required_vantages": 2,
            "confirming_vantages": 1 + len(confirmations) if circuit["open"] else 0,
            "confirmed_by": confirmations,
        }
        raw_device = data.get("device") if isinstance(data.get("device"), dict) else {}
        device: dict[str, Any] = {}
        if data.get("probe_version"):
            device["probe_version"] = str(data.get("probe_version"))[:128]
        release_state = data.get("probe_release_state")
        if isinstance(release_state, dict):
            device["probe_release_state"] = {
                key: (str(value)[:300] if value is not None else None)
                for key, value in release_state.items()
                if key in {"current", "desired", "state", "error"}
            }
        for key in (
            "kind", "available", "collected_at_ms", "latency_ms", "battery_percent",
            "battery_level", "charging_state", "network_type", "operator",
            "signal_strength", "connection_status", "roaming", "connected_devices",
            "error",
        ):
            if key not in raw_device:
                continue
            value = raw_device.get(key)
            if isinstance(value, str):
                value = value[:200]
            if value is None or isinstance(value, (str, int, float, bool)):
                device[key] = value
        raw_spool = data.get("probe_spool") if isinstance(
            data.get("probe_spool"), dict
        ) else {}
        spool: dict[str, int | float] = {}
        for key in (
            "max_bytes", "queued_reports", "queued_bytes", "usage_percent",
            "oldest_age_seconds", "replay_pending", "replayed_total",
            "last_replay_at_ms", "last_replay_batch_total",
            "last_replay_batch_completed", "evicted_total",
            "consecutive_delivery_failures", "last_delivery_failure_at_ms",
        ):
            value = raw_spool.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                spool[key] = max(0, value)
        stored_payload = {
            "network": data.get("network") or {},
            "classification": classification,
            "results": clean,
            "xray_results": xray_results,
            "candidate_xray_results": candidate_xray_results,
            # The reporter may reduce its own concurrency when its cellular
            # controls or previous timeout ratio are poor. Keep that local
            # scheduling decision visible without treating it as route health.
            "xray_probe_workers": data.get("xray_probe_workers"),
            "xray_probe_schedule": data.get("xray_probe_schedule") or {},
            "device": device,
            "spool": spool,
            "cycle": cycle if cycle_result.get("version") == 3 else {},
            "circuit_breaker": circuit_payload,
        }
        store.save_probe_vantage_report(
            vantage_id=vantage_id, checked_at_ms=checked_at_ms,
            state=str(classification["state"]),
            authoritative=bool(classification["authoritative"] and not suppression_reason),
            suppressed_reason=suppression_reason,
            duration_ms=classification.get("duration_ms"),
            controller_latency_ms=classification.get("controller_latency_ms"),
            payload=stored_payload,
            replace_snapshot=str(data.get("xray_results_mode") or "snapshot") != "delta",
            record_history=str(data.get("xray_results_mode") or "snapshot") != "delta",
        )
        if classification["authoritative"] and not suppression_reason:
            # Three 120-second rounds from both vantages need a window longer
            # than four minutes. Keep ten minutes of fenced candidate evidence.
            expires_at_ms = checked_at_ms + 600_000
            for zone_id, rows in candidate_by_zone.items():
                successful = [row for row in rows if row["status"] == "ok"]
                failed = [row for row in rows if row["status"] in {"failed", "unavailable"}]
                if successful:
                    status = "passed"
                    latency_values = [
                        float(row.get("native_delay_ms") or row.get("warm_min_ttfb_ms"))
                        for row in successful
                        if row.get("native_delay_ms") is not None
                        or row.get("warm_min_ttfb_ms") is not None
                    ]
                elif len(failed) >= 2:
                    status = "failed"
                    latency_values = []
                else:
                    continue
                first = rows[0]
                store.record_edge_promotion_evidence(
                    zone_id, int(first["generation"]), "customer_path", status,
                    vantage_id=vantage_id, probe_round=checked_at_ms,
                    latency_ms=min(latency_values) if latency_values else None,
                    details={
                        "test_id": first["test_id"], "address": first["candidate_address"],
                        "controls": len(rows), "successful": len(successful),
                        "failed": len(failed), "mode": "xray-address-override",
                    }, expires_at_ms=expires_at_ms,
                )
        notice_key = f"probe_notice_state:{vantage_id}"
        observed_notice_state = str(suppression_reason or "healthy")
        notice_state, publish_notice = advance_notice_state(
            store.controller_setting(notice_key, {}), observed_notice_state,
        )
        store.save_controller_setting(notice_key, notice_state)
        if publish_notice:
            title = "Probe vantage healthy" if not suppression_reason else "Probe vantage degraded"
            publish_system_step(
                "system.vantage.health", title=title,
                step="probe authority", status=(
                    "healthy" if not suppression_reason else "suppressed"
                ),
                details=(
                    f"Vantage: {vantage_id}\n"
                    + ("Routing evidence is authoritative."
                       if not suppression_reason else
                       f"Routing evidence suppressed: {suppression_reason}.\n"
                       "The active route plan remains unchanged.")
                ), icon="🟢" if not suppression_reason else "⚠️",
            )

        transitions = []
        is_primary_vantage = (
            bool(identity.get("primary")) if identity is not None
            else vantage_id == PRIMARY_VANTAGE_ID
        )
        if is_primary_vantage:
            transitions = store.save_reachability(
                vantage_id, checked_at_ms, clean,
                path_series_contiguous=cycle_result.get("path_series_contiguous"),
            )
        active_transitions, candidate_transitions = partition_reachability_transitions(
            transitions, active_zones,
        )
        incident_actions = []
        if is_primary_vantage:
            incident_actions = store.update_edge_reachability_incidents(
                vantage_id=vantage_id, checked_at_ms=checked_at_ms,
                results=clean, transitions=transitions,
                active_zone_ids=active_zones,
            )
        for action in incident_actions:
            zone_id = str(action["zone_id"])
            zone_name = zone_names.get(zone_id, zone_id)
            if action["action"] == "opened":
                role = "active ingress" if action.get("affected_live") else "standby candidate"
                publish_system_step(
                    "system.edge.incident.opened", title="Edge path inaccessible",
                    step="confirmed incident", status="attention",
                    details=(
                        f"Edge: {zone_name} ({zone_id})\n"
                        f"Vantage: {vantage_id}\n"
                        f"Role: {role}\n"
                        f"Confirmed after {action.get('failure_observations', 3)} "
                        "sequential authoritative path failures.\n"
                        "The incident remains open until recovery is stable."
                    ),
                    icon="🚨", zone_id=zone_id, zone_name=zone_name,
                )
            elif action["action"] == "resolved":
                duration_seconds = max(
                    0, (int(action["observed_at_ms"])
                        - int(action["first_observed_at_ms"])) // 1000,
                )
                publish_system_step(
                    "system.edge.incident.resolved", title="Edge path recovered",
                    step="stable recovery", status="healthy",
                    details=(
                        f"Edge: {zone_name} ({zone_id})\n"
                        f"Vantage: {vantage_id}\n"
                        f"Observed incident duration: {duration_seconds} s\n"
                        f"Recovery held for {action.get('recovery_observations', 0)} "
                        "authoritative checks before resolution."
                    ),
                    icon="🟢", zone_id=zone_id, zone_name=zone_name,
                )
        if is_primary_vantage:
            override, override_changed = edge_lifecycle.record_override_outcome(
                transitions
            )
            if override_changed and override:
                outcome = str(override.get("last_outcome") or "monitoring")
                detail = override.get("last_outcome_details") or {}
                publish_system_step(
                    "system.operator-override.outcome",
                    title="Operator route override reassessed",
                    step="stateful path comparison", status=outcome,
                    details=(
                        f"Override: {override['id']}\n"
                        f"Plan: #{override['plan_id']}\n"
                        f"Outcome: {outcome}\n"
                        f"Healthy protected edges: "
                        f"{', '.join(detail.get('healthy_zones') or []) or 'none'}\n"
                        f"Blocked protected edges: "
                        f"{', '.join(detail.get('blocked_zones') or []) or 'none'}\n"
                        "The operator-owned plan remains active; this report compares new "
                        "authoritative evidence with the retained previous outcome."
                    ), icon="⚠️" if outcome in {"broke", "issue-persists"} else "🟢",
                )
        if active_transitions:
            store.enqueue_reconciliation(
                "routing-health", "routing.health", scope_type="routing",
                scope_id="fleet", trigger="reachability.transition", priority=90,
                payload={"transitions": active_transitions, "vantage_id": vantage_id},
                reason=(
                    f"{len(active_transitions)} active reachability transition(s) from {vantage_id}"
                ),
            )
        return {
            "status": "recorded", "vantage_id": vantage_id,
            "results": len(clean), "transitions": len(transitions),
            "active_transitions": len(active_transitions),
            "candidate_transitions": len(candidate_transitions),
            "incident_actions": len(incident_actions),
            "icmp_authoritative": icmp_authoritative,
            "responding_peers": responding_peers,
            "vantage_canary_ok": canary_ok,
            "vantage_state": classification["state"],
            "authoritative": bool(classification["authoritative"] and not suppression_reason),
            "suppressed_reason": suppression_reason,
            "circuit_breaker": circuit_payload,
            "xray_results": len(xray_results),
            "candidate_xray_results": len(candidate_xray_results),
        }

    @app.get(prefix + "/api/v1/probe-observability")
    def probe_observability(range: str = "1h") -> dict[str, Any]:
        ranges = {"1h": 3_600_000, "6h": 21_600_000, "24h": 86_400_000}
        if range not in ranges:
            raise HTTPException(status_code=400, detail="range must be 1h, 6h, or 24h")
        return store.probe_observability(range_ms=ranges[range])

    @app.get(prefix + "/api/v1/probe-observability/subscriptions/history")
    def probe_subscription_history(range: str = "7d", panel_id: str | None = None,
                                   config_id: str | None = None,
                                   vantage_id: str | None = None,
                                   compact: bool = False) -> dict[str, Any]:
        ranges = {
            "1h": 3_600_000, "3h": 3 * 3_600_000,
            "6h": 6 * 3_600_000, "12h": 12 * 3_600_000,
            "24h": 86_400_000, "7d": 7 * 86_400_000,
            "30d": 30 * 86_400_000, "90d": 90 * 86_400_000,
            "365d": 365 * 86_400_000,
        }
        if range not in ranges:
            raise HTTPException(
                status_code=400,
                detail="range must be 1h, 3h, 6h, 12h, 24h, 7d, 30d, 90d, or 365d",
            )
        return store.probe_subscription_history(
            range_ms=ranges[range], panel_id=panel_id, config_id=config_id,
            vantage_id=vantage_id, compact=compact,
        )

    @app.get(prefix + "/api/v1/routes")
    def route_bindings() -> dict[str, Any]:
        return {"routes": store.route_bindings()}

    @app.get(prefix + "/api/v1/egress")
    def configured_egress() -> dict[str, Any]:
        return store.configured_egress()

    @app.put(prefix + "/api/v1/routes/{route_number}")
    async def set_route_binding(route_number: int, request: Request) -> dict[str, Any]:
        data = await request.json()
        try:
            binding = store.set_route_binding(route_number, str(data.get("target_zone") or ""))
            job = enqueue_infrastructure_dns(
                route_numbers=[route_number], trigger="route.binding.changed",
                reason=f"route{route_number} binding changed",
            )
            return {"route": binding, "dns_records": [], "dns_job": job["work_key"]}
        except ZoneDNSError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/telemetry")
    def telemetry_history(request: Request, range: str = "1h") -> dict[str, Any]:
        require_root_session(request)
        try:
            return telemetry.history(range)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/traffic")
    def traffic_history(range: str = "total", panel_id: str | None = None,
                        compact: bool = False) -> dict[str, Any]:
        try:
            value = store.traffic(range, panel_id, int(time.time() * 1000))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        now_ms = int(time.time() * 1000)
        if compact:
            zone_totals: dict[str, dict[str, Any]] = {}
            for row in value.get("totals", []):
                zone_id = str(row.get("zone_id") or "unknown")
                zone = zone_totals.setdefault(zone_id, {
                    "zone_id": zone_id,
                    "zone_name": row.get("zone_name") or zone_id,
                    "role": row.get("role"),
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "rx_packets": 0,
                    "tx_packets": 0,
                    "first_seen_ms": None,
                    "last_seen_ms": None,
                    "meter_count": 0,
                    "panel_ids": [],
                    "backend_ids": [],
                })
                for metric in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets"):
                    zone[metric] += int(row.get(metric) or 0)
                first_seen = row.get("first_seen_ms")
                last_seen = row.get("last_seen_ms")
                if first_seen is not None:
                    zone["first_seen_ms"] = first_seen if zone["first_seen_ms"] is None else min(zone["first_seen_ms"], first_seen)
                if last_seen is not None:
                    zone["last_seen_ms"] = last_seen if zone["last_seen_ms"] is None else max(zone["last_seen_ms"], last_seen)
                zone["meter_count"] += 1
                for source, target in ((row.get("panel_id"), "panel_ids"), (row.get("backend_id"), "backend_ids")):
                    if source is not None and source not in zone[target]:
                        zone[target].append(source)
            value["zones"] = sorted(zone_totals.values(), key=lambda row: row["zone_id"])
            value.pop("totals", None)
            value.pop("series", None)
        value.update({
            "view": range,
            "generated_at_ms": now_ms,
            "telemetry_interval_ms": settings.telemetry_interval_seconds * 1000,
            "stale_after_ms": max(90_000, settings.telemetry_interval_seconds * 3_000),
            "coverage": store.telemetry_coverage(
                now_ms, max(90_000, settings.telemetry_interval_seconds * 3_000)
            ),
        })
        return value

    @app.get(prefix + "/api/v1/traffic/live")
    def live_traffic(request: Request = None) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        value = store.live_traffic(
            now_ms,
            max(90_000, settings.telemetry_interval_seconds * 4_000),
            settings.telemetry_interval_seconds * 1_000,
        )
        value.update({
            "generated_at_ms": now_ms,
            "sample_seconds": settings.telemetry_interval_seconds,
            "telemetry_interval_ms": settings.telemetry_interval_seconds * 1000,
            "coverage": store.telemetry_coverage(
                now_ms, max(90_000, settings.telemetry_interval_seconds * 3_000)
            ),
            "direction": {
                "rx": "client_to_backend_upload",
                "tx": "backend_to_client_download",
            },
        })
        allowed = scoped_panel_ids(request)
        if allowed is not None:
            value["samples"] = filter_panel_rows(value.get("samples"), allowed)
            value["stale_sample_count"] = sum(
                bool(row.get("stale")) for row in value["samples"]
            )
            value["anomalies"] = {"last_24h": 0, "latest_at_ms": None}
        return value

    @app.get(prefix + "/api/v1/routing")
    def routing_overview(request: Request) -> dict[str, Any]:
        value = routing.store.routing_overview()
        allowed = scoped_panel_ids(request)
        if allowed is not None:
            value["assignments"] = filter_panel_rows(value.get("assignments"), allowed)
            value["probe_runs"] = []
            value["probe_results"] = []
            plan = value.get("plan")
            if isinstance(plan, dict):
                plan = dict(plan)
                plan["summary"] = {"assignments": len(value["assignments"])}
                value["plan"] = plan
        return value

    @app.get(prefix + "/api/v1/routing/plans")
    def route_plan_history(request: Request, limit: int = 100,
                           offset: int = 0) -> dict[str, Any]:
        require_account_session(request)
        return store.route_plan_history(limit, offset)

    @app.get(prefix + "/api/v1/routing/plans/{plan_id}")
    def route_plan_archive(plan_id: int, request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            archive = store.route_plan_archive(plan_id)
            archive["rollback"] = store.rollback_plan_preview(plan_id)
            return archive
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="route plan not found") from exc

    @app.get(prefix + "/api/v1/routing/plans/{plan_id}/impact")
    def route_plan_impact(plan_id: int, request: Request,
                          baseline_plan_id: int | None = None) -> dict[str, Any]:
        require_account_session(request)
        try:
            return store.route_plan_impact(plan_id, baseline_plan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="route plan not found") from exc

    @app.post(prefix + "/api/v1/routing/plans/{plan_id}/rollback")
    async def rollback_route_plan(plan_id: int, request: Request) -> dict[str, Any]:
        require_account_session(request)
        data = await request.json()
        if int(data.get("confirm_plan_id") or 0) != int(plan_id):
            raise HTTPException(status_code=400, detail="plan confirmation does not match")
        try:
            preview = store.rollback_plan_preview(plan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="route plan not found") from exc
        if preview["active_plan_id"] == int(plan_id):
            return {"status": "unchanged", "preview": preview}
        if not preview["healthy"]:
            raise HTTPException(
                status_code=409,
                detail="historical plan depends on zones that are not currently healthy",
            )
        job = store.enqueue_reconciliation(
            f"routing:rollback:{plan_id}", "routing.rollback",
            scope_type="routing", scope_id=str(plan_id),
            trigger="operator.rollback", priority=100,
            payload={"source_plan_id": int(plan_id)},
            reason=f"operator requested rollback to retained plan #{plan_id}",
        )
        return {"status": "queued", "job": job, "preview": preview}

    @app.post(prefix + "/api/v1/admin/routing/plans/{plan_id}/rollback-drill")
    def drill_route_plan_rollback(plan_id: int, request: Request) -> dict[str, Any]:
        """Exercise rollback eligibility without staging or promoting a route."""
        require_root_session(request)
        try:
            preview = store.rollback_plan_preview(plan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="route plan not found") from exc
        if preview.get("active_plan_id") == int(plan_id):
            raise HTTPException(
                status_code=409,
                detail="choose a retained non-active plan for a rollback drill",
            )
        job = store.enqueue_reconciliation(
            f"routing:rollback-drill:{plan_id}", "routing.rollback-drill",
            scope_type="routing", scope_id=str(plan_id),
            trigger="operator.rollback-drill", priority=35,
            payload={"source_plan_id": int(plan_id)},
            reason=f"root requested rollback readiness drill for retained plan #{plan_id}",
        )
        return {"status": "queued", "dry_run": True, "job": job, "preview": preview}

    @app.post(prefix + "/api/v1/routing/replace")
    async def replace_route_zones(request: Request) -> dict[str, Any]:
        require_root_session(request)
        data = await request.json()
        replacements = data.get("replacements") or {}
        if not isinstance(replacements, dict) or not replacements:
            raise HTTPException(status_code=400, detail="replacements must be a non-empty object")
        source_plan_id = data.get("source_plan_id")
        payload = {"replacements": replacements}
        if source_plan_id is not None:
            payload["source_plan_id"] = int(source_plan_id)
        key = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]
        job = store.enqueue_reconciliation(
            f"routing:replace:{key}", "routing.replace",
            scope_type="routing", scope_id="strict-replacement",
            trigger="operator.replace", priority=110, payload=payload,
            reason="operator requested strict edge substitution without endpoint changes",
        )
        return {"status": "queued", "job": job, "payload": payload}

    def require_account_session(request: Request) -> dict[str, Any]:
        principal = request_principal(request)
        if not principal:
            raise HTTPException(status_code=401, detail="authentication required")
        return principal

    def require_root_session(request: Request) -> dict[str, Any]:
        principal = require_account_session(request)
        if principal.get("role") != "root":
            raise HTTPException(status_code=403, detail="root account required")
        return principal

    def flow_connections(principal: dict[str, Any]) -> list[dict[str, Any]]:
        """Project only resources the principal can bind into a flow.

        Credentials and connection internals never cross this boundary.  A
        scoped account receives only assigned panels and DNS/notification
        connections linked to those panels. Compute and fleet connections are
        root-owned until explicit ownership exists for those resources.
        """
        is_root = principal.get("role") == "root"
        connections: list[dict[str, Any]] = []
        with store.connect() as db:
            if is_root:
                panel_rows = db.execute(
                    """SELECT panel_id,name,panel_type,enabled,
                              monitored_subscription_url
                       FROM panel_registry WHERE enabled=1 AND deleted=0
                       ORDER BY panel_number"""
                ).fetchall()
            else:
                panel_rows = db.execute(
                    """SELECT p.panel_id,p.name,p.panel_type,p.enabled,
                              p.monitored_subscription_url
                       FROM control_account_panels a
                       JOIN panel_registry p ON p.panel_id=a.panel_id
                       WHERE a.account_id=? AND p.enabled=1 AND p.deleted=0
                       ORDER BY p.panel_number""",
                    (str(principal.get("account_id") or ""),),
                ).fetchall()
        for panel_row in panel_rows:
            panel = dict(panel_row)
            panel_id = str(panel.get("panel_id") or "")
            if not panel_id:
                continue
            config = store.panel_config(panel_id)
            if config is None:
                continue
            contract = build_panel_contract(
                config, store.latest_panel_snapshot(panel_id),
            )
            enabled_actions = [
                str(action.get("id")) for action in contract.get("actions") or []
                if action.get("enabled") and action.get("id")
            ]
            resources = [
                {
                    "id": str(resource.get("id") or ""),
                    "access": str(resource.get("access") or "unavailable"),
                    "operations": list(resource.get("operations") or []),
                }
                for resource in contract.get("resources") or []
                if resource.get("access") != "unavailable"
            ]
            shared = {
                "panel_id": panel_id,
                "panel_type": str(panel.get("panel_type") or "managed"),
                "adapter": str(contract.get("adapter") or "unknown"),
            }
            connections.append({
                "id": f"panel:{panel_id}", "module": "panels",
                "name": str(panel.get("name") or panel_id),
                "kind": "panel", "enabled": bool(panel.get("enabled")),
                "metadata": {**shared, "resources": resources,
                             "actions": enabled_actions},
            })
            if panel.get("monitored_subscription_url"):
                connections.append({
                    "id": f"radar:{panel_id}", "module": "radar",
                    "name": str(panel.get("name") or panel_id),
                    "kind": "subscription-monitor", "enabled": True,
                    "metadata": shared,
                })
        if not is_root:
            allowed_panel_ids = {
                str(value) for value in principal.get("panel_ids") or []
            }
            for provider in providers.list():
                linked = allowed_panel_ids.intersection({
                    str(value) for value in provider.get("panel_ids") or []
                })
                if linked:
                    connections.append({
                        "id": f"domain:{provider['id']}", "module": "domains",
                        "name": str(provider.get("name") or provider["id"]),
                        "kind": str(provider.get("type") or "dns"), "enabled": True,
                        "metadata": {
                            "provider_id": str(provider["id"]),
                            "panel_ids": sorted(linked),
                        },
                    })
            for panel_id in sorted(allowed_panel_ids):
                for destination in store.notification_destinations(panel_id):
                    destination_id = str(destination.get("id") or "")
                    if destination_id:
                        connections.append({
                            "id": f"notification:{panel_id}:{destination_id}",
                            "module": "notifications",
                            "name": str(destination.get("name") or destination_id),
                            "kind": str(destination.get("type") or "telegram"),
                            "enabled": bool(destination.get("enabled")),
                            "metadata": {
                                "panel_id": panel_id,
                                "destination_id": destination_id,
                            },
                        })
            return connections
        for provider in providers.list():
            connections.append({
                "id": f"domain:{provider['id']}", "module": "domains",
                "name": str(provider.get("name") or provider["id"]),
                "kind": str(provider.get("type") or "dns"), "enabled": True,
                "metadata": {
                    "provider_id": str(provider["id"]),
                    "panel_ids": list(provider.get("panel_ids") or []),
                },
            })
        for provider in server_providers.list():
            provider_type = str(provider.get("type") or "compute")
            try:
                provider_contract = server_providers.contracts.get(provider_type)
            except Exception:
                provider_contract = {}
            connections.append({
                "id": f"compute:{provider['id']}", "module": "compute",
                "name": str(provider.get("name") or provider["id"]),
                "kind": provider_type,
                "enabled": bool(provider.get("enabled", True)),
                "metadata": {
                    "provider_id": str(provider["id"]),
                    "contract_version": provider_contract.get("version"),
                    "actions": [
                        str(action.get("id"))
                        for action in provider_contract.get("actions") or []
                        if action.get("id") and action.get("enabled", True)
                    ],
                },
            })
        for panel_row in panel_rows:
            panel_id = str(panel_row["panel_id"])
            for destination in store.notification_destinations(panel_id):
                destination_id = str(destination.get("id") or "")
                if destination_id:
                    connections.append({
                        "id": f"notification:{panel_id}:{destination_id}",
                        "module": "notifications",
                        "name": str(destination.get("name") or destination_id),
                        "kind": str(destination.get("type") or "telegram"),
                        "enabled": bool(destination.get("enabled")),
                        "metadata": {"panel_id": panel_id,
                                     "destination_id": destination_id},
                    })
        for server in telemetry.public_zones(detail=False):
            server_id = str(server.get("zone_id") or server.get("id") or "")
            if server_id:
                connections.append({
                    "id": f"server:{server_id}", "module": "servers",
                    "name": str(server.get("name") or server_id),
                    "kind": str(server.get("role") or "server"),
                    "enabled": bool(server.get("enabled", True)),
                    "metadata": {"server_id": server_id},
                })
        return connections

    flow_repository = FlowRepository(store.connect)
    flow_operations = OperationRegistry()
    register_controller_operations(
        flow_operations, store=store, retained_inventory=retained_inventory,
        enqueue_panel_scan=enqueue_panel_scan,
    )

    def flow_principal(account_id: str) -> dict[str, Any] | None:
        if account_id == settings.account_id:
            return root_principal()
        account = store.control_account(account_id)
        if account is None:
            return None
        return {
            "authenticated": True,
            "account_id": account_id,
            "account_name": account.get("name"),
            "role": account.get("role"),
            "capabilities": list(account.get("capabilities") or []),
            "panel_ids": list(account.get("panel_ids") or []),
        }

    flow_executor = FlowExecutor(
        flow_repository, flow_operations,
        lambda principal: build_module_catalog(
            principal=principal, connections=flow_connections(principal),
        ),
        flow_principal,
    )

    def enqueue_flow_run(run: dict[str, Any]) -> dict[str, Any]:
        return store.enqueue_reconciliation(
            f"flow-run:{run['run_id']}", "flow.run",
            scope_type="flow", scope_id=str(run["flow_id"]),
            trigger="flow.manual", priority=60,
            payload={"run_id": run["run_id"]},
            reason=f"execute published flow {run['flow_id']} version {run['flow_version']}",
            lane="maintenance", exclusion_key=f"flow:{run['flow_id']}",
        )

    flow_service = FlowService(
        flow_repository,
        lambda principal: build_module_catalog(
            principal=principal,
            connections=flow_connections(principal),
        ),
        enqueue_flow_run,
    )
    app.include_router(create_flow_router(
        prefix=prefix, service=flow_service,
        principal_for=require_account_session,
    ))

    @app.get(prefix + "/api/v1/settings/access-logs")
    def access_log_settings(request: Request) -> dict[str, Any]:
        require_account_session(request)
        return store.access_log_status()

    @app.get(prefix + "/api/v1/settings/agent-incarnations")
    def agent_incarnation_settings(request: Request) -> dict[str, Any]:
        require_account_session(request)
        return incarnations.settings()

    @app.put(prefix + "/api/v1/settings/agent-incarnations")
    async def update_agent_incarnation_settings(request: Request):
        require_account_session(request)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError("settings payload must be an object")
            waivers = data.get("waived_spool_zones")
            if waivers is not None and not isinstance(waivers, list):
                raise ValueError("waived_spool_zones must be a list")
            return incarnations.set_mode(
                str(data.get("mode") or ""), waived_spool_zones=waivers,
            )
        except IncarnationError as exc:
            return JSONResponse(exc.detail, status_code=exc.status_code)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/zones/{zone_id}/incarnations", deprecated=True)
    @app.get(prefix + "/api/v1/servers/{zone_id}/incarnations")
    def zone_incarnations(zone_id: str, request: Request,
                          event_limit: int = 100) -> dict[str, Any]:
        require_account_session(request)
        try:
            return store.list_incarnations(zone_id, event_limit=event_limit)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="zone not found") from exc

    @app.post(prefix + "/api/v1/zones/{zone_id}/incarnations/{boot_id}/promote", deprecated=True)
    @app.post(prefix + "/api/v1/servers/{zone_id}/incarnations/{boot_id}/promote")
    async def promote_zone_incarnation(zone_id: str, boot_id: str,
                                       request: Request):
        require_account_session(request)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError("promotion payload must be an object")
            expected_generation = int(data["expected_generation"])
            expected_boot = data.get("expected_active_boot_id")
            result = incarnations.promote(
                zone_id, boot_id,
                expected_active_boot_id=(str(expected_boot) if expected_boot else None),
                expected_generation=expected_generation,
            )
            server = {
                key: value for key, value in result.items()
                if key not in {"api_token", "bedrock_secret"}
            }
            return {"status": "promoted", "server": server, "zone": server}
        except IncarnationError as exc:
            return JSONResponse(exc.detail, status_code=exc.status_code)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="zone or incarnation not found") from exc
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/zones/{zone_id}/incarnation/release", deprecated=True)
    @app.post(prefix + "/api/v1/servers/{zone_id}/incarnation/release")
    async def release_zone_incarnation(zone_id: str, request: Request):
        require_account_session(request)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError("release payload must be an object")
            expected_boot = str(data["expected_active_boot_id"])
            expected_generation = int(data["expected_generation"])
            result = incarnations.release(
                zone_id, expected_active_boot_id=expected_boot,
                expected_generation=expected_generation,
            )
            server = {
                key: value for key, value in result.items()
                if key not in {"api_token", "bedrock_secret"}
            }
            return {"status": "released", "server": server, "zone": server}
        except IncarnationError as exc:
            return JSONResponse(exc.detail, status_code=exc.status_code)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="zone not found") from exc
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/zones/{zone_id}/incarnations/{boot_id}/dismiss", deprecated=True)
    @app.post(prefix + "/api/v1/servers/{zone_id}/incarnations/{boot_id}/dismiss")
    async def dismiss_zone_incarnation(zone_id: str, boot_id: str,
                                       request: Request):
        require_account_session(request)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError("dismiss payload must be an object")
            result = incarnations.dismiss(
                zone_id, boot_id,
                expected_generation=int(data["expected_generation"]),
            )
            return {"status": "dismissed", "incarnation": result}
        except IncarnationError as exc:
            return JSONResponse(exc.detail, status_code=exc.status_code)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="zone or incarnation not found") from exc
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put(prefix + "/api/v1/settings/access-logs")
    async def update_access_log_settings(request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            saved = store.save_access_log_settings(await request.json())
            # Apply a shorter retention period immediately. Agents learn the
            # new spool limits through their next heartbeat response.
            report = store.compile_access_logs(retention_hours=saved["retention_hours"])
            return {"settings": saved, "compiler": report}
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/system/notifications")
    def system_notifications(request: Request) -> dict[str, Any]:
        require_account_session(request)
        return {
            "destinations": store.notification_destinations(SYSTEM_PANEL_ID),
            "logs": store.notification_delivery_logs(SYSTEM_PANEL_ID),
        }

    @app.post(prefix + "/api/v1/system/notifications")
    async def add_system_notification(request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            data = validate_destination(await request.json(), require_token=True)
            data["event_type"] = "system.*"
            return {"destination": store.save_notification_destination(SYSTEM_PANEL_ID, data)}
        except (NotificationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put(prefix + "/api/v1/system/notifications/{destination_id}")
    async def edit_system_notification(destination_id: int, request: Request) -> dict[str, Any]:
        require_account_session(request)
        if store.notification_destination(SYSTEM_PANEL_ID, destination_id) is None:
            raise HTTPException(status_code=404, detail="notification destination not found")
        try:
            data = validate_destination(await request.json(), require_token=False)
            data["event_type"] = "system.*"
            return {"destination": store.save_notification_destination(
                SYSTEM_PANEL_ID, data, destination_id
            )}
        except (NotificationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete(prefix + "/api/v1/system/notifications/{destination_id}")
    def remove_system_notification(destination_id: int, request: Request) -> dict[str, bool]:
        require_account_session(request)
        if not store.delete_notification_destination(SYSTEM_PANEL_ID, destination_id):
            raise HTTPException(status_code=404, detail="notification destination not found")
        return {"deleted": True}

    @app.post(prefix + "/api/v1/system/notifications/{destination_id}/test")
    def test_system_notification(destination_id: int, request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return {"delivery": notification_service.test(SYSTEM_PANEL_ID, destination_id)}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="notification destination not found") from exc
        except NotificationError as exc:
            raise HTTPException(status_code=502, detail=f"Telegram test failed: {exc}") from exc

    @app.get(prefix + "/api/v1/domain-providers")
    def list_domain_providers(request: Request) -> dict[str, Any]:
        require_account_session(request)
        return {"providers": providers.list(), "routing_integration": "legacy"}

    @app.post(prefix + "/api/v1/domain-providers")
    def create_domain_provider(data: dict[str, Any], request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return providers.create(data)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/domain-providers/migrate-legacy")
    def migrate_domain_providers(data: dict[str, Any], request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return providers.migrate_legacy(apply=data.get("apply") is True)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.patch(prefix + "/api/v1/domain-providers/{provider_id}")
    def update_domain_provider(provider_id: str, data: dict[str, Any], request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return providers.update(provider_id, data)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete(prefix + "/api/v1/domain-providers/{provider_id}")
    def delete_domain_provider(provider_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            providers.delete(provider_id)
            return {"deleted": True, "dns_changed": False}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/domain-providers/{provider_id}/domains/{zone_id}/records")
    def list_provider_records(provider_id: str, zone_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return {"records": providers.records(provider_id, zone_id), "read_only": False}
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except CloudflareError as exc:
            raise HTTPException(status_code=502, detail="Provider records could not be loaded") from exc

    @app.post(prefix + "/api/v1/domain-providers/{provider_id}/domains/{zone_id}/records")
    def create_provider_record(provider_id: str, zone_id: str, data: dict[str, Any], request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return providers.create_record(provider_id, zone_id, data)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CloudflareError as exc:
            raise HTTPException(status_code=502, detail="Provider record could not be created") from exc

    @app.patch(prefix + "/api/v1/domain-providers/{provider_id}/domains/{zone_id}/records/{record_id}")
    def update_provider_record(provider_id: str, zone_id: str, record_id: str,
                               data: dict[str, Any], request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return providers.update_record(provider_id, zone_id, record_id, data)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CloudflareError as exc:
            raise HTTPException(status_code=502, detail="Provider record could not be updated") from exc

    @app.delete(prefix + "/api/v1/domain-providers/{provider_id}/domains/{zone_id}/records/{record_id}")
    def delete_provider_record(provider_id: str, zone_id: str, record_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            providers.delete_record(provider_id, zone_id, record_id)
            return {"deleted": True}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CloudflareError as exc:
            raise HTTPException(status_code=502, detail="Provider record could not be deleted") from exc

    @app.post(prefix + "/api/v1/domain-providers/{provider_id}/reveal-token")
    def reveal_provider_token(provider_id: str, request: Request) -> JSONResponse:
        principal = require_root_session(request)
        reason = str(request.headers.get("x-o3-reason") or "").strip()
        if not reason:
            raise HTTPException(status_code=400, detail="a reveal reason is required")
        try:
            secrets = providers.secrets(provider_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail="Provider not found") from exc
        store.record_audit_event(
            actor_id=str(principal.get("account_id") or "root"), actor_role="root",
            action="secret.reveal", resource_type="domain_provider",
            resource_id=provider_id, reason=reason,
        )
        return JSONResponse(secrets, headers={"Cache-Control": "no-store, private", "Pragma": "no-cache"})

    @app.get(prefix + "/api/v1/domain-providers/{provider_id}/domains")
    def provider_domains(provider_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        return {"domains": providers.domains(provider_id)}

    @app.post(prefix + "/api/v1/domain-providers/{provider_id}/discover")
    def discover_provider_domains(provider_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return {"domains": providers.discover(provider_id)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CloudflareError as exc:
            raise HTTPException(status_code=502, detail="Provider discovery failed; existing inventory retained") from exc

    @app.put(prefix + "/api/v1/domain-providers/{provider_id}/panels/{panel_id}")
    def connect_domain_provider(provider_id: str, panel_id: str, data: dict[str, Any], request: Request) -> dict[str, Any]:
        require_account_session(request)
        if not isinstance(data.get("connected"), bool):
            raise HTTPException(status_code=400, detail="connected must be a boolean")
        try:
            providers.link(panel_id, provider_id, connected=data["connected"])
            return {"connected": data["connected"], "routing_changed": False}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Compute is the public name for cloud-provider accounts.  Keep the former
    # server-providers namespace as an API compatibility alias.
    @app.get(prefix + "/api/v1/compute-providers")
    @app.get(prefix + "/api/v1/server-providers", deprecated=True)
    def list_compute_providers(request: Request) -> dict[str, Any]:
        require_account_session(request)
        return {"providers": server_providers.list()}

    @app.post(prefix + "/api/v1/compute-providers")
    @app.post(prefix + "/api/v1/server-providers", deprecated=True)
    def create_compute_provider(data: dict[str, Any], request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return server_providers.create(data)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/compute-providers/test-connection")
    @app.post(prefix + "/api/v1/server-providers/test-connection", deprecated=True)
    def test_compute_provider_connection(data: dict[str, Any], request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return server_providers.test_config(data)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ServerProviderError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.patch(prefix + "/api/v1/compute-providers/{provider_id}")
    @app.patch(prefix + "/api/v1/server-providers/{provider_id}", deprecated=True)
    def update_compute_provider(provider_id: str, data: dict[str, Any], request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return server_providers.update(provider_id, data)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete(prefix + "/api/v1/compute-providers/{provider_id}")
    @app.delete(prefix + "/api/v1/server-providers/{provider_id}", deprecated=True)
    def delete_compute_provider(provider_id: str, request: Request) -> dict[str, bool]:
        require_account_session(request)
        try:
            server_providers.delete(provider_id)
            return {"deleted": True}
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/compute-providers/{provider_id}/reveal-token")
    @app.post(prefix + "/api/v1/server-providers/{provider_id}/reveal-token", deprecated=True)
    def reveal_compute_provider_token(provider_id: str, request: Request) -> JSONResponse:
        principal = require_root_session(request)
        reason = str(request.headers.get("x-o3-reason") or "").strip()
        if not reason:
            raise HTTPException(status_code=400, detail="a reveal reason is required")
        try:
            secrets = server_providers.secrets(provider_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        store.record_audit_event(
            actor_id=str(principal.get("account_id") or "root"), actor_role="root",
            action="secret.reveal", resource_type="compute_account",
            resource_id=provider_id, reason=reason,
        )
        return JSONResponse(secrets, headers={"Cache-Control": "no-store, private", "Pragma": "no-cache"})

    @app.post(prefix + "/api/v1/compute-providers/{provider_id}/test")
    @app.post(prefix + "/api/v1/server-providers/{provider_id}/test", deprecated=True)
    def test_compute_provider(provider_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return server_providers.test(provider_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServerProviderError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/compute-providers/{provider_id}/sync")
    @app.post(prefix + "/api/v1/server-providers/{provider_id}/sync", deprecated=True)
    def sync_compute_provider(provider_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return {"provider": server_providers.sync(provider_id)}
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServerProviderError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/compute-providers/{provider_id}/catalog")
    @app.get(prefix + "/api/v1/server-providers/{provider_id}/catalog", deprecated=True)
    def compute_provider_catalog(provider_id: str, request: Request,
                                provisioning: bool = False) -> dict[str, Any]:
        require_account_session(request)
        try:
            return server_providers.catalog(provider_id, provisioning=provisioning)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServerProviderError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/compute-providers/{provider_id}/resources/{category}")
    @app.get(prefix + "/api/v1/server-providers/{provider_id}/resources/{category}", deprecated=True)
    def compute_provider_resources(provider_id: str, category: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return server_providers.resources(provider_id, category)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServerProviderError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/compute-providers/{provider_id}/servers/{server_id}/metrics")
    @app.get(prefix + "/api/v1/server-providers/{provider_id}/servers/{server_id}/metrics", deprecated=True)
    def compute_provider_server_metrics(provider_id: str, server_id: str,
                                       request: Request) -> dict[str, Any]:
        require_account_session(request)
        try:
            return server_providers.server_metrics(provider_id, server_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/compute-providers/{provider_id}/actions/{action}")
    @app.post(prefix + "/api/v1/server-providers/{provider_id}/actions/{action}", deprecated=True)
    def run_compute_provider_action(provider_id: str, action: str, data: dict[str, Any],
                                   request: Request) -> dict[str, Any]:
        principal = require_account_session(request)
        idempotency_key = str(request.headers.get("idempotency-key") or "").strip()
        if action in server_providers.IDEMPOTENT_ACTIONS and not idempotency_key:
            raise HTTPException(
                status_code=400,
                detail="Idempotency-Key is required for this provider mutation",
            )
        if len(idempotency_key) > 200:
            raise HTTPException(status_code=400, detail="Idempotency-Key is too long")
        operation_id = store.start_operation(
            "compute-provider-action", trigger="api", resource_id=provider_id,
            correlation_id=idempotency_key or None,
            actor_id=str(principal.get("account_id") or "account"),
            actor_role=str(principal.get("role") or "user"),
            reason=str(data.get("reason") or "").strip() or None,
        )
        store.record_operation_event(operation_id, "provider-request", f"Running {action}",
                                     details={"provider_id": provider_id, "action": action,
                                              "resource_id": data.get("resource_id")})
        try:
            result = server_providers.action(
                provider_id, action, data, idempotency_key=idempotency_key or None,
            )
            result["operation_id"] = operation_id
            try:
                store.finish_operation(operation_id, "succeeded", result={
                    "provider_id": provider_id, "action": action,
                    "resource_id": data.get("resource_id"),
                })
            except Exception as exc:
                result["refresh_warning"] = " ".join(filter(None, [
                    result.get("refresh_warning"),
                    f"Operation audit finalization is pending: {str(exc)[:500]}",
                ]))
            return result
        except ValueError as exc:
            store.finish_operation(operation_id, "failed", error=str(exc))
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServerProviderConflictError as exc:
            store.finish_operation(operation_id, "failed", error=str(exc))
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ServerProviderError as exc:
            store.finish_operation(operation_id, "failed", error=str(exc))
            detail: Any = str(exc)
            if isinstance(exc, ServerProviderValidationError):
                detail = {"message": str(exc), "field_errors": exc.field_errors}
            raise HTTPException(status_code=400, detail=detail) from exc
        except Exception as exc:
            store.finish_operation(operation_id, "failed", error=str(exc))
            raise

    @app.get(prefix + "/api/v1/admin/ip-recovery")
    def ip_recovery_status(request: Request, provider_id: str | None = None) -> dict[str, Any]:
        require_root_session(request)
        if provider_id:
            provider = next(
                (item for item in server_providers.list()
                 if str(item.get("id") or "") == provider_id),
                None,
            )
            if not provider:
                raise HTTPException(status_code=404, detail="Compute account not found")
            return {
                "provider": provider,
                "policy": server_providers.ip_hold_policy(provider_id),
                "holds": server_providers.ip_holds(provider_id),
                "terminology": {"setting": "Hold previous IPs", "scope": "compute_account"},
            }
        providers = []
        for provider in server_providers.list():
            current_id = str(provider.get("id") or "")
            if not current_id:
                continue
            providers.append({
                "provider": provider,
                "policy": server_providers.ip_hold_policy(current_id),
                "holds": server_providers.ip_holds(current_id),
            })
        return {
            "providers": providers,
            "terminology": {"setting": "Hold previous IPs", "scope": "compute_account"},
        }

    @app.put(prefix + "/api/v1/admin/ip-recovery/policy")
    async def update_ip_recovery_policy(request: Request) -> dict[str, Any]:
        require_root_session(request)
        try:
            data = await request.json()
            provider_id = str(data.get("provider_id") or "").strip()
            if not provider_id:
                raise ValueError("provider_id is required; IP hold policy belongs to a compute account")
            return {"policy": server_providers.save_ip_hold_policy(provider_id, data.get("hours"))}
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/compute-providers/{provider_id}/ip-recovery/floating")
    @app.post(prefix + "/api/v1/server-providers/{provider_id}/ip-recovery/floating", deprecated=True)
    async def recover_floating_ip(provider_id: str, request: Request) -> dict[str, Any]:
        principal = require_root_session(request)
        idempotency_key = str(request.headers.get("idempotency-key") or "").strip()
        if not idempotency_key:
            raise HTTPException(status_code=400, detail="Idempotency-Key is required for IP recovery")
        try:
            data = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid IP recovery request") from exc
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="IP recovery request must be an object")
        correlation_id = f"ip-recovery:floating:{provider_id}:{idempotency_key}"
        existing = store.operation_by_correlation(correlation_id)
        if existing:
            if existing.get("status") == "running":
                return {"status": "accepted", "pending": True, "operation_id": existing["id"]}
            return {**(existing.get("result") or {}), "operation_id": existing["id"], "replayed": True}
        operation_id = store.start_operation(
            "ip-recovery-floating", trigger="api", resource_id=provider_id,
            correlation_id=correlation_id,
            actor_id=str(principal.get("account_id") or "root"),
            actor_role=str(principal.get("role") or "root"),
            reason=str(data.get("reason") or "").strip() or None,
        )
        store.record_operation_event(operation_id, "selection", "Selecting a unique floating IPv4",
                                     details={"provider_id": provider_id, "strategy": data.get("strategy") or "preferred_location_then_allocate"})
        result: dict[str, Any] = {}
        try:
            if bool(data.get("apply_netplan")):
                if not data.get("zone_id"):
                    raise ServerProviderError("zone_id is required when apply_netplan is enabled")
                if not isinstance(data.get("netplan_addresses"), list) or not data.get("netplan_addresses"):
                    raise ServerProviderError(
                        "netplan_addresses must include the existing persistent addresses when apply_netplan is enabled"
                    )
            result = await run_in_threadpool(server_providers.find_and_assign_floating_ip,
                                             provider_id, data)
            result["operation_id"] = operation_id
            result["dry_run"] = not bool(data.get("apply_netplan"))
            if bool(data.get("apply_netplan")):
                existing_addresses = data.get("netplan_addresses")
                netplan_addresses = [str(value).strip() for value in existing_addresses if str(value).strip()]
                if result.get("address") not in netplan_addresses:
                    netplan_addresses.append(str(result["address"]))
                result["netplan"] = server_providers.netplan_instruction(
                    netplan_addresses, interface=str(data.get("interface") or "eth0")
                )
                zone = store.zone_connection(str(data["zone_id"]))
                if not zone:
                    raise ServerProviderError("The requested edge zone was not found")
                command = (result.get("netplan") or {}).get("command")
                store.record_operation_event(operation_id, "netplan", "Applying the persistent floating-IP address",
                                             details={"zone_id": data["zone_id"], "address": result.get("address")})
                applied = await run_in_threadpool(bedrock.execute, zone, {
                    "argv": ["/bin/sh", "-c", command], "cwd": "/", "timeout_seconds": 45,
                })
                if applied.get("status") != "completed" or int(applied.get("exit_code") or 0) != 0:
                    raise ServerProviderError("Netplan apply failed; the newly assigned floating IP was rolled back")
                result["netplan_apply"] = applied
            store.finish_operation(operation_id, "succeeded", result={
                "address": result.get("address"), "strategy": result.get("strategy"),
                "netplan_applied": bool(data.get("apply_netplan")),
            })
            return result
        except (ValueError, ServerProviderError) as exc:
            if result.get("floating_ip_id") and result.get("status") == "assigned":
                try:
                    server_providers.action(provider_id, "floating_ip.unassign", {
                        "server_id": data.get("server_id") or data.get("resource_id"),
                        "floating_ip_id": result["floating_ip_id"],
                    })
                    if result.get("created"):
                        server_providers.action(provider_id, "floating_ip.delete", {
                            "server_id": data.get("server_id") or data.get("resource_id"),
                            "floating_ip_id": result["floating_ip_id"],
                        })
                except Exception:
                    pass
            store.finish_operation(operation_id, "failed", error=str(exc))
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            store.finish_operation(operation_id, "failed", error=str(exc))
            raise

    @app.post(prefix + "/api/v1/compute-providers/{provider_id}/ip-recovery/native")
    @app.post(prefix + "/api/v1/server-providers/{provider_id}/ip-recovery/native", deprecated=True)
    async def recover_native_ip(provider_id: str, request: Request) -> dict[str, Any]:
        principal = require_root_session(request)
        idempotency_key = str(request.headers.get("idempotency-key") or "").strip()
        if not idempotency_key:
            raise HTTPException(status_code=400, detail="Idempotency-Key is required for native IP rotation")
        try:
            data = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid native IP rotation request") from exc
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="native IP rotation request must be an object")
        correlation_id = f"ip-recovery:native:{provider_id}:{idempotency_key}"
        existing = store.operation_by_correlation(correlation_id)
        if existing:
            if existing.get("status") == "running":
                return {"status": "accepted", "pending": True, "operation_id": existing["id"]}
            return {**(existing.get("result") or {}), "operation_id": existing["id"], "replayed": True}
        operation_id = store.start_operation(
            "ip-recovery-native", trigger="api", resource_id=provider_id,
            correlation_id=correlation_id,
            actor_id=str(principal.get("account_id") or "root"),
            actor_role=str(principal.get("role") or "root"),
            reason=str(data.get("reason") or "").strip() or None,
        )
        store.record_operation_event(operation_id, "preview", "Evaluating the native IP replacement plan",
                                     details={"provider_id": provider_id, "server_id": data.get("server_id"),
                                              "confirm": bool(data.get("confirm")), "dry_run": bool(data.get("dry_run", True))})
        try:
            result = await run_in_threadpool(server_providers.rotate_native_ip,
                                             provider_id, data, operation_id=operation_id)
            result["operation_id"] = operation_id
            for event in result.get("execution_log") or []:
                store.record_operation_event(
                    operation_id, str(event.get("step") or "ip-change"),
                    f"{event.get('step') or 'IP change'}: {event.get('state') or 'observed'}",
                    details=event,
                )
            store.finish_operation(operation_id, "succeeded", result={
                "status": result.get("status"), "old_address": result.get("old_address"),
                "new_address": result.get("new_address"),
            })
            return result
        except (ValueError, ServerProviderError) as exc:
            store.finish_operation(operation_id, "failed", error=str(exc))
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            store.finish_operation(operation_id, "failed", error=str(exc))
            raise

    @app.post(prefix + "/api/v1/routing/probe")
    def routing_probe(data: dict[str, Any]) -> dict[str, Any]:
        if not routing_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="routing job already running")
        try:
            return routing.run_probes(int(data.get("samples", 7)), int(data.get("timeout_ms", 1500)))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            routing_lock.release()

    @app.post(prefix + "/api/v1/routing/plan")
    def routing_plan(data: dict[str, Any]) -> dict[str, Any]:
        if not routing_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="routing job already running")
        try:
            run_id = data.get("probe_run_id")
            return routing.build_plan(
                int(run_id) if run_id is not None else None,
                rebalance=bool(data.get("rebalance", False)),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            routing_lock.release()

    @app.post(prefix + "/api/v1/routing/refresh")
    def routing_refresh(data: dict[str, Any]) -> dict[str, Any]:
        if not routing_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="routing job already running")
        try:
            return routing.refresh(int(data.get("samples", 7)), int(data.get("timeout_ms", 1500)))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            routing_lock.release()

    @app.post(prefix + "/api/v1/routing/reconcile-managed")
    def reconcile_managed_diversity() -> dict[str, Any]:
        if not host_management_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="another host management operation is running")
        try:
            return managed_hosts.reconcile_diversity()
        except HostManagementError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        finally:
            host_management_lock.release()

    @app.post(prefix + "/api/v1/routing/migrate-short-aliases")
    def migrate_short_aliases() -> dict[str, Any]:
        if not host_management_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="another host management operation is running")
        try:
            return managed_hosts.migrate_legacy_aliases()
        finally:
            host_management_lock.release()

    @app.post(prefix + "/api/v1/panels/{panel_id}/hosts/rotate-aliases")
    async def rotate_managed_host_aliases(panel_id: str, request: Request) -> dict[str, Any]:
        principal = require_account_session(request)
        if store.panel_config(panel_id) is None:
            raise HTTPException(status_code=404, detail="panel not found")
        allowed, denied_reason = host_management_authority(panel_id)
        if not allowed:
            raise HTTPException(status_code=403, detail=denied_reason or "host management is not authorized")
        data = await request.json()
        if not isinstance(data, dict) or not isinstance(data.get("host_ids"), list):
            raise HTTPException(status_code=400, detail="host_ids must be an array")
        host_ids = {str(value).strip() for value in data["host_ids"] if str(value).strip()}
        if not host_ids or len(host_ids) > 500:
            raise HTTPException(status_code=400, detail="host_ids must contain 1 to 500 hosts")
        mode = str(data.get("mode") or "retain").strip().lower()
        if mode not in {"retain", "replace"}:
            raise HTTPException(status_code=400, detail="mode must be retain or replace")
        if not host_management_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="another host management operation is running")
        try:
            result = managed_hosts.rotate_additive_aliases(
                panel_id, host_ids=host_ids, retain_previous=(mode == "retain"),
            )
            # Observability must never turn an already-applied DNS/panel
            # mutation into an API error on installations that predate the
            # optional audit-event relation.
            try:
                store.record_audit_event(
                    actor_id=str(principal.get("account_id") or principal.get("role") or "account"),
                    actor_role=str(principal.get("role") or "user"),
                    action="host.management.rotate_aliases", resource_type="panel", resource_id=panel_id,
                    details={"host_ids": sorted(host_ids), "mode": mode,
                             "rotated_hosts": result["rotated_hosts"], "new_aliases": result["new_aliases"]},
                )
            except Exception:
                pass
            return result
        except HostManagementError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        finally:
            host_management_lock.release()

    @app.post(prefix + "/api/v1/dns/preview")
    def preview_dns(data: dict[str, Any]) -> dict[str, Any]:
        try:
            plan_id = data.get("plan_id")
            return dns_preview.preview(int(plan_id) if plan_id is not None else None)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CloudflareError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    async def accept_host_management(
        panel_id: str, host_ids: list[str], managed: bool, request: Request,
        *, reason: str | None = None,
    ) -> JSONResponse:
        principal = require_account_session(request)
        config = store.panel_config(panel_id)
        if config is None:
            raise HTTPException(status_code=404, detail="panel not found")
        allowed, denied_reason = host_management_authority(panel_id)
        if not allowed:
            raise HTTPException(
                status_code=403,
                detail=denied_reason or "host management is not authorized for this panel",
            )
        normalized = sorted({str(value).strip() for value in host_ids if str(value).strip()})
        if not normalized or len(normalized) > 500:
            raise HTTPException(status_code=400, detail="host_ids must contain 1 to 500 hosts")
        missing = [
            host_id for host_id in normalized
            if store.published_panel_host(panel_id, host_id) is None
            and store.managed_host(panel_id, host_id) is None
        ]
        if missing:
            raise HTTPException(
                status_code=409,
                detail="hosts are absent from retained inventory: " + ", ".join(missing[:20]),
            )
        idempotency_key = str(
            request.headers.get("idempotency-key")
            or request.headers.get("x-request-id")
            or secrets.token_hex(16)
        ).strip()
        if len(idempotency_key) > 128:
            raise HTTPException(status_code=400, detail="idempotency key is too long")
        correlation_id = f"host-manage:{panel_id}:{idempotency_key}"
        existing = store.operation_by_correlation(correlation_id)
        if existing is not None:
            return JSONResponse({
                "status": "accepted", "duplicate": True,
                "panel_id": panel_id, "managed": managed,
                "operation_id": existing["id"],
                "work_key": existing.get("resource_id") or f"host-manage:{panel_id}",
            }, status_code=202)
        operation_id = store.start_operation(
            "host.management", trigger="operator", panel_id=panel_id,
            resource_id=f"host-manage:{panel_id}", correlation_id=correlation_id,
            actor_id=str(principal.get("account_id") or "account"),
            actor_role=str(principal.get("role") or "user"), reason=reason,
        )
        intents = store.request_managed_host_intents(
            panel_id, normalized, managed,
            requested_by=str(principal.get("account_id") or principal.get("role") or "account"),
            reason=reason, idempotency_key=idempotency_key,
            operation_id=operation_id,
        )
        job = store.enqueue_reconciliation(
            f"host-manage:{panel_id}", "host.manage",
            scope_type="panel", scope_id=panel_id,
            trigger="operator.host-management", priority=110,
            payload={"panel_id": panel_id, "accepted_operation_id": operation_id},
            reason=reason or f"operator set {len(normalized)} host(s) managed={managed}",
        )
        operation_event(
            operation_id, "host.intent.accepted",
            f"Accepted {len(normalized)} managed-host intent change(s)",
            details={"panel_id": panel_id, "managed": managed,
                     "host_ids": normalized, "work_key": job["work_key"]},
        )
        store.record_audit_event(
            actor_id=str(principal.get("account_id") or principal.get("role") or "account"),
            actor_role=str(principal.get("role") or "user"),
            action="host.management.request",
            resource_type="panel", resource_id=panel_id, reason=reason,
            details={"managed": managed, "host_ids": normalized,
                     "operation_id": operation_id, "work_key": job["work_key"]},
        )
        return JSONResponse({
            "status": "accepted", "panel_id": panel_id, "managed": managed,
            "operation_id": operation_id, "work_key": job["work_key"],
            "generation": job["generation"], "hosts": intents,
        }, status_code=202)

    @app.post(prefix + "/api/v1/panels/{panel_id}/hosts/manage")
    async def set_hosts_managed(panel_id: str, request: Request) -> JSONResponse:
        data = await request.json()
        if not isinstance(data, dict) or not isinstance(data.get("host_ids"), list):
            raise HTTPException(status_code=400, detail="host_ids must be an array")
        if not isinstance(data.get("managed"), bool):
            raise HTTPException(status_code=400, detail="managed must be true or false")
        return await accept_host_management(
            panel_id, data["host_ids"], data["managed"], request,
            reason=str(data.get("reason") or "").strip() or None,
        )

    @app.put(prefix + "/api/v1/hosts/{panel_id}/{host_id}/managed")
    async def set_host_managed(panel_id: str, host_id: str,
                               request: Request) -> JSONResponse:
        data = await request.json()
        if not isinstance(data.get("managed"), bool):
            raise HTTPException(status_code=400, detail="managed must be true or false")
        return await accept_host_management(
            panel_id, [host_id], data["managed"], request,
            reason=str(data.get("reason") or "").strip() or None,
        )

    @app.post(prefix + "/api/v1/zones", deprecated=True)
    @app.post(prefix + "/api/v1/servers")
    async def add_zone(request: Request) -> dict[str, Any]:
        data = await request.json()
        for field in ("id", "name", "role", "address"):
            if data.get(field) is None or data.get(field) == "":
                raise HTTPException(status_code=400, detail=f"{field} is required")
        if data["role"] not in {"physical", "relay", "auto"}:
            raise HTTPException(status_code=400, detail="role must be auto, server, or relay")
        if "edge_enabled" in data and not isinstance(data["edge_enabled"], bool):
            raise HTTPException(status_code=400, detail="edge_enabled must be a boolean")
        data["role_mode"] = "auto" if data["role"] == "auto" else "fixed"
        data["provision_state"] = "pending" if data["role"] == "auto" else "ready"
        data["node_number"] = routing_digit(data, data["role"])
        old = store.zone_record(str(data["id"]))
        if old and str(old.get("lifecycle_state") or "active") != "active":
            raise HTTPException(
                status_code=409,
                detail="a draining or retired zone already uses this ID; finish or delete it first",
            )
        data["api_url"] = data.get("api_url") or agent_api_url(data["address"])
        data["api_token"] = data.get("api_token") or (old["api_token"] if old else secrets.token_hex(32))
        try:
            zone = store.upsert_zone(data)
            route_numbers = [
                int(route["route_number"])
                for route in store.routes_targeting_zone(zone["zone_id"])
            ]
            job = enqueue_infrastructure_dns(
                zone_ids=[zone["zone_id"]], route_numbers=route_numbers,
                trigger="zone.created", reason=f"zone {zone['zone_id']} created",
            )
            return {"server": zone, "zone": zone, "dns_records": [], "dns_job": job["work_key"],
                    "bootstrap_command": bootstrap_command(zone["zone_id"])}
        except ZoneDNSError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except (ValueError, KeyError, sqlite3.IntegrityError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put(prefix + "/api/v1/zones/{zone_id}", deprecated=True)
    @app.put(prefix + "/api/v1/servers/{zone_id}")
    async def edit_zone(zone_id: str, request: Request) -> dict[str, Any]:
        data = await request.json()
        if "edge_enabled" in data and not isinstance(data["edge_enabled"], bool):
            raise HTTPException(status_code=400, detail="edge_enabled must be a boolean")
        old = store.zone_connection(zone_id)
        if old is None:
            raise HTTPException(status_code=404, detail="zone not found")
        if str(old.get("lifecycle_state") or "active") != "active":
            raise HTTPException(status_code=409, detail="draining or retired zones cannot be edited")
        requested_role = data.get("role", "auto" if old.get("role_mode") == "auto" else old["role"])
        if requested_role not in {"physical", "relay", "auto"}:
            raise HTTPException(status_code=400, detail="role must be auto, server, or relay")
        role = old["role"] if requested_role == "auto" and old["role"] != "auto" else requested_role
        if role != old["role"]:
            raise HTTPException(
                status_code=409,
                detail="use the zone transition endpoint when changing roles",
            )
        address = data.get("address", old["address"])
        node_number = routing_digit(data, role, old["node_number"])
        requested_api_url = data.get("api_url")
        old_default_api_urls = {
            agent_api_url(old["address"]),
            agent_api_url(old["address"], LEGACY_AGENT_API_PORT),
        }
        if address != old["address"] and requested_api_url in old_default_api_urls:
            requested_api_url = None
        data.update({
            "node_number": node_number,
            "role": role,
            "role_mode": "auto" if requested_role == "auto" else "fixed",
            "address": address,
            "api_url": requested_api_url or (
                agent_api_url(address) if address != old["address"] else old["api_url"]
            ),
            "api_token": data.get("api_token") or old["api_token"],
        })
        try:
            zone = store.upsert_zone(data, zone_id)
            try:
                registrations = None
                if role == "physical" and _node_connect_ipv4(old) != _node_connect_ipv4(
                    store.zone_connection(zone_id) or zone
                ):
                    registrations = refresh_node_registrations(settings, store, zone_id)
            except Exception:
                store.upsert_zone({**old, "id": old["zone_id"]}, old["zone_id"])
                raise
            route_numbers = [
                int(route["route_number"])
                for route in store.routes_targeting_zone(zone["zone_id"])
            ]
            dns_job = enqueue_infrastructure_dns(
                zone_ids=[zone["zone_id"]], route_numbers=route_numbers,
                trigger="zone.changed", reason=f"zone {zone['zone_id']} changed",
            )
            reconcile_job = store.enqueue_reconciliation(
                f"zone:{zone_id}", "zone.reconcile", scope_type="zone",
                scope_id=zone_id, trigger="zone.changed", priority=75,
                payload={"zone_id": zone_id, "force_node_refresh": False},
                reason=f"zone {zone_id} settings changed",
            )
            return {"server": zone, "zone": zone, "dns_records": [],
                    "dns_job": dns_job["work_key"],
                    "reconcile_job": reconcile_job["work_key"],
                    "node_registrations": registrations,
                    "bootstrap_command": bootstrap_command(zone_id)}
        except ZoneDNSError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except (ValueError, KeyError, sqlite3.IntegrityError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/zones/{zone_id}/transition", deprecated=True)
    @app.post(prefix + "/api/v1/servers/{zone_id}/transition")
    async def transition_zone_role(zone_id: str, request: Request) -> dict[str, Any]:
        """Atomically prepare a new agent role before moving managed DNS."""
        principal = require_root_session(request)
        old = store.zone_connection(zone_id)
        if old is None:
            raise HTTPException(status_code=404, detail="zone not found")
        if str(old.get("lifecycle_state") or "active") != "active":
            raise HTTPException(status_code=409, detail="draining or retired zones cannot change roles")
        data = await request.json()
        role = str(data.get("role") or "")
        if role not in {"physical", "relay"}:
            raise HTTPException(status_code=400, detail="role must be server or relay")
        if role == old["role"]:
            return {"status": "unchanged", "server": old, "zone": old}
        reason = str(data.get("reason") or request.headers.get("x-o3-reason") or "").strip()
        if not reason:
            raise HTTPException(status_code=400, detail="reason is required")
        operation_id = store.start_operation(
            "zone.role-transition", trigger="operator", resource_id=zone_id,
            actor_id=str(principal.get("account_id") or "root"), actor_role="root",
            reason=reason,
        )
        job = store.enqueue_reconciliation(
            f"zone-role:{zone_id}", "zone.role-transition",
            scope_type="zone", scope_id=zone_id,
            trigger="operator.zone-role", priority=115,
            payload={**data, "zone_id": zone_id, "role": role,
                     "accepted_operation_id": operation_id},
            reason=reason,
            lane="node", exclusion_key=f"zone:{zone_id}",
        )
        return JSONResponse({"status": "accepted", "operation_id": operation_id,
                             "job": job, "server": old, "zone": old}, status_code=202)

    @app.get(prefix + "/api/v1/zones/{zone_id}/lifecycle", deprecated=True)
    @app.get(prefix + "/api/v1/servers/{zone_id}/lifecycle")
    def zone_lifecycle(zone_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        zone = store.zone_record(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        server = {key: value for key, value in zone.items() if key not in {
            "api_token", "bedrock_secret",
        }}
        return {"server": server, "zone": server,
                "dependencies": store.active_zone_dependencies(zone_id)}

    @app.post(prefix + "/api/v1/zones/{zone_id}/drain", deprecated=True)
    @app.post(prefix + "/api/v1/servers/{zone_id}/drain")
    def drain_zone(zone_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        zone = store.zone_record(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        state = str(zone.get("lifecycle_state") or "active")
        if state not in {"active", "draining"}:
            raise HTTPException(
                status_code=409, detail=f"zone is {state}; only active zones can drain",
            )
        alternatives = [
            item for item in store.routable_zone_connections()
            if str(item["zone_id"]) != zone_id and item["role"] == zone["role"]
        ]
        dependencies = store.active_zone_dependencies(zone_id)
        if (dependencies["assignments"] or dependencies["route_bindings"]) and not alternatives:
            raise HTTPException(
                status_code=409,
                detail=f"no active {zone['role']} zone can receive this zone's traffic",
            )
        zone = store.set_zone_lifecycle(
            zone_id, "draining", "Drain queued; existing paths remain available",
        )
        job = store.enqueue_reconciliation(
            f"zone-lifecycle:{zone_id}", "zone.drain", scope_type="zone",
            scope_id=zone_id, trigger="operator.zone.drain", priority=120,
            payload={"zone_id": zone_id}, reason=f"drain zone {zone_id}",
        )
        return {"status": "queued", "server": zone, "zone": zone, "job": job}

    @app.post(prefix + "/api/v1/zones/{zone_id}/retire", deprecated=True)
    @app.post(prefix + "/api/v1/servers/{zone_id}/retire")
    def retire_drained_zone(zone_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        zone = store.zone_record(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        state = str(zone.get("lifecycle_state") or "active")
        if state not in {"drained", "retiring"}:
            raise HTTPException(
                status_code=409,
                detail=f"zone is {state}; it must finish draining before retirement",
            )
        dependencies = store.active_zone_dependencies(zone_id)
        if dependencies["assignments"] or dependencies["route_bindings"]:
            raise HTTPException(status_code=409, detail="zone still has active route dependencies")
        if state == "drained" and zone.get("drained_at"):
            try:
                drained_for = time.time() - datetime.fromisoformat(
                    str(zone["drained_at"]).replace("Z", "+00:00")
                ).timestamp()
            except (TypeError, ValueError):
                drained_for = 0
            if drained_for < 120:
                raise HTTPException(
                    status_code=409,
                    detail=f"zone drain grace period has {max(1, round(120 - drained_for))} seconds remaining",
                )
        zone = store.set_zone_lifecycle(
            zone_id, state, "Retirement queued; runtime cleanup has not completed",
        )
        job = store.enqueue_reconciliation(
            f"zone-lifecycle:{zone_id}", "zone.retire", scope_type="zone",
            scope_id=zone_id, trigger="operator.zone.retire", priority=120,
            payload={"zone_id": zone_id}, reason=f"retire zone {zone_id}",
        )
        return {"status": "queued", "server": zone, "zone": zone, "job": job}

    @app.delete(prefix + "/api/v1/zones/{zone_id}", deprecated=True)
    @app.delete(prefix + "/api/v1/servers/{zone_id}")
    def remove_zone(zone_id: str, request: Request, confirm: str = "") -> dict[str, Any]:
        require_account_session(request)
        zone = store.zone_record(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        if confirm != zone_id:
            raise HTTPException(status_code=400, detail="confirm must exactly match the zone ID")
        state = str(zone.get("lifecycle_state") or "active")
        if state != "retired":
            raise HTTPException(
                status_code=409, detail=f"zone is {state}; drain and retire it before deletion",
            )
        dependencies = store.active_zone_dependencies(zone_id)
        if not dependencies["safe_to_delete"]:
            raise HTTPException(
                status_code=409,
                detail="zone still has active assignments, route bindings, or panel registrations",
            )
        try:
            deleted_records = zone_dns.delete(zone_id)
            store.delete_zone_operational_state(zone_id)
        except ZoneDNSError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return {"deleted": True, "dns_records_deleted": deleted_records,
                "historical_plans_preserved": True, "remote_state_preserved": True}

    @app.get(prefix + "/api/v1/zones/{zone_id}/bootstrap", deprecated=True)
    @app.get(prefix + "/api/v1/servers/{zone_id}/bootstrap")
    def zone_bootstrap(zone_id: str) -> dict[str, str]:
        if store.zone_connection(zone_id) is None:
            raise HTTPException(status_code=404, detail="zone not found")
        return {"command": bootstrap_command(zone_id)}

    @app.get(prefix + "/api/v1/zones/{zone_id}/upgrade", deprecated=True)
    @app.get(prefix + "/api/v1/servers/{zone_id}/upgrade")
    def zone_upgrade(zone_id: str) -> dict[str, str]:
        if store.zone_connection(zone_id) is None:
            raise HTTPException(status_code=404, detail="zone not found")
        return {"command": upgrade_command(zone_id)}

    @app.get(prefix + "/api/v1/zones/{zone_id}/bedrock/status", deprecated=True)
    @app.get(prefix + "/api/v1/servers/{zone_id}/bedrock/status")
    def bedrock_status(zone_id: str) -> dict[str, Any]:
        zone = store.zone_connection(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        try:
            value = bedrock.status(zone)
            store.save_bedrock_probe(zone_id, ok=True)
            return value
        except bedrock.BedrockError as exc:
            store.save_bedrock_probe(zone_id, ok=False, error=str(exc))
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/zones/{zone_id}/bedrock/exec", deprecated=True)
    @app.post(prefix + "/api/v1/servers/{zone_id}/bedrock/exec")
    async def bedrock_exec(zone_id: str, request: Request) -> dict[str, Any]:
        zone = store.zone_connection(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
            return await run_in_threadpool(bedrock.execute, zone, payload)
        except (ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except bedrock.BedrockError as exc:
            store.save_bedrock_probe(zone_id, ok=False, error=str(exc))
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/zones/{zone_id}/bedrock/file", deprecated=True)
    @app.get(prefix + "/api/v1/servers/{zone_id}/bedrock/file")
    async def bedrock_file_read(zone_id: str, path: str) -> Response:
        zone = store.zone_connection(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        try:
            body, headers = await run_in_threadpool(bedrock.read_file, zone, path)
        except bedrock.BedrockError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return Response(
            body, media_type="application/octet-stream",
            headers={key: value for key, value in headers.items()
                     if key.lower() in {"x-o3-sha256", "x-o3-mode"}},
        )

    @app.put(prefix + "/api/v1/zones/{zone_id}/bedrock/file", deprecated=True)
    @app.put(prefix + "/api/v1/servers/{zone_id}/bedrock/file")
    async def bedrock_file_write(zone_id: str, request: Request, path: str,
                                 mode: str = "0600") -> dict[str, Any]:
        zone = store.zone_connection(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        body = await request.body()
        if len(body) > 16 << 20:
            raise HTTPException(status_code=413, detail="file exceeds 16 MiB")
        try:
            return await run_in_threadpool(
                bedrock.write_file, zone, path, body,
                sha256=hashlib.sha256(body).hexdigest(), mode=mode,
            )
        except bedrock.BedrockError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.get(prefix + "/agent/assets/{asset}")
    def agent_asset(asset: str):
        allowed = {
            "o3-agent-linux-amd64": agent_dist_root / "o3-agent-linux-amd64",
            "o3-agent-linux-arm64": agent_dist_root / "o3-agent-linux-arm64",
            "install.sh": agent_install_root / "install.sh",
            "upgrade.sh": agent_install_root / "upgrade.sh",
            "99-o3-network.conf": agent_install_root / "99-o3-network.conf",
            "o3-agent.service": agent_install_root / "o3-agent.service",
            "o3-zram": agent_install_root / "o3-zram",
            "o3-zram.service": agent_install_root / "o3-zram.service",
            "docker-o3.conf": agent_install_root / "docker-o3.conf",
            "o3_bedrock.py": bedrock_root / "o3_bedrock.py",
            "o3-bedrock.service": bedrock_root / "o3-bedrock.service",
            "o3-bootstrap.service": bedrock_root / "o3-bootstrap.service",
        }
        path = allowed.get(asset)
        if path is None or not Path(path).is_file():
            raise HTTPException(status_code=404, detail="asset not found")
        return FileResponse(path, filename=asset, media_type="application/octet-stream")

    @app.get(prefix + "/agent/upgrade/{zone_id}", response_class=PlainTextResponse)
    def upgrade_agent(zone_id: str, request: Request,
                      release: str | None = None) -> str:
        zone = store.zone_connection(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not secrets.compare_digest(token, str(zone["api_token"])):
            raise HTTPException(status_code=401, detail="invalid bearer token")
        try:
            incarnations.validate(
                zone_id, identity_from_headers(request.headers, zone_id=zone_id),
            )
        except IncarnationError as exc:
            return JSONResponse(exc.detail, status_code=exc.status_code)
        try:
            current = current_agent_release()
            if release is not None and release != current["release"]:
                raise HTTPException(status_code=409, detail="agent release was superseded")
            return render_upgrade_launcher(zone_id)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post(prefix + "/agent/heartbeat/{zone_id}")
    async def agent_heartbeat(zone_id: str, request: Request) -> dict[str, Any]:
        zone = await run_in_threadpool(store.zone_connection, zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not secrets.compare_digest(token, str(zone["api_token"])):
            raise HTTPException(status_code=401, detail="invalid bearer token")
        try:
            payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid heartbeat payload") from exc
        identity = {
            "machine_id_hash": str(payload.get("machine_id_hash") or ""),
            "instance_id": str(payload.get("instance_id") or ""),
            "boot_id": str(payload.get("boot_id") or ""),
            "kernel_boot_id": str(payload.get("kernel_boot_id") or ""),
        }
        await run_in_threadpool(
            store.observe_agent_version, zone_id,
            str(payload.get("version") or ""),
            bool(payload.get("update_pending")),
            str(payload.get("update_error") or "") or None,
        )
        current_parsed = urllib.parse.urlsplit(str(zone["api_url"]))
        try:
            management_port = int(
                payload.get("management_port")
                or current_parsed.port
                or LEGACY_AGENT_API_PORT
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="invalid agent management port") from exc
        if management_port not in {LEGACY_AGENT_API_PORT, AGENT_API_PORT}:
            raise HTTPException(status_code=400, detail="unsupported agent management port")
        access = await run_in_threadpool(store.access_log_settings)
        def heartbeat_response(status: str, ipv4: str, **extra: Any) -> dict[str, Any]:
            response = {
                "status": status, "ipv4": ipv4, **extra,
                "access_logs": {
                    "enabled": bool(access["enabled"]),
                    "retention_hours": int(access["retention_hours"]),
                    "max_spool_bytes": int(access["agent_spool_bytes"]),
                    "batch_events": int(access["batch_events"]),
                    "flush_interval_seconds": int(access["flush_interval_seconds"]),
                    "upload_url": (
                        f"{settings.public_url}{prefix}/agent/access-logs/{zone_id}"
                    ),
                },
                "telemetry": {
                    "upload_url": (
                        f"{settings.public_url}{prefix}/agent/telemetry/{zone_id}"
                    ),
                    "interval_seconds": int(settings.telemetry_interval_seconds),
                    "max_spool_bytes": 32 * 1024 * 1024,
                },
            }
            try:
                response["agent_release"] = agent_update_payload(zone_id)
            except RuntimeError:
                # Development checkouts and the old replica in a blue/green
                # rollout may not have a release manifest yet.
                pass
            return response
        address = heartbeat_ipv4(request, fallback=_node_connect_ipv4(zone))
        try:
            incarnation_identity = identity_from_headers(
                request.headers, payload=payload, zone_id=zone_id,
            )
            incarnation = await run_in_threadpool(
                incarnations.observe, zone_id,
                incarnation_identity,
                source_ipv4=address, endpoint="heartbeat",
            )
        except IncarnationError as exc:
            return JSONResponse(exc.detail, status_code=exc.status_code)
        if incarnation.get("conflict"):
            # Observe/require rollout modes keep the legacy data plane alive,
            # but a conflicting clone must never be allowed to move the
            # management endpoint, identity, DNS, or route plan underneath the
            # pinned owner.
            return heartbeat_response(
                "incarnation_conflict_observed", address,
                management_port=management_port, incarnation=incarnation,
                operator_action_required=True,
            )
        incarnation_capable = incarnation_identity.capable
        if (not incarnation_capable
                and (not identity["machine_id_hash"] or not identity["instance_id"])):
            # Rolling upgrades leave older agents alive for a few minutes.
            # They may confirm their existing endpoint, but can never claim a
            # new IP without the durable identity fields.
            if address == _node_connect_ipv4(zone):
                return heartbeat_response(
                    "legacy", address, upgrade_required=True,
                    incarnation=incarnation,
                )
            raise HTTPException(status_code=409, detail="agent upgrade required before an IP move")
        if (not incarnation_capable and await run_in_threadpool(
            store.zone_identity_is_superseded,
            zone_id, identity["machine_id_hash"], identity["instance_id"],
        )):
            raise HTTPException(status_code=409, detail="this agent installation has been superseded")
        current = _node_connect_ipv4(zone)
        same_endpoint = address == current
        current_port = current_parsed.port or LEGACY_AGENT_API_PORT
        same_identity = incarnation_capable or (
            not zone.get("instance_id")
            or (zone.get("instance_id") == identity["instance_id"]
                and zone.get("machine_id_hash") == identity["machine_id_hash"])
        )
        if same_endpoint:
            event = "replacement" if zone.get("instance_id") and not same_identity else None
            if management_port != current_port:
                await run_in_threadpool(
                    apply_reported_endpoint,
                    zone_id, address, management_port, identity,
                )
                zone = await run_in_threadpool(store.zone_connection, zone_id) or zone
            await run_in_threadpool(
                store.observe_zone_identity, zone_id, ipv4=address,
                event_type=event, state="online",
                machine_id_hash=identity["machine_id_hash"],
                instance_id=identity["instance_id"], boot_id=identity["boot_id"],
            )
            if zone.get("role_mode") == "auto" and zone.get("role") == "auto":
                start_auto_classification(zone_id)
            return heartbeat_response(
                "current" if same_identity else "reinstalled", address,
                management_port=management_port, incarnation=incarnation,
            )
        if (not incarnation_capable and zone.get("instance_id")
                and not same_identity and zone.get("last_heartbeat_at")):
            try:
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(
                    str(zone["last_heartbeat_at"])
                )).total_seconds()
            except ValueError:
                age = 999
            if age < 90:
                raise HTTPException(status_code=409, detail="another agent identity is still active")
        job = await run_in_threadpool(
            store.enqueue_reconciliation,
            f"zone-ip:{zone_id}", "zone.ip-change", scope_type="zone",
            scope_id=zone_id, trigger="heartbeat",
            payload={
                "zone_id": zone_id, "address": address,
                "management_port": management_port, **identity,
            },
            reason=f"agent reported endpoint {address}", priority=100,
        )
        return heartbeat_response(
            "accepted", address, management_port=management_port,
            incarnation=incarnation, reconciliation={
                "work_key": job["work_key"], "status": job["status"],
                "generation": job["generation"],
            }
        )

    @app.post(prefix + "/agent/access-logs/{zone_id}")
    async def ingest_agent_access_logs(zone_id: str, request: Request) -> dict[str, Any]:
        zone = await run_in_threadpool(store.zone_connection, zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not secrets.compare_digest(token, str(zone["api_token"])):
            raise HTTPException(status_code=401, detail="invalid bearer token")
        try:
            content_length = int(request.headers.get("content-length", "0") or 0)
        except ValueError:
            raise HTTPException(status_code=400, detail="invalid content length")
        if content_length > 4 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="compressed batch is too large")
        chunks = bytearray()
        try:
            async for chunk in request.stream():
                chunks.extend(chunk)
                if len(chunks) > 4 * 1024 * 1024:
                    raise HTTPException(
                        status_code=413, detail="compressed batch is too large"
                    )
        except ClientDisconnect:
            # No acknowledgement means the durable agent spool retries this
            # batch.  Nothing has reached SQLite at this point.
            return JSONResponse(
                {"status": "client_disconnected", "accepted": 0},
                status_code=499,
            )
        body = bytes(chunks)
        try:
            if request.headers.get("content-encoding", "").lower() == "gzip":
                body = gzip.decompress(body)
            if len(body) > 16 * 1024 * 1024:
                raise ValueError("expanded batch is too large")
            payload = json.loads(body)
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid access-log batch") from exc
        if not isinstance(payload, dict) or int(payload.get("version") or 0) != 1:
            raise HTTPException(status_code=400, detail="unsupported access-log batch")
        if str(payload.get("node_id") or "") != zone_id:
            raise HTTPException(status_code=409, detail="batch node identity does not match endpoint")
        instance_id = str(payload.get("instance_id") or "")
        boot_id = str(payload.get("boot_id") or "")
        if not instance_id or not boot_id:
            raise HTTPException(status_code=400, detail="batch identity is incomplete")
        if zone.get("instance_id") and instance_id != str(zone["instance_id"]):
            raise HTTPException(status_code=409, detail="agent installation has been superseded")
        try:
            incarnation_check = await run_in_threadpool(
                incarnations.validate, zone_id,
                identity_from_headers(request.headers, payload=payload, zone_id=zone_id),
            )
        except IncarnationError as exc:
            return JSONResponse(exc.detail, status_code=exc.status_code)
        if incarnation_check.get("code") == "incarnation_conflict":
            return {
                "status": "incarnation_conflict_discarded", "accepted": 0,
                "duplicate": False,
                "ack_sequence": int(payload.get("last_sequence") or 0), "gap": None,
            }
        events = payload.get("events")
        if not isinstance(events, list) or not 1 <= len(events) <= 2000:
            raise HTTPException(status_code=400, detail="batch must contain 1–2000 events")
        access_settings = await run_in_threadpool(store.access_log_settings)
        if not access_settings["enabled"]:
            # Acknowledge and intentionally discard already-spooled batches so
            # disabling collection converges without retry storms on agents.
            return {
                "status": "disabled", "accepted": 0, "duplicate": False,
                "ack_sequence": int(payload.get("last_sequence") or 0), "gap": None,
            }
        now_ms = int(time.time() * 1000)
        clean = []
        try:
            for event in events:
                if not isinstance(event, dict):
                    raise ValueError("event is not an object")
                observed = int(event.get("observed_at_ms") or 0)
                if observed < now_ms - 8 * 24 * 3_600_000 or observed > now_ms + 5 * 60_000:
                    raise ValueError("event timestamp is outside the accepted window")
                destination_port = int(event.get("destination_port") or 0)
                if not 0 <= destination_port <= 65535:
                    raise ValueError("invalid destination port")
                source_port = int(event.get("source_port") or 0)
                public_port = int(event.get("public_port") or 0)
                translated_source_port = int(event.get("translated_source_port") or 0)
                if (not 0 <= source_port <= 65535 or not 0 <= public_port <= 65535
                        or not 0 <= translated_source_port <= 65535):
                    raise ValueError("invalid source or public port")
                clean.append({**event, "observed_at_ms": observed,
                              "source_port": source_port, "public_port": public_port,
                              "translated_source_port": translated_source_port,
                              "destination_port": destination_port})
            first_sequence = int(payload.get("first_sequence") or 0)
            last_sequence = int(payload.get("last_sequence") or 0)
            async with node_ingest_lock(zone_id=zone_id, telemetry=False):
                result = await run_in_threadpool(
                    store.ingest_access_log_batch,
                    zone_id, instance_id, boot_id, clean,
                    first_sequence, last_sequence, now_ms,
                )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"status": "accepted", **result}

    @app.post(prefix + "/agent/telemetry/{zone_id}")
    async def ingest_agent_telemetry(zone_id: str, request: Request) -> dict[str, Any]:
        zone_connection = await run_in_threadpool(store.zone_connection, zone_id)
        if zone_connection is None:
            raise HTTPException(status_code=404, detail="zone not found")
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not secrets.compare_digest(token, str(zone_connection["api_token"])):
            raise HTTPException(status_code=401, detail="invalid bearer token")
        try:
            content_length = int(request.headers.get("content-length", "0") or 0)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid content length") from exc
        if content_length > 2 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="compressed telemetry is too large")
        chunks = bytearray()
        try:
            async for chunk in request.stream():
                chunks.extend(chunk)
                if len(chunks) > 2 * 1024 * 1024:
                    raise HTTPException(status_code=413, detail="compressed telemetry is too large")
        except ClientDisconnect:
            return JSONResponse({"status": "client_disconnected"}, status_code=499)
        try:
            body = bytes(chunks)
            if request.headers.get("content-encoding", "").lower() == "gzip":
                body = gzip.decompress(body)
            if len(body) > 8 * 1024 * 1024:
                raise ValueError("expanded telemetry is too large")
            payload = json.loads(body)
            if not isinstance(payload, dict) or int(payload.get("version") or 0) != 1:
                raise ValueError("unsupported telemetry batch")
            if str(payload.get("node_id") or "") != zone_id:
                raise ValueError("telemetry node identity does not match endpoint")
            instance_id = str(payload.get("instance_id") or "")
            boot_id = str(payload.get("boot_id") or "")
            sequence = int(payload.get("sequence") or 0)
            captured_at_ms = int(payload.get("captured_at_ms") or 0)
            snapshot = payload.get("snapshot")
            if not instance_id or not boot_id or sequence < 1:
                raise ValueError("telemetry identity or sequence is incomplete")
            if zone_connection.get("instance_id") and instance_id != str(
                zone_connection["instance_id"]
            ):
                raise HTTPException(status_code=409, detail="agent installation has been superseded")
            try:
                incarnation_check = await run_in_threadpool(
                    incarnations.validate, zone_id,
                    identity_from_headers(
                        request.headers, payload=payload, zone_id=zone_id,
                    ),
                )
            except IncarnationError as exc:
                return JSONResponse(exc.detail, status_code=exc.status_code)
            if incarnation_check.get("code") == "incarnation_conflict":
                return {
                    "status": "incarnation_conflict_discarded",
                    "ack_sequence": sequence,
                }
            now_ms = int(time.time() * 1000)
            if captured_at_ms < now_ms - 8 * 24 * 3_600_000 or captured_at_ms > now_ms + 5 * 60_000:
                raise ValueError("telemetry timestamp is outside the accepted window")
            if not isinstance(snapshot, dict) or snapshot.get("schema") != "compact-snapshot-v1":
                raise ValueError("unsupported agent snapshot")
            control = snapshot.get("control") or {}
            observability = _normalize_observability(snapshot.get("observability") or {})
            access = control.get("access_logs") or {}
            _attach_access_log_health(observability.get("host") or {}, access)
            metering = snapshot.get("metering")
            if not isinstance(metering, dict) or not isinstance(metering.get("counters"), list):
                metering = None
            public = {
                key: value for key, value in zone_connection.items()
                if key not in {"api_token", "bedrock_secret"}
            }
            public.update({
                "zone_id": zone_id, "status": "connected",
                "generation": control.get("generation"),
                "plan_id": control.get("plan_id"),
                "containers": (observability.get("counts") or {}).get("desired_containers"),
                "routes": (observability.get("counts") or {}).get("routes"),
                "last_error": control.get("last_error"),
                "configuration_match": control.get("configuration_match"),
                "service_health": control.get("service_health"),
                "routing_map_health": control.get("routing_map_health"),
                "data_plane_health": control.get("data_plane_health"),
                "data_plane_checked": control.get("data_plane_checked"),
                "data_plane_failures": control.get("data_plane_failures") or [],
                "data_plane_failed_panels": control.get("data_plane_failed_panels") or [],
                "data_plane_repair_events": control.get("data_plane_repair_events") or [],
                "observability": observability, "access_logs": access,
                "telemetry_spool": control.get("telemetry_spool") or {},
                "capabilities": control.get("capabilities") or [],
                "incarnation": control.get("incarnation") or {},
                "network_optimizer": control.get("network_optimizer") or {},
                "metering": metering,
            })
            sample = TelemetryCollector._sample(public, captured_at_ms)
        except HTTPException:
            raise
        except (TypeError, ValueError, json.JSONDecodeError, gzip.BadGzipFile) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        async with node_ingest_lock(zone_id=zone_id, telemetry=True):
            result = await run_in_threadpool(
                store.ingest_agent_telemetry,
                zone_id=zone_id, instance_id=instance_id, boot_id=boot_id,
                sequence=sequence, captured_at_ms=captured_at_ms,
                zone=public, sample=sample,
            )
        telemetry.accept_pushed(public)
        for repair in control.get("data_plane_repair_events") or []:
            if not isinstance(repair, dict):
                continue
            phase = str(repair.get("phase") or "")
            if phase not in {"detected", "confirmed", "repairing", "recovered", "failed"}:
                continue
            await run_in_threadpool(
                store.record_agent_repair_transition, zone_id,
                int(repair.get("generation") or 0),
                str(repair.get("container") or "unknown"),
                str(repair.get("panel_id") or ""), phase,
                error=str(repair.get("error") or "") or None,
            )
        # A heartbeat is also a convergence signal. Never wait for the next
        # full-fleet audit when an agent acknowledges an older route plan or
        # when its mapped customer ports no longer terminate at Xray.
        latest_plan_id = await run_in_threadpool(store.latest_route_plan_id)
        reported_plan_id = int(control.get("plan_id") or 0)
        # Presence, rather than a non-zero value, is the rolling capability
        # signal. A newly upgraded agent initially reports plan_id=0 from its
        # legacy persisted state and must be reconciled immediately.
        stale_plan = bool(latest_plan_id and "plan_id" in control and
                          reported_plan_id != int(latest_plan_id))
        data_plane_failed = control.get("data_plane_health") is False
        lifecycle_active = str(
            zone_connection.get("lifecycle_state") or "active"
        ) == "active"
        carries_active_traffic = lifecycle_active and await run_in_threadpool(
            store.zone_has_active_assignments, zone_id,
        )
        if (not result.get("duplicate") and carries_active_traffic
                and (stale_plan or data_plane_failed)):
            reasons = []
            if stale_plan:
                reasons.append(
                    f"agent plan {reported_plan_id} is behind controller plan {latest_plan_id}"
                )
            if data_plane_failed:
                failed = control.get("data_plane_failures") or []
                reasons.append(f"{len(failed)} mapped data-plane listeners failed")
            await run_in_threadpool(
                store.enqueue_reconciliation,
                f"zone:{zone_id}", "zone.reconcile",
                scope_type="zone", scope_id=zone_id,
                trigger="agent.telemetry", priority=100,
                payload={
                    "zone_id": zone_id,
                    "force_node_refresh": bool(
                        data_plane_failed and zone_connection.get("role") == "physical"
                    ),
                },
                reason="; ".join(reasons),
            )
        return {"status": "accepted", **result}

    @app.get(prefix + "/agent/install/{zone_id}", response_class=PlainTextResponse)
    def install_agent(zone_id: str) -> str:
        zone = store.zone_connection(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail="zone not found")
        return render_agent_installer(zone)

    @app.post(prefix + "/agent/reconcile/{zone_id}")
    def bootstrap_reconcile(zone_id: str) -> dict[str, Any]:
        if store.zone_connection(zone_id) is None:
            raise HTTPException(status_code=404, detail=f"zone not found: {zone_id}")
        job = store.enqueue_reconciliation(
            f"zone:{zone_id}", "zone.reconcile", scope_type="zone",
            scope_id=zone_id, trigger="agent.bootstrap", priority=110,
            payload={"zone_id": zone_id, "force_node_refresh": True},
            reason="agent requested initial desired state", max_attempts=10,
        )
        return {"status": "accepted", "work_key": job["work_key"],
                "generation": job["generation"], "zone_id": zone_id}

    @app.post(prefix + "/api/v1/scan")
    def scan() -> dict[str, Any]:
        # A full operator scan is an intent, not a global lock.  Enqueue each
        # panel independently so a slow upstream cannot stall the rest of the
        # fleet or collide with a client-creation burst.
        operation_id = store.start_operation("inventory.scan", trigger="operator")
        jobs = []
        for panel in store.panel_configs():
            job = enqueue_panel_scan(
                panel.id, trigger="operator.full-scan",
                reason="operator requested full inventory scan", priority=110,
            )
            jobs.append({"panel_id": panel.id, "work_key": job["work_key"],
                         "generation": job["generation"]})
        result = {"operation_id": operation_id, "status": "accepted", "jobs": jobs}
        store.finish_operation(operation_id, "succeeded", result=result)
        return result

    @app.post(prefix + "/api/v1/panels/{panel_id}/scan")
    def scan_panel(panel_id: str) -> dict[str, Any]:
        if store.panel_config(panel_id) is None:
            raise HTTPException(status_code=404, detail="panel not found")
        job = enqueue_panel_scan(
            panel_id, trigger="operator", reason="operator requested panel scan",
            # An explicit operator repair must run ahead of telemetry-driven
            # edge maintenance. Automated fingerprint scans retain their
            # lower priority and receive the queue's age-based fairness.
            priority=110,
        )
        return {
            "status": "accepted", "work_key": job["work_key"],
            "generation": job["generation"], "panel_id": panel_id,
        }

    @app.post(prefix + "/api/v1/maintenance")
    def run_maintenance() -> dict[str, Any]:
        return maintenance_once(force_deep=True)

    @app.get(prefix + "/api/v1/panels")
    def panels(request: Request) -> dict[str, Any]:
        rows = store.panel_registry()
        allowed = scoped_panel_ids(request)
        if allowed is not None:
            rows = filter_panel_rows(rows, allowed)
        return {"panels": rows}

    @app.get(prefix + "/api/v1/panels/{panel_id}/contract")
    def panel_contract(panel_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        config = store.panel_config(panel_id)
        if config is None:
            raise HTTPException(status_code=404, detail="panel not found")
        return build_panel_contract(config, store.latest_panel_snapshot(panel_id))

    def panel_monitoring_current_resource(panel_id: str,
                                          config_id: str | None = None) -> dict[str, Any]:
        radar = store.radar_panel_monitoring(panel_id)
        zones = {
            str(zone.get("zone_id") or ""): zone for zone in store.zones()
            if zone.get("zone_id")
        }
        radar_items = [
            {**row, "edge": _monitoring_edge_details(row, zones)}
            for row in radar.get("configurations") or []
            if not config_id or str(row.get("config_id") or "") == config_id
        ]
        if radar_items:
            return {
                "resource": "monitoring", "panel_id": panel_id,
                "source": "radar", "generated_at_ms": radar.get("generated_at_ms"),
                "operators": radar.get("operators") or [],
                "summary": radar.get("summary") or {},
                "current": {
                    "panel_id": panel_id,
                    "monitoring_state": "healthy" if all(
                        int((row.get("summary") or {}).get("failing") or 0) == 0
                        for row in radar_items
                    ) else "attention",
                    "checked_at_ms": max((
                        int(sample.get("checked_at_ms") or 0)
                        for row in radar_items
                        for sample in (row.get("operators") or {}).values()
                    ), default=0) or None,
                    "source": "radar",
                },
                "items": radar_items, "total": len(radar_items),
                "offset": 0, "limit": len(radar_items),
            }
        current = next((
            row for row in store.probe_observability().get("subscription_panels", [])
            if str(row.get("panel_id") or "") == panel_id
        ), None)
        zones = {
            str(zone.get("zone_id") or ""): zone for zone in store.zones()
            if zone.get("zone_id")
        }
        rows = []
        for retained in (current or {}).get("results") or []:
            if config_id and str(retained.get("config_id") or "") != config_id:
                continue
            row = dict(retained)
            row["edge"] = _monitoring_edge_details(row, zones)
            rows.append(row)
        return {
            "resource": "monitoring", "panel_id": panel_id,
            "current": current, "items": rows, "total": len(rows),
            "offset": 0, "limit": len(rows),
        }

    def panel_monitoring_history_resource(panel_id: str, range_name: str = "7d",
                                          compact: bool = False,
                                          config_id: str | None = None) -> dict[str, Any]:
        ranges = {
            "1h": 3_600_000, "3h": 3 * 3_600_000,
            "6h": 6 * 3_600_000, "12h": 12 * 3_600_000,
            "24h": 86_400_000, "7d": 7 * 86_400_000,
            "30d": 30 * 86_400_000, "90d": 90 * 86_400_000,
            "365d": 365 * 86_400_000,
        }
        if range_name not in ranges:
            raise HTTPException(
                status_code=400,
                detail="range must be 1h, 3h, 6h, 12h, 24h, 7d, 30d, 90d, or 365d",
            )
        history = store.probe_subscription_history(
            range_ms=ranges[range_name], panel_id=panel_id,
            config_id=config_id, compact=compact,
        )
        return {
            "resource": "monitoring-history", "panel_id": panel_id,
            "history": history,
        }

    def panel_monitoring_resource(panel_id: str, range_name: str = "7d",
                                  compact: bool = True,
                                  config_id: str | None = None) -> dict[str, Any]:
        # Compatibility response for older control clients. New clients use
        # the independently cacheable current/history endpoints below.
        value = panel_monitoring_current_resource(panel_id, config_id)
        value.update(panel_monitoring_history_resource(
            panel_id, range_name, compact, config_id,
        ))
        value["resource"] = "monitoring"
        return value

    def monitoring_template_key(account_id: str, panel_id: str) -> str:
        return f"monitoring_view_template:{account_id}:{panel_id}"

    def monitoring_share_key(account_id: str, panel_id: str) -> str:
        return f"monitoring_view_share:{account_id}:{panel_id}"

    def monitoring_share_lookup_key(token: str) -> str:
        digest = hashlib.sha256(token.encode()).hexdigest()
        return f"monitoring_view_share_token:{digest}"

    def monitoring_share_payload(token: str) -> dict[str, Any]:
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,96}", token):
            raise HTTPException(status_code=404, detail="monitoring share not found")
        value = store.controller_setting(monitoring_share_lookup_key(token), None)
        if not isinstance(value, dict) or not value.get("enabled"):
            raise HTTPException(status_code=404, detail="monitoring share not found")
        panel_id = str(value.get("panel_id") or "")
        if store.panel_config(panel_id) is None:
            raise HTTPException(status_code=404, detail="panel not found")
        return value

    def monitoring_template_principal(panel_id: str, request: Request) -> dict[str, Any]:
        principal = require_account_session(request)
        if store.panel_config(panel_id) is None:
            raise HTTPException(status_code=404, detail="panel not found")
        if principal.get("role") != "root" and panel_id not in set(
            principal.get("panel_ids") or []
        ):
            raise HTTPException(status_code=403, detail="account is not authorized for this panel")
        return principal

    @app.get(prefix + "/api/v1/panels/{panel_id}/monitoring")
    def panel_monitoring(panel_id: str, request: Request, range: str = "7d",
                         compact: bool = True,
                         config_id: str | None = None) -> dict[str, Any]:
        monitoring_template_principal(panel_id, request)
        if config_id is not None:
            config_id = config_id.strip()
            if (not config_id or len(config_id) > 128 or
                    any(ord(character) < 32 or ord(character) == 127
                        for character in config_id)):
                raise HTTPException(status_code=400, detail="invalid configuration id")
        return panel_monitoring_resource(panel_id, range, compact, config_id)

    @app.get(prefix + "/api/v1/panels/{panel_id}/monitoring/current")
    def panel_monitoring_current(panel_id: str, request: Request,
                                 config_id: str | None = None) -> dict[str, Any]:
        monitoring_template_principal(panel_id, request)
        return panel_monitoring_current_resource(panel_id, config_id)

    @app.get(prefix + "/api/v1/panels/{panel_id}/monitoring/history")
    def panel_monitoring_history(panel_id: str, request: Request, range: str = "24h",
                                 compact: bool = False,
                                 config_id: str | None = None) -> dict[str, Any]:
        monitoring_template_principal(panel_id, request)
        return panel_monitoring_history_resource(panel_id, range, compact, config_id)

    @app.get(prefix + "/api/v1/panels/{panel_id}/monitoring-template")
    def panel_monitoring_template(panel_id: str, request: Request) -> JSONResponse:
        principal = monitoring_template_principal(panel_id, request)
        value = store.controller_setting(
            monitoring_template_key(str(principal["account_id"]), panel_id), None,
        )
        payload = value if isinstance(value, dict) else {}
        document = (
            str(payload.get("template") or "")
            if payload.get("format") == "document-v1" else ""
        )
        legacy_html = "" if document else str(payload.get("html") or "")
        legacy_css = "" if document else str(payload.get("css") or "")
        return JSONResponse({
            "panel_id": panel_id,
            "customized": bool(payload),
            "format": "document-v1" if document else "card-v0",
            "template": document,
            "html": legacy_html,
            "css": legacy_css,
            "updated_at": payload.get("updated_at"),
        }, headers={"Cache-Control": "no-store"})

    @app.get(prefix + "/api/v1/panels/{panel_id}/monitoring-share")
    def panel_monitoring_share(panel_id: str, request: Request) -> JSONResponse:
        principal = monitoring_template_principal(panel_id, request)
        value = store.controller_setting(
            monitoring_share_key(str(principal["account_id"]), panel_id), None,
        )
        payload = value if isinstance(value, dict) else {}
        return JSONResponse(payload or {"panel_id": panel_id, "enabled": False},
                            headers={"Cache-Control": "no-store"})

    @app.post(prefix + "/api/v1/panels/{panel_id}/monitoring-share")
    def rotate_panel_monitoring_share(panel_id: str, request: Request) -> JSONResponse:
        principal = monitoring_template_principal(panel_id, request)
        account_id = str(principal["account_id"])
        template = store.controller_setting(monitoring_template_key(account_id, panel_id), None)
        if not isinstance(template, dict) or template.get("format") != "document-v1":
            raise HTTPException(status_code=409, detail="save Monitoring HTML before enabling PNG sharing")
        setting_key = monitoring_share_key(account_id, panel_id)
        previous = store.controller_setting(setting_key, None)
        if isinstance(previous, dict) and previous.get("token"):
            store.delete_controller_setting(monitoring_share_lookup_key(str(previous["token"])))
        token = secrets.token_urlsafe(32)
        base = settings.public_url.rstrip("/")
        value = {
            "panel_id": panel_id, "account_id": account_id, "enabled": True,
            "token": token,
            "html_url": f"{base}/public/monitoring/{token}",
            "png_url": f"{base}/public/monitoring/{token}.png",
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        store.save_controller_setting(setting_key, value)
        store.save_controller_setting(monitoring_share_lookup_key(token), {
            "panel_id": panel_id, "account_id": account_id, "enabled": True,
        })
        return JSONResponse(value, headers={"Cache-Control": "no-store"})

    @app.delete(prefix + "/api/v1/panels/{panel_id}/monitoring-share")
    def revoke_panel_monitoring_share(panel_id: str, request: Request) -> JSONResponse:
        principal = monitoring_template_principal(panel_id, request)
        key = monitoring_share_key(str(principal["account_id"]), panel_id)
        previous = store.controller_setting(key, None)
        if isinstance(previous, dict) and previous.get("token"):
            store.delete_controller_setting(monitoring_share_lookup_key(str(previous["token"])))
        store.delete_controller_setting(key)
        return JSONResponse({"panel_id": panel_id, "enabled": False},
                            headers={"Cache-Control": "no-store"})

    def public_monitoring_document(token: str) -> str:
        share = monitoring_share_payload(token)
        panel_id = str(share["panel_id"])
        template = store.controller_setting(
            monitoring_template_key(str(share["account_id"]), panel_id), None,
        )
        if not isinstance(template, dict) or template.get("format") != "document-v1":
            raise HTTPException(status_code=409, detail="monitoring template is unavailable")
        resource = panel_monitoring_current_resource(panel_id)
        panel = next((row for row in store.panel_registry()
                      if str(row.get("panel_id") or row.get("id")) == panel_id),
                     {"panel_id": panel_id})
        return render_monitoring_html(
            str(template.get("template") or ""), panel,
            resource.get("current") or {}, resource.get("items") or [],
        )

    monitoring_png_cache: dict[tuple[str, int | None, int | None], tuple[float, bytes]] = {}
    monitoring_png_lock = threading.Lock()

    def render_public_monitoring_png(token: str, document: str,
                                     width: int | None, height: int | None) -> bytes:
        now = time.monotonic()
        cache_key = (token, width, height)
        cached = monitoring_png_cache.get(cache_key)
        if cached and now - cached[0] < 30:
            return cached[1]
        with monitoring_png_lock:
            cached = monitoring_png_cache.get(cache_key)
            if cached and time.monotonic() - cached[0] < 30:
                return cached[1]
            png = screenshot_monitoring_html(document, width=width, height=height)
            if len(monitoring_png_cache) >= 64:
                oldest = min(monitoring_png_cache, key=lambda key: monitoring_png_cache[key][0])
                monitoring_png_cache.pop(oldest, None)
            monitoring_png_cache[cache_key] = (time.monotonic(), png)
            return png

    @app.get("/public/monitoring/{token}.png")
    async def public_monitoring_png(
        token: str,
        width: int | None = Query(default=None, ge=320, le=3840),
        height: int | None = Query(default=None, ge=240, le=2160),
    ) -> Response:
        document = public_monitoring_document(token)
        try:
            png = await run_in_threadpool(
                render_public_monitoring_png, token, document, width, height,
            )
        except Exception as exc:
            logger.exception("monitoring PNG rendering failed")
            raise HTTPException(status_code=503, detail="monitoring PNG rendering failed") from exc
        return Response(png, media_type="image/png", headers={
            "Cache-Control": "public, max-age=30, stale-if-error=300",
            "Content-Disposition": 'inline; filename="monitoring.png"',
        })

    @app.get("/public/monitoring/{token}")
    def public_monitoring_html(token: str) -> Response:
        return Response(public_monitoring_document(token), media_type="text/html", headers={
            "Cache-Control": "public, max-age=30, stale-if-error=300",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:",
        })

    @app.api_route(
        "/public/{compatibility_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    )
    def unsupported_public_compatibility(compatibility_path: str) -> JSONResponse:
        return JSONResponse(
            {"ok": False, "error": "unsupported_public_endpoint",
             "path": f"/public/{compatibility_path}"},
            status_code=404, headers={"Cache-Control": "no-store"},
        )

    @app.put(prefix + "/api/v1/panels/{panel_id}/monitoring-template")
    async def save_panel_monitoring_template(panel_id: str, request: Request) -> JSONResponse:
        principal = monitoring_template_principal(panel_id, request)
        data = await request.json()
        setting_key = monitoring_template_key(str(principal["account_id"]), panel_id)
        requested_format = str(data.get("format") or "").strip().lower()
        document = str(data.get("template") or "")
        if requested_format == "document-v1" or document:
            if requested_format not in {"", "document-v1"}:
                raise HTTPException(status_code=400, detail="unsupported monitoring template format")
            if not document.strip():
                raise HTTPException(status_code=400, detail="monitoring HTML is required")
            if len(document.encode("utf-8")) > 65_536:
                raise HTTPException(status_code=400, detail="monitoring HTML exceeds 64 KiB")
            if "{{#items}}" not in document or "{{/items}}" not in document:
                raise HTTPException(
                    status_code=400,
                    detail="monitoring HTML requires an {{#items}}…{{/items}} block",
                )
            if re.search(
                r"<\s*(script|iframe|frame|object|embed|base|form|link)\b",
                document, re.IGNORECASE,
            ):
                raise HTTPException(
                    status_code=400,
                    detail="active or externally loaded HTML elements are not supported",
                )
            if re.search(r"\s(?:on[a-z]+|srcdoc|action|formaction)\s*=", document, re.IGNORECASE):
                raise HTTPException(status_code=400, detail="active HTML attributes are not supported")
            if re.search(
                r"@import|url\s*\(\s*['\"]?(?:https?:|//)|(?:src|href)\s*=\s*['\"]\s*(?:https?:|//)",
                document, re.IGNORECASE,
            ):
                raise HTTPException(status_code=400, detail="external template resources are not supported")
            value = {
                "format": "document-v1", "template": document,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        else:
            # Keep old clients functional during rolling deployment. Once an
            # account upgrades a template to document-v1, an old client may
            # not silently downgrade and overwrite the complete file.
            existing = store.controller_setting(setting_key, {})
            if isinstance(existing, dict) and existing.get("format") == "document-v1":
                raise HTTPException(status_code=409, detail="monitoring template uses document-v1")
            html = str(data.get("html") or "")
            css = str(data.get("css") or "")
            if not html.strip():
                raise HTTPException(status_code=400, detail="template HTML is required")
            if len(html.encode("utf-8")) > 32_768:
                raise HTTPException(status_code=400, detail="template HTML exceeds 32 KiB")
            if len(css.encode("utf-8")) > 32_768:
                raise HTTPException(status_code=400, detail="template CSS exceeds 32 KiB")
            if re.search(r"<\s*(script|iframe|object|embed|base)\b", html, re.IGNORECASE):
                raise HTTPException(
                    status_code=400,
                    detail="script, iframe, object, embed, and base elements are not supported",
                )
            value = {
                "format": "card-v0", "html": html, "css": css,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        store.save_controller_setting(
            setting_key, value,
        )
        return JSONResponse({
            "panel_id": panel_id, "customized": True,
            "html": "" if value["format"] == "document-v1" else value["html"],
            "css": "" if value["format"] == "document-v1" else value["css"],
            **value,
        }, headers={"Cache-Control": "no-store"})

    @app.delete(prefix + "/api/v1/panels/{panel_id}/monitoring-template")
    def reset_panel_monitoring_template(panel_id: str, request: Request) -> JSONResponse:
        principal = monitoring_template_principal(panel_id, request)
        store.delete_controller_setting(
            monitoring_template_key(str(principal["account_id"]), panel_id),
        )
        return JSONResponse({
            "panel_id": panel_id, "customized": False, "format": "card-v0",
            "template": "", "html": "", "css": "",
            "updated_at": None,
        }, headers={"Cache-Control": "no-store"})

    @app.get(prefix + "/api/v1/panels/{panel_id}/resources/{resource}")
    async def panel_resource(panel_id: str, resource: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        config = store.panel_config(panel_id)
        if config is None:
            raise HTTPException(status_code=404, detail="panel not found")
        contract = build_panel_contract(config, store.latest_panel_snapshot(panel_id))
        resource_contract = next(
            (item for item in contract.get("resources", []) if item.get("id") == resource),
            None,
        )
        if resource_contract is None or resource_contract.get("access") == "unavailable":
            raise HTTPException(
                status_code=403,
                detail=(resource_contract or {}).get("reason") or "resource is unavailable",
            )
        # Monitoring is controller-owned probe data. Never forward this
        # resource to an upstream panel adapter: those APIs do not implement
        # it, and a slow panel must not delay health visibility.
        if resource == "monitoring":
            return panel_monitoring_resource(
                panel_id, request.query_params.get("range", "7d"),
                request.query_params.get("compact", "true").lower()
                not in {"0", "false", "no"},
            )
        if resource in {"routing", "nodes", "inbounds"}:
            try:
                result = retained_inventory.list_resource(
                    panel_id, resource,
                    {key: value for key, value in request.query_params.items()},
                )
            except (TypeError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            result["adapter"] = contract.get("adapter")
            return result
        query = {key: value for key, value in request.query_params.items()}
        try:
            result = await run_in_threadpool(
                PanelResourceAdapter(
                    panel_client(config), str(contract.get("adapter") or "unknown")
                ).list_resource,
                resource, query,
            )
            return result
        except (PanelError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/panels/{panel_id}/actions")
    async def panel_batch_action(panel_id: str, request: Request) -> dict[str, Any]:
        require_account_session(request)
        config = store.panel_config(panel_id)
        if config is None:
            raise HTTPException(status_code=404, detail="panel not found")
        try:
            data = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid action request") from exc
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="action request must be an object")
        resource = str(data.get("resource") or "").strip()
        operation = str(data.get("action") or "").strip()
        ids = data.get("ids")
        params = data.get("params") or {}
        if not resource or not operation or not isinstance(ids, list) or not isinstance(params, dict):
            raise HTTPException(status_code=400, detail="resource, action and ids are required")
        contract = build_panel_contract(config, store.latest_panel_snapshot(panel_id))
        action_id = f"{resource}.{operation}"
        action_contract = next(
            (item for item in contract.get("actions", []) if item.get("id") == action_id),
            None,
        )
        if not action_contract or action_contract.get("authority") != "upstream" or not action_contract.get("enabled"):
            raise HTTPException(
                status_code=403,
                detail=(action_contract or {}).get("reason") or "panel action is not authorized",
            )
        request_id = str(
            request.headers.get("idempotency-key")
            or request.headers.get("x-request-id")
            or secrets.token_hex(16)
        ).strip()
        if len(request_id) > 128:
            raise HTTPException(status_code=400, detail="idempotency key is too long")
        job = store.enqueue_reconciliation(
            f"panel-action:{panel_id}:{request_id}", "panel.action",
            scope_type="panel", scope_id=panel_id, trigger="operator",
            priority=105, max_attempts=3,
            payload={
                "panel_id": panel_id, "resource": resource, "action": operation,
                "ids": ids, "params": params,
            },
            reason=f"operator requested {resource}.{operation}",
        )
        return JSONResponse(
            {
                "status": "accepted", "panel_id": panel_id,
                "resource": resource, "action": operation,
                "requested": len(ids), "work_key": job["work_key"],
                "generation": job["generation"],
            },
            status_code=202,
        )

    @app.post(prefix + "/api/v1/panels/{panel_id}/test")
    async def test_panel_connection(panel_id: str) -> dict[str, Any]:
        """Verify the configured endpoint and credentials without scanning it."""
        config = store.panel_config(panel_id)
        if config is None:
            raise HTTPException(status_code=404, detail="panel not found")
        started = time.monotonic()

        def check() -> None:
            client = panel_client(config)
            client.authenticate()
            # Token-based managed panels do not perform I/O during
            # authenticate(), so read one small protected resource as proof.
            if config.panel_type == "xui":
                client.get("/panel/api/inbounds/list")
            else:
                client.get("/api/admin")

        try:
            await run_in_threadpool(check)
        except PanelError as exc:
            return {
                "panel_id": panel_id, "ok": False,
                "latency_ms": round((time.monotonic() - started) * 1000),
                "error": str(exc), "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        return {
            "panel_id": panel_id, "ok": True, "reachable": True,
            "credentials_valid": True,
            "latency_ms": round((time.monotonic() - started) * 1000),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    @app.get(prefix + "/api/v1/topology/cells")
    def topology_cells() -> dict[str, Any]:
        return {"cells": store.topology_cells()}

    @app.put(prefix + "/api/v1/topology/cells/{cell_id}/cluster-priorities")
    async def update_cluster_priorities(cell_id: str, request: Request) -> dict[str, Any]:
        try:
            payload = await request.json()
            priorities = payload.get("priorities") if isinstance(payload, dict) else None
            if not isinstance(priorities, dict):
                raise ValueError("priorities must be an object")
            cells = store.set_cluster_priorities(cell_id, priorities)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="cell not found") from exc
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"cells": cells}

    @app.get(prefix + "/api/v1/panels/{panel_id}/access-activity")
    def panel_access_activity(panel_id: str, request: Request,
                              hours: int = 1, limit: int = 200) -> dict[str, Any]:
        require_account_session(request)
        panel = store.panel_config(panel_id)
        if panel is None:
            raise HTTPException(status_code=404, detail="panel not found")
        settings_value = store.access_log_settings()
        retention_hours = int(settings_value["retention_hours"])
        if hours not in (1, 6, 24):
            raise HTTPException(status_code=400, detail="hours must be 1, 6, or 24")
        hours = min(hours, retention_hours)
        if limit < 1 or limit > 500:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
        generated_at_ms = int(time.time() * 1000)
        value = store.panel_access_activity(
            panel_id, since_ms=generated_at_ms - hours * 3_600_000, limit=limit,
        )
        value.update({
            "generated_at_ms": generated_at_ms,
            "hours": hours,
            "retention_hours": retention_hours,
            "coverage": {
                "xray_access": bool(settings_value["enabled"]),
                "edge_nat": int(value["summary"].get("edge_attempts") or 0) > 0,
                "hop_tuples": int(value["hop_summary"].get("observations") or 0) > 0,
                "attribution": "hop-tuples" if int(value["hop_summary"].get("observations") or 0) > 0 else ("xray-and-edge" if int(value["summary"].get("edge_attempts") or 0) > 0 else "xray-only"),
            },
        })
        return value

    @app.post(prefix + "/api/v1/versions/process")
    def process_versions() -> dict[str, Any]:
        with version_lock:
            return versioning.process_due()

    @app.post(prefix + "/api/v1/panels")
    async def add_panel(request: Request) -> dict[str, Any]:
        data = await request.json()
        for field in ("id", "name", "base_url"):
            if not data.get(field):
                raise HTTPException(status_code=400, detail=f"{field} is required")
        try:
            panel = store.upsert_panel(data)
            job = enqueue_panel_scan(
                str(panel["panel_id"]), trigger="panel.created",
                reason="panel connection created", priority=80,
            )
            return {"panel": panel, "scan_job": job["work_key"]}
        except (ValueError, KeyError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put(prefix + "/api/v1/panels/{panel_id}")
    async def edit_panel(panel_id: str, request: Request) -> dict[str, Any]:
        data = await request.json()
        try:
            previous = store.panel_config(panel_id)
            panel = store.upsert_panel(data, panel_id)
            job = enqueue_panel_scan(
                panel_id, trigger="panel.updated",
                reason="panel connection updated", priority=80,
            )
            reconcile_jobs = []
            route_job = None
            previous_zones = set(previous.xui_node_zone_ids or ()) if previous else set()
            selected_zones = set(panel.get("xui_node_zone_ids") or [])
            migration_changed = bool(previous) and (
                previous.xui_node_mode != panel.get("xui_node_mode")
                or previous_zones != selected_zones
            )
            if panel.get("panel_type") == "xui" and migration_changed:
                for zone_id in sorted(previous_zones | selected_zones):
                    reconcile_jobs.append(store.enqueue_reconciliation(
                        f"zone:{zone_id}", "zone.reconcile", scope_type="zone",
                        scope_id=zone_id, trigger="panel.xui-migration", priority=75,
                        # Registration hashes already detect newly added or
                        # removed native workers. Refreshing every unrelated
                        # panel node here makes a scoped migration slower than
                        # the dirty-signal interval and can starve promotion.
                        payload={"zone_id": zone_id, "force_node_refresh": False},
                        reason=f"3x-ui worker placement changed for {panel_id}",
                        depends_on=[job["work_key"]],
                    )["work_key"])
                # The panel inventory fingerprint intentionally tracks only
                # subscription-facing values. A native/external mode change
                # can leave every host and inbound byte-identical while still
                # changing the backend destination. Queue the scoped routing
                # workflow explicitly after worker placement has converged so
                # it stages, verifies and promotes the new backend plan.
                route_job = store.enqueue_reconciliation(
                    f"panel-inventory:{panel_id}", "panel.inventory",
                    scope_type="panel", scope_id=panel_id,
                    trigger="panel.xui-migration", priority=70,
                    payload={"panel_id": panel_id},
                    reason=f"3x-ui backend mode changed for {panel_id}",
                    depends_on=reconcile_jobs or [job["work_key"]],
                )["work_key"]
            return {"panel": panel, "scan_job": job["work_key"],
                    "reconcile_jobs": reconcile_jobs, "route_job": route_job}
        except (ValueError, KeyError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/panels/{panel_id}/reveal-proxy")
    def reveal_panel_proxy(panel_id: str, request: Request) -> JSONResponse:
        principal = require_root_session(request)
        reason = str(request.headers.get("x-o3-reason") or "").strip()
        if not reason:
            raise HTTPException(status_code=400, detail="a reveal reason is required")
        try:
            proxy_url = store.panel_proxy_url(panel_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="panel not found") from exc
        store.record_audit_event(
            actor_id=str(principal.get("account_id") or "root"), actor_role="root",
            action="secret.reveal", resource_type="panel_proxy",
            resource_id=panel_id, reason=reason,
        )
        return JSONResponse({"proxy_url": proxy_url}, headers={"Cache-Control": "no-store, private", "Pragma": "no-cache"})

    @app.post(prefix + "/api/v1/panels/{panel_id}/reveal-credentials")
    def reveal_panel_credentials(panel_id: str, request: Request) -> JSONResponse:
        # Assigned accounts may operate panel resources, but upstream panel
        # credentials remain root-only administrative material.
        principal = require_root_session(request)
        reason = str(request.headers.get("x-o3-reason") or "").strip()
        if not reason:
            raise HTTPException(status_code=400, detail="a reveal reason is required")
        try:
            credentials = store.panel_credentials(panel_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="panel not found") from exc
        store.record_audit_event(
            actor_id=str(principal.get("account_id") or "root"), actor_role="root",
            action="secret.reveal", resource_type="panel_credentials",
            resource_id=panel_id, reason=reason,
        )
        return JSONResponse(credentials, headers={"Cache-Control": "no-store, private", "Pragma": "no-cache"})

    @app.put(prefix + "/api/v1/panels/{panel_id}/version-host")
    async def set_panel_version_host(panel_id: str, request: Request) -> dict[str, Any]:
        data = await request.json()
        try:
            panel = store.set_version_host(panel_id, data.get("host_id"))
            sync = versioning.synchronize_target(panel_id)
            refreshed = next(
                (row for row in store.panel_registry() if row["panel_id"] == panel_id),
                panel,
            )
            return {"panel": refreshed, "synchronization": sync}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="panel not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"revision target was saved but could not be synchronized: {exc}",
            ) from exc

    @app.post(prefix + "/api/v1/panels/{panel_id}/version-bump", status_code=202)
    def bump_panel_version_now(panel_id: str) -> dict[str, Any]:
        panel = next(
            (row for row in store.panel_registry() if row["panel_id"] == panel_id),
            None,
        )
        if panel is None:
            raise HTTPException(status_code=404, detail="panel not found")
        if not panel.get("version_host_id"):
            raise HTTPException(status_code=400, detail="configure a subscription revision host first")
        # This used to synchronously acquire the global inventory lock and
        # call the panel API from the request thread.  It is now an ordered,
        # durable chain: the scan gets the fresh source of truth, then the
        # revision job runs in the panel lane.  Repeated clicks coalesce.
        scan_job = enqueue_panel_scan(
            panel_id, trigger="operator.version-bump",
            reason="operator requested a fresh subscription revision",
            priority=115,
        )
        version_job = store.enqueue_reconciliation(
            f"panel-version-bump:{panel_id}", "panel.version-bump",
            scope_type="panel", scope_id=panel_id,
            trigger="operator.version-bump", priority=114,
            payload={"panel_id": panel_id, "scan_work_key": scan_job["work_key"]},
            reason="operator requested an immediate subscription revision",
            depends_on=[str(scan_job["work_key"])],
        )
        return {
            "accepted": True,
            "panel_id": panel_id,
            "scan_job": scan_job["work_key"],
            "version_job": version_job["work_key"],
        }

    @app.get(prefix + "/api/v1/panels/{panel_id}/notifications")
    def panel_notifications(panel_id: str) -> dict[str, Any]:
        if store.panel_config(panel_id) is None:
            raise HTTPException(status_code=404, detail="panel not found")
        return {
            "destinations": store.notification_destinations(panel_id),
            "logs": store.notification_delivery_logs(panel_id),
        }

    @app.post(prefix + "/api/v1/panels/{panel_id}/notifications")
    async def add_panel_notification(panel_id: str, request: Request) -> dict[str, Any]:
        try:
            data = validate_destination(await request.json(), require_token=True)
            return {"destination": store.save_notification_destination(panel_id, data)}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="panel not found") from exc
        except (NotificationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put(prefix + "/api/v1/panels/{panel_id}/notifications/{destination_id}")
    async def edit_panel_notification(panel_id: str, destination_id: int,
                                      request: Request) -> dict[str, Any]:
        if store.notification_destination(panel_id, destination_id) is None:
            raise HTTPException(status_code=404, detail="notification destination not found")
        try:
            data = validate_destination(await request.json(), require_token=False)
            return {
                "destination": store.save_notification_destination(
                    panel_id, data, destination_id
                )
            }
        except (NotificationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete(prefix + "/api/v1/panels/{panel_id}/notifications/{destination_id}")
    def remove_panel_notification(panel_id: str, destination_id: int) -> dict[str, bool]:
        if not store.delete_notification_destination(panel_id, destination_id):
            raise HTTPException(status_code=404, detail="notification destination not found")
        return {"deleted": True}

    @app.post(prefix + "/api/v1/panels/{panel_id}/notifications/{destination_id}/test")
    def test_panel_notification(panel_id: str, destination_id: int) -> dict[str, Any]:
        try:
            return {"delivery": notification_service.test(panel_id, destination_id)}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="notification destination not found") from exc
        except NotificationError as exc:
            raise HTTPException(
                status_code=502,
                detail=(
                    "Telegram test failed. Confirm the bot can access the recipient and is not "
                    f"blocked: {exc}"
                ),
            ) from exc

    @app.post(prefix + "/api/v1/panels/{panel_id}/notifications/deliveries/{delivery_id}/replay")
    def replay_panel_notification(panel_id: str, delivery_id: int) -> dict[str, Any]:
        try:
            return {"delivery": notification_service.replay(panel_id, delivery_id)}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="announcement delivery not found") from exc
        except (NotificationError, ValueError) as exc:
            raise HTTPException(status_code=502, detail=f"Telegram resend failed: {exc}") from exc

    def require_certificate_session(request: Request) -> None:
        # Certificate material is more sensitive than the legacy UUID-scoped
        # inventory API. It is available only through an authenticated browser
        # session, even if somebody retained the historical root UUID.
        if not valid_session_cookie(request.cookies.get(session_cookie)):
            raise HTTPException(status_code=401, detail="authentication required")

    @app.get(prefix + "/api/v1/panels/{panel_id}/certificates")
    def panel_certificates(panel_id: str, request: Request) -> dict[str, Any]:
        require_certificate_session(request)
        try:
            return certificates.inventory(panel_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="panel not found") from exc

    @app.put(prefix + "/api/v1/panels/{panel_id}/certificates/{domain}")
    async def configure_panel_certificate(panel_id: str, domain: str,
                                          request: Request) -> dict[str, Any]:
        require_certificate_session(request)
        data = await request.json()
        if not isinstance(data.get("managed"), bool):
            raise HTTPException(status_code=400, detail="managed must be true or false")
        try:
            certificate = certificates.configure(
                panel_id, domain, managed=bool(data["managed"]),
                include_apex=bool(data.get("include_apex", True)),
                include_wildcard=bool(data.get("include_wildcard", True)),
            )
            if certificate.get("managed"):
                kick_certificate_worker()
            return {"certificate": certificate}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="panel not found") from exc
        except (CertificateError, CloudflareError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(prefix + "/api/v1/panels/{panel_id}/certificates/{domain}/renew")
    def renew_panel_certificate(panel_id: str, domain: str,
                                request: Request) -> dict[str, Any]:
        require_certificate_session(request)
        try:
            certificate = store.queue_certificate_renewal(
                panel_id, urllib.parse.unquote(domain)
            )
            kick_certificate_worker()
            return {"certificate": certificate, "queued": True}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="managed certificate not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    def certificate_download(request: Request, panel_id: str, domain: str,
                             kind: str) -> FileResponse:
        require_certificate_session(request)
        try:
            path = certificates.file(panel_id, urllib.parse.unquote(domain), kind)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="certificate artifact not found") from exc
        except CertificateError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        filename = "fullchain.pem" if kind == "fullchain" else "privkey.pem"
        return FileResponse(
            path, filename=filename, media_type="application/x-pem-file",
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.get(prefix + "/api/v1/panels/{panel_id}/certificates/{domain}/fullchain.pem")
    def download_panel_fullchain(panel_id: str, domain: str,
                                 request: Request) -> FileResponse:
        return certificate_download(request, panel_id, domain, "fullchain")

    @app.get(prefix + "/api/v1/panels/{panel_id}/certificates/{domain}/privkey.pem")
    def download_panel_privkey(panel_id: str, domain: str,
                               request: Request) -> FileResponse:
        return certificate_download(request, panel_id, domain, "privkey")

    @app.delete(prefix + "/api/v1/panels/{panel_id}")
    def remove_panel(panel_id: str) -> dict[str, Any]:
        store.delete_panel(panel_id)
        cleanup = store.enqueue_reconciliation(
            "cleanup:orphan-panel-nodes", "cleanup.orphans",
            scope_type="fleet", scope_id="panels", trigger="panel.deleted",
            priority=85, payload={}, reason=f"panel {panel_id} retired",
        )
        replan = store.enqueue_reconciliation(
            "routing:desired-state", "routing.replan",
            scope_type="routing", scope_id="fleet", trigger="panel.deleted",
            priority=70, payload={"reason": f"panel {panel_id} retired"},
            reason=f"remove retired panel {panel_id} from routing",
            depends_on=[cleanup["work_key"]],
        )
        return {"deleted": True, "cleanup_job": cleanup["work_key"],
                "routing_job": replan["work_key"]}

    @app.put(prefix + "/api/v1/panels/{panel_id}/o3")
    async def set_panel_o3(panel_id: str, request: Request) -> dict[str, Any]:
        data = await request.json()
        if not isinstance(data.get("enabled"), bool):
            raise HTTPException(status_code=400, detail="enabled must be true or false")
        enabled = bool(data["enabled"])
        if not scope_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="another O3 scope change is running")
        try:
            if not enabled:
                ensure_scope_has_no_managed_hosts(panel_id)
            scope = store.begin_panel_o3_change(panel_id, enabled)
            job = queue_o3_scope_change(
                enabled=enabled, scope_name=f"panel:{panel_id}", panel_id=panel_id,
            )
            return {"scope": scope, "status": "accepted", "work_key": job["work_key"]}
        except KeyError as exc:
            scope_lock.release()
            raise HTTPException(status_code=404, detail="panel not found") from exc
        except ValueError as exc:
            scope_lock.release()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except Exception:
            scope_lock.release()
            raise

    @app.put(prefix + "/api/v1/panels/{panel_id}/cores/{core_id}/o3")
    async def set_core_o3(panel_id: str, core_id: str, request: Request) -> dict[str, Any]:
        data = await request.json()
        if not isinstance(data.get("enabled"), bool):
            raise HTTPException(status_code=400, detail="enabled must be true or false")
        enabled = bool(data["enabled"])
        if not scope_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="another O3 scope change is running")
        try:
            if not enabled:
                ensure_scope_has_no_managed_hosts(panel_id, core_id)
            scope = store.set_core_o3_enabled(panel_id, core_id, enabled)
            job = queue_o3_scope_change(
                enabled=enabled, scope_name=f"core:{panel_id}:{core_id}",
                panel_id=panel_id, core_id=core_id,
            )
            return {"scope": scope, "status": "accepted", "work_key": job["work_key"]}
        except KeyError as exc:
            scope_lock.release()
            raise HTTPException(status_code=404, detail="panel not found") from exc
        except ValueError as exc:
            scope_lock.release()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except Exception:
            scope_lock.release()
            raise

    @app.put(prefix + "/api/v1/panels/{panel_id}/cores/{core_id}/inbounds/{tag:path}/o3")
    async def set_inbound_o3(panel_id: str, core_id: str, tag: str,
                             request: Request) -> dict[str, Any]:
        data = await request.json()
        if not isinstance(data.get("enabled"), bool):
            raise HTTPException(status_code=400, detail="enabled must be true or false")
        enabled = bool(data["enabled"])
        if not scope_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="another O3 scope change is running")
        try:
            if not enabled:
                ensure_scope_has_no_managed_hosts(panel_id, core_id, tag)
            scope = store.set_inbound_o3_enabled(panel_id, core_id, tag, enabled)
            job = queue_o3_scope_change(
                enabled=enabled, scope_name=f"inbound:{panel_id}:{core_id}:{tag}",
                panel_id=panel_id, core_id=core_id, tag=tag,
            )
            return {"scope": scope, "status": "accepted", "work_key": job["work_key"]}
        except KeyError as exc:
            scope_lock.release()
            raise HTTPException(status_code=404, detail="inbound not found") from exc
        except ValueError as exc:
            scope_lock.release()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except Exception:
            scope_lock.release()
            raise

    @app.put(prefix + "/api/v1/panels/{panel_id}/reality")
    async def update_panel_reality(panel_id: str, request: Request) -> dict[str, Any]:
        """Update Reality transport and subscription hosts as one verified mutation."""
        data = await request.json()
        destination = str(data.get("destination") or "").strip()
        server_name = str(data.get("server_name") or destination).strip()
        raw_tags = data.get("tags")
        if not destination or not server_name:
            raise HTTPException(
                status_code=400, detail="destination and server_name are required"
            )
        if raw_tags is not None and (
            not isinstance(raw_tags, list)
            or any(not isinstance(value, str) or not value.strip() for value in raw_tags)
        ):
            raise HTTPException(
                status_code=400, detail="tags must be a list of non-empty strings"
            )
        try:
            dry_run = bool(data.get("dry_run", False))
            result = reality.apply(
                panel_id, destination=destination, server_name=server_name,
                tags=set(raw_tags) if raw_tags is not None else None,
                dry_run=dry_run,
            )
            if not dry_run:
                enqueue_panel_scan(
                    panel_id, trigger="panel.reality.changed",
                    reason="Reality inbound and subscription fields changed",
                    priority=75,
                )
            return {
                "result": result
            }
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="panel not found") from exc
        except (PanelError, RealityMutationError, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/panels/{panel_id}/node-profiles")
    def node_profiles(panel_id: str) -> dict[str, Any]:
        if store.panel_config(panel_id) is None:
            raise HTTPException(status_code=404, detail="panel not found")
        return {"profiles": store.node_profiles(panel_id)}

    @app.post(prefix + "/api/v1/panels/{panel_id}/node-profiles")
    async def add_node_profile(panel_id: str, request: Request) -> dict[str, Any]:
        try:
            return {"profile": store.upsert_node_profile(panel_id, await request.json())}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="panel not found") from exc
        except (ValueError, sqlite3.IntegrityError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put(prefix + "/api/v1/panels/{panel_id}/node-profiles/{profile_id}")
    async def edit_node_profile(panel_id: str, profile_id: str, request: Request) -> dict[str, Any]:
        try:
            return {"profile": store.upsert_node_profile(panel_id, await request.json(), profile_id)}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="panel not found") from exc
        except (ValueError, sqlite3.IntegrityError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete(prefix + "/api/v1/panels/{panel_id}/node-profiles/{profile_id}")
    def remove_node_profile(panel_id: str, profile_id: str) -> dict[str, bool]:
        try:
            store.delete_node_profile(panel_id, profile_id)
            return {"deleted": True}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="profile not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get(prefix + "/api/v1/history")
    def history() -> dict[str, Any]:
        return {"scans": store.history()}

    @app.get(prefix + "/api/v1/changes")
    def changes() -> dict[str, Any]:
        return {"changes": store.changes()}

    app.state.o3_settings = settings
    app.state.o3_store = store
    app.state.o3_incarnations = incarnations
    app.state.o3_scan = scan_all
    @asynccontextmanager
    async def lifespan_context(_: FastAPI):
        nonlocal worker_supervisor
        app.state.o3_draining = False
        if settings.process_role in {"all", "worker"}:
            worker_supervisor = threading.Thread(
                target=leadership_loop, name="o3-leadership", daemon=True,
            )
            worker_supervisor.start()
        else:
            app.state.o3_ready = True
        try:
            yield
        finally:
            app.state.o3_draining = True
            app.state.o3_ready = False
            if settings.process_role in {"all", "worker"}:
                app.state.o3_worker_state = "draining"
                stop_event.set()
                drained = True
                if leadership.owned:
                    drained = stop_scanner()
                if worker_supervisor and worker_supervisor is not threading.current_thread():
                    worker_supervisor.join(2)
                if leadership.owned and drained:
                    leadership.release()
                elif leadership.owned:
                    logger.critical("worker drain deadline expired; terminating process")
                    os._exit(70)
                app.state.o3_worker_state = "stopped"

    app.router.lifespan_context = lifespan_context
    # Register CORS last so it wraps controller middleware responses as well
    # as routed responses. Authentication, authorization, and drain failures
    # must remain readable by the independently deployed frontend.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "https://control.mehrnet.com",
            "https://control-api.mehrnet.com",
        ],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Migrated-Token", "Content-Disposition"],
        max_age=86400,
    )
    return app


def main() -> None:
    import uvicorn

    settings = load_settings()
    uvicorn.run(
        create_app(settings), host=settings.listen_host, port=settings.listen_port,
        timeout_graceful_shutdown=30,
    )


_config_path = Path(os.getenv("O3_CONFIG", "config/o3.yaml"))
app = create_app() if _config_path.exists() else None
