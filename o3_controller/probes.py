from __future__ import annotations

import math
import time
from typing import Any


MAX_REPORT_AGE_MS = 90_000
MAX_REPORT_FUTURE_SKEW_MS = 15_000
MAX_HEALTHY_DURATION_MS = 25_000
MAX_CONTROLLER_LATENCY_MS = 5_000
MASS_FAILURE_MIN_ZONES = 3
MASS_FAILURE_RATIO = 0.60
MASS_CONFIRMATION_WINDOW_MS = 150_000
PRIMARY_VANTAGE_ID = "cellular-primary"
NOTICE_STABILITY_REPORTS = 3


def advance_notice_state(
    state: dict[str, Any] | None,
    observed: str,
    threshold: int = NOTICE_STABILITY_REPORTS,
) -> tuple[dict[str, Any], bool]:
    """Debounce operator notices without delaying routing safety decisions."""
    current = dict(state or {})
    announced = str(current.get("announced") or "")
    if not announced:
        return {"announced": observed, "pending": "", "count": 0}, False
    if observed == announced:
        return {"announced": announced, "pending": "", "count": 0}, False
    pending = str(current.get("pending") or "")
    count = int(current.get("count") or 0) + 1 if pending == observed else 1
    if count < max(1, int(threshold)):
        return {"announced": announced, "pending": observed, "count": count}, False
    return {"announced": observed, "pending": "", "count": 0}, True


def report_age_error(checked_at_ms: int, now_ms: int | None = None) -> str | None:
    current = int(now_ms if now_ms is not None else time.time() * 1000)
    if checked_at_ms < current - MAX_REPORT_AGE_MS:
        return "stale reachability report"
    if checked_at_ms > current + MAX_REPORT_FUTURE_SKEW_MS:
        return "reachability report timestamp is in the future"
    return None


def classify_vantage(data: dict[str, Any]) -> dict[str, Any]:
    """Derive authority from measured controls rather than a client boolean."""
    network = data.get("network") if isinstance(data.get("network"), dict) else {}
    duration_ms = float(network.get("duration_ms") or data.get("duration_ms") or 0)
    controller = network.get("controller") if isinstance(network.get("controller"), dict) else {}
    controller_ok = controller.get("ok") is True
    controller_latency_ms = float(controller.get("latency_ms") or 0)
    dns = network.get("dns") if isinstance(network.get("dns"), list) else []
    websites = network.get("websites") if isinstance(network.get("websites"), list) else []

    iran_dns = [row for row in dns if str(row.get("scope") or "") == "iran"]
    global_dns = [row for row in dns if str(row.get("scope") or "") == "global"]
    iran_web = [row for row in websites if str(row.get("scope") or "") == "iran"]
    iran_dns_ok = sum(row.get("ok") is True for row in iran_dns)
    global_dns_ok = sum(row.get("ok") is True for row in global_dns)
    iran_web_ok = sum(row.get("ok") is True for row in iran_web)

    reasons: list[str] = []
    if str(data.get("address_family") or "").lower() != "ipv4":
        reasons.append("probe did not confirm IPv4-only execution")
    if not network:
        reasons.append("probe does not report vantage controls")
    if not controller_ok:
        reasons.append("controller HTTPS control failed")
    if not iran_dns or iran_dns_ok == 0:
        reasons.append("Iranian DNS controls failed")
    if not global_dns or global_dns_ok == 0:
        reasons.append("global DNS controls failed")
    if len(iran_web) < 2 or iran_web_ok < 2:
        reasons.append("fewer than two Iranian web controls succeeded")
    if duration_ms <= 0 or duration_ms > MAX_HEALTHY_DURATION_MS:
        reasons.append("probe cycle exceeded the healthy duration")
    if controller_latency_ms <= 0 or controller_latency_ms > MAX_CONTROLLER_LATENCY_MS:
        reasons.append("controller latency exceeded the healthy threshold")

    state = "healthy" if not reasons else "degraded"
    return {
        "state": state,
        "authoritative": state == "healthy",
        "reasons": reasons,
        "duration_ms": duration_ms or None,
        "controller_latency_ms": controller_latency_ms or None,
        "domestic": {
            "passing": iran_dns_ok + iran_web_ok,
            "total": len(iran_dns) + len(iran_web),
        },
        "global": {"passing": global_dns_ok, "total": len(global_dns)},
    }


def active_ingress_zone_ids(assignments: list[dict[str, Any]]) -> set[str]:
    result: set[str] = set()
    for row in assignments:
        zone_id = str(row.get("relay_zone") or row.get("physical_zone") or "").strip()
        if zone_id:
            result.add(zone_id)
    return result


def partition_reachability_transitions(
    transitions: list[dict[str, Any]], active_zone_ids: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Separate incidents that affect live ingress from standby candidates."""
    active: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    for row in transitions:
        target = active if str(row.get("zone_id") or "") in active_zone_ids else candidates
        target.append(row)
    return active, candidates


def path_evidence(item: dict[str, Any], *, vantage_authoritative: bool) -> dict[str, Any]:
    """Classify a user-facing path independently from administrative SSH."""
    raw_path = item.get("data_plane_ok")
    data_plane_ok = raw_path if isinstance(raw_path, bool) else None
    raw_xray = item.get("xray_ok")
    xray_ok = raw_xray if isinstance(raw_xray, bool) else None
    icmp_ok = item.get("icmp_ok") if isinstance(item.get("icmp_ok"), bool) else None
    fallback_failed = (
        item.get("ssh_ok") is False
        and item.get("agent_ok") is False
        and icmp_ok is False
        and item.get("icmp_authoritative") is True
    )
    # A successful protocol-level check proves that the customer path works,
    # even if an administrative or representative TCP probe failed. A failed
    # Xray check is deliberately not sufficient to condemn a whole zone: the
    # individual subscription, hostname, SNI, or panel rendering may be at
    # fault. It remains visible as diagnostic evidence and only corroborates a
    # failed representative customer-port probe.
    if xray_ok is True:
        path_ok = True
    elif data_plane_ok is not None:
        path_ok = data_plane_ok
    else:
        path_ok = False if fallback_failed else None
    authoritative = bool(
        vantage_authoritative
        and (xray_ok is True or data_plane_ok is not None or fallback_failed)
    )
    return {"path_ok": path_ok, "path_authoritative": authoritative}


def correlated_path_failure(results: list[dict[str, Any]],
                            active_zone_ids: set[str]) -> dict[str, Any]:
    scoped = [row for row in results if str(row.get("zone_id")) in active_zone_ids]
    failed = [
        row for row in scoped
        if row.get("path_authoritative") is True and row.get("path_ok") is False
    ]
    threshold = max(
        MASS_FAILURE_MIN_ZONES,
        int(math.ceil(len(scoped) * MASS_FAILURE_RATIO)),
    )
    open_circuit = len(scoped) >= MASS_FAILURE_MIN_ZONES and len(failed) >= threshold
    return {
        "open": open_circuit,
        "tested": len(scoped),
        "failed": len(failed),
        "threshold": threshold,
        "zone_ids": sorted(str(row["zone_id"]) for row in failed),
    }


def confirming_vantages(reports: list[dict[str, Any]], zone_ids: set[str],
                        *, exclude_vantage: str, checked_at_ms: int) -> list[str]:
    confirmations: list[str] = []
    for report in reports:
        vantage_id = str(report.get("vantage_id") or "")
        if not vantage_id or vantage_id == exclude_vantage:
            continue
        if str(report.get("state") or "") != "healthy":
            continue
        observed = int(report.get("checked_at_ms") or 0)
        if abs(checked_at_ms - observed) > MASS_CONFIRMATION_WINDOW_MS:
            continue
        payload = report.get("payload") if isinstance(report.get("payload"), dict) else {}
        failed = {
            str(row.get("zone_id")) for row in payload.get("results") or []
            if (
                row.get("path_observed_authoritative", row.get("path_authoritative")) is True
                and row.get("path_observed_ok", row.get("path_ok")) is False
            )
        }
        if zone_ids and zone_ids.issubset(failed):
            confirmations.append(vantage_id)
    return sorted(set(confirmations))
