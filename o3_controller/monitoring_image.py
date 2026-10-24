from __future__ import annotations

import html
import math
import re
from datetime import datetime, timezone
from typing import Any


def _escape(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _item(row: dict[str, Any], panel_name: str) -> dict[str, Any]:
    host = row.get("endpoint_host") or row.get("address") or ""
    port = row.get("endpoint_port", row.get("port", ""))
    measured = row.get("warm_min_ttfb_ms", row.get("warm_ttfb_ms", row.get("delay_ms")))
    try:
        latency = round(float(measured))
        latency = latency if math.isfinite(latency) and latency >= 0 else None
    except (TypeError, ValueError):
        latency = None
    raw = str(row.get("display_state") or row.get("status") or "unknown").lower()
    skipped = raw in {"ignored", "skipped"}
    healthy = raw in {"ok", "healthy", "reachable", "success", "passing", "passed"} and latency is not None
    pending = raw in {"unavailable", "not_run", "inconclusive", "stale", "unknown", "", "checking"}
    status = "skipped" if skipped else "healthy" if healthy else "pending" if pending else "failed"
    protocol = str(row.get("protocol") or "").lower()
    network = str(row.get("network") or row.get("transport") or "").lower()
    security = str(row.get("security") or "").lower()
    protocol_name = "SHADOWSOCKS" if protocol in {"ss", "shadowsocks"} else protocol.upper()
    parts = [protocol_name]
    if network not in {"", "none", "tcp"} or (protocol not in {"ss", "shadowsocks"} and network == "tcp"):
        parts.append(network.upper())
    if security not in {"", "none"}:
        parts.append(security.upper())
    latency_label = "—" if skipped else "Pending" if status == "pending" else f"{latency} ms" if healthy else "-1"
    tier = "skipped" if skipped else "pending" if status == "pending" else "failed" if not healthy else "good" if latency < 350 else "warning" if latency < 1000 else "bad"
    return {
        "name": row.get("remark") or row.get("name") or row.get("config_id") or "Configuration",
        "address": host, "host": host, "port": port,
        "endpoint": ":".join(str(v) for v in (host, port) if v not in {"", None}),
        "protocol": protocol_name, "network": network.upper(), "security": security.upper(),
        "protocol_line": " / ".join(filter(None, parts)) or "UNKNOWN",
        "latency_ms": latency if latency is not None else "", "latency_label": latency_label,
        "latency_tier": tier, "status": status, "status_tone": status,
        "status_label": "Skipped" if skipped else "Reachable" if healthy else "Not tested" if pending else "Failed",
        "relay_zone": row.get("relay_zone") or "", "physical_zone": row.get("physical_zone") or "",
        "config_id": row.get("config_id") or "", "panel_name": panel_name,
    }


def render_monitoring_html(template: str, panel: dict[str, Any], current: dict[str, Any],
                           rows: list[dict[str, Any]]) -> str:
    panel_name = str(panel.get("name") or panel.get("panel_id") or panel.get("id") or "Panel")
    ordered = sorted(enumerate(rows), key=lambda pair: (
        int(pair[1].get("subscription_index")) if str(pair[1].get("subscription_index", "")).isdigit() else 10**9,
        pair[0],
    ))
    items = [_item(row, panel_name) for _, row in ordered if (
        str(row.get("protocol") or "").lower() != "subscription"
        and str(row.get("config_id") or "") != "subscription-fetch"
        and str(row.get("display_state") or row.get("status") or "").lower() not in {"ignored", "skipped"}
    )]
    checked = current.get("checked_at_ms")
    checked_label = (datetime.fromtimestamp(float(checked) / 1000, timezone.utc).isoformat()
                     if checked else "No current sample")
    values = {
        "panel_name": panel_name, "passing": current.get("passing", 0),
        "total": current.get("total", len(items)), "skipped": current.get("ignored", 0),
        "checked_at_label": checked_label,
        "monitoring_state": str(current.get("monitoring_state") or "unknown").lower(),
    }
    substitute = lambda source, data: re.sub(
        r"\{\{([a-z0-9_]+)\}\}", lambda match: _escape(data.get(match.group(1), match.group(0))),
        source, flags=re.IGNORECASE,
    )
    rendered = re.sub(
        r"\{\{#items\}\}([\s\S]*?)\{\{/items\}\}",
        lambda match: "".join(substitute(match.group(1), {**values, **item}) for item in items), template,
    )
    rendered = re.sub(
        r"\{\{\^items\}\}([\s\S]*?)\{\{/items\}\}",
        lambda match: "" if items else substitute(match.group(1), values), rendered,
    )
    return substitute(rendered, values)


def screenshot_monitoring_html(document: str, *, timeout_ms: int = 15_000) -> bytes:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path="/usr/bin/chromium", headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
        )
        try:
            page = browser.new_page(viewport={"width": 1200, "height": 900}, device_scale_factor=2)
            page.route("**/*", lambda route: route.abort())
            page.set_content(document, wait_until="domcontentloaded", timeout=timeout_ms)
            page.evaluate("document.fonts ? document.fonts.ready : Promise.resolve()")
            target = page.locator(".monitor")
            target.wait_for(state="visible", timeout=timeout_ms)
            return target.screenshot(type="png", timeout=timeout_ms, animations="disabled")
        finally:
            browser.close()
