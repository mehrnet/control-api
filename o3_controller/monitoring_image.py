from __future__ import annotations

import html
import math
import re
from datetime import datetime, timezone
from typing import Any


def _escape(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _operator_observation(value: Any) -> dict[str, Any]:
    row = value if isinstance(value, dict) else {}
    raw = str(row.get("status") or "pending").lower()
    measured = row.get("latency_ms", row.get("warm_ttfb_ms"))
    try:
        latency = round(float(measured))
        latency = latency if math.isfinite(latency) and latency >= 0 else None
    except (TypeError, ValueError):
        latency = None
    freshness = str(row.get("freshness") or "").lower()
    if freshness == "stale" or raw == "stale":
        state = "stale"
    elif raw in {"ok", "healthy", "reachable", "success", "passing", "passed"} and latency is not None:
        state = "healthy"
    elif raw in {"failed", "failing", "error", "unreachable", "timeout"}:
        state = "failed"
    else:
        state = "pending"
    label = f"{latency} ms" if state == "healthy" else "-1" if state == "failed" else "Stale" if state == "stale" else "Pending"
    tier = state if state != "healthy" else "good" if latency < 350 else "warning" if latency < 1000 else "bad"
    return {"state": state, "latency": latency, "label": label, "tier": tier}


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
    # Pending means that no conclusive measurement was produced. Executed
    # failures remain failures even when routing automation is suppressed; the
    # separate authority_state controls whether O3 may act on that evidence.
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
    observations: dict[str, dict[str, Any]] = {}
    raw_operators = row.get("operators") if isinstance(row.get("operators"), dict) else {}
    for vantage_id, value in raw_operators.items():
        if not isinstance(value, dict):
            continue
        code = str(value.get("code") or vantage_id).lower().replace("_", "-")
        if "mci" in code or "hamrah" in code or "همراه" in code:
            code = "mci"
        elif "mtn" in code or "irancell" in code or "ایرانسل" in code:
            code = "mtn"
        elif code in {"de", "deh", "de-h"} or "germany" in code:
            code = "de-h"
        observations[code] = _operator_observation(value)
    completed = [value for value in observations.values() if value["state"] in {"healthy", "failed"}]
    reachable = [value for value in completed if value["state"] == "healthy"]
    if observations:
        if reachable:
            best = min(reachable, key=lambda value: value["latency"])
            latency, healthy, status = best["latency"], True, "healthy"
        elif completed and len(completed) == len(observations):
            latency, healthy, status = None, False, "failed"
        else:
            latency, healthy, status = None, False, "pending"
    latency_label = "—" if skipped else "Pending" if status == "pending" else f"{latency} ms" if healthy else "-1"
    tier = "skipped" if skipped else "pending" if status == "pending" else "failed" if not healthy else "good" if latency < 350 else "warning" if latency < 1000 else "bad"
    operator_values = {
        "mci": observations.get("mci", {"label": "—", "tier": "missing"}),
        "mtn": observations.get("mtn", {"label": "—", "tier": "missing"}),
        "de_h": observations.get("de-h", {"label": "—", "tier": "missing"}),
    }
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
        **{
            f"{code}_{field}": value[field]
            for code, value in operator_values.items()
            for field in ("label", "tier")
        },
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


def screenshot_monitoring_html(document: str, *, timeout_ms: int = 15_000,
                               width: int | None = None, height: int | None = None) -> bytes:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path="/usr/bin/chromium", headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
        )
        try:
            page = browser.new_page(
                viewport={"width": width or 1200, "height": height or 900},
                device_scale_factor=1 if width is not None or height is not None else 2,
            )
            page.route("**/*", lambda route: route.abort())
            page.set_content(document, wait_until="domcontentloaded", timeout=timeout_ms)
            page.evaluate("document.fonts ? document.fonts.ready : Promise.resolve()")
            target = page.locator(".monitor")
            target.wait_for(state="visible", timeout=timeout_ms)
            if width is not None or height is not None:
                output = page.evaluate(
                    """([requestedWidth, requestedHeight]) => {
                      const target = document.querySelector('.monitor');
                      if (!target) throw new Error('monitoring target is unavailable');
                      const box = target.getBoundingClientRect();
                      const naturalWidth = Math.max(1, box.width);
                      const naturalHeight = Math.max(1, box.height);
                      let outputWidth = requestedWidth;
                      let outputHeight = requestedHeight;
                      if (!outputWidth) outputWidth = Math.round(naturalWidth * outputHeight / naturalHeight);
                      if (!outputHeight) outputHeight = Math.round(naturalHeight * outputWidth / naturalWidth);
                      outputWidth = Math.min(3840, Math.max(320, Math.round(outputWidth)));
                      outputHeight = Math.min(2160, Math.max(240, Math.round(outputHeight)));
                      return {width: outputWidth, height: outputHeight};
                    }""",
                    [width, height],
                )
                page.set_viewport_size(output)
                # Width/height media queries can change the target after the first
                # viewport adjustment. Recompute an omitted dimension from the
                # settled layout so width-only images neither clip nor retain slack.
                if width is None or height is None:
                    output = page.evaluate(
                        """([requestedWidth, requestedHeight]) => {
                          const box = document.querySelector('.monitor').getBoundingClientRect();
                          let outputWidth = requestedWidth;
                          let outputHeight = requestedHeight;
                          if (!outputWidth) outputWidth = Math.round(box.width * outputHeight / Math.max(1, box.height));
                          if (!outputHeight) outputHeight = Math.round(box.height * outputWidth / Math.max(1, box.width));
                          return {
                            width: Math.min(3840, Math.max(320, Math.round(outputWidth))),
                            height: Math.min(2160, Math.max(240, Math.round(outputHeight))),
                          };
                        }""",
                        [width, height],
                    )
                    page.set_viewport_size(output)
                page.evaluate(
                    """([outputWidth, outputHeight]) => {
                      const target = document.querySelector('.monitor');
                      const box = target.getBoundingClientRect();
                      const naturalWidth = Math.max(1, box.width);
                      const naturalHeight = Math.max(1, box.height);
                      const scale = Math.min(outputWidth / naturalWidth, outputHeight / naturalHeight);
                      const left = Math.max(0, (outputWidth - naturalWidth * scale) / 2);
                      const top = Math.max(0, (outputHeight - naturalHeight * scale) / 2);
                      document.documentElement.style.cssText = `width:${outputWidth}px;height:${outputHeight}px;overflow:hidden;background:#171d21`;
                      document.body.style.cssText = 'margin:0;overflow:hidden;background:#171d21';
                      target.style.position = 'fixed';
                      target.style.width = `${naturalWidth}px`;
                      target.style.height = `${naturalHeight}px`;
                      target.style.left = `${left}px`;
                      target.style.top = `${top}px`;
                      target.style.transformOrigin = 'top left';
                      target.style.transform = `scale(${scale})`;
                    }""",
                    [output["width"], output["height"]],
                )
                return page.screenshot(
                    type="png", timeout=timeout_ms, animations="disabled",
                    clip={"x": 0, "y": 0, "width": output["width"], "height": output["height"]},
                )
            return target.screenshot(type="png", timeout=timeout_ms, animations="disabled")
        finally:
            browser.close()
