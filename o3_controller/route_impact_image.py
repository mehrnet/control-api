from __future__ import annotations

from io import BytesIO
from pathlib import Path
import re
from typing import Any

import arabic_reshaper
from bidi.algorithm import get_display
from PIL import Image, ImageDraw, ImageFont, features


WIDTH = 1600
MARGIN = 56
ROW_HEIGHT = 112
FONT_PATH = Path(__file__).with_name("assets") / "Vazirmatn-Regular.ttf"
HAS_RAQM = features.check("raqm")
PERSIAN_RUN = re.compile(
    r"[\u0600-\u06ff\u200c]+(?:\s+[\u0600-\u06ff\u200c]+)*"
)

COLORS = {
    "background": "#091018",
    "surface": "#111b25",
    "surface_2": "#17232f",
    "border": "#2a3948",
    "text": "#f6f8fb",
    "muted": "#91a1b2",
    "accent": "#818cf8",
    "cyan": "#22d3ee",
    "green": "#34d399",
    "amber": "#fbbf24",
    "red": "#fb7185",
}


def _font(size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(str(FONT_PATH), size=size)


def _rtl(value: str) -> bool:
    return any("\u0600" <= char <= "\u06ff" for char in value)


def _fallback_shape(value: str) -> str:
    """Shape Persian runs without reversing surrounding Latin identifiers."""
    return PERSIAN_RUN.sub(
        lambda match: get_display(arabic_reshaper.reshape(match.group(0))), value,
    )


def _text(draw: ImageDraw.ImageDraw, xy: tuple[int, int], value: Any,
          *, font: ImageFont.FreeTypeFont, fill: str = COLORS["text"],
          anchor: str | None = None) -> None:
    text = str(value or "—")
    requires_rtl = _rtl(text)
    if requires_rtl and not HAS_RAQM:
        text = _fallback_shape(text)
    options: dict[str, Any] = {"font": font, "fill": fill}
    if anchor:
        options["anchor"] = anchor
    if requires_rtl and HAS_RAQM:
        options["direction"] = "rtl"
        options["language"] = "fa"
    try:
        draw.text(xy, text, **options)
    except (KeyError, TypeError):
        options.pop("direction", None)
        options.pop("language", None)
        draw.text(xy, text, **options)


def _fit(draw: ImageDraw.ImageDraw, value: Any, font: ImageFont.FreeTypeFont,
         width: int) -> str:
    text = str(value or "—")
    if _rtl(text) and not HAS_RAQM:
        text = _fallback_shape(text)
    if draw.textlength(text, font=font) <= width:
        return text
    suffix = "…"
    while text and draw.textlength(text + suffix, font=font) > width:
        text = text[:-1]
    return text + suffix


def _rounded(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int],
             *, fill: str, outline: str = COLORS["border"], radius: int = 16,
             width: int = 2) -> None:
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def _path_label(path: dict[str, Any] | None) -> str:
    if not path:
        return "Not routed"
    ingress = str(path.get("ingress_edge") or "—")
    mode = str(path.get("mode") or "relay")
    backend = str(path.get("backend") or "—")
    return f"{ingress}  ›  {mode}  ›  {backend}"


def _endpoint_label(change: dict[str, Any]) -> str:
    after = (change.get("after") or {}).get("endpoint") or {}
    before = (change.get("before") or {}).get("endpoint") or {}
    endpoint = after or before
    addresses = endpoint.get("addresses") or []
    address = ", ".join(map(str, addresses)) or "—"
    port = int(endpoint.get("public_port") or 0)
    return f"{address}:{port}" if port else address


def _change_color(kind: str) -> str:
    if kind == "added":
        return COLORS["green"]
    if kind in {"removed", "endpoint_changed"}:
        return COLORS["red"]
    return COLORS["amber"]


def render_route_impact_png(impact: dict[str, Any], *, mode: str = "dry-run",
                            status: str = "observed") -> bytes:
    """Render one deterministic Telegram-safe before/after route graph."""
    summary = impact.get("summary") or {}
    changed = [
        row for row in (impact.get("changes") or [])
        if str(row.get("kind") or "unchanged") != "unchanged"
    ]
    max_rows = 55
    visible = changed[:max_rows]
    omitted = len(changed) - len(visible)
    header_height = 360
    footer_height = 72
    height = header_height + max(1, len(visible)) * ROW_HEIGHT + footer_height
    image = Image.new("RGB", (WIDTH, height), COLORS["background"])
    draw = ImageDraw.Draw(image)
    title_font = _font(42)
    heading_font = _font(26)
    body_font = _font(23)
    small_font = _font(19)
    tiny_font = _font(16)

    # Header and plan identity.
    draw.ellipse((MARGIN, 42, MARGIN + 22, 64), fill=COLORS["accent"])
    _text(draw, (MARGIN + 36, 34), "O³ ROUTE IMPACT", font=small_font,
          fill=COLORS["accent"])
    _text(draw, (MARGIN, 77), "Before / after connection plan", font=title_font)
    baseline = impact.get("baseline_plan") or {}
    candidate = impact.get("candidate_plan") or {}
    plan_text = f"Plan #{baseline.get('id', '—')}  →  Plan #{candidate.get('id', '—')}"
    _text(draw, (WIDTH - MARGIN, 53), plan_text, font=heading_font,
          fill=COLORS["text"], anchor="ra")
    _text(draw, (WIDTH - MARGIN, 92), f"{mode.upper()} · {status.upper()}",
          font=small_font, fill=COLORS["muted"], anchor="ra")

    cards = [
        ("ROUTES CHANGING", summary.get("changed", 0), COLORS["amber"]),
        ("PANELS AFFECTED", summary.get("panels_affected", 0), COLORS["accent"]),
        ("INGRESS MOVES", summary.get("ingress_changes", 0), COLORS["cyan"]),
        ("SUBSCRIPTION CHANGES", summary.get("subscription_changes", 0),
         COLORS["red"] if summary.get("subscription_changes") else COLORS["green"]),
    ]
    card_gap = 16
    card_width = (WIDTH - MARGIN * 2 - card_gap * 3) // 4
    card_y = 142
    for index, (label, value, color) in enumerate(cards):
        left = MARGIN + index * (card_width + card_gap)
        _rounded(draw, (left, card_y, left + card_width, card_y + 98),
                 fill=COLORS["surface"])
        draw.rectangle((left, card_y, left + 5, card_y + 98), fill=color)
        _text(draw, (left + 20, card_y + 15), label, font=tiny_font,
              fill=COLORS["muted"])
        _text(draw, (left + 20, card_y + 44), value, font=heading_font, fill=color)

    safe = not int(summary.get("subscription_changes") or 0)
    notice_color = COLORS["green"] if safe else COLORS["red"]
    notice = (
        "Customer addresses and ports stay unchanged · new connections use the candidate path"
        if safe else
        "Public endpoint leases change · customer subscriptions require operator review"
    )
    _rounded(draw, (MARGIN, 258, WIDTH - MARGIN, 316),
             fill=COLORS["surface"], outline=notice_color, radius=14)
    draw.ellipse((MARGIN + 18, 278, MARGIN + 34, 294), fill=notice_color)
    _text(draw, (MARGIN + 48, 272), notice, font=small_font, fill=COLORS["text"])

    # Fixed columns keep every before/after topology row directly comparable.
    old_x, endpoint_x, new_x = MARGIN, 625, 990
    old_w, endpoint_w, new_w = 520, 320, 554
    for x, label in ((old_x, "BEFORE"), (endpoint_x, "CUSTOMER ENDPOINT"),
                     (new_x, "AFTER")):
        _text(draw, (x, 330), label, font=tiny_font, fill=COLORS["muted"])

    if not visible:
        _rounded(draw, (MARGIN, header_height, WIDTH - MARGIN, header_height + 78),
                 fill=COLORS["surface"])
        _text(draw, (WIDTH // 2, header_height + 39), "No route changes",
              font=body_font, fill=COLORS["green"], anchor="mm")
    for index, change in enumerate(visible):
        top = header_height + index * ROW_HEIGHT
        center_y = top + 65
        kind = str(change.get("kind") or "rerouted")
        color = _change_color(kind)
        panel = str(change.get("panel_name") or change.get("panel_id") or "Panel")
        remark = str(change.get("remark") or f"Host {change.get('host_id', '—')}")
        label = _fit(draw, f"{panel} · {remark}", small_font, old_w - 28)
        _text(draw, (old_x, top + 9), label, font=small_font, fill=COLORS["text"])
        kind_text = kind.replace("_", " ").upper()
        _text(draw, (new_x + new_w, top + 10), kind_text, font=tiny_font,
              fill=color, anchor="ra")

        before_path = (change.get("before") or {}).get("path")
        after_path = (change.get("after") or {}).get("path")
        boxes = [
            (old_x, old_w, _path_label(before_path), COLORS["surface_2"]),
            (endpoint_x, endpoint_w, _endpoint_label(change),
             "#161c35" if not change.get("subscription_change") else "#341922"),
            (new_x, new_w, _path_label(after_path), COLORS["surface_2"]),
        ]
        for left, box_width, value, fill in boxes:
            _rounded(draw, (left, top + 40, left + box_width, top + 94),
                     fill=fill, outline=color if left == endpoint_x else COLORS["border"],
                     radius=12)
            fitted = _fit(draw, value, body_font, box_width - 28)
            _text(draw, (left + 14, top + 54), fitted, font=body_font)
        for start, end in ((old_x + old_w, endpoint_x),
                           (endpoint_x + endpoint_w, new_x)):
            draw.line((start + 8, center_y, end - 10, center_y), fill=color, width=3)
            draw.polygon(((end - 10, center_y - 6), (end, center_y),
                          (end - 10, center_y + 6)), fill=color)

    footer_y = header_height + max(1, len(visible)) * ROW_HEIGHT + 18
    unchanged = int(summary.get("unchanged") or 0)
    footer = f"{unchanged} unchanged route(s) omitted"
    if omitted:
        footer += f" · {omitted} additional changed route(s) retained in MehrControl"
    _text(draw, (MARGIN, footer_y), footer, font=small_font, fill=COLORS["muted"])
    _text(draw, (WIDTH - MARGIN, footer_y), "MehrControl · evidence from retained plans",
          font=small_font, fill=COLORS["muted"], anchor="ra")

    output = BytesIO()
    image.save(output, format="PNG", optimize=True)
    return output.getvalue()
