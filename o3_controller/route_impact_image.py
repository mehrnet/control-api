from __future__ import annotations

from io import BytesIO
from functools import lru_cache
from pathlib import Path
import re
from typing import Any

import arabic_reshaper
from bidi.algorithm import get_display
from PIL import Image, ImageDraw, ImageFont, features


WIDTH = 1800
MARGIN = 56
FONT_PATH = Path(__file__).with_name("assets") / "Vazirmatn-Regular.ttf"
NOTO_PATHS = (
    Path("/usr/share/fonts/noto/NotoSans-Regular.ttf"),
    Path("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf"),
)
EMOJI_PATHS = (
    Path("/usr/share/fonts/noto/NotoColorEmoji.ttf"),
    Path("/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf"),
)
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


@lru_cache(maxsize=1)
def _emoji_font() -> ImageFont.FreeTypeFont | None:
    for path in EMOJI_PATHS:
        if not path.is_file():
            continue
        try:
            # Noto Color Emoji ships a fixed 109 px bitmap strike. Individual
            # glyphs are rendered at that strike and scaled to the text line.
            return ImageFont.truetype(str(path), size=109)
        except OSError:
            continue
    return None


def _is_emoji(char: str) -> bool:
    value = ord(char)
    return (
        0x1F1E6 <= value <= 0x1F1FF or 0x1F300 <= value <= 0x1FAFF
        or 0x2600 <= value <= 0x27BF
    )


def _text_runs(value: str) -> list[tuple[str, bool]]:
    """Split text without breaking flags, modifiers, or ZWJ emoji sequences."""
    runs: list[tuple[str, bool]] = []
    index = 0
    while index < len(value):
        if not _is_emoji(value[index]):
            end = index + 1
            while end < len(value) and not _is_emoji(value[end]):
                end += 1
            runs.append((value[index:end], False))
            index = end
            continue
        end = index + 1
        # Country flags are pairs of regional indicator symbols.
        if (0x1F1E6 <= ord(value[index]) <= 0x1F1FF and end < len(value)
                and 0x1F1E6 <= ord(value[end]) <= 0x1F1FF):
            end += 1
        while end < len(value):
            codepoint = ord(value[end])
            if codepoint in {0xFE0E, 0xFE0F} or 0x1F3FB <= codepoint <= 0x1F3FF:
                end += 1
                continue
            if codepoint == 0x200D and end + 1 < len(value):
                end += 2
                continue
            break
        runs.append((value[index:end], True))
        index = end
    return runs


@lru_cache(maxsize=512)
def _emoji_sprite(value: str, size: int) -> Image.Image | None:
    font = _emoji_font()
    if font is None:
        return None
    canvas = Image.new("RGBA", (180, 180), (0, 0, 0, 0))
    painter = ImageDraw.Draw(canvas)
    try:
        painter.text((8, 4), value, font=font, embedded_color=True)
    except (OSError, ValueError):
        return None
    alpha = canvas.getchannel("A")
    box = alpha.getbbox()
    if not box:
        return None
    glyph = canvas.crop(box)
    target_height = max(1, int(size * 1.05))
    target_width = max(1, round(glyph.width * target_height / glyph.height))
    return glyph.resize((target_width, target_height), Image.Resampling.LANCZOS)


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
    runs = _text_runs(text)
    if not any(is_emoji for _, is_emoji in runs) or _emoji_font() is None:
        try:
            draw.text(xy, text, **options)
        except (KeyError, TypeError):
            options.pop("direction", None)
            options.pop("language", None)
            draw.text(xy, text, **options)
        return

    font_size = int(getattr(font, "size", 18))
    sprites = [
        _emoji_sprite(run, font_size) if is_emoji else None
        for run, is_emoji in runs
    ]
    widths = [
        sprite.width if sprite is not None else int(draw.textlength(run, font=font))
        for (run, _), sprite in zip(runs, sprites)
    ]
    x, y = xy
    if anchor and "r" in anchor:
        x -= sum(widths)
    baseline_y = y - font_size if anchor and "a" in anchor else y
    for (run, _), sprite, width in zip(runs, sprites, widths):
        if sprite is not None:
            emoji_y = baseline_y + max(0, (font_size - sprite.height) // 2)
            draw.bitmap((int(x), int(emoji_y)), sprite)
        else:
            run_options = {"font": font, "fill": fill}
            if _rtl(run) and HAS_RAQM:
                run_options.update({"direction": "rtl", "language": "fa"})
            draw.text((x, baseline_y), run, **run_options)
        x += width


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


def _format_endpoint(endpoint: dict[str, Any]) -> str:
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


def _route_key(change: dict[str, Any]) -> str:
    return f"{change.get('panel_id')}:{change.get('host_id')}"


def _route_positions(changes: list[dict[str, Any]], top: int) -> tuple[
    dict[str, int], list[tuple[str, int, int]], int,
]:
    positions: dict[str, int] = {}
    groups: list[tuple[str, int, int]] = []
    cursor = top
    panels: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for change in changes:
        panel_id = str(change.get("panel_id") or "panel")
        panel_name = str(change.get("panel_name") or panel_id)
        panels.setdefault((panel_id, panel_name), []).append(change)
    for (_, panel_name), routes in panels.items():
        start = cursor
        cursor += 34
        for route in routes:
            positions[_route_key(route)] = cursor + 27
            cursor += 60
        groups.append((panel_name, start, cursor))
        cursor += 14
    return positions, groups, cursor


def _node_positions(changes: list[dict[str, Any]], routes: dict[str, int],
                    side: str, field: str, top: int, bottom: int) -> dict[str, int]:
    sources: dict[str, list[int]] = {}
    for change in changes:
        path = (change.get(side) or {}).get("path") or {}
        value = str(path.get(field) or "")
        if value:
            sources.setdefault(value, []).append(routes[_route_key(change)])
    ordered = sorted(sources, key=lambda key: sum(sources[key]) / len(sources[key]))
    if not ordered:
        return {}
    card_gap = 72
    desired = [int(sum(sources[key]) / len(sources[key])) for key in ordered]
    placed: list[int] = []
    for value in desired:
        placed.append(max(value, placed[-1] + card_gap if placed else top + 34))
    overflow = placed[-1] - (bottom - 34)
    if overflow > 0:
        placed = [value - overflow for value in placed]
    for index in range(len(placed) - 2, -1, -1):
        placed[index] = min(placed[index], placed[index + 1] - card_gap)
    underflow = (top + 34) - placed[0]
    if underflow > 0:
        placed = [value + underflow for value in placed]
    return dict(zip(ordered, placed))


def _connector(draw: ImageDraw.ImageDraw, start: tuple[int, int],
               end: tuple[int, int], color: str, lane: int) -> None:
    bend = start[0] + 38 + lane % 9 * 5
    draw.line((start, (bend, start[1]), (bend, end[1]), end), fill=color, width=2)
    draw.polygon(((end[0] - 8, end[1] - 5), end,
                  (end[0] - 8, end[1] + 5)), fill=color)


def _draw_snapshot(draw: ImageDraw.ImageDraw, changes: list[dict[str, Any]], *,
                   side: str, top: int, plan_id: Any, title: str,
                   accent: str, fonts: dict[str, ImageFont.FreeTypeFont]) -> int:
    route_x, route_w = MARGIN + 28, 650
    ingress_x, ingress_w = 900, 300
    backend_x, backend_w = 1415, 300
    routes, groups, content_bottom = _route_positions(changes, top + 112)
    bottom = content_bottom + 16
    _rounded(draw, (MARGIN, top, WIDTH - MARGIN, bottom),
             fill="#0d161f", outline=COLORS["border"], radius=20)
    draw.rectangle((MARGIN, top, MARGIN + 7, bottom), fill=accent)
    _text(draw, (MARGIN + 28, top + 18), title, font=fonts["heading"], fill=accent)
    _text(draw, (MARGIN + 28, top + 57), f"PLAN #{plan_id or '—'}",
          font=fonts["tiny"], fill=COLORS["muted"])
    for x, label in ((route_x, "PANELS · USER-FACING INBOUNDS"),
                     (ingress_x, "O³ INGRESS EDGES"),
                     (backend_x, "PHYSICAL BACKENDS")):
        _text(draw, (x, top + 82), label, font=fonts["tiny"], fill=COLORS["muted"])

    ingress = _node_positions(
        changes, routes, side, "ingress_edge", top + 112, content_bottom,
    )
    backends = _node_positions(
        changes, routes, side, "backend", top + 112, content_bottom,
    )

    # Relationship lines sit beneath cards, matching the live visualizer.
    for index, change in enumerate(changes):
        path = (change.get(side) or {}).get("path") or {}
        route_y = routes[_route_key(change)]
        edge = str(path.get("ingress_edge") or "")
        backend = str(path.get("backend") or "")
        color = _change_color(str(change.get("kind") or "rerouted"))
        line_color = color if side == "after" else "#53677a"
        if edge and edge in ingress:
            _connector(draw, (route_x + route_w, route_y),
                       (ingress_x, ingress[edge]), line_color, index)
        if edge and backend and edge in ingress and backend in backends:
            _connector(draw, (ingress_x + ingress_w, ingress[edge]),
                       (backend_x, backends[backend]), line_color, index)

    # Panel boundaries and one compact node per managed inbound.
    for panel_name, group_top, group_bottom in groups:
        _rounded(draw, (route_x - 14, group_top, route_x + route_w, group_bottom),
                 fill="#101b25", outline="#263746", radius=14)
        _text(draw, (route_x, group_top + 6), panel_name,
              font=fonts["small"], fill=COLORS["text"])
    for change in changes:
        center = routes[_route_key(change)]
        kind = str(change.get("kind") or "rerouted")
        color = _change_color(kind)
        state = change.get(side) or {}
        endpoint = state.get("endpoint") or (
            (change.get("after") or {}).get("endpoint") or
            (change.get("before") or {}).get("endpoint") or {}
        )
        remark = str(change.get("remark") or f"Host {change.get('host_id', '—')}")
        box = (route_x, center - 24, route_x + route_w - 14, center + 24)
        _rounded(draw, box, fill=COLORS["surface_2"],
                 outline=color if side == "after" else COLORS["border"], radius=10)
        draw.ellipse((route_x + 13, center - 5, route_x + 23, center + 5), fill=color)
        _text(draw, (route_x + 34, center - 17),
              _fit(draw, remark, fonts["small"], 260), font=fonts["small"])
        _text(draw, (route_x + 310, center - 16),
              _fit(draw, _format_endpoint(endpoint), fonts["small"], 300),
              font=fonts["small"], fill=COLORS["cyan"])
        if not state.get("path"):
            _text(draw, (route_x + route_w - 28, center - 15), "NOT ROUTED",
                  font=fonts["tiny"], fill=COLORS["red"], anchor="ra")

    def node_cards(values: dict[str, int], x: int, width: int,
                   subtitle: str, color: str) -> None:
        for name, center in values.items():
            _rounded(draw, (x, center - 27, x + width, center + 27),
                     fill=COLORS["surface_2"], outline=color, radius=12)
            draw.ellipse((x + 15, center - 6, x + 27, center + 6), fill=color)
            _text(draw, (x + 38, center - 19),
                  _fit(draw, name, fonts["body"], width - 52), font=fonts["body"])
            _text(draw, (x + 38, center + 7), subtitle,
                  font=fonts["tiny"], fill=COLORS["muted"])

    node_cards(ingress, ingress_x, ingress_w, "O³ ingress edge", COLORS["cyan"])
    node_cards(backends, backend_x, backend_w, "physical server", COLORS["accent"])
    return bottom


def render_route_impact_png(impact: dict[str, Any], *, mode: str = "dry-run",
                            status: str = "observed") -> bytes:
    """Render current and proposed topology snapshots for Telegram."""
    summary = impact.get("summary") or {}
    changed = [
        row for row in (impact.get("changes") or [])
        if str(row.get("kind") or "unchanged") != "unchanged"
    ]
    max_rows = 44
    visible = changed[:max_rows]
    omitted = len(changed) - len(visible)
    panels = len({str(row.get("panel_id")) for row in visible})
    snapshot_height = 128 + max(1, len(visible)) * 60 + panels * 48
    height = 240 + snapshot_height * 2 + 92
    image = Image.new("RGB", (WIDTH, height), COLORS["background"])
    draw = ImageDraw.Draw(image)
    fonts = {
        "title": _font(40), "heading": _font(27), "body": _font(21),
        "small": _font(18), "tiny": _font(15),
    }

    # Header and plan identity.
    draw.ellipse((MARGIN, 42, MARGIN + 22, 64), fill=COLORS["accent"])
    _text(draw, (MARGIN + 36, 34), "O³ ROUTE IMPACT", font=fonts["small"],
          fill=COLORS["accent"])
    _text(draw, (MARGIN, 77), "Current and proposed topology", font=fonts["title"])
    baseline = impact.get("baseline_plan") or {}
    candidate = impact.get("candidate_plan") or {}
    plan_text = f"Plan #{baseline.get('id', '—')}  →  #{candidate.get('id', '—')}"
    _text(draw, (WIDTH - MARGIN, 53), plan_text, font=fonts["heading"],
          fill=COLORS["text"], anchor="ra")
    _text(draw, (WIDTH - MARGIN, 92), f"{mode.upper()} · {status.upper()}",
          font=fonts["small"], fill=COLORS["muted"], anchor="ra")
    summary_text = (
        f"{summary.get('changed', 0)} changed routes   ·   "
        f"{summary.get('panels_affected', 0)} panels   ·   "
        f"{summary.get('ingress_changes', 0)} ingress moves   ·   "
        f"{summary.get('subscription_changes', 0)} subscription changes"
    )
    _text(draw, (MARGIN, 142), summary_text, font=fonts["body"],
          fill=COLORS["muted"])

    safe = not int(summary.get("subscription_changes") or 0)
    notice_color = COLORS["green"] if safe else COLORS["red"]
    notice = (
        "Customer addresses and ports stay unchanged · new connections use the candidate path"
        if safe else
        "Public endpoint leases change · customer subscriptions require operator review"
    )
    _rounded(draw, (MARGIN, 180, WIDTH - MARGIN, 228),
             fill=COLORS["surface"], outline=notice_color, radius=14)
    draw.ellipse((MARGIN + 18, 196, MARGIN + 34, 212), fill=notice_color)
    _text(draw, (MARGIN + 48, 190), notice, font=fonts["small"], fill=COLORS["text"])

    before_bottom = _draw_snapshot(
        draw, visible, side="before", top=254,
        plan_id=baseline.get("id"), title="CURRENT · BEFORE",
        accent="#64748b", fonts=fonts,
    )
    after_bottom = _draw_snapshot(
        draw, visible, side="after", top=before_bottom + 28,
        plan_id=candidate.get("id"), title="PROPOSED · AFTER",
        accent=COLORS["accent"], fonts=fonts,
    )

    footer_y = after_bottom + 24
    unchanged = int(summary.get("unchanged") or 0)
    footer = f"{unchanged} unchanged route(s) omitted"
    if omitted:
        footer += f" · {omitted} additional changed route(s) retained in MehrControl"
    _text(draw, (MARGIN, footer_y), footer, font=fonts["small"], fill=COLORS["muted"])
    _text(draw, (WIDTH - MARGIN, footer_y), "MehrControl · evidence from retained plans",
          font=fonts["small"], fill=COLORS["muted"], anchor="ra")

    output = BytesIO()
    image.save(output, format="PNG", optimize=True)
    return output.getvalue()


def render_route_impact_error_png(*, source_plan_id: Any, candidate_plan_id: Any,
                                  error: str) -> bytes:
    """Return a durable photo artifact when detailed topology rendering fails."""
    image = Image.new("RGB", (1200, 420), COLORS["background"])
    draw = ImageDraw.Draw(image)
    title = _font(34)
    body = _font(22)
    small = _font(18)
    _rounded(draw, (40, 40, 1160, 380), fill=COLORS["surface"],
             outline=COLORS["red"], radius=20, width=3)
    _text(draw, (72, 72), "O³ ROUTE IMPACT", font=small, fill=COLORS["red"])
    _text(draw, (72, 116), "Topology preview unavailable", font=title)
    _text(draw, (72, 178),
          f"Plan #{source_plan_id or '—'}  →  #{candidate_plan_id or '—'}",
          font=body, fill=COLORS["muted"])
    _text(draw, (72, 236),
          _fit(draw, error, small, 1030), font=small, fill=COLORS["red"])
    _text(draw, (72, 318),
          "The decision was retained; inspect the Admin operation timeline.",
          font=small, fill=COLORS["muted"])
    output = BytesIO()
    image.save(output, format="PNG", optimize=True)
    return output.getvalue()
