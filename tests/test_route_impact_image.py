from io import BytesIO

from PIL import Image

from o3_controller.route_impact_image import (
    FONT_PATH, _emoji_font, _emoji_sprite, _fallback_shape,
    render_route_impact_png,
)


def test_route_impact_png_renders_persian_names_and_before_after_paths():
    impact = {
        "baseline_plan": {"id": 544},
        "candidate_plan": {"id": 615},
        "summary": {
            "changed": 2, "panels_affected": 1, "ingress_changes": 1,
            "subscription_changes": 0, "unchanged": 7,
        },
        "changes": [{
            "panel_id": "premium", "panel_name": "Premium",
            "host_id": "one", "remark": "🇩🇪 آلمان 🔄",
            "kind": "rerouted", "subscription_change": False,
            "connection_effect": "new_connections_change_ingress",
            "before": {
                "endpoint": {"addresses": ["edge.example"], "public_port": 31001},
                "path": {"ingress_edge": "sv1", "mode": "relay", "backend": "node-a"},
            },
            "after": {
                "endpoint": {"addresses": ["edge.example"], "public_port": 31001},
                "path": {"ingress_edge": "sv2", "mode": "direct", "backend": "node-b"},
            },
        }],
    }
    png = render_route_impact_png(impact, mode="dry-run", status="observed")
    image = Image.open(BytesIO(png))

    assert FONT_PATH.name == "Vazirmatn-Regular.ttf"
    assert FONT_PATH.is_file()
    assert image.format == "PNG"
    assert image.width == 1800
    assert 500 < image.height < 10_000
    assert len(image.resize((100, 100)).getcolors(maxcolors=10_001) or []) > 10
    assert _fallback_shape("Premium · آلمان") != "Premium · آلمان"
    assert _fallback_shape("Premium · آلمان").startswith("Premium · ")


def test_country_flags_and_emoji_use_the_color_emoji_font():
    assert _emoji_font() is not None
    for value in ("🇩🇪", "🔄"):
        sprite = _emoji_sprite(value, 24)
        assert sprite is not None
        assert sprite.mode == "RGBA"
        assert sprite.width > 4 and sprite.height > 4
        colors = sprite.convert("RGB").getcolors(maxcolors=100_000) or []
        assert len(colors) > 8
