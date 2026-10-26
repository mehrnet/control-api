from o3_controller.monitoring_image import render_monitoring_html


def test_server_monitoring_renderer_uses_the_saved_document_contract():
    template = """<!doctype html><html><body><main class="monitor">
    <h1>{{panel_name}}</h1>{{#items}}<p class="{{status_tone}}">{{name}} {{latency_label}}</p>{{/items}}
    {{^items}}<i>empty</i>{{/items}}</main></body></html>"""
    rendered = render_monitoring_html(
        template, {"name": "Panel <A>"},
        {"passing": 1, "total": 2, "monitoring_state": "attention"},
        [
            {"remark": "🇩🇪 Germany", "status": "healthy", "warm_min_ttfb_ms": 98,
             "protocol": "vless", "network": "tcp", "security": "reality"},
            {"remark": "Skipped", "status": "skipped", "protocol": "vless"},
        ],
    )
    assert "Panel &lt;A&gt;" in rendered
    assert "🇩🇪 Germany 98 ms" in rendered
    assert "Skipped" not in rendered
    assert "{{" not in rendered


def test_server_monitoring_renderer_distinguishes_failed_from_pending():
    template = """<!doctype html><html><body><main class="monitor">
    {{#items}}<p class="{{status_tone}}">{{name}} {{latency_label}}</p>{{/items}}
    </main></body></html>"""
    rendered = render_monitoring_html(
        template, {"name": "Panel"},
        {"passing": 0, "total": 2, "monitoring_state": "attention"},
        [
            {
                "remark": "Executed failure", "status": "failed",
                "authority_state": "inconclusive", "protocol": "vless",
            },
            {"remark": "Not measured", "status": "not_run", "protocol": "vless"},
        ],
    )
    assert 'class="failed">Executed failure -1' in rendered
    assert 'class="pending">Not measured Pending' in rendered


def test_server_monitoring_renderer_preserves_three_radar_operators():
    template = """<!doctype html><html><body><main class="monitor">
    {{#items}}<p>{{mci_label}}|{{mtn_label}}|{{de_h_label}}|{{latency_label}}</p>{{/items}}
    </main></body></html>"""
    rendered = render_monitoring_html(
        template, {"name": "Panel"}, {"passing": 1, "total": 1}, [{
            "config_id": "radar-a", "protocol": "vless",
            "operators": {
                "radar-mci": {"code": "MCI", "status": "ok", "latency_ms": 91},
                "radar-mtn": {"code": "MTN", "status": "failed"},
                "radar-de": {"code": "DE-H", "status": "ok", "latency_ms": 34},
            },
        }],
    )
    assert "91 ms|-1|34 ms|34 ms" in rendered
