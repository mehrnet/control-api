from types import SimpleNamespace
from unittest.mock import Mock

from control_api.flows import PanelAPIBudget


def settings():
    return SimpleNamespace(
        panel_slow_threshold_ms=100,
        panel_slow_cooldown_seconds=120,
    )


def test_panel_api_budget_persists_cooldown_and_counts() -> None:
    store = Mock()
    store.controller_setting.return_value = {
        "scan_count": 4,
        "cooldown_until_ms": 0,
    }
    budget = PanelAPIBudget(store, settings())

    value = budget.record("panel-a", "scan", 150, success=True)

    assert value["scan_count"] == 5
    assert value["last_operation"] == "scan"
    assert value["last_success"] is True
    assert value["cooldown_remaining_ms"] > 0
    store.save_controller_setting.assert_called_once_with(
        "panel_api_budget:panel-a", value,
    )
    assert budget.nonessential_deferred("panel-a") > 0


def test_panel_api_budget_recovers_shared_state_after_takeover() -> None:
    store = Mock()
    store.controller_setting.return_value = {
        "fingerprint_count": 8,
        "deferred_count": 2,
        "cooldown_until_ms": 0,
    }
    budget = PanelAPIBudget(store, settings())

    value = budget.record(
        "panel-a", "fingerprint", 10, success=True, deferred=True,
    )

    assert value["fingerprint_count"] == 9
    assert value["deferred_count"] == 3
    assert budget.state("panel-a") == value
    store.controller_setting.assert_called_once_with(
        "panel_api_budget:panel-a", {},
    )
