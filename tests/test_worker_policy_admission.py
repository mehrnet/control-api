from pathlib import Path
import runpy

import pytest


permits = runpy.run_path(str(Path(__file__).parents[1] / "ops/scripts/apply_worker_protocol_policy.py"))["permits_verified_edge_format_warning"]
WARNING = {"repair_reasons": ["edge-accounting-state-missing-or-stale"]}
HEALTHY = {"service_health": True, "data_plane_health": True, "data_plane_complete": True}


def test_explicitly_verified_warning_is_admitted():
    assert permits(WARNING, HEALTHY, True)
    assert not permits(WARNING, HEALTHY, False)


@pytest.mark.parametrize("key", list(HEALTHY))
@pytest.mark.parametrize("value", [False, None, "true"])
def test_never_admits_incomplete_or_unhealthy_runtime(key, value):
    assert not permits(WARNING, {**HEALTHY, key: value}, True)


@pytest.mark.parametrize("reasons", [[], ["routing-map-drift"], WARNING["repair_reasons"] + ["metering-state-missing-or-stale"]])
def test_never_admits_other_repair_reasons(reasons):
    assert not permits({"repair_reasons": reasons}, HEALTHY, True)
