from __future__ import annotations

import time
from dataclasses import dataclass
from threading import Event
from typing import Any, Callable

from .service import FlowService


@dataclass(frozen=True)
class FlowTriggerRunner:
    """Dispatch persisted interval slots into the generic Flow queue.

    The unique trigger key on each run is the cross-worker lease: duplicate
    ticks, leadership changes, and process restarts can all observe the same
    slot, but only one durable run is created and enqueued.
    """

    service: FlowService
    stop_event: Event
    observe: Callable[[dict[str, Any]], None] | None = None
    poll_seconds: float = 5.0

    def tick(self, now_ms: int | None = None) -> dict[str, Any]:
        timestamp_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        timestamp = timestamp_ms // 1000
        dispatched = duplicates = failed = 0
        errors: list[dict[str, str]] = []
        for flow in self.service.repository.published_for_trigger("schedule"):
            try:
                config = (flow["definition"].get("trigger") or {}).get("config") or {}
                interval = int(config.get("every_seconds") or 0)
                offset = int(config.get("offset_seconds") or 0)
                if interval < 30 or offset < 0 or offset >= interval:
                    raise ValueError("published schedule has invalid interval settings")
                shifted = timestamp - offset
                if shifted < 0:
                    continue
                fire_at = (shifted // interval) * interval + offset
                result = self.service.run_triggered(
                    flow,
                    inputs={"schedule": {
                        "scheduled_at_ms": fire_at * 1000,
                        "observed_at_ms": timestamp_ms,
                        "every_seconds": interval,
                    }},
                    trigger_key=(
                        f"schedule:v{int(flow['current_version'])}:{fire_at}"
                    ),
                    actor="flow.scheduler",
                )
                if result.get("duplicate"):
                    duplicates += 1
                else:
                    dispatched += 1
            except Exception as exc:
                failed += 1
                errors.append({
                    "flow_id": str(flow.get("flow_id") or ""),
                    "error": str(exc)[:500],
                })
        report = {
            "observed_at_ms": timestamp_ms, "dispatched": dispatched,
            "duplicates": duplicates, "failed": failed, "errors": errors,
        }
        if self.observe is not None:
            try:
                self.observe(report)
            except Exception:
                # Observability cannot make an otherwise healthy dispatcher
                # look dead to the worker supervisor.
                pass
        return report

    def run(self) -> None:
        while not self.stop_event.is_set():
            self.tick()
            if self.stop_event.wait(max(1.0, float(self.poll_seconds))):
                return


__all__ = ["FlowTriggerRunner"]
