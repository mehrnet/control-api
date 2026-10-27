from __future__ import annotations

import threading
import time
from typing import Any


class PanelAPIBudget:
    """Persist and cache nonessential upstream panel cooldowns.

    PostgreSQL is the authority so worker leadership changes retain existing
    pressure protection. Process memory is only a short-lived read cache.
    """

    def __init__(self, store: Any, settings: Any) -> None:
        self.store = store
        self.settings = settings
        self._lock = threading.Lock()
        self._cache: dict[str, dict[str, Any]] = {}

    def state(self, panel_id: str) -> dict[str, Any]:
        with self._lock:
            cached = self._cache.get(panel_id)
        if cached is not None:
            return dict(cached)
        saved = self.store.controller_setting(
            f"panel_api_budget:{panel_id}", {},
        )
        value = dict(saved) if isinstance(saved, dict) else {}
        with self._lock:
            current = self._cache.get(panel_id)
            if current is None:
                self._cache[panel_id] = value
                current = value
        return dict(current)

    def record(
        self,
        panel_id: str,
        operation: str,
        duration_ms: int,
        *,
        success: bool,
        deferred: bool = False,
    ) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        # Load shared state before taking the mutation lock so a newly elected
        # worker never replaces an existing cooldown with process defaults.
        self.state(panel_id)
        with self._lock:
            row = self._cache.setdefault(panel_id, {
                "scan_count": 0,
                "fingerprint_count": 0,
                "deferred_count": 0,
                "last_duration_ms": 0,
                "last_operation": None,
                "last_success": None,
                "cooldown_until_ms": 0,
            })
            count_key = f"{operation}_count"
            row[count_key] = int(row.get(count_key) or 0) + 1
            row["last_duration_ms"] = int(duration_ms)
            row["last_operation"] = operation
            row["last_success"] = bool(success)
            if deferred:
                row["deferred_count"] = int(
                    row.get("deferred_count") or 0
                ) + 1
            if (
                success
                and duration_ms >= self.settings.panel_slow_threshold_ms
            ):
                row["cooldown_until_ms"] = max(
                    int(row.get("cooldown_until_ms") or 0),
                    now_ms
                    + self.settings.panel_slow_cooldown_seconds * 1000,
                )
            row["cooldown_remaining_ms"] = max(
                0, int(row.get("cooldown_until_ms") or 0) - now_ms,
            )
            row["updated_at_ms"] = now_ms
            value = dict(row)
        try:
            self.store.save_controller_setting(
                f"panel_api_budget:{panel_id}", value,
            )
        except Exception:
            # Budget persistence protects optional reads, but telemetry failure
            # must not turn a successful upstream request into failed work.
            pass
        return value

    def nonessential_deferred(self, panel_id: str) -> int:
        state = self.state(panel_id)
        return max(
            0,
            int(state.get("cooldown_until_ms") or 0)
            - int(time.time() * 1000),
        )


__all__ = ["PanelAPIBudget"]
