from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable

from .service import FlowService


@dataclass(frozen=True)
class InternalFlowEventBridge:
    """Fan controller facts into account-scoped core.event triggers.

    Event delivery is intentionally best-effort: observing an internal event
    must never become part of the operation's success boundary.
    """

    service: FlowService
    principal_for_account: Callable[[str], dict[str, Any] | None]

    def emit(
        self, event: str, payload: dict[str, Any], *, event_id: str,
        account_ids: Iterable[str],
    ) -> dict[str, Any]:
        matched = 0
        failed: dict[str, str] = {}
        delivered: list[str] = []
        for account_id in dict.fromkeys(str(value) for value in account_ids if value):
            principal = self.principal_for_account(account_id)
            if principal is None:
                continue
            try:
                runs = self.service.emit_event(
                    principal, event, dict(payload), event_id=event_id,
                )
                matched += len(runs)
                delivered.append(account_id)
            except Exception as exc:  # event observation cannot break its source operation
                failed[account_id] = str(exc)
        return {"event": event, "matched_flows": matched,
                "accounts": delivered, "failed": failed}
