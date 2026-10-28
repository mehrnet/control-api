from __future__ import annotations

import secrets
import html
import json
import re
from dataclasses import dataclass
from typing import Any

from .executor import AwaitChild, OperationContext, OperationRegistry


class NotificationResourceNotFound(LookupError):
    """Raised when a retained notification resource no longer exists."""


TEMPLATE_VARIABLE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]{0,63})\s*\}\}")


def render_notification_text(
    template: str, variables: dict[str, Any] | None, *, parse_mode: str,
) -> str:
    """Render a deliberately small, non-executable notification template."""
    values = variables or {}

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in values:
            raise ValueError(f"notification template value is missing: {name}")
        value = values[name]
        if isinstance(value, (dict, list)):
            rendered = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        elif value is None:
            rendered = ""
        else:
            rendered = str(value)
        return html.escape(rendered) if parse_mode == "HTML" else rendered

    result = TEMPLATE_VARIABLE.sub(replace, str(template))
    if not result.strip() or len(result) > 4096:
        raise ValueError("rendered notification text must contain 1 to 4096 characters")
    return result


@dataclass(frozen=True)
class NotificationFlowServices:
    store: Any
    notification_service: Any


def enqueue_notification_message(
    store: Any,
    panel_id: str,
    destination_id: int,
    *,
    text: str,
    parse_mode: str = "HTML",
    disable_notification: bool = False,
    idempotency_key: str,
) -> dict[str, Any]:
    panel = str(panel_id or "").strip()
    request_key = str(idempotency_key or "").strip()
    if not panel or not request_key:
        raise ValueError("notification message requires panel and idempotency key")
    work_key = f"notification:message:{panel}:{int(destination_id)}:{request_key}"
    return store.enqueue_reconciliation(
        work_key, "notification.message",
        scope_type="notification", scope_id=f"{panel}:{int(destination_id)}",
        trigger="flow.notification-message",
        payload={
            "panel_id": panel, "destination_id": int(destination_id),
            "text": str(text), "parse_mode": str(parse_mode),
            "disable_notification": bool(disable_notification),
            "idempotency_key": request_key,
        },
        reason="flow requested notification delivery",
        priority=80, max_attempts=3, lane="maintenance",
        exclusion_key=f"notification-destination:{panel}:{int(destination_id)}",
    )


def accept_notification_operation(
    store: Any,
    panel_id: str,
    operation: str,
    *,
    principal: dict[str, Any],
    destination_id: int | None = None,
    delivery_id: int | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Validate and durably queue one outbound Telegram operation."""

    panel = str(panel_id or "").strip()
    selected = str(operation or "").strip()
    if not panel or selected not in {"test", "replay"}:
        raise ValueError("unsupported notification operation")
    resource_id: int
    payload: dict[str, Any] = {"panel_id": panel}
    if selected == "test":
        if destination_id is None or store.notification_destination(
            panel, int(destination_id),
        ) is None:
            raise NotificationResourceNotFound(
                "notification destination not found"
            )
        resource_id = int(destination_id)
        payload["destination_id"] = resource_id
    else:
        if delivery_id is None:
            raise NotificationResourceNotFound(
                "announcement delivery not found"
            )
        source = store.notification_delivery(
            panel, int(delivery_id), include_payload=False,
        )
        if source is None:
            raise NotificationResourceNotFound(
                "announcement delivery not found"
            )
        if str(source.get("event_type") or "").endswith(".test"):
            raise ValueError("temporary test messages cannot be replayed")
        resource_id = int(delivery_id)
        payload["delivery_id"] = resource_id
    request_key = str(idempotency_key or secrets.token_hex(16)).strip()
    if not request_key or len(request_key) > 200:
        raise ValueError(
            "notification idempotency key must contain 1 to 200 characters"
        )
    correlation_id = (
        f"notification:{selected}:{panel}:{resource_id}:{request_key}"
    )
    existing = store.operation_by_correlation(correlation_id)
    if existing is not None:
        return {
            "status": "accepted", "duplicate": True,
            "operation_id": existing["id"],
            "work_key": existing.get("resource_id"),
        }
    work_key = f"notification:{selected}:{panel}:{resource_id}:{request_key}"
    operation_id = store.start_operation(
        f"notification.{selected}", trigger="api", panel_id=panel,
        resource_id=work_key, correlation_id=correlation_id,
        actor_id=str(principal.get("account_id") or "account"),
        actor_role=str(principal.get("role") or "user"),
    )
    try:
        job = store.enqueue_reconciliation(
            work_key, f"notification.{selected}",
            scope_type="notification", scope_id=f"{panel}:{resource_id}",
            trigger=f"operator.notification-{selected}",
            payload={**payload, "accepted_operation_id": operation_id},
            reason=f"operator requested notification {selected}",
            priority=80, max_attempts=1, lane="maintenance",
            exclusion_key=(
                f"notification-destination:{panel}:{resource_id}"
                if selected == "test"
                else f"notification-delivery:{panel}:{resource_id}"
            ),
        )
    except Exception as exc:
        store.finish_operation(operation_id, "failed", error=str(exc))
        raise
    store.record_operation_event(
        operation_id, "notification-queued",
        f"Queued notification {selected}",
        details={"panel_id": panel, **payload, "work_key": work_key},
    )
    return {
        "status": "accepted", "operation_id": operation_id, "job": job,
    }


def register_notification_operations(
    registry: OperationRegistry,
    *,
    services: NotificationFlowServices,
) -> None:
    """Bind outbound notification I/O to the leased Flow executor."""

    def list_destinations(
        context: OperationContext, config: dict[str, Any],
    ) -> dict[str, Any]:
        connection = str(context.connection_id or "")
        panel_id = str(config.get("panel_id") or "").strip()
        destination_id: int | None = None
        if connection:
            parts = connection.split(":")
            if len(parts) != 3 or parts[0] != "notification":
                raise ValueError(
                    "notification listing requires a notification connection"
                )
            panel_id = parts[1]
            destination_id = int(parts[2])
        if not panel_id:
            raise ValueError("notification destination listing requires a panel_id")
        principal = context.principal
        if str(principal.get("role") or "") != "root" and panel_id not in {
            str(value) for value in principal.get("panel_ids") or []
        }:
            raise PermissionError("notification panel is unavailable to this account")
        destinations = services.store.notification_destinations(panel_id)
        if destination_id is not None:
            destinations = [
                value for value in destinations
                if int(value.get("id") or 0) == destination_id
            ]
        return {"panel_id": panel_id, "destinations": destinations}

    def test_destination(
        context: OperationContext, payload: dict[str, Any],
    ) -> dict[str, Any]:
        panel_id = str(payload.get("panel_id") or "")
        destination_id = int(payload["destination_id"])
        context.mark("notification-test", {
            "panel_id": panel_id, "destination_id": destination_id,
        })
        delivery = services.notification_service.test(
            panel_id, destination_id,
        )
        return {"status": "delivered", "delivery": delivery}

    def send_message(
        context: OperationContext, payload: dict[str, Any],
    ) -> dict[str, Any]:
        panel_id = str(payload.get("panel_id") or "")
        destination_id = int(payload["destination_id"])
        context.mark("notification-send", {
            "panel_id": panel_id, "destination_id": destination_id,
            "disable_notification": bool(payload.get("disable_notification")),
        })
        delivery = services.notification_service.send_message(
            panel_id, destination_id, str(payload.get("text") or ""),
            parse_mode=str(payload.get("parse_mode") or "HTML"),
            disable_notification=bool(payload.get("disable_notification")),
        )
        return {"status": "delivered", "delivery": delivery}

    def request_message(
        context: OperationContext, config: dict[str, Any],
    ) -> AwaitChild:
        connection = str(context.connection_id or "")
        parts = connection.split(":")
        if len(parts) != 3 or parts[0] != "notification":
            raise ValueError("message sending requires a notification connection")
        panel_id, destination_id = parts[1], int(parts[2])
        if services.store.notification_destination(panel_id, destination_id) is None:
            raise NotificationResourceNotFound("notification destination not found")
        parse_mode = str(config.get("parse_mode") or "HTML")
        text = render_notification_text(
            str(config.get("text") or ""),
            config.get("variables") if isinstance(config.get("variables"), dict) else {},
            parse_mode=parse_mode,
        )
        job = enqueue_notification_message(
            services.store, panel_id, destination_id,
            text=text,
            parse_mode=parse_mode,
            disable_notification=bool(config.get("disable_notification")),
            idempotency_key=context.idempotency_key,
        )
        work_key = str(job.get("work_key") or "")
        if not work_key:
            raise RuntimeError("notification queue did not retain a work key")
        return AwaitChild(
            work_key=work_key, poll_after_ms=1_000,
            accepted={"status": "accepted", "work_key": work_key,
                      "generation": job.get("generation")},
        )

    def replay_delivery(
        context: OperationContext, payload: dict[str, Any],
    ) -> dict[str, Any]:
        panel_id = str(payload.get("panel_id") or "")
        delivery_id = int(payload["delivery_id"])
        context.mark("notification-replay", {
            "panel_id": panel_id, "delivery_id": delivery_id,
        })
        delivery = services.notification_service.replay(
            panel_id, delivery_id,
        )
        return {"status": "delivered", "delivery": delivery}

    registry.register("notifications", "destinations.list", list_destinations)
    registry.register("notifications", "message.send", request_message)
    registry.register("notifications", "message.deliver", send_message)
    registry.register("notifications", "destination.test", test_destination)
    registry.register("notifications", "delivery.replay", replay_delivery)
    registry.bind_job_kind(
        "notification.test", "notifications", "destination.test",
    )
    registry.bind_job_kind(
        "notification.replay", "notifications", "delivery.replay",
    )
    registry.bind_job_kind(
        "notification.message", "notifications", "message.deliver",
    )


__all__ = [
    "NotificationFlowServices", "NotificationResourceNotFound",
    "accept_notification_operation", "enqueue_notification_message",
    "register_notification_operations",
]
