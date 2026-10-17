from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable

from .client import PanelClient, panel_client
from .store import Store


VERSION_RE = re.compile(r"(?i)(?<![\w.])(v?)(\d+(?:\.\d+)+)(?![\w.])")


def next_version_text(value: str | None) -> tuple[str, str]:
    """Increment the least-significant decimal component with base-10 carry."""
    text = str(value or "")
    match = VERSION_RE.search(text)
    if not match:
        version = "v1.0"
        return (version if not text.strip() else f"{text.rstrip()} · {version}"), version
    parts = [int(part) for part in match.group(2).split(".")]
    index = len(parts) - 1
    parts[index] += 1
    while index > 0 and parts[index] >= 10:
        parts[index] = 0
        index -= 1
        parts[index] += 1
    version = f"{match.group(1)}{'.'.join(map(str, parts))}"
    return text[:match.start()] + version + text[match.end():], version


class VersionBumpService:
    def __init__(self, store: Store,
                 panel_factory: Callable[..., PanelClient] = panel_client,
                 notifier: Any | None = None):
        self.store = store
        self.panel_factory = panel_factory
        self.notifier = notifier

    def _event(self, operation_id: str | None, stage: str, message: str,
               *, level: str = "info",
               details: dict[str, Any] | None = None) -> None:
        if not operation_id:
            return
        try:
            self.store.record_operation_event(
                operation_id, stage, message, level=level, details=details
            )
        except Exception:
            # Journaling must not make the panel mutation less reliable.
            pass

    def _recover_stale_target(self, panel_id: str, host_id: str,
                              operation_id: str | None) -> str | None:
        """Rebind a deleted target when one version-bearing host is unambiguous."""
        if self.store.version_target_exists(panel_id, host_id):
            return host_id
        panel = next(
            (row for row in self.store.panel_registry() if row["panel_id"] == panel_id),
            {},
        )
        state = panel.get("version_state") or {}
        previous_version = str(state.get("last_version") or "")
        candidates: list[dict[str, Any]] = []
        for candidate in self.store.version_host_candidates(panel_id):
            match = VERSION_RE.search(str(candidate.get("remark") or ""))
            if not match:
                continue
            version = f"{match.group(1)}{match.group(2)}"
            if not previous_version or version == previous_version:
                candidates.append(candidate)
        if len(candidates) != 1:
            return None
        replacement = str(candidates[0]["host_id"])
        if not self.store.rebind_version_host(panel_id, host_id, replacement):
            return None
        self._event(
            operation_id, "version.target.recovered",
            "Rebound the deleted revision target to the matching live host",
            level="warning",
            details={"old_host_id": host_id, "new_host_id": replacement,
                     "version": previous_version},
        )
        return replacement

    def synchronize_target(self, panel_id: str) -> dict[str, Any]:
        """Activate a selected revision target without spuriously bumping it.

        Existing versions become the baseline. A versionless label is initialized
        to v1.0, written through the panel API, and read back before success is
        recorded.
        """
        try:
            config = self.store.panel_config(panel_id)
            if config is None:
                raise RuntimeError("panel is no longer available")
            panel = next(
                (row for row in self.store.panel_registry()
                 if row["panel_id"] == panel_id),
                None,
            )
            host_id = str((panel or {}).get("version_host_id") or "")
            if not host_id:
                return {"panel_id": panel_id, "status": "disabled"}
            client = self.panel_factory(config)
            host = client.host(host_id)
            remark = str(host.get("remark") or "")
            match = VERSION_RE.search(remark)
            initialized = match is None
            if initialized:
                updated_remark, version = next_version_text(remark)
                update_version = getattr(client, "update_version_host", None)
                if update_version is not None:
                    update_version(host_id, updated_remark)
                else:
                    client.update_host(host_id, {**host, "remark": updated_remark})
                observed = client.host(host_id)
                if str(observed.get("remark") or "") != updated_remark:
                    raise RuntimeError("panel accepted the revision update but live read-back did not match")
            else:
                version = f"{match.group(1)}{match.group(2)}"
            self.store.complete_version_sync(panel_id, version)
            return {
                "panel_id": panel_id, "status": "initialized" if initialized else "synchronized",
                "version": version,
            }
        except Exception as exc:
            self.store.fail_version_sync(panel_id, str(exc))
            raise

    def process_due(self, now_ms: int | None = None,
                    panel_id: str | None = None,
                    operation_id: str | None = None) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        for pending in self.store.claim_due_version_bumps(
            now_ms, panel_id=panel_id
        ):
            current_panel_id = str(pending["panel_id"])
            expected = int(pending["last_change_at_ms"])
            current_operation_id = operation_id
            owns_operation = current_operation_id is None
            if owns_operation:
                current_operation_id = self.store.start_operation(
                    "subscription.version.bump", trigger="debounce",
                    panel_id=current_panel_id,
                    resource_id=str(pending.get("version_host_id") or ""),
                )
            try:
                self._event(
                    current_operation_id, "version.read",
                    "Reading the live subscription revision host",
                    details={"scan_id": pending.get("trigger_scan_id")},
                )
                config = self.store.panel_config(current_panel_id)
                if config is None:
                    raise RuntimeError("panel is no longer available")
                host_id = str(pending["version_host_id"])
                recovered_host_id = self._recover_stale_target(
                    current_panel_id, host_id, current_operation_id
                )
                if recovered_host_id is None:
                    message = (
                        f"revision target {host_id} is absent from the latest inventory; "
                        "select a live revision host"
                    )
                    self.store.suspend_version_bump(
                        current_panel_id, expected, message
                    )
                    self._event(
                        current_operation_id, "version.target.blocked", message,
                        level="warning", details={"host_id": host_id},
                    )
                    result = {
                        "panel_id": current_panel_id,
                        "status": "blocked",
                        "reason": message,
                    }
                    if not owns_operation:
                        result["operation_id"] = current_operation_id
                    results.append(result)
                    if owns_operation:
                        self.store.finish_operation(
                            current_operation_id, "succeeded_with_warnings",
                            result=result,
                        )
                    continue
                host_id = recovered_host_id
                client = self.panel_factory(config)
                host = client.host(host_id)
                old_match = VERSION_RE.search(str(host.get("remark") or ""))
                old_version = (
                    f"{old_match.group(1)}{old_match.group(2)}" if old_match else ""
                )
                updated_remark, version = next_version_text(host.get("remark"))
                self._event(
                    current_operation_id, "version.write",
                    "Writing the new subscription revision through the panel API",
                    details={"old_version": old_version, "new_version": version,
                             "host_id": host_id},
                )
                update_version = getattr(client, "update_version_host", None)
                if update_version is not None:
                    update_version(host_id, updated_remark)
                else:
                    client.update_host(host_id, {**host, "remark": updated_remark})
                observed = client.host(host_id)
                if str(observed.get("remark") or "") != updated_remark:
                    raise RuntimeError(
                        "panel accepted the revision update but live read-back did not match"
                    )
                self._event(
                    current_operation_id, "version.verified",
                    "Live subscription revision read-back matched",
                    details={"host_id": host_id, "version": version},
                )
                changes = self.store.version_event_changes(
                    current_panel_id, pending.get("trigger_scan_id"), pending.get("reason")
                )
                committed = self.store.complete_version_bump(
                    current_panel_id, expected, version
                )
                self._event(
                    current_operation_id, "version.commit",
                    "Revision state committed" if committed else "Revision claim was superseded",
                    level="info" if committed else "warning",
                    details={"version": version, "change_count": len(changes)},
                )
                notification_report: dict[str, Any] | None = None
                if committed and self.notifier is not None:
                    try:
                        notification_report = self.notifier.publish(
                            current_panel_id, "subscription.version.updated", {
                            "operation_id": current_operation_id,
                            "panel_id": current_panel_id,
                            "panel_name": config.name,
                            "old_version": old_version,
                            "new_version": version,
                            "changes": changes,
                            "change_count": len(changes),
                            "scan_id": pending.get("trigger_scan_id"),
                            "updated_at": datetime.now(timezone.utc).isoformat(),
                            "event_type": "subscription.version.updated",
                            "revision_kind": "Subscription revision",
                        })
                    except Exception as exc:
                        # Announcement transport must never roll back or retry a
                        # revision that is already live. Provider-level failures
                        # are normally captured as delivery logs by the service.
                        self._event(
                            current_operation_id, "notification.failed",
                            "Announcement dispatch failed unexpectedly", level="error",
                            details={"error": str(exc)},
                        )
                result: dict[str, Any] = {
                    "panel_id": current_panel_id,
                    "status": "bumped" if committed else "superseded",
                    "version": version,
                }
                if not owns_operation:
                    result["operation_id"] = current_operation_id
                if notification_report is not None:
                    result["notifications"] = notification_report
                results.append(result)
                if owns_operation:
                    deliveries = (notification_report or {}).get("deliveries") or []
                    has_failure = any(
                        str(item.get("status") or "").lower() == "failed"
                        for item in deliveries
                    )
                    self.store.finish_operation(
                        current_operation_id,
                        "succeeded_with_warnings" if has_failure else "succeeded",
                        result=result,
                    )
            except Exception as exc:
                self.store.fail_version_bump(current_panel_id, expected, str(exc))
                result: dict[str, Any] = {
                    "panel_id": current_panel_id, "status": "error",
                    "error": str(exc),
                }
                if not owns_operation:
                    result["operation_id"] = current_operation_id
                results.append(result)
                if owns_operation:
                    self.store.finish_operation(
                        current_operation_id, "failed", result=result, error=str(exc)
                    )
        return {"processed": len(results), "results": results}
