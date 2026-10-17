from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from .notifications import BACKEND_EVENT
from .store import Store
from .versioning import next_version_text


class BackendVersionService:
    """Version effective O3 routing/provision state independently of subscriptions."""

    def __init__(self, store: Store, notifier: Any | None = None,
                 debounce_seconds: int = 120):
        self.store = store
        self.notifier = notifier
        self.debounce_seconds = int(debounce_seconds)

    def _event(self, operation_id: str, stage: str, message: str, *,
               level: str = "info",
               details: dict[str, Any] | None = None) -> None:
        try:
            self.store.record_operation_event(
                operation_id, stage, message, level=level, details=details
            )
        except Exception:
            pass

    def snapshot(self, panel_id: str) -> dict[str, Any] | None:
        with self.store.connect() as db:
            panel = db.execute(
                """SELECT panel_id,name,panel_type,o3_slot,o3_enabled,o3_state
                   FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0""",
                (panel_id,),
            ).fetchone()
            if not panel or not bool(panel["o3_enabled"]):
                return None
            plan = db.execute(
                """SELECT id,scan_id FROM route_plans
                   WHERE status='active' ORDER BY id DESC LIMIT 1"""
            ).fetchone()
            if plan is None:
                plan = db.execute(
                    """SELECT id,scan_id FROM route_plans
                       WHERE status!='failed' ORDER BY id DESC LIMIT 1"""
                ).fetchone()
            if not plan:
                return None
            assignments = [dict(row) for row in db.execute(
                """SELECT host_id,inbound_tag,core_id,inbound_number,relay_zone,
                          route_host,physical_zone,public_port,destination_type,
                          destination_address,destination_port,destination_slot,path_mode
                   FROM route_assignments WHERE plan_id=? AND panel_id=?
                   ORDER BY core_id,inbound_number,host_id""",
                (plan["id"], panel_id),
            )]
            if not assignments:
                return None
            zone_ids = sorted({
                str(value) for row in assignments
                for value in (row.get("physical_zone"), row.get("relay_zone")) if value
            })
            placeholders = ",".join("?" for _ in zone_ids)
            zones = []
            if zone_ids:
                zone_rows = [dict(row) for row in db.execute(
                    f"""SELECT zone_id,node_alias,role,address,advertised_ipv4,observed_ipv4,
                               machine_id_hash,instance_id,enabled
                        FROM o3_zones WHERE zone_id IN ({placeholders}) ORDER BY zone_id""",
                    tuple(zone_ids),
                )]
                # Only the endpoint and forwarding role affect the data path.
                # Agent lifecycle values (instance/machine IDs, aliases and
                # heartbeat-driven enabled state) are operational metadata;
                # fingerprinting them made an agent restart announce a fleet
                # wide backend release even when traffic still used the same
                # address.
                zones = [{
                    "zone_id": row["zone_id"],
                    "role": row["role"],
                    "endpoint": (row.get("advertised_ipv4") or
                                 row.get("observed_ipv4") or row.get("address")),
                } for row in zone_rows]
            tags = {(str(row["core_id"]), str(row["inbound_tag"])) for row in assignments}
            inbounds = []
            latest_scan = db.execute(
                "SELECT max(scan_id) FROM inbounds WHERE panel_id=?", (panel_id,)
            ).fetchone()[0]
            # O3 does not provision Xray for external panels. Their transport
            # settings are client-visible subscription data; forwarding is
            # fully described by the external destination in assignments.
            if latest_scan is not None and str(panel["panel_type"]) != "xui":
                for row in db.execute(
                    """SELECT core_id,tag,listen,port,protocol,network,security,payload
                       FROM inbounds WHERE scan_id=? AND panel_id=? ORDER BY core_id,tag""",
                    (latest_scan, panel_id),
                ):
                    if (str(row["core_id"]), str(row["tag"])) not in tags:
                        continue
                    payload = json.loads(row["payload"] or "{}")
                    inbounds.append({
                        "core_id": row["core_id"], "tag": row["tag"],
                        "listen": row["listen"], "port": row["port"],
                        "protocol": row["protocol"], "network": row["network"],
                        "security": row["security"],
                        "streamSettings": payload.get("streamSettings") or {},
                        "settings": payload.get("settings") or {},
                        "transport_revision": payload.get("transport_revision"),
                    })
            profiles = [dict(row) for row in db.execute(
                """SELECT profile_id,usage_coefficient,inbound_tags,is_default,enabled
                   FROM panel_node_profiles WHERE panel_id=? AND enabled=1
                   ORDER BY profile_id""",
                (panel_id,),
            )]
            for profile in profiles:
                profile["inbound_tags"] = json.loads(profile["inbound_tags"] or "[]")
        return {
            "schema": 3,
            "assignments": assignments,
            "zones": zones,
            "inbounds": inbounds,
            "profiles": profiles,
        }

    @staticmethod
    def fingerprint(snapshot: dict[str, Any]) -> str:
        encoded = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(encoded.encode()).hexdigest()

    @staticmethod
    def describe_changes(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
        changes: list[str] = []
        labels = (
            ("assignments", "route assignments"),
            ("zones", "server endpoints"),
            ("inbounds", "Xray inbound provisions"),
            ("profiles", "node usage profiles"),
        )
        for key, label in labels:
            if before.get(key) != after.get(key):
                changes.append(f"Updated {label}")
        return changes or ["Updated backend provision state"]

    def observe_all(self) -> dict[str, Any]:
        results = []
        for panel in self.store.panel_registry():
            panel_id = str(panel["panel_id"])
            try:
                snapshot = self.snapshot(panel_id)
                if snapshot is None:
                    continue
                status = self.store.observe_backend_version(
                    panel_id, self.fingerprint(snapshot), snapshot,
                    debounce_seconds=self.debounce_seconds,
                )
                results.append({"panel_id": panel_id, "status": status})
            except Exception as exc:
                results.append({"panel_id": panel_id, "status": "error", "error": str(exc)})
        return {"observed": len(results), "results": results}

    def process_due(self, now_ms: int | None = None) -> dict[str, Any]:
        results = []
        for pending in self.store.claim_due_backend_versions(now_ms=now_ms):
            panel_id = str(pending["panel_id"])
            expected = int(pending["last_change_at_ms"])
            operation_id = self.store.start_operation(
                "backend.version.bump", trigger="debounce", panel_id=panel_id
            )
            try:
                self._event(
                    operation_id, "backend.compare",
                    "Comparing applied and observed backend state",
                )
                _, version = next_version_text(str(pending.get("last_version") or "v1.0"))
                changes = self.describe_changes(
                    pending.get("applied_snapshot") or {},
                    pending.get("observed_snapshot") or {},
                )
                committed = self.store.complete_backend_version(
                    panel_id, expected, version
                )
                self._event(
                    operation_id, "backend.commit",
                    "Backend revision committed" if committed else "Backend claim was superseded",
                    level="info" if committed else "warning",
                    details={"version": version, "changes": changes},
                )
                notification_report: dict[str, Any] | None = None
                if committed and self.notifier is not None:
                    try:
                        notification_report = self.notifier.publish(panel_id, BACKEND_EVENT, {
                            "operation_id": operation_id,
                            "panel_id": panel_id,
                            "panel_name": pending.get("panel_name") or panel_id,
                            "old_version": pending.get("last_version") or "v1.0",
                            "new_version": version,
                            "changes": changes,
                            "change_count": len(changes),
                            "scan_id": None,
                            "updated_at": datetime.now(timezone.utc).isoformat(),
                            "event_type": BACKEND_EVENT,
                            "revision_kind": "Backend/Xray provision",
                        })
                    except Exception as exc:
                        self._event(
                            operation_id, "notification.failed",
                            "Announcement dispatch failed unexpectedly", level="error",
                            details={"error": str(exc)},
                        )
                result = {
                    "panel_id": panel_id,
                    "status": "bumped" if committed else "superseded",
                    "version": version,
                }
                results.append(result)
                deliveries = (notification_report or {}).get("deliveries") or []
                has_failure = any(
                    str(item.get("status") or "").lower() == "failed"
                    for item in deliveries
                )
                self.store.finish_operation(
                    operation_id,
                    "succeeded_with_warnings" if has_failure else "succeeded",
                    result=result,
                )
            except Exception as exc:
                self.store.fail_backend_version(panel_id, expected, str(exc))
                result = {"panel_id": panel_id, "status": "error", "error": str(exc)}
                results.append(result)
                self.store.finish_operation(
                    operation_id, "failed", result=result, error=str(exc)
                )
        return {"processed": len(results), "results": results}
