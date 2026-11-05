"""Root-only authenticated access evidence and alert inspection."""
from __future__ import annotations

import time
from typing import Any, Callable

from fastapi import APIRouter, HTTPException, Request


def create_evidence_router(*, prefix: str, store: Any,
                           require_root_session: Callable) -> APIRouter:
    router = APIRouter(prefix=prefix)
    @router.get("/api/v1/admin/access-evidence/status")
    def access_evidence_status(request: Request):
        require_root_session(request)
        from .access_evidence import status
        with store.connect() as db:
            result = status(db)
        return {**result, "settings": store.access_log_settings()}

    @router.get("/api/v1/admin/access-evidence/alerts")
    def access_abuse_alerts(request: Request):
        require_root_session(request)
        with store.connect() as db:
            rows = db.execute(
                "SELECT * FROM access_abuse_alerts ORDER BY observed_at_ms DESC LIMIT 100"
            ).fetchall()
        return {"alerts": [dict(row) for row in rows]}

    @router.get("/api/v1/admin/access-evidence/peer-patterns")
    def access_peer_patterns(request: Request):
        require_root_session(request)
        from .access_evidence import detect_peer_patterns
        with store.connect() as db:
            return {"candidates": detect_peer_patterns(db, now_ms=int(time.time() * 1000)),
                    "classification": "heuristic_review_required"}

    @router.get("/api/v1/admin/access-evidence/outbound")
    def outbound_search(request: Request, public_ip: str, public_port: int,
                        start_ms: int, end_ms: int, limit: int = 100):
        principal = require_root_session(request)
        from .outbound_attribution import lookup
        try:
            with store.connect() as db:
                result = lookup(db, public_ip=public_ip, public_port=public_port,
                                start_ms=start_ms, end_ms=end_ms, limit=limit)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        store.record_audit_event(actor_id=str(principal.get('account_id') or ''), actor_role='root',
            action='access.outbound.read', resource_type='access_evidence', resource_id=public_ip,
            reason='Operator searched captured public TCP egress tuple',
            details={'public_port':public_port,'start_ms':start_ms,'end_ms':end_ms,'records':len(result['records'])})
        return result

    @router.get("/api/v1/admin/access-evidence")
    def access_evidence_search(request: Request, zone_id: str, start_ms: int,
                               end_ms: int, panel_id: str | None = None,
                               user_key: str | None = None, limit: int = 100):
        principal = require_root_session(request)
        from .access_evidence import search
        try:
            with store.connect() as db:
                result = search(db, zone_id=zone_id, start_ms=start_ms,
                                end_ms=end_ms, panel_id=panel_id,
                                user_key=user_key, limit=limit)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        store.record_audit_event(
            actor_id=str(principal.get("account_id") or ""), actor_role="root",
            action="access.evidence.read", resource_type="zone", resource_id=zone_id,
            reason="Operator searched authenticated connection evidence",
            details={"start_ms": start_ms, "end_ms": end_ms,
                     "panel_id": panel_id, "records": len(result["records"])})
        return result

    return router
