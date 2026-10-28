from __future__ import annotations

from typing import Any, Callable
import re

from fastapi import APIRouter, HTTPException, Request

from .service import FlowService


def create_flow_router(
    *,
    prefix: str,
    service: FlowService,
    principal_for: Callable[[Request], dict[str, Any]],
) -> APIRouter:
    router = APIRouter(prefix=prefix + "/api/v1", tags=["flows"])

    def principal(request: Request, *, write: bool = False) -> dict[str, Any]:
        value = principal_for(request)
        grants = {str(item).lower() for item in value.get("capabilities") or []}
        required = {"admin", "flows:admin"} if write else {"admin", "flows", "flows:admin"}
        if value.get("role") != "root" and not grants.intersection(required):
            raise HTTPException(
                status_code=403,
                detail="flows:admin capability required" if write else "flows capability required",
            )
        return value

    async def document(request: Request) -> dict[str, Any]:
        try:
            value = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid JSON document") from exc
        if not isinstance(value, dict):
            raise HTTPException(status_code=400, detail="request body must be an object")
        return value

    def missing(value: Any) -> Any:
        if value is None:
            raise HTTPException(status_code=404, detail="flow not found")
        return value

    def invalid(exc: ValueError) -> HTTPException:
        detail = exc.args[0] if exc.args else "invalid flow"
        return HTTPException(status_code=400, detail=detail)

    def run_controls(value: dict[str, Any]) -> dict[str, Any]:
        status = str(value.get("status") or "")
        return {
            **value,
            "retryable": value.get("mode") == "execute" and status in {
                "failed", "enqueue_failed", "cancelled",
            },
            "cancellable": value.get("mode") == "execute" and status in {
                "queued", "waiting", "enqueue_failed",
            },
        }

    @router.get("/flow-modules")
    def module_catalog(request: Request) -> dict[str, Any]:
        return service.catalog(principal(request))

    @router.get("/flows")
    def list_flows(request: Request) -> dict[str, Any]:
        return {"flows": service.list(principal(request)), "mode": "dry-run"}

    @router.post("/flows", status_code=201)
    async def create_flow(request: Request) -> dict[str, Any]:
        account = principal(request, write=True)
        body = await document(request)
        definition = body.get("definition", body)
        try:
            return service.create(account, definition)
        except ValueError as exc:
            raise invalid(exc) from exc

    @router.get("/flows/{flow_id}")
    def get_flow(flow_id: str, request: Request) -> dict[str, Any]:
        return missing(service.get(principal(request), flow_id))

    @router.put("/flows/{flow_id}")
    async def update_flow(flow_id: str, request: Request) -> dict[str, Any]:
        account = principal(request, write=True)
        body = await document(request)
        definition = body.get("definition", body)
        try:
            return missing(service.update(account, flow_id, definition))
        except ValueError as exc:
            raise invalid(exc) from exc

    @router.post("/flows/validate")
    async def validate_flow(request: Request) -> dict[str, Any]:
        account = principal(request, write=True)
        body = await document(request)
        return service.validate(account, body.get("definition", body))

    @router.post("/flows/{flow_id}/status")
    async def change_status(flow_id: str, request: Request) -> dict[str, Any]:
        account = principal(request, write=True)
        body = await document(request)
        try:
            return missing(service.set_status(account, flow_id, str(body.get("status") or "")))
        except ValueError as exc:
            raise invalid(exc) from exc

    @router.post("/flows/{flow_id}/dry-run")
    async def dry_run(flow_id: str, request: Request) -> dict[str, Any]:
        account = principal(request, write=True)
        body = await document(request)
        inputs = body.get("inputs") or {}
        if not isinstance(inputs, dict):
            raise HTTPException(status_code=400, detail="inputs must be an object")
        try:
            return missing(service.dry_run(account, flow_id, inputs))
        except ValueError as exc:
            raise invalid(exc) from exc

    @router.post("/flows/{flow_id}/run", status_code=202)
    async def execute_flow(flow_id: str, request: Request) -> dict[str, Any]:
        account = principal(request, write=True)
        body = await document(request)
        inputs = body.get("inputs") or {}
        if not isinstance(inputs, dict):
            raise HTTPException(status_code=400, detail="inputs must be an object")
        try:
            return missing(service.run(account, flow_id, inputs))
        except (RuntimeError, ValueError) as exc:
            raise invalid(exc) from exc

    @router.get("/flows/{flow_id}/runs")
    def flow_runs(flow_id: str, request: Request, limit: int = 25) -> dict[str, Any]:
        account = principal(request)
        missing(service.get(account, flow_id))
        return {"runs": [
            run_controls(run) for run in service.repository.runs(
                service.account_id(account), flow_id, limit,
            )
        ]}

    @router.get("/flows/{flow_id}/runs/{run_id}")
    def flow_run(flow_id: str, run_id: str, request: Request) -> dict[str, Any]:
        account = principal(request)
        missing(service.get(account, flow_id))
        run = service.repository.run(run_id)
        if run is None or run["account_id"] != service.account_id(account) \
                or run["flow_id"] != flow_id:
            raise HTTPException(status_code=404, detail="flow run not found")
        return run_controls({**run, "steps": service.repository.step_runs(run_id)})

    @router.post("/flows/{flow_id}/runs/{run_id}/retry", status_code=202)
    def retry_flow_run(flow_id: str, run_id: str, request: Request) -> dict[str, Any]:
        account = principal(request, write=True)
        try:
            return run_controls(missing(service.retry_run(account, flow_id, run_id)))
        except (RuntimeError, ValueError) as exc:
            raise invalid(exc) from exc

    @router.post("/flows/{flow_id}/runs/{run_id}/cancel")
    def cancel_flow_run(flow_id: str, run_id: str, request: Request) -> dict[str, Any]:
        account = principal(request, write=True)
        try:
            return run_controls(missing(service.cancel_run(account, flow_id, run_id)))
        except (RuntimeError, ValueError) as exc:
            raise invalid(exc) from exc

    @router.post("/flow-events/{event_name}", status_code=202)
    async def emit_flow_event(event_name: str, request: Request) -> dict[str, Any]:
        account = principal(request, write=True)
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,119}", event_name):
            raise HTTPException(status_code=400, detail="invalid flow event name")
        body = await document(request)
        payload = body.get("payload") or {}
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="event payload must be an object")
        event_id = str(
            request.headers.get("idempotency-key") or body.get("event_id") or ""
        ).strip()
        try:
            runs = service.emit_event(
                account, event_name, payload, event_id=event_id,
            )
        except (RuntimeError, ValueError) as exc:
            raise invalid(exc) from exc
        return {
            "status": "accepted", "event": event_name,
            "event_id": event_id, "matched_flows": len(runs), "runs": runs,
        }

    return router
