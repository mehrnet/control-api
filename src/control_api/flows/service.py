from __future__ import annotations

from typing import Any, Callable

from .contracts import (
    FLOW_STATUSES, build_dry_run_plan, operation_index, validate_definition,
)
from .repository import FlowRepository


class FlowService:
    def __init__(self, repository: FlowRepository,
                 catalog: Callable[[dict[str, Any]], dict[str, Any]],
                 enqueue: Callable[[dict[str, Any]], dict[str, Any]] | None = None):
        self.repository = repository
        self.catalog_for = catalog
        self.enqueue = enqueue

    @staticmethod
    def account_id(principal: dict[str, Any]) -> str:
        return str(principal.get("account_id") or "")

    @staticmethod
    def actor(principal: dict[str, Any]) -> str:
        return str(principal.get("account_id") or "unknown")

    def catalog(self, principal: dict[str, Any]) -> dict[str, Any]:
        return self.catalog_for(principal)

    def list(self, principal: dict[str, Any]) -> list[dict[str, Any]]:
        return self.repository.list(self.account_id(principal))

    def get(self, principal: dict[str, Any], flow_id: str) -> dict[str, Any] | None:
        return self.repository.get(self.account_id(principal), flow_id)

    def validate(self, principal: dict[str, Any], definition: Any) -> dict[str, Any]:
        return validate_definition(definition, self.catalog(principal))

    def create(self, principal: dict[str, Any], definition: dict[str, Any]) -> dict[str, Any]:
        result = self.validate(principal, definition)
        if not result["valid"]:
            raise ValueError(result)
        return self.repository.create(
            self.account_id(principal), self.actor(principal), definition,
        )

    def update(self, principal: dict[str, Any], flow_id: str,
               definition: dict[str, Any]) -> dict[str, Any] | None:
        result = self.validate(principal, definition)
        if not result["valid"]:
            raise ValueError(result)
        return self.repository.update(
            self.account_id(principal), flow_id, self.actor(principal), definition,
        )

    def set_status(self, principal: dict[str, Any], flow_id: str,
                   status: str) -> dict[str, Any] | None:
        if status not in FLOW_STATUSES:
            raise ValueError("invalid flow status")
        flow = self.get(principal, flow_id)
        if flow is None:
            return None
        if status == "published":
            validation = self.validate(principal, flow["definition"])
            if not validation["valid"]:
                raise ValueError(validation)
        return self.repository.set_status(self.account_id(principal), flow_id, status)

    def dry_run(self, principal: dict[str, Any], flow_id: str,
                inputs: dict[str, Any] | None = None) -> dict[str, Any] | None:
        flow = self.get(principal, flow_id)
        if flow is None:
            return None
        plan = build_dry_run_plan(flow["definition"], self.catalog(principal), inputs)
        return self.repository.create_run(
            self.account_id(principal), flow, self.actor(principal), dict(inputs or {}), plan,
        )

    def run(self, principal: dict[str, Any], flow_id: str,
            inputs: dict[str, Any] | None = None) -> dict[str, Any] | None:
        flow = self.get(principal, flow_id)
        if flow is None:
            return None
        if flow["status"] != "published":
            raise ValueError("only published flows may execute")
        if self.enqueue is None:
            raise RuntimeError("flow execution is unavailable")
        values = dict(inputs or {})
        catalog = self.catalog(principal)
        plan = build_dry_run_plan(flow["definition"], catalog, values)
        operations = operation_index(catalog)
        unavailable = [
            str(step.get("id") or "")
            for step in flow["definition"].get("steps") or []
            if not operations.get(
                (str(step.get("module") or ""), str(step.get("operation") or "")),
                {},
            ).get("executable")
        ]
        if unavailable:
            raise ValueError(
                "flow contains operations without live runtime bindings: "
                + ", ".join(unavailable)
            )
        plan["mode"] = "execute"
        run = self.repository.create_execution_run(
            self.account_id(principal), flow, self.actor(principal), values, plan,
        )
        try:
            job = self.enqueue(run)
        except Exception as exc:
            self.repository.finish_run(run["run_id"], "failed", error=str(exc))
            raise
        return {**run, "job": job}
