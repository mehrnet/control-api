from __future__ import annotations

from typing import Any, Callable

from .contracts import (
    FLOW_STATUSES, build_dry_run_plan, operation_index, validate_definition,
)
from .repository import FlowRepository


class FlowService:
    def __init__(self, repository: FlowRepository,
                 catalog: Callable[[dict[str, Any]], dict[str, Any]],
                 enqueue: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
                 principal_for_account: Callable[[str], dict[str, Any] | None] | None = None,
                 cancel: Callable[[str], Any] | None = None):
        self.repository = repository
        self.catalog_for = catalog
        self.enqueue = enqueue
        self.principal_for_account = principal_for_account
        self.cancel = cancel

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
        return self._execute(principal, flow, dict(inputs or {}))

    def _execute(
        self, principal: dict[str, Any], flow: dict[str, Any], values: dict[str, Any],
        *, trigger_key: str | None = None, actor: str | None = None,
    ) -> dict[str, Any]:
        if flow["status"] != "published":
            raise ValueError("only published flows may execute")
        if self.enqueue is None:
            raise RuntimeError("flow execution is unavailable")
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
        created = True
        if trigger_key:
            run, created = self.repository.create_triggered_execution_run(
                self.account_id(principal), flow, actor or self.actor(principal),
                values, plan, trigger_key,
            )
        else:
            run = self.repository.create_execution_run(
                self.account_id(principal), flow, actor or self.actor(principal),
                values, plan,
            )
        if not created:
            if str(run.get("status") or "") != "enqueue_failed":
                return {**run, "duplicate": True}
            self.repository.requeue_run(str(run["run_id"]))
            run = self.repository.run(str(run["run_id"])) or run
        try:
            job = self.enqueue(run)
        except Exception as exc:
            self.repository.finish_run(
                run["run_id"], "enqueue_failed", error=str(exc),
            )
            raise
        return {**run, "job": job}

    def run_triggered(
        self, flow: dict[str, Any], *, inputs: dict[str, Any],
        trigger_key: str, actor: str,
    ) -> dict[str, Any]:
        if self.principal_for_account is None:
            raise RuntimeError("triggered flow execution is unavailable")
        principal = self.principal_for_account(str(flow.get("account_id") or ""))
        if principal is None:
            raise RuntimeError("flow owner is disabled or no longer exists")
        return self._execute(
            principal, flow, dict(inputs), trigger_key=trigger_key, actor=actor,
        )

    def retry_run(
        self, principal: dict[str, Any], flow_id: str, run_id: str,
    ) -> dict[str, Any] | None:
        run = self.repository.run(run_id)
        if run is None or str(run.get("account_id") or "") != self.account_id(principal) \
                or str(run.get("flow_id") or "") != str(flow_id):
            return None
        if self.enqueue is None:
            raise RuntimeError("flow execution is unavailable")
        resumed = self.repository.retry_run(run_id)
        try:
            job = self.enqueue(resumed)
        except Exception as exc:
            self.repository.finish_run(run_id, "enqueue_failed", error=str(exc))
            raise
        return {**resumed, "job": job, "resumed_steps": True}

    def cancel_run(
        self, principal: dict[str, Any], flow_id: str, run_id: str,
    ) -> dict[str, Any] | None:
        run = self.repository.run(run_id)
        if run is None or str(run.get("account_id") or "") != self.account_id(principal) \
                or str(run.get("flow_id") or "") != str(flow_id):
            return None
        if self.cancel is not None and str(run.get("status") or "") in {"queued", "waiting"}:
            self.cancel(f"flow-run:{run_id}")
        return self.repository.cancel_run(run_id)

    def emit_event(
        self, principal: dict[str, Any], event: str, payload: dict[str, Any],
        *, event_id: str,
    ) -> list[dict[str, Any]]:
        account_id = self.account_id(principal)
        selected = str(event or "").strip()
        identity = str(event_id or "").strip()
        if not identity or len(identity) > 100:
            raise ValueError("event id must contain 1 to 100 characters")
        runs = []
        for flow in self.repository.published_for_trigger("event"):
            if str(flow.get("account_id") or "") != account_id:
                continue
            trigger = flow["definition"].get("trigger") or {}
            config = trigger.get("config") or {}
            if str(config.get("event") or "") != selected:
                continue
            runs.append(self._execute(
                principal, flow,
                {"event": {"id": identity, "name": selected, "payload": dict(payload)}},
                trigger_key=f"event:{selected}:{identity}", actor=self.actor(principal),
            ))
        return runs
