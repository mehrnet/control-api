from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .contracts import operation_index, validate_definition
from .repository import FlowRepository


@dataclass(frozen=True)
class AwaitChild:
    """A durable operation accepted by another resource-scoped queue job."""

    work_key: str
    poll_after_ms: int = 1_000
    accepted: dict[str, Any] = field(default_factory=dict)


class FlowRunDeferred(RuntimeError):
    """Release the current queue lease and resume the run after a delay."""

    def __init__(self, retry_after_ms: int, reason: str = "flow is waiting"):
        super().__init__(reason)
        self.retry_after_ms = max(250, int(retry_after_ms))


OperationResult = dict[str, Any] | AwaitChild
OperationHandler = Callable[["OperationContext", dict[str, Any]], OperationResult]


@dataclass(frozen=True)
class OperationContext:
    account_id: str
    actor: str
    operation_id: str
    run_id: str | None = None
    step_id: str | None = None
    connection_id: str | None = None
    inputs: dict[str, Any] = field(default_factory=dict)
    job: dict[str, Any] | None = None
    checkpoint: Callable[[str, dict[str, Any]], None] | None = None
    principal: dict[str, Any] = field(default_factory=dict)

    def mark(self, phase: str, details: dict[str, Any]) -> None:
        if self.checkpoint is not None:
            self.checkpoint(phase, details)

    @property
    def idempotency_key(self) -> str:
        if self.run_id and self.step_id:
            return f"{self.run_id}:{self.step_id}"
        if self.job:
            return f"{self.job.get('work_key')}:{self.job.get('claimed_generation')}"
        return self.operation_id


class OperationRegistry:
    """Runtime bindings for the secret-free operations exposed by Flows.

    Catalogs describe what an account may compose. The registry supplies the
    trusted implementation. Flow documents can never import or name Python
    callables directly.
    """

    def __init__(self) -> None:
        self._handlers: dict[tuple[str, str], OperationHandler] = {}
        self._job_operations: dict[str, tuple[str, str]] = {}

    def register(self, module: str, operation: str,
                 handler: OperationHandler) -> None:
        key = (str(module), str(operation))
        if key in self._handlers:
            raise ValueError(f"flow operation already registered: {module}.{operation}")
        self._handlers[key] = handler

    def bind_job_kind(self, kind: str, module: str, operation: str) -> None:
        key = (str(module), str(operation))
        if key not in self._handlers:
            raise ValueError(f"flow operation is not registered: {module}.{operation}")
        self._job_operations[str(kind)] = key

    def job_operation(self, kind: str) -> tuple[str, str] | None:
        return self._job_operations.get(str(kind))

    def execute(self, module: str, operation: str, context: OperationContext,
                config: dict[str, Any]) -> OperationResult:
        handler = self._handlers.get((str(module), str(operation)))
        if handler is None:
            raise RuntimeError(f"flow operation has no runtime binding: {module}.{operation}")
        result = handler(context, dict(config))
        if not isinstance(result, (dict, AwaitChild)):
            raise TypeError(f"flow operation {module}.{operation} returned a non-object")
        return result


def _path(value: Any, path: list[str]) -> Any:
    current = value
    for part in path:
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            raise ValueError(f"flow reference path does not exist: {'.'.join(path)}")
    return current


def resolve_value(value: Any, environment: dict[str, Any]) -> Any:
    if isinstance(value, dict) and set(value) == {"ref"}:
        reference = str(value["ref"] or "").strip()
        if not reference:
            raise ValueError("flow reference cannot be empty")
        parts = reference.split(".")
        root = parts.pop(0)
        if root not in environment:
            raise ValueError(f"flow reference is unavailable: {reference}")
        return _path(environment[root], parts)
    if isinstance(value, dict):
        return {key: resolve_value(item, environment) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve_value(item, environment) for item in value]
    return value


def compare_values(left: Any, operator: str, right: Any = None) -> bool:
    if operator == "exists":
        return left is not None
    if operator == "eq":
        return left == right
    if operator == "ne":
        return left != right
    if operator == "gt":
        return left > right
    if operator == "gte":
        return left >= right
    if operator == "lt":
        return left < right
    if operator == "lte":
        return left <= right
    if operator == "contains":
        return right in left
    if operator == "in":
        return left in right
    raise ValueError(f"unsupported flow comparator: {operator}")


class FlowExecutor:
    """Execute published flow versions behind the controller's leased queue."""

    def __init__(
        self,
        repository: FlowRepository,
        registry: OperationRegistry,
        catalog_for: Callable[[dict[str, Any]], dict[str, Any]],
        principal_for_account: Callable[[str], dict[str, Any] | None],
        child_job: Callable[[str], dict[str, Any] | None] | None = None,
    ) -> None:
        self.repository = repository
        self.registry = registry
        self.catalog_for = catalog_for
        self.principal_for_account = principal_for_account
        self.child_job = child_job

    def _defer(self, run_id: str, retry_after_ms: int, reason: str) -> None:
        self.repository.wait_run(run_id)
        raise FlowRunDeferred(retry_after_ms, reason)

    def _resume_waiting_step(
        self, run_id: str, step: dict[str, Any], persisted: dict[str, Any],
    ) -> dict[str, Any]:
        wait = dict((persisted.get("output") or {}).get("wait") or {})
        wait_type = str(wait.get("type") or "")
        if wait_type == "delay":
            wake_at_ms = int(wait.get("wake_at_ms") or 0)
            remaining = wake_at_ms - int(time.time() * 1000)
            if remaining > 0:
                self._defer(run_id, remaining, "flow delay has not elapsed")
            return {"waited_seconds": float(wait.get("seconds") or 0)}
        if wait_type == "child":
            work_key = str(wait.get("work_key") or "")
            if not work_key or self.child_job is None:
                raise RuntimeError("flow child-operation state is unavailable")
            child = self.child_job(work_key)
            if child is None:
                raise RuntimeError(f"flow child operation disappeared: {work_key}")
            status = str(child.get("status") or "")
            if status in {"pending", "running"}:
                self._defer(
                    run_id, int(wait.get("poll_after_ms") or 500),
                    f"flow is waiting for child operation {work_key}",
                )
            if status != "succeeded":
                raise RuntimeError(
                    f"flow child operation {work_key} ended as {status}: "
                    f"{child.get('error') or 'no error was retained'}"
                )
            result = child.get("result")
            return {
                "status": "complete", "work_key": work_key,
                "accepted": dict(wait.get("accepted") or {}),
                "result": dict(result) if isinstance(result, dict) else {},
            }
        raise RuntimeError(
            f"flow step {step.get('id')} has an unsupported waiting state"
        )

    def dispatch_job(
        self,
        job: dict[str, Any],
        operation_id: str,
        checkpoint: Callable[[str, dict[str, Any]], None],
    ) -> tuple[bool, dict[str, Any] | None]:
        kind = str(job.get("kind") or "")
        if kind == "flow.run":
            run_id = str((job.get("payload") or {}).get("run_id") or "")
            if not run_id:
                raise ValueError("flow execution job has no run id")
            return True, self.execute_run(run_id, operation_id, checkpoint)
        binding = self.registry.job_operation(kind)
        if binding is None:
            return False, None
        module, operation = binding
        payload = dict(job.get("payload") or {})
        context = OperationContext(
            account_id="system", actor="system", operation_id=operation_id,
            inputs=payload, job=job, checkpoint=checkpoint,
        )
        checkpoint("flow-operation", {"module": module, "operation": operation})
        return True, self.registry.execute(module, operation, context, payload)

    def execute_run(
        self,
        run_id: str,
        operation_id: str,
        checkpoint: Callable[[str, dict[str, Any]], None],
    ) -> dict[str, Any]:
        run = self.repository.run(run_id)
        if run is None:
            raise RuntimeError(f"flow run {run_id} no longer exists")
        if run["status"] == "complete":
            return dict(run.get("result") or {})
        account_id = str(run["account_id"])
        principal = self.principal_for_account(account_id)
        if principal is None:
            raise RuntimeError("flow owner is disabled or no longer exists")
        definition = self.repository.version(
            account_id, str(run["flow_id"]), int(run["flow_version"]),
        )
        if definition is None:
            raise RuntimeError("pinned flow version no longer exists")
        catalog = self.catalog_for(principal)
        validation = validate_definition(definition, catalog)
        if not validation["valid"]:
            raise RuntimeError("flow permissions or connections changed: " + str(validation["errors"]))

        self.repository.start_run(run_id)
        persisted_steps = {
            str(item["step_id"]): item
            for item in self.repository.step_runs(run_id)
        }
        prior_steps = {
            key: item for key, item in persisted_steps.items()
            if item["status"] in {"complete", "skipped"}
        }
        environment: dict[str, Any] = {"inputs": dict(run.get("input") or {})}
        for step_id, item in prior_steps.items():
            environment[step_id] = {
                "status": item["status"], "output": item.get("output") or {},
            }
        operations = operation_index(catalog)
        try:
            for index, step in enumerate(definition.get("steps") or []):
                step_id = str(step["id"])
                if step_id in prior_steps:
                    continue
                module = str(step["module"])
                operation = str(step["operation"])
                descriptor = operations[(module, operation)]
                persisted = persisted_steps.get(step_id)
                if persisted and persisted.get("status") == "waiting":
                    try:
                        output = self._resume_waiting_step(run_id, step, persisted)
                    except FlowRunDeferred:
                        raise
                    except Exception as exc:
                        self.repository.finish_step(
                            run_id, step_id, index, "failed", error=str(exc),
                        )
                        raise
                    self.repository.finish_step(
                        run_id, step_id, index, "complete", output=output,
                    )
                    environment[step_id] = {"status": "complete", "output": output}
                    continue
                self.repository.start_step(
                    run_id, step_id, index, module, operation,
                    str(step.get("connection_id") or "") or None,
                )
                when = step.get("when") or {}
                if when:
                    condition = environment.get(str(when.get("step") or ""), {})
                    actual = (condition.get("output") or {}).get("result")
                    if actual != when.get("equals", True):
                        self.repository.finish_step(
                            run_id, step_id, index, "skipped", output={"reason": "condition"},
                        )
                        environment[step_id] = {
                            "status": "skipped", "output": {"reason": "condition"},
                        }
                        continue
                checkpoint("flow-step", {
                    "run_id": run_id, "step_id": step_id,
                    "module": module, "operation": operation,
                })
                try:
                    config = resolve_value(dict(step.get("config") or {}), environment)
                    if module == "core" and operation == "compare":
                        left = resolve_value(config.get("left"), environment)
                        right = resolve_value(config.get("right"), environment)
                        output = {
                            "result": compare_values(left, str(config["operator"]), right),
                        }
                    elif module == "core" and operation == "delay":
                        seconds = max(
                            0.0, min(30 * 24 * 60 * 60, float(config.get("seconds") or 0)),
                        )
                        if seconds > 0:
                            wake_at_ms = int(time.time() * 1000 + seconds * 1000)
                            self.repository.wait_step(run_id, step_id, index, output={
                                "wait": {
                                    "type": "delay", "seconds": seconds,
                                    "wake_at_ms": wake_at_ms,
                                },
                            })
                            self._defer(
                                run_id, max(250, int(seconds * 1000)),
                                "flow delay scheduled",
                            )
                        output = {"waited_seconds": 0.0}
                    else:
                        context = OperationContext(
                            account_id=account_id,
                            actor=str(run.get("created_by") or account_id),
                            operation_id=operation_id, run_id=run_id, step_id=step_id,
                            connection_id=str(step.get("connection_id") or "") or None,
                            inputs=dict(run.get("input") or {}), checkpoint=checkpoint,
                            principal=dict(principal),
                        )
                        output = self.registry.execute(module, operation, context, config)
                        if isinstance(output, AwaitChild):
                            self.repository.wait_step(run_id, step_id, index, output={
                                "wait": {
                                    "type": "child", "work_key": output.work_key,
                                    "poll_after_ms": output.poll_after_ms,
                                    "accepted": dict(output.accepted),
                                },
                            })
                            checkpoint("flow-child-wait", {
                                "run_id": run_id, "step_id": step_id,
                                "work_key": output.work_key,
                            })
                            self._defer(
                                run_id, output.poll_after_ms,
                                f"flow is waiting for child operation {output.work_key}",
                            )
                except FlowRunDeferred:
                    raise
                except Exception as exc:
                    self.repository.finish_step(
                        run_id, step_id, index, "failed", error=str(exc),
                    )
                    raise
                self.repository.finish_step(run_id, step_id, index, "complete", output=output)
                environment[step_id] = {"status": "complete", "output": output}
                if descriptor.get("mutating"):
                    checkpoint("flow-mutation-accepted", {
                        "run_id": run_id, "step_id": step_id,
                        "module": module, "operation": operation,
                    })
            result = {
                "run_id": run_id,
                "steps": {key: value for key, value in environment.items() if key != "inputs"},
            }
            self.repository.finish_run(run_id, "complete", result=result)
            return result
        except FlowRunDeferred:
            raise
        except Exception as exc:
            self.repository.finish_run(run_id, "failed", error=str(exc))
            raise
