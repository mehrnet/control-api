"""Small reusable primitives for leased background-job execution."""
from __future__ import annotations

import threading
import time
from typing import Any

from .reconcile import AgentRequestError
from .store import LostJobLease
from control_api.flows.executor import FlowRunDeferred


class JobLeaseHeartbeat:
    """Renew one claimed job until completion and expose definitive lease loss."""

    def __init__(self, store: Any, job: dict[str, Any], *, interval_seconds: float = 30):
        self.store = store
        self.job = job
        self.interval_seconds = max(1.0, float(interval_seconds))
        self._stop = threading.Event()
        self._lost: list[LostJobLease] = []
        self._thread = threading.Thread(
            target=self._run,
            name=f"o3-lease-{str(job['work_key'])[:32]}", daemon=True,
        )

    def _run(self) -> None:
        while not self._stop.wait(self.interval_seconds):
            try:
                self.store.renew_reconciliation_job_lease(
                    str(self.job["work_key"]),
                    claim_token=str(self.job["claim_token"]),
                    lease_epoch=int(self.job["lease_epoch"]),
                )
            except LostJobLease as exc:
                self._lost.append(exc)
                return
            except Exception:
                # Database availability can recover before the long lease
                # expires. Completion remains fenced by claim token/epoch.
                continue

    def start(self) -> "JobLeaseHeartbeat":
        self._thread.start()
        return self

    def assert_owned(self) -> None:
        if self._lost:
            raise LostJobLease(str(self._lost[-1]))

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=1)

    def __enter__(self) -> "JobLeaseHeartbeat":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.close()


def execute_claimed_job(store: Any, job: dict[str, Any], lane: str, dispatch: Any,
                        *, on_claim: Any = None, on_release: Any = None) -> bool:
    """Execute and publish one claimed job behind generation/lease fencing.

    The composition root supplies only the domain dispatcher. Queue state,
    operation journaling, transient-agent behavior and worker health stay
    identical for every job kind.
    """
    started = time.monotonic()
    accepted = str((job.get("payload") or {}).get("accepted_operation_id") or "")
    operation_id = accepted or store.start_operation(
        "reconciliation." + str(job["kind"]), trigger=str(job["trigger"]),
        panel_id=(str(job["scope_id"]) if str(job.get("scope_type")) == "panel" else None),
        resource_id=str(job["work_key"]),
    )
    store.attach_reconciliation_operation(
        job["work_key"], operation_id, claim_token=str(job["claim_token"]),
        lease_epoch=int(job["lease_epoch"]),
    )
    if on_claim:
        on_claim(job)
    heartbeat = JobLeaseHeartbeat(store, job).start()
    queue_status = "unknown"
    healthy = False
    try:
        result = dispatch(job, operation_id)
        heartbeat.assert_owned()
        queue_status = store.finish_reconciliation_job(
            job["work_key"], int(job["claimed_generation"]),
            claim_token=str(job["claim_token"]), lease_epoch=int(job["lease_epoch"]),
        )
        store.finish_operation(operation_id, "succeeded", result={
            "queue_status": queue_status, "result": result, "work_key": job["work_key"],
        })
        healthy = True
    except LostJobLease as exc:
        queue_status = "lease-lost"
        store.finish_operation(operation_id, "interrupted", result={
            "queue_status": queue_status, "work_key": job["work_key"],
        }, error=str(exc))
        store.record_worker_health(
            f"reconciliation-{lane}", success=False,
            duration_ms=round((time.monotonic() - started) * 1000), error=str(exc),
            details={"work_key": job["work_key"], "queue_status": queue_status, "lane": lane},
        )
        return False
    except FlowRunDeferred as exc:
        try:
            queue_status = store.finish_reconciliation_job(
                job["work_key"], int(job["claimed_generation"]),
                claim_token=str(job["claim_token"]), lease_epoch=int(job["lease_epoch"]),
                error=str(exc), transient_retry_ms=exc.retry_after_ms,
            )
        except LostJobLease:
            queue_status = "lease-lost"
        store.finish_operation(operation_id, "waiting", result={
            "queue_status": queue_status, "work_key": job["work_key"],
            "retry_after_ms": exc.retry_after_ms,
        })
        healthy = queue_status == "pending"
    except AgentRequestError as exc:
        retry_ms = max(1_000, int((exc.retry_after or 5.0) * 1000))
        try:
            queue_status = store.finish_reconciliation_job(
                job["work_key"], int(job["claimed_generation"]),
                claim_token=str(job["claim_token"]), lease_epoch=int(job["lease_epoch"]),
                error=str(exc), transient_retry_ms=retry_ms if exc.transient else None,
            )
        except LostJobLease:
            queue_status = "lease-lost"
        store.finish_operation(
            operation_id, "interrupted" if exc.transient else "failed",
            result={"queue_status": queue_status, "work_key": job["work_key"],
                    **({"retry_after_ms": retry_ms} if exc.transient else {})},
            error=str(exc),
        )
        store.record_worker_health(
            f"reconciliation-{lane}", success=exc.transient,
            duration_ms=round((time.monotonic() - started) * 1000),
            error=None if exc.transient else str(exc),
            details={"work_key": job["work_key"], "queue_status": queue_status,
                     "lane": lane, "transient": exc.transient,
                     "agent_error_code": exc.code},
        )
        return bool(exc.transient)
    except Exception as exc:
        try:
            queue_status = store.finish_reconciliation_job(
                job["work_key"], int(job["claimed_generation"]),
                claim_token=str(job["claim_token"]), lease_epoch=int(job["lease_epoch"]),
                error=str(exc),
            )
        except LostJobLease:
            queue_status = "lease-lost"
        store.finish_operation(operation_id, "failed", result={
            "queue_status": queue_status, "work_key": job["work_key"],
        }, error=str(exc))
        store.record_worker_health(
            f"reconciliation-{lane}", success=False,
            duration_ms=round((time.monotonic() - started) * 1000), error=str(exc),
            details={"work_key": job["work_key"], "queue_status": queue_status, "lane": lane},
        )
        return False
    finally:
        heartbeat.close()
        if on_release:
            on_release()
    store.record_worker_health(
        f"reconciliation-{lane}", success=healthy,
        duration_ms=round((time.monotonic() - started) * 1000),
        details={"work_key": job["work_key"], "queue_status": queue_status, "lane": lane},
    )
    return healthy
