#!/usr/bin/env python3
"""Run non-customer, synthetic recovery checks against O3 queue semantics.

The drill uses a disposable SQLite store. It exercises lease recovery,
transient retry accounting and dependency blocking without contacting panels,
agents, DNS providers, or customer routes.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(PROJECT_ROOT / "src"), str(PROJECT_ROOT / "legacy")]

from o3_controller.store import Store


def finish(store: Store, job: dict, **values: object) -> str:
    return store.finish_reconciliation_job(
        str(job["work_key"]), int(job["claimed_generation"]),
        claim_token=str(job["claim_token"]), lease_epoch=int(job["lease_epoch"]),
        **values,
    )


def drill() -> dict[str, object]:
    started = time.monotonic()
    checks: dict[str, object] = {}
    with tempfile.TemporaryDirectory(prefix="o3-control-drill-") as directory:
        store = Store(Path(directory) / "drill.db")

        store.enqueue_reconciliation(
            "drill:lease", "host.manage", scope_type="panel", scope_id="synthetic-host",
            trigger="scheduled.drill", reason="synthetic lease recovery drill",
        )
        leased = store.claim_reconciliation_job("panel", owner="drill-crashed-worker")
        assert leased
        with store.connect() as db:
            db.execute(
                "UPDATE reconciliation_jobs SET lease_expires_at_ms=? WHERE work_key=?",
                (int(time.time() * 1000) - 1, "drill:lease"),
            )
        recovered = store.claim_reconciliation_job("panel", owner="drill-recovery-worker")
        assert recovered and int(recovered["lease_epoch"]) > int(leased["lease_epoch"])
        finish(store, recovered)
        checks["worker_lease_recovery"] = "passed"

        store.enqueue_reconciliation(
            "drill:busy", "zone.reconcile", scope_type="zone", scope_id="synthetic-busy",
            trigger="scheduled.drill", reason="synthetic transient busy drill",
        )
        busy = store.claim_reconciliation_job("node", owner="drill-busy-worker")
        assert busy
        state = finish(store, busy, error="agent_busy", transient_retry_ms=250)
        after = store.reconciliation_job("drill:busy")
        assert state == "pending" and after and int(after["attempts"]) == 0
        checks["transient_retry_budget"] = "passed"

        store.upsert_panel({
            "id": "synthetic-panel", "name": "Synthetic panel",
            "base_url": "https://invalid.example",
        })
        store.request_panel_inventory("synthetic-panel")
        store.start_panel_inventory("synthetic-panel")
        publication = store.publish_panel_inventory(
            {"id": "synthetic-panel", "name": "Synthetic panel",
             "base_url": "https://invalid.example"},
            {"hosts": [{"id": "synthetic-host", "address": "retained.invalid",
                        "port": 443}], "inbounds": [], "nodes": [], "errors": []},
            content_hash="synthetic-content", routing_hash="synthetic-routing",
            next_due_seconds=60,
        )
        store.fail_panel_inventory("synthetic-panel", "synthetic upstream outage")
        retained = store.published_panel_host("synthetic-panel", "synthetic-host")
        assert retained and retained["address"] == "retained.invalid"
        assert int(publication["scan_id"]) > 0
        checks["stale_panel_retained_read"] = "passed"

        with store.connect() as db:
            db.execute("ALTER TABLE controller_operations ADD COLUMN drill_additive TEXT")
        operation = store.start_operation("drill.additive-schema", trigger="scheduled.drill")
        store.finish_operation(operation, "succeeded")
        assert store.operation(operation)["status"] == "succeeded"
        checks["additive_schema_compatibility"] = "passed"

        store.enqueue_reconciliation(
            "drill:dependency", "panel.scan", scope_type="panel", scope_id="synthetic",
            trigger="scheduled.drill", reason="synthetic dependency source",
        )
        store.enqueue_reconciliation(
            "drill:dependent", "scope.finalize", scope_type="panel", scope_id="synthetic",
            trigger="scheduled.drill", reason="synthetic dependency target",
            depends_on=["drill:dependency"],
        )
        assert store.claim_reconciliation_job("panel", owner="drill")['work_key'] == "drill:dependency"
        # The dependent cannot run while its source is leased.
        assert store.claim_reconciliation_job("panel", owner="drill-second") is None
        checks["dependency_fencing"] = "passed"

    return {
        "status": "passed", "mode": "synthetic", "customer_mutations": 0,
        "build": os.getenv("O3_BUILD_ID", "unknown"), "checks": checks,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "duration_ms": round((time.monotonic() - started) * 1000),
        "cleanup": "passed",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--history", type=Path,
                        default=Path("/app/data/control-plane-drills.jsonl"))
    parser.add_argument("--no-record", action="store_true")
    args = parser.parse_args()
    result = drill()
    if not args.no_record:
        args.history.parent.mkdir(parents=True, exist_ok=True)
        with args.history.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(result, separators=(",", ":")) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
