from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from typing import Any, Callable, ContextManager

from .contracts import canonical_json, definition_checksum


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class FlowRepository:
    """Persistence adapter using the controller's narrow DB-API boundary."""

    def __init__(self, connect: Callable[[], ContextManager[Any]]):
        self.connect = connect
        self.initialize()

    def initialize(self) -> None:
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS control_flows (
                    flow_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'draft',
                    current_version INTEGER NOT NULL DEFAULT 1,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS control_flows_account_updated
                    ON control_flows(account_id,updated_at);
                CREATE TABLE IF NOT EXISTS control_flow_versions (
                    flow_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    definition_json TEXT NOT NULL,
                    checksum TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY(flow_id,version)
                );
                CREATE TABLE IF NOT EXISTS control_flow_runs (
                    run_id TEXT PRIMARY KEY,
                    flow_id TEXT NOT NULL,
                    flow_version INTEGER NOT NULL,
                    account_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    input_json TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    result_json TEXT NOT NULL DEFAULT '{}',
                    error TEXT,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    finished_at TEXT
                );
                CREATE INDEX IF NOT EXISTS control_flow_runs_flow_created
                    ON control_flow_runs(account_id,flow_id,created_at);
                CREATE TABLE IF NOT EXISTS control_flow_step_runs (
                    run_id TEXT NOT NULL,
                    step_id TEXT NOT NULL,
                    step_index INTEGER NOT NULL,
                    module TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    connection_id TEXT,
                    status TEXT NOT NULL,
                    output_json TEXT NOT NULL DEFAULT '{}',
                    error TEXT,
                    started_at TEXT,
                    finished_at TEXT,
                    PRIMARY KEY(run_id,step_id)
                );
                CREATE INDEX IF NOT EXISTS control_flow_step_runs_order
                    ON control_flow_step_runs(run_id,step_index);
            """)
            columns = {
                str(row[1]) for row in db.execute("PRAGMA table_info(control_flow_runs)")
            }
            if "result_json" not in columns:
                db.execute(
                    "ALTER TABLE control_flow_runs ADD COLUMN result_json TEXT NOT NULL DEFAULT '{}'"
                )
            if "trigger_key" not in columns:
                db.execute(
                    "ALTER TABLE control_flow_runs ADD COLUMN trigger_key TEXT"
                )
            db.execute(
                """CREATE UNIQUE INDEX IF NOT EXISTS control_flow_runs_trigger_key
                   ON control_flow_runs(flow_id,trigger_key)"""
            )

    @staticmethod
    def _flow(row: Any, definition_row: Any | None = None) -> dict[str, Any]:
        value = dict(row)
        if definition_row is not None:
            value["definition"] = json.loads(definition_row["definition_json"])
            value["checksum"] = str(definition_row["checksum"])
        return value

    def list(self, account_id: str) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT f.*,v.checksum FROM control_flows f
                   JOIN control_flow_versions v ON v.flow_id=f.flow_id
                    AND v.version=f.current_version
                   WHERE f.account_id=? ORDER BY f.updated_at DESC,f.flow_id""",
                (account_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get(self, account_id: str, flow_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM control_flows WHERE account_id=? AND flow_id=?",
                (account_id, flow_id),
            ).fetchone()
            if row is None:
                return None
            version = db.execute(
                "SELECT * FROM control_flow_versions WHERE flow_id=? AND version=?",
                (flow_id, int(row["current_version"])),
            ).fetchone()
        return self._flow(row, version)

    def create(self, account_id: str, actor: str, definition: dict[str, Any]) -> dict[str, Any]:
        flow_id = "flw_" + secrets.token_hex(8)
        now = utc_now()
        name = str(definition.get("name") or "").strip()
        description = str(definition.get("description") or "").strip()
        encoded = canonical_json(definition)
        checksum = definition_checksum(definition)
        with self.connect() as db:
            db.execute(
                """INSERT INTO control_flows
                   (flow_id,account_id,name,description,status,current_version,created_by,created_at,updated_at)
                   VALUES (?,?,?,?, 'draft',1,?,?,?)""",
                (flow_id, account_id, name, description, actor, now, now),
            )
            db.execute(
                """INSERT INTO control_flow_versions
                   (flow_id,version,definition_json,checksum,created_by,created_at)
                   VALUES (?,1,?,?,?,?)""",
                (flow_id, encoded, checksum, actor, now),
            )
        return self.get(account_id, flow_id) or {}

    def update(self, account_id: str, flow_id: str, actor: str,
               definition: dict[str, Any]) -> dict[str, Any] | None:
        now = utc_now()
        with self.connect() as db:
            row = db.execute(
                "SELECT current_version FROM control_flows WHERE account_id=? AND flow_id=?",
                (account_id, flow_id),
            ).fetchone()
            if row is None:
                return None
            version = int(row["current_version"]) + 1
            db.execute(
                """INSERT INTO control_flow_versions
                   (flow_id,version,definition_json,checksum,created_by,created_at)
                   VALUES (?,?,?,?,?,?)""",
                (flow_id, version, canonical_json(definition),
                 definition_checksum(definition), actor, now),
            )
            db.execute(
                """UPDATE control_flows SET name=?,description=?,status='draft',
                   current_version=?,updated_at=? WHERE account_id=? AND flow_id=?""",
                (str(definition.get("name") or "").strip(),
                 str(definition.get("description") or "").strip(), version, now,
                 account_id, flow_id),
            )
        return self.get(account_id, flow_id)

    def set_status(self, account_id: str, flow_id: str, status: str) -> dict[str, Any] | None:
        with self.connect() as db:
            cursor = db.execute(
                "UPDATE control_flows SET status=?,updated_at=? WHERE account_id=? AND flow_id=?",
                (status, utc_now(), account_id, flow_id),
            )
            if cursor.rowcount == 0:
                return None
        return self.get(account_id, flow_id)

    def create_run(self, account_id: str, flow: dict[str, Any], actor: str,
                   inputs: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
        run_id = "run_" + secrets.token_hex(10)
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO control_flow_runs
                   (run_id,flow_id,flow_version,account_id,mode,status,input_json,
                    plan_json,error,created_by,created_at,finished_at)
                   VALUES (?,?,?,?, 'dry-run','complete',?,?,NULL,?,?,?)""",
                (run_id, flow["flow_id"], int(flow["current_version"]), account_id,
                 canonical_json(inputs), canonical_json(plan), actor, now, now),
            )
        return {
            "run_id": run_id, "flow_id": flow["flow_id"],
            "flow_version": int(flow["current_version"]), "account_id": account_id,
            "mode": "dry-run", "status": "complete", "input": inputs,
            "plan": plan, "created_by": actor, "created_at": now, "finished_at": now,
        }

    def create_execution_run(self, account_id: str, flow: dict[str, Any], actor: str,
                             inputs: dict[str, Any], plan: dict[str, Any], *,
                             trigger_key: str | None = None) -> dict[str, Any]:
        run_id = "run_" + secrets.token_hex(10)
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO control_flow_runs
                   (run_id,flow_id,flow_version,account_id,mode,status,input_json,
                    plan_json,error,created_by,created_at,finished_at,trigger_key)
                   VALUES (?,?,?,?, 'execute','queued',?,?,NULL,?,?,NULL,?)""",
                (run_id, flow["flow_id"], int(flow["current_version"]), account_id,
                 canonical_json(inputs), canonical_json(plan), actor, now,
                 str(trigger_key) if trigger_key else None),
            )
        return self.run(run_id) or {}

    def create_triggered_execution_run(
        self, account_id: str, flow: dict[str, Any], actor: str,
        inputs: dict[str, Any], plan: dict[str, Any], trigger_key: str,
    ) -> tuple[dict[str, Any], bool]:
        key = str(trigger_key or "").strip()
        if not key or len(key) > 240:
            raise ValueError("flow trigger key must contain 1 to 240 characters")
        with self.connect() as db:
            row = db.execute(
                "SELECT run_id FROM control_flow_runs WHERE flow_id=? AND trigger_key=?",
                (str(flow["flow_id"]), key),
            ).fetchone()
        if row is not None:
            return self.run(str(row["run_id"])) or {}, False
        try:
            return self.create_execution_run(
                account_id, flow, actor, inputs, plan, trigger_key=key,
            ), True
        except Exception:
            # A second controller may have won the unique fire-key race.
            with self.connect() as db:
                row = db.execute(
                    "SELECT run_id FROM control_flow_runs WHERE flow_id=? AND trigger_key=?",
                    (str(flow["flow_id"]), key),
                ).fetchone()
            if row is None:
                raise
            return self.run(str(row["run_id"])) or {}, False

    def published_for_trigger(self, operation: str) -> list[dict[str, Any]]:
        selected = str(operation)
        with self.connect() as db:
            rows = db.execute(
                """SELECT f.*,v.definition_json,v.checksum
                   FROM control_flows f
                   JOIN control_flow_versions v ON v.flow_id=f.flow_id
                    AND v.version=f.current_version
                   WHERE f.status='published'
                   ORDER BY f.account_id,f.flow_id"""
            ).fetchall()
        result = []
        for row in rows:
            value = dict(row)
            definition = json.loads(value.pop("definition_json") or "{}")
            trigger = definition.get("trigger") or {}
            if str(trigger.get("module") or "") != "core" \
                    or str(trigger.get("operation") or "") != selected:
                continue
            value["definition"] = definition
            result.append(value)
        return result

    @staticmethod
    def _run(row: Any) -> dict[str, Any]:
        value = dict(row)
        value["input"] = json.loads(value.pop("input_json") or "{}")
        value["plan"] = json.loads(value.pop("plan_json") or "{}")
        result_json = value.pop("result_json", None)
        value["result"] = json.loads(result_json or "{}")
        return value

    def run(self, run_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM control_flow_runs WHERE run_id=?", (str(run_id),),
            ).fetchone()
        return self._run(row) if row is not None else None

    def version(self, account_id: str, flow_id: str, version: int) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                """SELECT v.definition_json FROM control_flow_versions v
                   JOIN control_flows f ON f.flow_id=v.flow_id
                   WHERE f.account_id=? AND v.flow_id=? AND v.version=?""",
                (account_id, flow_id, int(version)),
            ).fetchone()
        return json.loads(row["definition_json"]) if row is not None else None

    def start_run(self, run_id: str) -> None:
        with self.connect() as db:
            db.execute(
                """UPDATE control_flow_runs SET status='running',error=NULL
                   WHERE run_id=? AND status IN ('queued','running','waiting','failed')""",
                (str(run_id),),
            )

    def requeue_run(self, run_id: str) -> None:
        with self.connect() as db:
            cursor = db.execute(
                """UPDATE control_flow_runs SET status='queued',error=NULL,finished_at=NULL
                   WHERE run_id=? AND status='enqueue_failed'""",
                (str(run_id),),
            )
            if not cursor.rowcount:
                raise RuntimeError("only enqueue-failed flow runs may be requeued")

    def retry_run(self, run_id: str) -> dict[str, Any]:
        """Resume a failed/cancelled run without repeating completed steps."""
        with self.connect() as db:
            cursor = db.execute(
                """UPDATE control_flow_runs SET status='queued',error=NULL,finished_at=NULL
                   WHERE run_id=? AND mode='execute'
                     AND status IN ('failed','enqueue_failed','cancelled')""",
                (str(run_id),),
            )
            if not cursor.rowcount:
                raise RuntimeError("only failed or cancelled execution runs may be retried")
        return self.run(run_id) or {}

    def cancel_run(self, run_id: str) -> dict[str, Any]:
        """Cancel queued/waiting work; an already-running lease must finish."""
        with self.connect() as db:
            cursor = db.execute(
                """UPDATE control_flow_runs SET status='cancelled',
                       error='cancelled by operator',finished_at=?
                   WHERE run_id=? AND mode='execute'
                     AND status IN ('queued','waiting','enqueue_failed')""",
                (utc_now(), str(run_id)),
            )
            if not cursor.rowcount:
                raise RuntimeError("only queued or waiting execution runs may be cancelled")
        return self.run(run_id) or {}

    def wait_run(self, run_id: str) -> None:
        with self.connect() as db:
            db.execute(
                """UPDATE control_flow_runs SET status='waiting',error=NULL,finished_at=NULL
                   WHERE run_id=? AND status IN ('queued','running','waiting')""",
                (str(run_id),),
            )

    def finish_run(self, run_id: str, status: str, *, result: dict[str, Any] | None = None,
                   error: str | None = None) -> None:
        with self.connect() as db:
            db.execute(
                """UPDATE control_flow_runs SET status=?,result_json=?,error=?,finished_at=?
                   WHERE run_id=?""",
                (str(status), canonical_json(result or {}),
                 str(error)[:2000] if error else None, utc_now(), str(run_id)),
            )

    def start_step(self, run_id: str, step_id: str, step_index: int,
                   module: str, operation: str, connection_id: str | None) -> None:
        with self.connect() as db:
            db.execute(
                """INSERT INTO control_flow_step_runs
                   (run_id,step_id,step_index,module,operation,connection_id,status,
                    output_json,error,started_at,finished_at)
                   VALUES (?,?,?,?,?,?,'running','{}',NULL,?,NULL)
                   ON CONFLICT(run_id,step_id) DO UPDATE SET
                    status='running',error=NULL,started_at=excluded.started_at,
                    finished_at=NULL""",
                (run_id, step_id, int(step_index), module, operation,
                 connection_id, utc_now()),
            )

    def finish_step(self, run_id: str, step_id: str, step_index: int, status: str,
                    *, output: dict[str, Any] | None = None,
                    error: str | None = None) -> None:
        with self.connect() as db:
            row = db.execute(
                """UPDATE control_flow_step_runs SET status=?,output_json=?,error=?,
                   finished_at=? WHERE run_id=? AND step_id=?""",
                (status, canonical_json(output or {}), str(error)[:2000] if error else None,
                 utc_now(), run_id, step_id),
            )
            if not row.rowcount:
                db.execute(
                    """INSERT INTO control_flow_step_runs
                       (run_id,step_id,step_index,module,operation,status,output_json,
                        error,started_at,finished_at)
                       VALUES (?,?,?,'core','skip',?,?,?,?,?)""",
                    (run_id, step_id, int(step_index), status,
                     canonical_json(output or {}), str(error)[:2000] if error else None,
                     utc_now(), utc_now()),
                )

    def wait_step(self, run_id: str, step_id: str, step_index: int, *,
                  output: dict[str, Any]) -> None:
        with self.connect() as db:
            cursor = db.execute(
                """UPDATE control_flow_step_runs SET status='waiting',output_json=?,
                   error=NULL,finished_at=NULL WHERE run_id=? AND step_id=?""",
                (canonical_json(output), str(run_id), str(step_id)),
            )
            if not cursor.rowcount:
                raise RuntimeError(
                    f"cannot persist waiting state for flow step {step_index}:{step_id}"
                )

    def step_runs(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM control_flow_step_runs WHERE run_id=?
                   ORDER BY step_index,step_id""", (str(run_id),),
            ).fetchall()
        result = []
        for row in rows:
            value = dict(row)
            value["output"] = json.loads(value.pop("output_json") or "{}")
            result.append(value)
        return result

    def runs(self, account_id: str, flow_id: str, limit: int = 25) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM control_flow_runs WHERE account_id=? AND flow_id=?
                   ORDER BY created_at DESC LIMIT ?""",
                (account_id, flow_id, min(100, max(1, int(limit)))),
            ).fetchall()
        result = []
        for row in rows:
            result.append(self._run(row))
        return result
