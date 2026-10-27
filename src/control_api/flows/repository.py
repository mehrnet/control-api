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
                    error TEXT,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    finished_at TEXT
                );
                CREATE INDEX IF NOT EXISTS control_flow_runs_flow_created
                    ON control_flow_runs(account_id,flow_id,created_at);
            """)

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

    def runs(self, account_id: str, flow_id: str, limit: int = 25) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM control_flow_runs WHERE account_id=? AND flow_id=?
                   ORDER BY created_at DESC LIMIT ?""",
                (account_id, flow_id, min(100, max(1, int(limit)))),
            ).fetchall()
        result = []
        for row in rows:
            value = dict(row)
            value["input"] = json.loads(value.pop("input_json"))
            value["plan"] = json.loads(value.pop("plan_json"))
            result.append(value)
        return result

