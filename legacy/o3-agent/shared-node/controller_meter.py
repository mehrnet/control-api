"""Collect shared O3 statistics from every configured node and settle usage."""

import argparse
import fcntl
import hashlib
import json
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

import controller_settlement
from state import atomic_json
from ssh_tunnel import prepare as prepare_ssh_tunnel, validate as validate_ssh_tunnel

ROOT = Path(__file__).resolve().parent
CONFIG_ROOT = Path(os.environ.get("O3_SHARED_NODE_CONFIG_DIR", str(ROOT / "config")))
STATE_DIR = Path(os.environ.get("O3_SHARED_NODE_STATE_DIR", str(ROOT)))
DB = STATE_DIR / "shadow-usage.db"
DEFAULT_DE4_URL = "http://127.0.0.1:46250/v1/node/stats"
DIRECT = build_opener(ProxyHandler({}))


def next_quota_timestamp(db, panel, user_id, observed_ms):
    previous = db.execute(
        "SELECT ordered_at_ms FROM quota_sequences WHERE panel=? AND user_id=?",
        (panel, user_id),
    ).fetchone()
    ordered_ms = max(int(observed_ms), int(previous[0]) + 1 if previous else 1)
    db.execute(
        """INSERT INTO quota_sequences (panel,user_id,ordered_at_ms) VALUES (?,?,?)
        ON CONFLICT (panel,user_id) DO UPDATE SET ordered_at_ms=excluded.ordered_at_ms""",
        (panel, user_id, ordered_ms),
    )
    return ordered_ms


def collect_panel(db, node, panel, epoch, observed_ms, users, quota_source=None, interval_start=None):
    old = {
        user_id: (up, down)
        for user_id, up, down in db.execute(
            "SELECT user_id,up,down FROM counters WHERE node=? AND panel=? AND epoch=?",
            (node, panel, epoch),
        )
    }
    changes = []
    deliveries = []
    total_up = total_down = 0
    for user_id, sample in users.items():
        if not user_id.startswith("api-"):
            continue
        previous = old.get(user_id, (0, 0))
        values = (sample.get("uplink", previous[0]), sample.get("downlink", previous[1]))
        if any(type(value) is not int or value < before for value, before in zip(values, previous)):
            raise ValueError("invalid or decreasing counter in the same epoch")
        if values == previous:
            continue
        changes.append((node, panel, epoch, user_id, *values))
        up, down = (value - before for value, before in zip(values, previous))
        total_up += up
        total_down += down
        if quota_source:
            key = hashlib.sha256(
                json.dumps([quota_source, panel, user_id, epoch, observed_ms]).encode()
            ).hexdigest()
            ordered_ms = next_quota_timestamp(db, panel, user_id, observed_ms)
            deliveries.append((key, panel, user_id, ordered_ms, up + down, interval_start))
    if not changes:
        return 0

    observed_at = observed_ms // 1000
    minute = observed_at // 60 * 60
    closed = db.execute(
        "SELECT MAX(minute) FROM minute_receipts WHERE panel=?", (panel,)
    ).fetchone()[0]
    if closed is not None and minute <= closed:
        # Xray exposes cumulative counters, not historical minute buckets.
        # Keep late node deltas billable in the next open minute. Quota reset
        # checks still receive the original per-node observation interval.
        minute = int(closed) + 60
    db.executemany(
        """INSERT INTO counters (node,panel,epoch,user_id,up,down) VALUES (?,?,?,?,?,?)
        ON CONFLICT (node,panel,epoch,user_id)
        DO UPDATE SET up=excluded.up, down=excluded.down""",
        changes,
    )
    db.executemany(
        """INSERT INTO quota_outbox (id,panel,user_id,observed_at_ms,bytes,interval_start_ms)
        VALUES (?,?,?,?,?,?)""",
        deliveries,
    )
    db.execute(
        """INSERT INTO hourly (panel, hour, up, down) VALUES (?, ?, ?, ?)
        ON CONFLICT (panel, hour) DO UPDATE SET up=up+excluded.up, down=down+excluded.down""",
        (panel, minute // 3600 * 3600, total_up, total_down),
    )
    db.execute(
        """INSERT INTO minute_usage (panel, minute, up, down) VALUES (?, ?, ?, ?)
        ON CONFLICT (panel, minute) DO UPDATE SET up=up+excluded.up, down=down+excluded.down""",
        (panel, minute, total_up, total_down),
    )
    return total_up + total_down


def collect_snapshot(db, payload, quota_panels=()):
    node, epoch, observed = (payload[key] for key in ("node_id", "epoch", "observed_at_ms"))
    with db:
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute(
            "SELECT epoch,observed_at_ms FROM sample_epochs WHERE node=? ORDER BY observed_at_ms DESC LIMIT 1",
            (node,),
        ).fetchone()
        if prior and observed <= prior[1]:
            return None
        if prior and prior[0] != epoch and db.execute(
            "SELECT 1 FROM sample_epochs WHERE node=? AND epoch=?", (node, epoch)
        ).fetchone():
            raise ValueError("sample belongs to a retired core epoch")
        amounts = {
            panel: collect_panel(
                db, node, panel, epoch, observed, stats["users"],
                node if panel in quota_panels else None,
                prior[1] if prior else None,
            )
            for panel, stats in payload["panels"].items()
        }
        db.execute(
            """INSERT INTO sample_epochs VALUES (?, ?, ?)
            ON CONFLICT (node,epoch) DO UPDATE SET observed_at_ms=excluded.observed_at_ms""",
            (node, epoch, observed),
        )
        return amounts


def migrate_counters(db):
    columns = {column[1] for column in db.execute("PRAGMA table_info(counters)")}
    if "node" in columns:
        return
    db.execute("ALTER TABLE counters RENAME TO counters_legacy_de4")
    db.execute("""CREATE TABLE counters (
        node TEXT NOT NULL, panel TEXT NOT NULL, epoch TEXT NOT NULL,
        user_id TEXT NOT NULL, up INTEGER NOT NULL, down INTEGER NOT NULL,
        PRIMARY KEY (node,panel,epoch,user_id)
    )""")
    db.execute("""INSERT INTO counters (node,panel,epoch,user_id,up,down)
        SELECT 'de4',panel,epoch,user_id,up,down FROM counters_legacy_de4""")
    db.execute("DROP TABLE counters_legacy_de4")


def open_ledger():
    db = sqlite3.connect(DB, timeout=10)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS sample_epochs (
            node TEXT NOT NULL, epoch TEXT NOT NULL, observed_at_ms INTEGER NOT NULL,
            PRIMARY KEY (node, epoch)
        );
        CREATE TABLE IF NOT EXISTS counters (
            panel TEXT, epoch TEXT, user_id TEXT, up INTEGER, down INTEGER,
            PRIMARY KEY (panel, epoch, user_id)
        );
        CREATE TABLE IF NOT EXISTS quota_outbox (
            id TEXT PRIMARY KEY, panel TEXT NOT NULL, user_id TEXT NOT NULL,
            observed_at_ms INTEGER NOT NULL, bytes INTEGER NOT NULL, delivered_at_ms INTEGER
        );
        CREATE INDEX IF NOT EXISTS quota_pending ON quota_outbox (observed_at_ms,id)
            WHERE delivered_at_ms IS NULL;
        CREATE TABLE IF NOT EXISTS hourly (
            panel TEXT, hour INTEGER, up INTEGER, down INTEGER,
            PRIMARY KEY (panel, hour)
        );
        CREATE TABLE IF NOT EXISTS minute_usage (
            panel TEXT, minute INTEGER, up INTEGER, down INTEGER,
            PRIMARY KEY (panel, minute)
        );
        CREATE TABLE IF NOT EXISTS quota_sequences (
            panel TEXT NOT NULL, user_id TEXT NOT NULL, ordered_at_ms INTEGER NOT NULL,
            PRIMARY KEY (panel,user_id)
        );
    """)
    if "interval_start_ms" not in {
        column[1] for column in db.execute("PRAGMA table_info(quota_outbox)")
    }:
        db.execute("ALTER TABLE quota_outbox ADD COLUMN interval_start_ms INTEGER")
    migrate_counters(db)
    for panel, user_id, timestamp in db.execute(
        """SELECT panel,user_id,MAX(observed_at_ms) FROM quota_outbox
        GROUP BY panel,user_id"""
    ).fetchall():
        db.execute(
            """INSERT INTO quota_sequences(panel,user_id,ordered_at_ms) VALUES (?,?,?)
            ON CONFLICT(panel,user_id) DO UPDATE SET ordered_at_ms=MAX(
                quota_sequences.ordered_at_ms,excluded.ordered_at_ms)""",
            (panel, user_id, timestamp),
        )
    controller_settlement.initialize(db)
    # Initialization updates quota_sequences when prior deliveries exist. End
    # that transaction before collect_snapshot starts BEGIN IMMEDIATE.
    db.commit()
    return db


def _secret_file(path, label):
    token_file = (CONFIG_ROOT / str(path)).resolve()
    if CONFIG_ROOT.resolve() not in token_file.parents:
        raise ValueError(f"{label} path must stay within the shared-node config directory")
    if not token_file.exists() and Path(str(path)).name == str(path):
        legacy = (ROOT / str(path)).resolve()
        if ROOT.resolve() in legacy.parents and legacy.exists():
            token_file = legacy
    return token_file.read_text().strip()


def fetch(url, expected_node, token_path=None, agent_token_path=None):
    default_token = "stats-token" if expected_node == "de4" else f"stats-token-{expected_node}"
    if agent_token_path:
        agent_token = _secret_file(agent_token_path, "agent token")
        stats_token = _secret_file(token_path, "shared stats token")
        headers = {
            "Authorization": "Bearer " + agent_token,
            "X-O3-Shared-Authorization": "Bearer " + stats_token,
        }
    else:
        token = _secret_file(token_path or default_token, "node stats token")
        headers = {"Authorization": "Bearer " + token}
    request = Request(url, headers=headers)
    with DIRECT.open(request, timeout=6) as response:
        payload = json.load(response)
    if payload["node_id"] != expected_node or payload["ready"] is not True:
        raise ValueError("unexpected or unready shared node")
    if abs(payload["observed_at_ms"] - time.time_ns() // 1_000_000) > 15_000:
        raise ValueError("stale shared node sample or clock skew")
    return payload


def load_targets(args):
    if args.url or args.node:
        node = args.node or "de4"
        return [{"node_id": node, "url": args.url or DEFAULT_DE4_URL}]
    config_path = CONFIG_ROOT / "node-targets.json"
    if not config_path.exists() and (ROOT / "node-targets.json").exists():
        config_path = ROOT / "node-targets.json"
    if not config_path.exists():
        return [{"node_id": "de4", "url": DEFAULT_DE4_URL}]
    targets = json.loads(config_path.read_text()).get("nodes")
    if not isinstance(targets, list) or not targets:
        raise ValueError("node-targets.json must contain a non-empty nodes array")
    seen = set()
    for target in targets:
        node = target.get("node_id")
        parsed = urlsplit(str(target.get("stats_url") or target.get("url") or ""))
        if (not isinstance(node, str) or not node or node in seen or
                parsed.scheme not in {"http", "https"} or not parsed.netloc or
                parsed.query or parsed.fragment):
            raise ValueError("invalid or duplicate shared-node target")
        if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("non-loopback shared-node stats targets require HTTPS")
        validate_ssh_tunnel(target)
        token_path = target.get("stats_token_file")
        if token_path is not None:
            _secret_file(token_path, "node stats token")
        agent_token_path = target.get("agent_token_file")
        if agent_token_path is not None:
            _secret_file(agent_token_path, "agent token")
        if bool(agent_token_path) != bool(token_path):
            raise ValueError("agent-managed stats targets require both agent and shared stats tokens")
        scopes = target.get("panels")
        if agent_token_path and (
            not isinstance(scopes, dict) or any(
                not isinstance(panel, str) or not isinstance(tags, list)
                or any(not isinstance(tag, str) for tag in tags)
                for panel, tags in scopes.items()
            )
        ):
            raise ValueError("agent-managed stats targets need explicit panel scopes")
        seen.add(node)
    return sorted(targets, key=lambda item: item["node_id"])


def poll_targets(db, targets, quota_panels):
    def read(target):
        with prepare_ssh_tunnel(target, STATE_DIR):
            payload = fetch(
                target.get("stats_url") or target["url"], target["node_id"],
                target.get("stats_token_file"), target.get("agent_token_file"),
            )
        expected_panels = target.get("panels")
        if isinstance(expected_panels, dict) and set(payload.get("panels") or {}) != set(expected_panels):
            raise ValueError("shared node panel scope differs from generated target")
        return target, payload

    payloads = {}
    failed = 0
    with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        futures = [pool.submit(read, target) for target in targets]
        for future in futures:
            try:
                target, payload = future.result()
                payloads[target["node_id"]] = payload
            except Exception as error:
                failed += 1
                print(f"shared-node fetch failed ({type(error).__name__})", flush=True)
    for node in sorted(payloads):
        try:
            amounts = collect_snapshot(db, payloads[node], quota_panels)
            if amounts is not None:
                for panel, amount in amounts.items():
                    if amount:
                        print(f"{node}/{panel}: collected_bytes={amount}", flush=True)
        except (KeyError, TypeError, ValueError, sqlite3.Error) as error:
            failed += 1
            print(f"{node}: sample collection failed ({type(error).__name__})", flush=True)
    if payloads:
        atomic_json(STATE_DIR / "last-stats.json", payloads)
    return len(payloads), failed


def main():
    os.umask(0o077)
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    STATE_DIR.chmod(0o700)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["poll", "settle"])
    parser.add_argument("--node", default="")
    parser.add_argument("--url", default="")
    args = parser.parse_args()
    with (STATE_DIR / "meter.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with closing(open_ledger()) as db:
            if args.mode == "poll":
                targets = load_targets(args)
                quota_file = CONFIG_ROOT / "quota-enabled.json"
                quota_panels = json.loads(quota_file.read_text()) if quota_file.exists() else []
                collected, failed = poll_targets(db, targets, quota_panels)
                if failed or not collected:
                    raise SystemExit(1)
            else:
                # Let a final poll complete before sealing an earlier UTC minute.
                before = (int(time.time()) - 10) // 60 * 60
                count = controller_settlement.finalize(db, before)
                if count:
                    print(f"shared minute receipts finalized={count}")


if __name__ == "__main__":
    main()
