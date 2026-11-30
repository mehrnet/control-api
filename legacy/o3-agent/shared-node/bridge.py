"""Apply panel user snapshots on the shared node."""

import fcntl
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit

from state import atomic_json, normalize
from ssh_tunnel import prepare as prepare_ssh_tunnel, validate as validate_ssh_tunnel
from controller_meter import fetch as fetch_stats

ROOT = Path("/opt/o3-shared-pilot")
CONFIG_ROOT = Path(os.environ.get("O3_SHARED_NODE_CONFIG_DIR", str(ROOT / "config")))
STATE_DIR = Path(os.environ.get("O3_SHARED_NODE_STATE_DIR", str(ROOT)))
DESIRED = STATE_DIR / "bridge-snapshots.json"
DIRECT = build_opener(ProxyHandler({}))


def node_targets():
    path = CONFIG_ROOT / "node-targets.json"
    if not path.exists():
        return [{"node_id": "de4", "url": "http://127.0.0.1:62050"}]
    nodes = json.loads(path.read_text()).get("nodes")
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("node-targets.json must contain a non-empty nodes array")
    seen = set()
    for node in nodes:
        node_id = node.get("node_id")
        parsed = urlsplit(str(node.get("url") or ""))
        if (not isinstance(node_id, str) or not node_id or node_id in seen or
                parsed.scheme not in {"http", "https"} or not parsed.netloc or
                parsed.query or parsed.fragment):
            raise ValueError("invalid or duplicate shared-node target")
        if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("non-loopback shared-node targets require HTTPS")
        validate_ssh_tunnel(node)
        if node.get("agent_token_file") is not None:
            token_file = (CONFIG_ROOT / str(node["agent_token_file"])).resolve()
            if CONFIG_ROOT.resolve() not in token_file.parents:
                raise ValueError("agent token path must stay within the shared-node config directory")
            scopes = node.get("panels")
            if not isinstance(scopes, dict) or any(
                not isinstance(panel, str) or not isinstance(tags, list)
                or any(not isinstance(tag, str) for tag in tags)
                for panel, tags in scopes.items()
            ):
                raise ValueError("agent-managed shared-node targets need explicit panel scopes")
        seen.add(node_id)
    return sorted(nodes, key=lambda item: item["node_id"])


def request(target, panel, token, resource, payload=None):
    if target.get("agent_token_file"):
        agent_token = (CONFIG_ROOT / target["agent_token_file"]).read_text().strip()
        shared_url = target["url"].rstrip("/")
        destination = shared_url + f"/panels/{quote(panel, safe='')}/{resource}"
        headers = {
            "Authorization": "Bearer " + agent_token,
            "X-O3-Shared-Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        }
    else:
        destination = target["url"].rstrip("/") + f"/v1/panels/{quote(panel, safe='')}/{resource}"
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    req = Request(
        destination,
        headers=headers,
        data=None if payload is None else json.dumps(payload).encode(),
        method="GET" if payload is None else "PUT",
    )
    with prepare_ssh_tunnel(target, STATE_DIR):
        with DIRECT.open(req, timeout=90) as response:
            return response.status, json.load(response)


def snapshot_payload(snapshot):
    """Serialize the canonical user map to the shared-node API's list shape."""
    return {
        "revision": snapshot["revision"],
        "users": [
            {"user_id": user_id, "uuid": user["uuid"], "inbounds": user["inbounds"]}
            for user_id, user in sorted(snapshot["users"].items())
        ],
    }


def remote_revision(panel, targets):
    """Read all enrolled nodes before recovering a lost or stale revision."""
    revisions = []
    for target in targets:
        scopes = target.get("panels")
        if isinstance(scopes, dict) and panel not in scopes:
            continue
        with prepare_ssh_tunnel(target, STATE_DIR):
            stats = fetch_stats(target.get("stats_url") or target["url"], target["node_id"],
                                target.get("stats_token_file"), target.get("agent_token_file"))
        panel_stats = stats.get("panels", {}).get(panel)
        if not isinstance(panel_stats, dict) or type(panel_stats.get("revision")) is not int:
            raise ValueError("shared-node panel revision unavailable")
        revisions.append(panel_stats["revision"])
    if not revisions:
        raise ValueError("shared-node panel has no eligible targets")
    return max(revisions)


def sync(panel, settings, users, state, targets):
    previous = state.get(panel)
    tags = set(settings["inbounds"])
    if previous and normalize(previous, tags)["users"] == normalize(
        {"revision": previous["revision"], "users": users}, tags
    )["users"]:
        snapshot = previous
    else:
        revision = max(time.time_ns() // 1000, (previous or {}).get("revision", 0) + 1)
        snapshot = {"revision": revision, "users": users}
        normalize(snapshot, tags)
        state[panel] = snapshot
        # Persist before sending so an uncertain response can replay exactly.
        atomic_json(DESIRED, state)
    def update(target):
        scoped_tags = None
        target_panels = target.get("panels")
        if isinstance(target_panels, dict):
            scoped_tags = target_panels.get(panel)
            if scoped_tags is None:
                return target["node_id"], {"users": 0, "scope": "excluded"}, 0, True
        allowed = set(scoped_tags or settings["inbounds"])
        scoped_users = []
        for user in users:
            selected = sorted(set(user["inbounds"]).intersection(allowed))
            if selected:
                scoped_users.append({**user, "inbounds": selected})
        node_snapshot = snapshot_payload(normalize(
            {"revision": snapshot["revision"], "users": scoped_users}, allowed,
        ))
        status, result = request(target, panel, settings["token"], "users", node_snapshot)
        applied = result.get("applied", status == 200)
        return target["node_id"], result, status, bool(applied)

    try:
        with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
            results = list(pool.map(update, targets))
    except HTTPError as error:
        if error.code != 409:
            raise
        # Another controller or a restored ledger may have a later revision.
        # Read every scoped node before retrying, and persist the new revision
        # before sending so retries cannot reuse it with a different payload.
        snapshot = {**snapshot, "revision": max(
            snapshot["revision"], time.time_ns() // 1000, remote_revision(panel, targets)
        ) + 1}
        state[panel] = snapshot
        atomic_json(DESIRED, state)
        with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
            results = list(pool.map(update, targets))
    failed = []
    eligible = 0
    for node, result, status, applied in results:
        status_name = "applied" if applied else "queued"
        print(f"{panel}/{node}: {status_name}={result.get('users', 0)} http={status}")
        if result.get("scope") == "excluded":
            continue
        eligible += 1
        if not applied:
            failed.append(node)
    if not eligible:
        raise RuntimeError("shared-node panel has no eligible physical targets: " + panel)
    if failed:
        raise RuntimeError("shared-node snapshots have not converged on: " + ",".join(failed))
    return {node: result for node, result, _, _ in results}


def main():
    os.umask(0o077)
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    STATE_DIR.chmod(0o700)
    if len(sys.argv) != 1:
        raise SystemExit("usage: bridge.py < snapshots.json")
    snapshots = json.load(sys.stdin)
    if not isinstance(snapshots, dict):
        raise ValueError("expected a map of pilot panel snapshots")
    settings = json.loads((CONFIG_ROOT / "panels.json").read_text())
    targets = node_targets()
    with (STATE_DIR / "bridge.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(DESIRED.read_text()) if DESIRED.exists() else {}
        failed = False
        for panel, users in snapshots.items():
            try:
                sync(panel, settings[panel], users, state, targets)
            except (OSError, KeyError, ValueError, RuntimeError) as error:
                print(f"{panel}: bridge failed ({type(error).__name__})", file=sys.stderr)
                failed = True
        return int(failed)


if __name__ == "__main__":
    sys.exit(main())
