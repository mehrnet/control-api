import fcntl
import hmac
import json
import os
import signal
import sqlite3
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from core import Core, CoreError
from state import NAME, atomic_json, clients, normalize

MAX_BODY = 16 * 1024 * 1024


class Conflict(ValueError):
    pass


class Node:
    def __init__(self, config_dir, state_dir):
        self.panels = json.loads((config_dir / "panels.json").read_text())
        token_path = config_dir / "stats-token"
        self.stats_token = token_path.read_text().strip() if token_path.exists() else ""
        self.node_id = os.environ.get("O3_NODE_ID", "shared-node")
        self.core = Core(config_dir / "core.json")
        self.validate_panels()
        os.umask(0o077)
        state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.state_path = state_dir / "panels.json"
        saved = json.loads(self.state_path.read_text()) if self.state_path.exists() else {}
        self.snapshots = {
            panel: {**snapshot, "users": {
                user_id: {**user, "inbounds": sorted(allowed)}
                for user_id, user in snapshot["users"].items()
                if (allowed := self.allowed_tags(panel).intersection(user["inbounds"]))
            }}
            for panel, snapshot in saved.items() if panel in self.panels
        }
        # Native panels must send a fresh authoritative start snapshot after a
        # process restart; saved users may have been disabled while offline.
        # Bridge-managed panels retain their previous recovery behavior.
        for panel, snapshot in self.snapshots.items():
            if self.panels[panel].get("writer", "bridge") == "native":
                snapshot["users"] = {}
                snapshot["native_sources"] = {}
        for snapshot in self.snapshots.values():
            if isinstance(snapshot.get("native_sources"), dict):
                snapshot["native_sources"] = {
                    user: sources for user, sources in snapshot["native_sources"].items()
                    if user in snapshot["users"]
                }
        if self.snapshots != saved:
            atomic_json(self.state_path, self.snapshots)
        self.lock = threading.Lock()
        self.changed = threading.Event()
        self.applied = None
        self.applying = False
        self.reconcile_error = False
        self.changed.set()
        self.core.start(clients(self.snapshots))

    def validate_panels(self):
        if not isinstance(self.panels, dict) or not self.panels:
            raise ValueError("configure at least one panel")
        tokens = set()
        for panel, config in self.panels.items():
            token = config.get("token")
            if config.get("writer", "bridge") not in {"bridge", "native"}:
                raise ValueError("panel writer must be bridge or native")
            raw_tags = config.get("inbounds")
            tags = self.allowed_tags(panel)
            if (not NAME.fullmatch(panel) or not isinstance(token, str) or
                    not token.isascii() or len(token) < 32):
                raise ValueError("invalid panel ID or token")
            if (token in tokens or not isinstance(raw_tags, list) or not tags or
                    len(tags) != len(raw_tags) or not tags <= self.core.tags):
                raise ValueError("panel tokens must be unique and listener scopes valid")
            tokens.add(token)
        if self.stats_token and (
            len(self.stats_token) < 32 or not self.stats_token.isascii() or self.stats_token in tokens
        ):
            raise ValueError("stats token must be distinct from panel tokens")

    def allowed_tags(self, panel):
        return set(self.panels[panel]["inbounds"])

    def authorized(self, panel, header):
        config = self.panels.get(panel)
        if not config or not header.isascii():
            return False
        return hmac.compare_digest(header, "Bearer " + config["token"])

    def replace(self, panel, payload, *, writer="bridge", native_sources=None):
        if writer != self.panels[panel].get("writer", "bridge"):
            raise Conflict("panel snapshot writer does not own this panel")
        requested = normalize(payload, self.allowed_tags(panel))
        if writer == "native":
            if not isinstance(native_sources, dict) or set(native_sources) != set(requested["users"]):
                raise ValueError("native source permissions must match users")
            sources = {}
            for user, tags in native_sources.items():
                if (not isinstance(tags, list) or not tags or len(tags) > 1024 or
                        any(not isinstance(tag, str) or not tag or len(tag) > 256 or "\0" in tag for tag in tags)):
                    raise ValueError("invalid native source permissions")
                sources[user] = sorted(set(tags))
            requested["native_sources"] = sources
        elif native_sources is not None:
            raise ValueError("bridge snapshots cannot contain native permissions")
        with self.lock:
            previous = self.snapshots.get(panel)
            if previous and requested["revision"] <= previous["revision"] and requested != previous:
                raise Conflict("revision already used or older than current")
            desired = {**self.snapshots, panel: requested}
            if desired != self.snapshots:
                clients(desired)
                atomic_json(self.state_path, desired)
                self.snapshots = desired
                self.changed.set()
            confirmed = self.applied and not self.applying and not self.reconcile_error
            applied = self.applied[0].get(panel) if confirmed else None
            return {
                "revision": requested["revision"], "users": len(requested["users"]),
                "applied": applied == requested,
            }

    def reconcile(self):
        with self.lock:
            if self.applied and self.applied[0] == self.snapshots:
                return
            desired = self.snapshots
            self.applying = True
        try:
            wanted = clients(desired)
            self.core.sync(wanted)
        except CoreError:
            with self.lock:
                self.reconcile_error = True
                self.applying = False
            self.changed.set()
            return
        with self.lock:
            self.applied = (desired, wanted)
            self.reconcile_error = False
            self.applying = False

    def ready(self):
        return self.core.process.poll() is None and self.applied is not None

    def stats(self):
        with self.lock:
            if not self.ready():
                raise CoreError("core is reconciling")
            applied, listeners = self.applied
            desired = self.snapshots
            converged = not self.applying and not self.reconcile_error and applied == desired
        counters = self.core.user_counters()
        return {
            "node_id": self.node_id,
            "ready": True,
            "converged": converged,
            "epoch": self.core.epoch,
            "observed_at_ms": time.time_ns() // 1_000_000,
            "listeners": self.core.listener_state(listeners),
            "panels": {
                panel: {
                    "revision": desired.get(panel, {}).get("revision"),
                    "applied_revision": applied.get(panel, {}).get("revision"),
                    "configured_users": len(desired.get(panel, {}).get("users", {})),
                    "users": counters.get(panel, {}),
                }
                for panel in self.panels
            },
        }


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(15)
        super().setup()

    def reply(self, status, data):
        content = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        self.dispatch("GET")

    def do_PUT(self):
        self.dispatch("PUT")

    def dispatch(self, method):
        node = self.server.node
        try:
            target = urlsplit(self.path)
        except ValueError:
            return self.reply(400, {"error": "invalid request target"})
        if target.scheme or target.netloc or target.fragment:
            return self.reply(400, {"error": "invalid request target"})
        path = target.path
        if path == "/healthz" and not target.query and method == "GET":
            ready = node.ready()
            return self.reply(200 if ready else 503, {"ready": ready})
        if path == "/v1/node/stats" and not target.query and method == "GET":
            header = self.headers.get("Authorization", "")
            if not node.stats_token or not header.isascii() or not hmac.compare_digest(
                header, "Bearer " + node.stats_token
            ):
                return self.reply(401, {"error": "unauthorized"})
            try:
                return self.reply(200, node.stats())
            except (CoreError, OSError):
                return self.reply(503, {"ready": False})
        parts = path.strip("/").split("/")
        if len(parts) != 4 or parts[:2] != ["v1", "panels"]:
            return self.reply(404, {"error": "unknown endpoint"})
        panel, resource = parts[2:]
        if not node.authorized(panel, self.headers.get("Authorization", "")):
            return self.reply(401, {"error": "unauthorized"})
        try:
            if method == "GET" and resource == "native-usage-replay":
                values = parse_qs(target.query, keep_blank_values=True, strict_parsing=True, max_num_fields=4)
                if (set(values) - {"start_ms", "end_ms", "limit", "cursor"} or
                        not {"start_ms", "end_ms"} <= set(values) or any(len(v) != 1 for v in values.values())):
                    raise ValueError("invalid replay query")
                def number(name, default=None):
                    value = values.get(name, [default])[0]
                    if not isinstance(value, str) or not value.isascii() or not value.isdecimal() or len(value) > 19:
                        raise ValueError("invalid replay number")
                    return int(value)
                operation = getattr(node, "native_usage_replay", None)
                if operation is None:
                    return self.reply(404, {"error": "native usage replay is unavailable"})
                return self.reply(200, operation(panel, number("start_ms"), number("end_ms"),
                                                  limit=number("limit", "500"),
                                                  cursor=values.get("cursor", [None])[0]))
            if method == "GET" and resource in ("native-reset-receipts", "native-reset-receipt-chunk"):
                values = parse_qs(target.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2)
                allowed = {"after", "limit"} if resource == "native-reset-receipts" else {"receipt_id", "chunk"}
                required = set() if resource == "native-reset-receipts" else allowed
                if set(values) - allowed or not required <= set(values) or any(len(v) != 1 for v in values.values()):
                    raise ValueError("invalid reset receipt query")
                def receipt_number(name, default=None):
                    value = values.get(name, [default])[0]
                    if not isinstance(value, str) or not value.isascii() or not value.isdecimal() or len(value) > 19:
                        raise ValueError("invalid reset receipt number")
                    return int(value)
                operation = getattr(node, "native_reset_receipts" if resource == "native-reset-receipts"
                                    else "native_reset_receipt_chunk", None)
                if operation is None:
                    return self.reply(404, {"error": "native reset receipts are unavailable"})
                if resource == "native-reset-receipts":
                    return self.reply(200, operation(panel, after=receipt_number("after", "0"),
                                                     limit=receipt_number("limit", "100")))
                return self.reply(200, operation(panel, receipt_number("receipt_id"), receipt_number("chunk")))
            if target.query:
                return self.reply(404, {"error": "unknown endpoint"})
            if method == "PUT" and resource == "native-usage-replay-confirm":
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 4096:
                    return self.reply(413, {"error": "invalid request size"})
                operation = getattr(node, "confirm_native_usage_replay", None)
                if operation is None:
                    return self.reply(404, {"error": "native usage replay is unavailable"})
                return self.reply(200, operation(panel, json.loads(self.rfile.read(size))))
            if method == "PUT" and resource == "users":
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY:
                    return self.reply(413, {"error": "invalid request size"})
                result = node.replace(panel, json.loads(self.rfile.read(size)))
                return self.reply(200 if result["applied"] else 202, result)
            if method == "PUT" and resource == "native-repair" and hasattr(node, "repair_native"):
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY:
                    return self.reply(413, {"error": "invalid request size"})
                node.repair_native(panel, json.loads(self.rfile.read(size)))
                return self.reply(200, {"reconciled": True})
            if method == "GET" and resource == "native-usage-replay-status":
                operation = getattr(node, "native_usage_replay_status", None)
                if operation is None:
                    return self.reply(404, {"error": "native usage replay is unavailable"})
                return self.reply(200, operation(panel))
            if method == "GET" and resource == "native-usage-totals":
                operation = getattr(node, "native_usage_totals", None)
                if operation is None:
                    return self.reply(404, {"error": "native usage totals are unavailable"})
                return self.reply(200, operation(panel))
            if method == "GET" and resource == "native-usage-summary":
                operation = getattr(node, "native_usage_summary", None)
                if operation is None:
                    return self.reply(404, {"error": "native usage summary is unavailable"})
                return self.reply(200, operation(panel))
            if method == "GET" and resource == "native-quota-status":
                operation = getattr(node, "native_quota_status", None)
                if operation is None:
                    return self.reply(404, {"error": "native quota is unavailable"})
                return self.reply(200, operation(panel))
            if method == "GET" and resource == "native-writer-status":
                operation = getattr(node, "native_writer_status", None)
                if operation is None:
                    return self.reply(404, {"error": "native writer fencing is unavailable"})
                return self.reply(200, operation(panel))
            if method == "GET" and resource == "native-projection":
                operation = getattr(node, "native_projection", None)
                if operation is None:
                    return self.reply(404, {"error": "native projection is unavailable"})
                return self.reply(200, operation(panel))
            if method == "PUT" and resource == "native-writer-transfer":
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY:
                    return self.reply(413, {"error": "invalid request size"})
                operation = getattr(node, "transfer_native_writer", None)
                if operation is None:
                    return self.reply(404, {"error": "native writer fencing is unavailable"})
                return self.reply(200, operation(panel, json.loads(self.rfile.read(size))))
            if method == "PUT" and resource in ("native-quota-prepare", "native-quota-activate", "native-quota-cancel"):
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY:
                    return self.reply(413, {"error": "invalid request size"})
                payload = json.loads(self.rfile.read(size))
                operations = {"native-quota-prepare": "prepare_native_quota",
                              "native-quota-activate": "activate_native_quota",
                              "native-quota-cancel": "cancel_native_quota"}
                operation = getattr(node, operations[resource], None)
                if operation is None:
                    return self.reply(404, {"error": "native quota is unavailable"})
                return self.reply(200, operation(panel, payload))
            if method == "GET" and resource == "usage":
                return self.reply(200, node.core.counters(panel))
        except Conflict as exc:
            return self.reply(409, {"error": str(exc)})
        except (UnicodeError, ValueError) as exc:
            return self.reply(400, {"error": str(exc)})
        except (CoreError, OSError, RuntimeError, sqlite3.Error):
            return self.reply(503, {"error": "node unavailable, retry the same revision"})
        return self.reply(404, {"error": "unknown endpoint"})


def monitor(node, stopping):
    while not stopping.is_set():
        if node.core.process.poll() is not None:
            os._exit(1)
        if node.changed.wait(1):
            node.changed.clear()
            node.reconcile()
            if node.reconcile_error:
                stopping.wait(2)


def main():
    config_dir = Path(os.environ.get("O3_CONFIG_DIR", "/etc/o3-shared"))
    state_dir = Path(os.environ.get("O3_STATE_DIR", "/var/lib/o3-shared"))
    os.umask(0o077)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (state_dir / "writer.lock").open("a") as writer:
        fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
        serve(config_dir, state_dir)


def serve(config_dir, state_dir):
    node = Node(config_dir, state_dir)
    stopping = threading.Event()

    def stop(*_):
        stopping.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop)
    try:
        server = ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("O3_CONTROL_PORT", "62050"))), Handler)
        server.node = node
        server.timeout = 0.5
        if os.environ.get("O3_TLS_CERT"):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(os.environ["O3_TLS_CERT"], os.environ["O3_TLS_KEY"])
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=monitor, args=(node, stopping), daemon=True).start()
        with server:
            while not stopping.is_set():
                server.handle_request()
    finally:
        stopping.set()
        node.core.process.terminate()
        node.core.process.wait(timeout=10)


if __name__ == "__main__":
    main()
