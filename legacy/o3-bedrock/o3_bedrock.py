#!/usr/bin/env python3
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from collections import defaultdict, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


VERSION = "0.1.0"
MAX_JSON_BYTES = 1 << 20
MAX_FILE_BYTES = 16 << 20
MAX_OUTPUT_BYTES = 1 << 20
MAX_TIMEOUT_SECONDS = 300
DENIED_FILE_PREFIXES = ("/proc", "/sys", "/dev")


def env(name: str, default: str = "") -> str:
    return str(os.getenv(name, default)).strip()


NODE_ID = env("O3_BEDROCK_NODE_ID")
NODE_SECRET = env("O3_BEDROCK_NODE_SECRET")
LISTEN = env("O3_BEDROCK_LISTEN", "0.0.0.0:63002")
STATE_DIR = Path(env("O3_BEDROCK_STATE_DIR", "/var/lib/o3-bedrock"))
ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(value.strip(), strict=False)
    for value in env("O3_BEDROCK_ALLOWED_CIDRS").split(",") if value.strip()
)
STARTED = time.monotonic()
RATE_LOCK = threading.Lock()
FAILED_AUTH: dict[str, deque[float]] = defaultdict(deque)
EXEC_SEMAPHORE = threading.BoundedSemaphore(2)


def valid_configuration() -> None:
    if not NODE_ID or not NODE_SECRET:
        raise RuntimeError("O3_BEDROCK_NODE_ID and O3_BEDROCK_NODE_SECRET are required")
    if len(NODE_SECRET) < 32:
        raise RuntimeError("O3_BEDROCK_NODE_SECRET must contain at least 32 characters")


def allowed_source(raw: str) -> bool:
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return not ALLOWED_NETWORKS or any(address in network for network in ALLOWED_NETWORKS)


def authenticate(header: str) -> bool:
    supplied = header.removeprefix("Bearer ").strip()
    expected = f"{NODE_ID}:{NODE_SECRET}"
    return len(supplied) == len(expected) and hmac.compare_digest(supplied, expected)


def rate_limited(address: str, *, now: float | None = None) -> bool:
    current = time.monotonic() if now is None else now
    with RATE_LOCK:
        attempts = FAILED_AUTH[address]
        while attempts and current - attempts[0] > 60:
            attempts.popleft()
        if len(attempts) >= 12:
            return True
        attempts.append(current)
        return False


def safe_path(raw: str) -> Path:
    path = Path(raw)
    if not path.is_absolute():
        raise ValueError("path must be absolute")
    normalized = Path(os.path.abspath(path))
    if any(str(normalized) == prefix or str(normalized).startswith(prefix + "/")
           for prefix in DENIED_FILE_PREFIXES):
        raise ValueError("virtual kernel filesystems are not available through Bedrock")
    return normalized


def audit(event: str, **detail) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = STATE_DIR / "audit.jsonl"
    if target.exists() and target.stat().st_size >= 8 << 20:
        previous = STATE_DIR / "audit.jsonl.1"
        previous.unlink(missing_ok=True)
        target.replace(previous)
    row = {"at_ms": int(time.time() * 1000), "event": event, **detail}
    with target.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row, separators=(",", ":"), ensure_ascii=False) + "\n")
    target.chmod(0o600)


def execute(payload: dict) -> dict:
    argv = payload.get("argv")
    if (not isinstance(argv, list) or not argv or len(argv) > 128
            or any(not isinstance(item, str) or "\x00" in item for item in argv)):
        raise ValueError("argv must be a non-empty string array with at most 128 entries")
    timeout = min(MAX_TIMEOUT_SECONDS, max(1, int(payload.get("timeout_seconds") or 30)))
    cwd = safe_path(str(payload.get("cwd") or "/"))
    if not cwd.is_dir():
        raise ValueError("cwd is not a directory")
    raw_input = payload.get("stdin_base64")
    input_bytes = base64.b64decode(raw_input, validate=True) if raw_input else None
    if input_bytes is not None and len(input_bytes) > MAX_JSON_BYTES:
        raise ValueError("stdin is too large")
    if not EXEC_SEMAPHORE.acquire(blocking=False):
        raise RuntimeError("command capacity is busy")
    started = time.monotonic()
    try:
        result = subprocess.run(
            argv, cwd=cwd, input=input_bytes, capture_output=True, timeout=timeout,
            env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                 "LANG": "C.UTF-8"},
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "status": "timeout", "exit_code": None,
            "stdout_base64": base64.b64encode((exc.stdout or b"")[:MAX_OUTPUT_BYTES]).decode(),
            "stderr_base64": base64.b64encode((exc.stderr or b"")[:MAX_OUTPUT_BYTES]).decode(),
            "duration_ms": round((time.monotonic() - started) * 1000),
        }
    finally:
        EXEC_SEMAPHORE.release()
    return {
        "status": "completed", "exit_code": result.returncode,
        "stdout_base64": base64.b64encode(result.stdout[:MAX_OUTPUT_BYTES]).decode(),
        "stderr_base64": base64.b64encode(result.stderr[:MAX_OUTPUT_BYTES]).decode(),
        "stdout_truncated": len(result.stdout) > MAX_OUTPUT_BYTES,
        "stderr_truncated": len(result.stderr) > MAX_OUTPUT_BYTES,
        "duration_ms": round((time.monotonic() - started) * 1000),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "o3-bedrock/" + VERSION

    def log_message(self, *_args) -> None:
        return

    def _json(self, status: int, value: dict) -> None:
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        source = self.client_address[0]
        if not allowed_source(source):
            audit("source-denied", source=source)
            self._json(HTTPStatus.FORBIDDEN, {"error": "source is not allowed"})
            return False
        if authenticate(self.headers.get("Authorization", "")):
            return True
        limited = rate_limited(source)
        audit("authentication-failed", source=source, rate_limited=limited)
        self._json(
            HTTPStatus.TOO_MANY_REQUESTS if limited else HTTPStatus.UNAUTHORIZED,
            {"error": "rate limited" if limited else "invalid bearer token"},
        )
        return False

    def _body(self, limit: int) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("invalid content length") from exc
        if length < 0 or length > limit:
            raise ValueError("request body is too large")
        return self.rfile.read(length)

    def do_GET(self) -> None:
        if not self._authorized():
            return
        parsed = urlsplit(self.path)
        if parsed.path == "/v1/status":
            usage = shutil.disk_usage("/")
            self._json(HTTPStatus.OK, {
                "node_id": NODE_ID, "version": VERSION,
                "uptime_seconds": int(time.monotonic() - STARTED),
                "pid": os.getpid(), "disk_free_bytes": usage.free,
            })
            return
        if parsed.path == "/v1/files":
            try:
                path = safe_path(parse_qs(parsed.query).get("path", [""])[0])
                if not path.is_file():
                    raise FileNotFoundError(path)
                size = path.stat().st_size
                if size > MAX_FILE_BYTES:
                    raise ValueError("file is too large")
                body = path.read_bytes()
            except FileNotFoundError:
                self._json(HTTPStatus.NOT_FOUND, {"error": "file not found"})
                return
            except (OSError, ValueError) as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            audit("file-read", source=self.client_address[0], path=str(path), bytes=len(body))
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-O3-SHA256", hashlib.sha256(body).hexdigest())
            self.send_header("X-O3-Mode", oct(path.stat().st_mode & 0o777))
            self.end_headers()
            self.wfile.write(body)
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._authorized():
            return
        if urlsplit(self.path).path != "/v1/exec":
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        try:
            payload = json.loads(self._body(MAX_JSON_BYTES))
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
            result = execute(payload)
        except RuntimeError as exc:
            self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            return
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        argv = payload.get("argv") or []
        audit(
            "command", source=self.client_address[0], executable=argv[0] if argv else "",
            argv_sha256=hashlib.sha256(json.dumps(argv).encode()).hexdigest(),
            exit_code=result.get("exit_code"), status=result["status"],
            duration_ms=result["duration_ms"],
        )
        self._json(HTTPStatus.OK, result)

    def do_PUT(self) -> None:
        if not self._authorized():
            return
        parsed = urlsplit(self.path)
        if parsed.path != "/v1/files":
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        temporary = None
        try:
            path = safe_path(parse_qs(parsed.query).get("path", [""])[0])
            body = self._body(MAX_FILE_BYTES)
            expected = self.headers.get("X-O3-SHA256", "").lower()
            actual = hashlib.sha256(body).hexdigest()
            if expected and not hmac.compare_digest(expected, actual):
                raise ValueError("SHA256 mismatch")
            mode = int(self.headers.get("X-O3-Mode", "0600"), 8)
            if mode & ~0o755:
                raise ValueError("unsafe file mode")
            path.parent.mkdir(parents=True, exist_ok=True)
            descriptor, name = tempfile.mkstemp(prefix=".o3-bedrock-", dir=path.parent)
            temporary = Path(name)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(body)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.chmod(mode)
            temporary.replace(path)
        except (OSError, ValueError) as exc:
            if temporary:
                temporary.unlink(missing_ok=True)
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        audit("file-write", source=self.client_address[0], path=str(path), bytes=len(body), sha256=actual)
        self._json(HTTPStatus.OK, {"status": "written", "path": str(path), "bytes": len(body), "sha256": actual})

    def do_DELETE(self) -> None:
        if not self._authorized():
            return
        parsed = urlsplit(self.path)
        if parsed.path != "/v1/files" or self.headers.get("X-O3-Confirm") != "delete":
            self._json(HTTPStatus.BAD_REQUEST, {"error": "explicit delete confirmation is required"})
            return
        try:
            path = safe_path(parse_qs(parsed.query).get("path", [""])[0])
            path.unlink()
        except FileNotFoundError:
            self._json(HTTPStatus.NOT_FOUND, {"error": "file not found"})
            return
        except (OSError, ValueError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        audit("file-delete", source=self.client_address[0], path=str(path))
        self._json(HTTPStatus.OK, {"status": "deleted", "path": str(path)})


def main() -> None:
    valid_configuration()
    host, raw_port = LISTEN.rsplit(":", 1)
    server = ThreadingHTTPServer((host, int(raw_port)), Handler)
    server.daemon_threads = True
    audit("service-start", node_id=NODE_ID, version=VERSION, listen=LISTEN)
    server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    main()
