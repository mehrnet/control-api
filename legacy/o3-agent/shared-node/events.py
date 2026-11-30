"""Receive authenticated panel events and request a fresh pilot sync."""

import hmac
import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PREFIX = "/internal/o3-shared-pilot/events/"
EVENTS = {
    "user_created", "user_updated", "user_deleted", "user_limited", "user_expired",
    "user_disabled", "user_enabled", "data_usage_reset", "data_reset_by_next",
    "subscription_revoked",
}
MAX_BODY = 4 * 1024 * 1024


def wants_sync(body, username):
    rows = body if isinstance(body, list) else [body]
    return any(
        isinstance(row, dict)
        and row.get("username") == username
        and isinstance(row.get("action"), str)
        and row["action"] in EVENTS
        for row in rows
    )


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(6)
        super().setup()

    def finish_request(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        panel = self.path.removeprefix(PREFIX)
        if not self.path.startswith(PREFIX) or panel not in self.server.secrets:
            return self.finish_request(404)
        supplied = self.headers.get("x-webhook-secret", "")
        if not supplied.isascii() or not hmac.compare_digest(supplied, self.server.secrets[panel]):
            return self.finish_request(401)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BODY:
                return self.finish_request(413)
            body = json.loads(self.rfile.read(length))
        except (ValueError, OSError):
            return self.finish_request(400)
        if wants_sync(body, self.server.panels[panel]["username"]):
            try:
                subprocess.run(
                    ["systemctl", "start", "--no-block", f"o3-shared-pilot-event-sync@{panel}.service"],
                    check=True, timeout=4, capture_output=True,
                )
            except (OSError, subprocess.SubprocessError):
                return self.finish_request(503)
            print(f"{panel}: event sync queued", flush=True)
        return self.finish_request(204)


def main():
    root = Path(__file__).resolve().parent
    with ThreadingHTTPServer(("127.0.0.1", 48912), Handler) as server:
        server.panels = json.loads((root / "panels.json").read_text())
        server.secrets = json.loads((root / "event-secrets.json").read_text())
        server.serve_forever()


if __name__ == "__main__":
    main()
