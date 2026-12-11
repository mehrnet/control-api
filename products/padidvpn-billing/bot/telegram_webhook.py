"""Serve serial, authenticated loopback Telegram webhooks."""

import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import logging
import sqlite3
from threading import Thread
import time


LOG = logging.getLogger(__name__)
WEBHOOK_PATH = "/telegram/webhook"


def serve(port, secret, call, handle, allowed, state_directory, *, setup=None, before_register=None):
    if not secret or not secret.isascii():
        raise ValueError("A webhook secret is required")
    db = sqlite3.connect(state_directory / "webhook-updates.sqlite3")
    db.execute("CREATE TABLE IF NOT EXISTS handled (id BIGINT PRIMARY KEY, received BIGINT NOT NULL)")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def respond(self, status):
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            self.respond(200 if self.path == "/healthz" else 404)

        def do_POST(self):
            if self.path != WEBHOOK_PATH:
                return self.respond(404)
            supplied = self.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
            if not hmac.compare_digest(supplied.encode(), secret.encode()):
                return self.respond(403)
            size = self.headers.get("Content-Length", "")
            if not size.isdecimal() or int(size) > 1_048_576:
                return self.respond(413)
            self.connection.settimeout(8)
            try:
                update = json.loads(self.rfile.read(int(size)))
                update_id = update.get("update_id") if isinstance(update, dict) else None
                if type(update_id) is not int:
                    return self.respond(400)
            except (OSError, ValueError):
                return self.respond(400)
            try:
                if db.execute("SELECT 1 FROM handled WHERE id = ?", (update_id,)).fetchone() is None:
                    handle(update)
                    with db:
                        now = int(time.time())
                        db.execute("INSERT INTO handled VALUES (?, ?)", (update_id, now))
                        db.execute("DELETE FROM handled WHERE received < ?", (now - 7 * 86400,))
            except Exception as error:
                LOG.warning("Telegram delivery will be retried (%s)", type(error).__name__)
                return self.respond(503)
            self.respond(200)

    def register(url):
        while True:
            try:
                if before_register:
                    before_register()
                call("setWebhook", {"url": url, "secret_token": secret, "drop_pending_updates": False,
                                    "allowed_updates": allowed, "max_connections": 1})
                LOG.info("Loopback Telegram webhook registered")
                break
            except Exception as error:
                delay = max(15, getattr(error, "retry_after", 0) or 0)
                if getattr(error, "code", None) == 429:
                    delay = max(60, delay)
                LOG.warning("Webhook registration deferred (%s), retry in %s seconds", getattr(error, "code", None) or type(error).__name__, delay)
                time.sleep(delay)
        if setup:
            while True:
                try:
                    setup()
                    break
                except Exception as error:
                    delay = max(60, getattr(error, "retry_after", 0) or 0)
                    LOG.warning("Telegram bot setup deferred (%s), retry in %s seconds", getattr(error, "code", None) or type(error).__name__, delay)
                    time.sleep(delay)

    try:
        with HTTPServer(("127.0.0.1", port), Handler) as server:
            url = f"http://127.0.0.1:{port}{WEBHOOK_PATH}"
            Thread(target=register, args=(url,), name="webhook-registration", daemon=True).start()
            server.serve_forever()
    finally:
        db.close()
