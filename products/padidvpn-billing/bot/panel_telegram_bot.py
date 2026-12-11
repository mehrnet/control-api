#!/usr/bin/env python3
"""Dependency-free Telegram controller for the panel host.

The bot uses Telegram's HTTPS API through urllib, stores users, panel
assignments, and menu position in SQLite, and gathers read-only panel health,
usage, user lookup, and admin ownership information. No third-party Python
package is required.
"""

from __future__ import annotations

import sys
import atexit

import json
import time
import threading
import functools
import asyncio
import contextvars
import signal
import hmac
import os
import shutil
import socket
import sqlite3
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from telegram_api import CLOUD_API_BASE, api_base, is_loopback, opener as telegram_opener
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
DB_PATH = os.environ.get("PANEL_BOT_DB", "/var/lib/padidvpn/bot/bot.sqlite3")

TRANSPORT_DATABASE_URL = (
    os.environ.get("PADIDVPN_BOT_DATABASE_URL")
    or os.environ.get("PADIDVPN_DATABASE_URL")
    or os.environ.get("O3_DATABASE_URL")
    or ""
).strip()
if not TRANSPORT_DATABASE_URL:
    raise RuntimeError("PADIDVPN_BOT_DATABASE_URL is required")
sys.path.insert(0, "/opt/padidvpn/billing")
from padidvpn_billing.postgres_compat import PostgresConnection, create_pool
_transport_pool = create_pool(TRANSPORT_DATABASE_URL)
atexit.register(_transport_pool.close)


def parse_ids(value: str) -> set[int]:
    result: set[int] = set()
    for item in value.replace(";", ",").split(","):
        item = item.strip()
        if item:
            try:
                result.add(int(item))
            except ValueError:
                print(f"Ignoring invalid Telegram ID: {item}", flush=True)
    return result


try:
    OWNER_ID = int(os.environ.get("TELEGRAM_OWNER_ID", "0").strip())
except ValueError:
    OWNER_ID = 0
ADMIN_IDS = parse_ids(os.environ.get("TELEGRAM_ADMIN_IDS", ""))

PANELS = {
    "premium": {"name": "Premium", "kind": "mysql"},
    "fardad": {"name": "Fardad", "kind": "mysql"},
    "aex": {"name": "AEX", "kind": "mysql"},
    "n9ne": {"name": "N9NE", "kind": "sqlite"},
}

BOT_API_BASE = api_base(os.environ.get('PANEL_BOT_API_BASE', CLOUD_API_BASE))
API_URL = f"{BOT_API_BASE}/bot{BOT_TOKEN}/"
INSECURE_SSL = ssl._create_unverified_context()
WEBHOOK_HOST = os.environ.get("PANEL_BOT_WEBHOOK_HOST", "127.0.0.1").strip() or "127.0.0.1"
try:
    WEBHOOK_PORT = int(os.environ.get("PANEL_BOT_WEBHOOK_PORT", "48901").strip())
except ValueError:
    WEBHOOK_PORT = 48901
WEBHOOK_PATH = os.environ.get("PANEL_BOT_WEBHOOK_PATH", "/telegram/webhook").strip() or "/telegram/webhook"
if not WEBHOOK_PATH.startswith("/"):
    WEBHOOK_PATH = "/" + WEBHOOK_PATH
WEBHOOK_PUBLIC_URL = os.environ.get("PANEL_BOT_WEBHOOK_PUBLIC_URL", "https://panelownersbot.marzgozari.com/telegram/webhook").strip()
WEBHOOK_SECRET = os.environ.get("PANEL_BOT_WEBHOOK_SECRET", "").strip()

BTN_STATS = "📊 آمار"
BTN_PANELS = "📁 انتخاب پنل"
BTN_FIND_USER = "🔎 جستجوی کاربر"
BTN_CHANGE_PANEL = "🔄 تغییر پنل"
BTN_ADMIN = "⚙️ مدیریت"
BTN_MAIN = "🏠 منوی اصلی"
BTN_BACK = "⬅️ بازگشت"
BTN_BACK_PANELS = "⬅️ پنل‌ها"
BTN_ASSIGN = "➕ اختصاص پنل"
BTN_REMOVE = "➖ حذف اختصاص"
BTN_ASSIGNMENTS = "📋 فهرست اختصاص‌ها"
BTN_DONE = "✅ پایان"
BTN_PANEL_PREFIX = "📌 "
BTN_ADMIN_OVERVIEW = "📊 نمای کلی ادمین"

STATUS_LABELS = {
    "active": "فعال",
    "disabled": "غیرفعال",
    "expired": "منقضی",
    "limited": "محدود",
    "on_hold": "در انتظار",
    "connected": "متصل",
    "disconnected": "قطع",
    "connecting": "در حال اتصال",
    "error": "خطا",
    "unknown": "نامشخص",
}


def log(message: str) -> None:
    print(f"[{datetime.now(timezone.utc).isoformat(timespec='seconds')}] {message}", flush=True)


def now_text() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


DB_INITIALIZED = False
DB_INIT_LOCK = threading.Lock()


class StateConnection:
    """Postgres transport connection with the old sqlite wrapper interface."""

    def __init__(self, pool):
        self._connection = PostgresConnection(pool)

    def __enter__(self):
        self._connection.__enter__()
        return self

    def __exit__(self, *args):
        return self._connection.__exit__(*args)

    def execute(self, sql, parameters=None):
        return self._connection.execute(sql, parameters)

    def executemany(self, sql, parameters):
        return self._connection.executemany(sql, parameters)

    def executescript(self, sql):
        return self._connection.executescript(sql)

    def commit(self):
        self._connection.commit()

    def rollback(self):
        self._connection.rollback()

    def close(self):
        self._connection.close()


def db_connect() -> StateConnection:
    global DB_INITIALIZED
    if not DB_INITIALIZED:
        with DB_INIT_LOCK:
            if not DB_INITIALIZED:
                initial = initialize_database()
                initial.close()
                DB_INITIALIZED = True
    return StateConnection(_transport_pool)


def initialize_database() -> PostgresConnection:
    connection = PostgresConnection(_transport_pool)
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS telegram_users (
            telegram_id INTEGER PRIMARY KEY,
            username TEXT,
            first_name TEXT,
            role TEXT NOT NULL DEFAULT 'user',
            state TEXT NOT NULL DEFAULT 'main',
            current_panel TEXT,
            state_data TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS panels (
            panel_key TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS panel_assignments (
            telegram_id INTEGER NOT NULL,
            panel_key TEXT NOT NULL,
            assigned_by INTEGER,
            created_at TEXT NOT NULL,
            PRIMARY KEY (telegram_id, panel_key),
            FOREIGN KEY (telegram_id) REFERENCES telegram_users(telegram_id),
            FOREIGN KEY (panel_key) REFERENCES panels(panel_key)
        );
        CREATE INDEX IF NOT EXISTS idx_assignments_panel ON panel_assignments(panel_key);
        CREATE TABLE IF NOT EXISTS bot_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS processed_updates (id INTEGER PRIMARY KEY, created_at INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS processed_updates_created ON processed_updates(created_at);
        """
    )
    stamp = now_text()
    for key, panel in PANELS.items():
        connection.execute(
            "INSERT OR IGNORE INTO panels(panel_key,name,kind,enabled,created_at) VALUES(?,?,?,?,?)",
            (key, panel["name"], panel["kind"], 1, stamp),
        )
    seed_identities(connection)
    connection.commit()
    return connection


def seed_identities(connection: sqlite3.Connection) -> None:
    identities: list[tuple[int, str]] = []
    if OWNER_ID:
        identities.append((OWNER_ID, "owner"))
    identities.extend((item, "admin") for item in sorted(ADMIN_IDS) if item != OWNER_ID)
    stamp = now_text()
    for telegram_id, role in identities:
        connection.execute(
            """
            INSERT INTO telegram_users(telegram_id,role,created_at,updated_at)
            VALUES(?,?,?,?)
            ON CONFLICT(telegram_id) DO UPDATE SET
              role=CASE WHEN excluded.role='owner' THEN 'owner'
                        WHEN telegram_users.role='owner' THEN 'owner'
                        WHEN excluded.role='admin' THEN 'admin'
                        ELSE telegram_users.role END,
              updated_at=excluded.updated_at
            """,
            (telegram_id, role, stamp, stamp),
        )
        # The owner is the only identity that is bootstrapped with access to
        # every panel.  Configured panel admins must keep the explicit scope
        # stored in panel_assignments; re-adding all panels here would make
        # unassign operations impossible.
        if role == "owner":
            for panel_key in PANELS:
                connection.execute(
                    "INSERT OR IGNORE INTO panel_assignments(telegram_id,panel_key,assigned_by,created_at) VALUES(?,?,?,?)",
                    (telegram_id, panel_key, OWNER_ID or telegram_id, stamp),
                )


def upsert_user(telegram_id: int, username: str = "", first_name: str = "") -> None:
    with db_connect() as connection:
        stamp = now_text()
        configured_role = "owner" if telegram_id == OWNER_ID else ("admin" if telegram_id in ADMIN_IDS else None)
        connection.execute(
            """
            INSERT INTO telegram_users(telegram_id,username,first_name,role,created_at,updated_at)
            VALUES(?,?,?,?,?,?)
            ON CONFLICT(telegram_id) DO UPDATE SET
              username=excluded.username,
              first_name=excluded.first_name,
              role=CASE WHEN excluded.role='owner' THEN 'owner'
                        WHEN telegram_users.role='owner' THEN 'owner'
                        WHEN excluded.role='admin' THEN 'admin'
                        ELSE telegram_users.role END,
              updated_at=excluded.updated_at
            """,
            (telegram_id, username, first_name, configured_role or "user", stamp, stamp),
        )
        if configured_role == "owner":
            for panel_key in PANELS:
                connection.execute(
                    "INSERT OR IGNORE INTO panel_assignments(telegram_id,panel_key,assigned_by,created_at) VALUES(?,?,?,?)",
                    (telegram_id, panel_key, OWNER_ID or telegram_id, stamp),
                )


def user_record(telegram_id: int) -> sqlite3.Row | None:
    with db_connect() as connection:
        return connection.execute("SELECT * FROM telegram_users WHERE telegram_id=?", (telegram_id,)).fetchone()


def get_meta(key: str) -> str | None:
    with db_connect() as connection:
        row = connection.execute("SELECT value FROM bot_meta WHERE key=?", (key,)).fetchone()
        return str(row[0]) if row else None


def set_meta(key: str, value: str) -> None:
    with db_connect() as connection:
        connection.execute(
            "INSERT INTO bot_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )


def set_state(telegram_id: int, state: str, current_panel: str | None = None, state_data: dict[str, Any] | None = None) -> None:
    with db_connect() as connection:
        connection.execute(
            "UPDATE telegram_users SET state=?,current_panel=?,state_data=?,updated_at=? WHERE telegram_id=?",
            (state, current_panel, json.dumps(state_data or {}), now_text(), telegram_id),
        )


def assigned_panels(telegram_id: int) -> list[str]:
    with db_connect() as connection:
        rows = connection.execute(
            """
            SELECT p.panel_key FROM panel_assignments a JOIN panels p ON p.panel_key=a.panel_key
            WHERE a.telegram_id=? AND p.enabled=1 ORDER BY p.name
            """,
            (telegram_id,),
        ).fetchall()
        return [str(row[0]) for row in rows if row[0] in PANELS]


def selected_panel(telegram_id: int) -> str | None:
    record = user_record(telegram_id)
    current = str(record["current_panel"]) if record and record["current_panel"] else ""
    return current if current in assigned_panels(telegram_id) else None


async def require_panel(chat_id: int, telegram_id: int) -> str | None:
    current = await offload(selected_panel, telegram_id)
    if current is None:
        await send_panels(chat_id, telegram_id)
    return current


def panel_name(panel_key: str) -> str:
    return PANELS.get(panel_key, {}).get("name", panel_key)


def panel_from_button(text: str) -> str | None:
    if not text.startswith(BTN_PANEL_PREFIX):
        return None
    label = text[len(BTN_PANEL_PREFIX) :]
    for key in PANELS:
        if panel_name(key) == label:
            return key
    return None


def assign_panel(target_id: int, panel_key: str, assigned_by: int) -> bool:
    if panel_key not in PANELS:
        raise ValueError("unknown panel")
    with db_connect() as connection:
        stamp = now_text()
        connection.execute(
            "INSERT OR IGNORE INTO telegram_users(telegram_id,role,created_at,updated_at) VALUES(?,?,?,?)",
            (target_id, "user", stamp, stamp),
        )
        cursor = connection.execute(
            "INSERT OR IGNORE INTO panel_assignments(telegram_id,panel_key,assigned_by,created_at) VALUES(?,?,?,?)",
            (target_id, panel_key, assigned_by, stamp),
        )
        return cursor.rowcount > 0


def remove_assignment(target_id: int, panel_key: str) -> bool:
    with db_connect() as connection:
        cursor = connection.execute("DELETE FROM panel_assignments WHERE telegram_id=? AND panel_key=?", (target_id, panel_key))
        if cursor.rowcount:
            connection.execute(
                """
                UPDATE telegram_users
                SET current_panel=NULL,state='panels',state_data='{}',updated_at=?
                WHERE telegram_id=? AND current_panel=?
                """,
                (now_text(), target_id, panel_key),
            )
        return cursor.rowcount > 0


def assignment_report(requester_id: int, panel_key: str | None) -> str:
    if panel_key not in PANELS:
        return "لطفاً ابتدا یک پنل انتخاب کنید."
    record = user_record(requester_id)
    is_owner = bool(record and record["role"] == "owner")
    with db_connect() as connection:
        if is_owner:
            rows = connection.execute(
                """
                SELECT a.telegram_id,u.username,p.name FROM panel_assignments a
                LEFT JOIN telegram_users u ON u.telegram_id=a.telegram_id
                JOIN panels p ON p.panel_key=a.panel_key WHERE a.panel_key=? ORDER BY a.telegram_id,p.name
                """,
                (panel_key,),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT a.telegram_id,u.username,p.name FROM panel_assignments a
                LEFT JOIN telegram_users u ON u.telegram_id=a.telegram_id
                JOIN panels p ON p.panel_key=a.panel_key
                WHERE a.telegram_id=? AND a.panel_key=? ORDER BY p.name
                """,
                (requester_id, panel_key),
            ).fetchall()
    if not rows:
        return "هیچ اختصاص پنلی پیدا نشد."
    grouped: dict[int, list[str]] = {}
    labels: dict[int, str] = {}
    for row in rows:
        target = int(row[0])
        grouped.setdefault(target, []).append(str(row[2]))
        labels[target] = f"@{row[1]}" if row[1] else ""
    lines = [f"📋 اختصاص‌های پنل {panel_name(panel_key)}"]
    for target in sorted(grouped):
        label = f" {labels[target]}" if labels[target] else ""
        lines.append(f"{target}{label}: {', '.join(grouped[target])}")
    return "\n".join(lines)


def telegram_call(method: str, values: dict[str, Any] | None = None, timeout: int = 60) -> Any:
    if not BOT_TOKEN:
        raise RuntimeError("TELEGRAM_BOT_TOKEN is not configured")
    encoded = urllib.parse.urlencode(values or {}).encode("utf-8")
    request = urllib.request.Request(API_URL + method, data=encoded, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    with telegram_opener.open(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if not payload.get("ok"):
        raise RuntimeError(f"Telegram {method} failed: {payload}")
    return payload.get("result")


def keyboard(rows: list[list[str]]) -> dict[str, Any]:
    return {"keyboard": rows, "resize_keyboard": True, "is_persistent": True}


def inline_keyboard(rows: list[list[tuple[str, str]]]) -> dict[str, Any]:
    return {
        "inline_keyboard": [
            [{"text": label, "callback_data": callback} for label, callback in row]
            for row in rows
        ]
    }


class LoadingContext:
    message_var = contextvars.ContextVar("loading_message", default=None)
    ack_var = contextvars.ContextVar("loading_ack", default=None)

    @property
    def message(self):
        return self.message_var.get()

    @message.setter
    def message(self, value):
        self.message_var.set(value)

    @property
    def acknowledged(self):
        return self.ack_var.get()

    @acknowledged.setter
    def acknowledged(self, value):
        self.ack_var.set(value)


LOADING_STATE = LoadingContext()
TELEGRAM_POOL = ThreadPoolExecutor(max_workers=12, thread_name_prefix='bot-telegram')
STATE_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix='bot-state')
QUERY_POOL = ThreadPoolExecutor(max_workers=6, thread_name_prefix='bot-query')


async def offload(func, *args, **kwargs):
    if func is telegram_call:
        pool = TELEGRAM_POOL
    elif func.__name__ in {'stats_snapshot','search_users','user_by_id','admin_overview'}:
        pool = QUERY_POOL
    else:
        pool = STATE_POOL
    started = time.monotonic()
    context = contextvars.copy_context()
    try:
        return await asyncio.get_running_loop().run_in_executor(pool, functools.partial(context.run, func, *args, **kwargs))
    finally:
        elapsed = time.monotonic() - started
        if elapsed > 1:
            label = str(args[0]) if func is telegram_call and args else func.__name__
            log(f'Slow operation {label}: {elapsed:.2f}s including queue')
LOADING_TEXT = "⏳ در حال دریافت اطلاعات…"


async def start_loading(chat_id: int, message_id: int=0) -> None:
    """Show feedback before panel queries; keep each worker's reply isolated."""
    if getattr(LOADING_STATE, 'message', None):
        return
    try:
        if message_id:
            await edit_message(chat_id, message_id, LOADING_TEXT, [])
        else:
            result = await offload(telegram_call, 'sendMessage', {'chat_id': str(chat_id), 'text': LOADING_TEXT}, timeout=10)
            message_id = int(result['message_id'])
        LOADING_STATE.message = (chat_id, message_id)
    except Exception as exc:
        log(f'Loading feedback failed: {type(exc).__name__}')


async def callback_loading(callback: dict[str, Any], chat_id: int) -> None:
    await start_loading(chat_id, integer((callback.get('message') or {}).get('message_id')))


async def send_message(chat_id: int, text: str, rows: list[list[str]] | None=None, inline_rows: list[list[tuple[str, str]]] | None=None) -> None:
    chunks = [text[i:i + 3800] for i in range(0, len(text), 3800)] or ['']
    for chunk in chunks:
        pending = getattr(LOADING_STATE, 'message', None)
        if pending and pending[0] == chat_id:
            try:
                await edit_message(chat_id, pending[1], chunk, inline_rows or [])
                continue
            except Exception as exc:
                LOADING_STATE.message = None
                log(f'Placeholder edit failed: {type(exc).__name__}')
        values: dict[str, Any] = {'chat_id': str(chat_id), 'text': chunk, 'disable_web_page_preview': 'true'}
        if inline_rows is not None:
            values['reply_markup'] = json.dumps(inline_keyboard(inline_rows), ensure_ascii=False)
        elif rows is not None:
            values['reply_markup'] = json.dumps(keyboard(rows), ensure_ascii=False)
        await offload(telegram_call, 'sendMessage', values, timeout=30)


async def edit_message(chat_id: int, message_id: int, text: str, inline_rows: list[list[tuple[str, str]]] | None=None) -> None:
    """Edit an inline-button message in place (used by the stats view)."""
    values: dict[str, Any] = {'chat_id': str(chat_id), 'message_id': str(message_id), 'text': text, 'disable_web_page_preview': 'true'}
    if inline_rows is not None:
        values['reply_markup'] = json.dumps(inline_keyboard(inline_rows), ensure_ascii=False)
    await offload(telegram_call, 'editMessageText', values, timeout=30)
    if getattr(LOADING_STATE, 'message', None) == (chat_id, message_id):
        LOADING_STATE.message = None


async def clear_inline_keyboard(callback: dict[str, Any]) -> None:
    """Disable stale callback buttons when leaving an inline menu."""
    message = callback.get('message') or {}
    chat_id = integer((message.get('chat') or {}).get('id'))
    message_id = integer(message.get('message_id'))
    if not chat_id or not message_id:
        return
    try:
        await offload(telegram_call, 'editMessageReplyMarkup', {'chat_id': str(chat_id), 'message_id': str(message_id), 'reply_markup': json.dumps({'inline_keyboard': []})}, timeout=15)
    except Exception as exc:
        log(f'Could not clear inline keyboard: {exc}')


async def answer_callback(callback_id: str, text: str='') -> None:
    if getattr(LOADING_STATE, 'acknowledged', None) == callback_id and (not text or text.startswith('در حال')):
        return
    values: dict[str, Any] = {'callback_query_id': callback_id}
    if text:
        values['text'] = text[:200]
    try:
        await offload(telegram_call, 'answerCallbackQuery', values, timeout=15)
    except Exception as exc:
        log(f'Callback acknowledgement failed: {exc}')


def run_command(args: list[str], timeout: int = 15) -> str:
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{args[0]} unavailable: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().replace("\n", " ")
        raise RuntimeError(f"{' '.join(args)} exited {result.returncode}: {detail[:240]}")
    return result.stdout.strip()


def env_file(path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def docker_sql(container: str, client: str, user: str, password: str, database: str, query: str) -> str:
    # Retain the helper's call signature; connect straight to localhost TCP.
    ports = {"fardad_mysql_1":3306, "aex_mariadb_1":3308, "premium_mysql_1":3309}
    env = os.environ.copy()
    env['MYSQL_PWD'] = password
    with SQL_SLOTS:
        result = subprocess.run(['/usr/bin/mysql', '--no-defaults', '--protocol=TCP',
            '--host=127.0.0.1', f'--port={ports[container]}', '--connect-timeout=5',
            '--default-character-set=utf8mb4', '--batch', '--skip-column-names',
            '-u', user, database], input=query, text=True, capture_output=True, env=env, timeout=20)
    if result.returncode:
        raise RuntimeError(f'Database query failed ({container}): {result.stderr[:200]}')
    return result.stdout.strip()


SQL_SLOTS = threading.BoundedSemaphore(4)


def first_row(value: str) -> list[str]:
    lines = value.splitlines()
    return lines[0].split("\t") if lines else []


def tab_rows(value: str, minimum_fields: int = 0) -> list[list[str]]:
    rows: list[list[str]] = []
    for line in value.splitlines():
        fields = line.split("\t")
        if len(fields) >= minimum_fields:
            rows.append(fields)
    return rows


def optional_integer(value: Any) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"null", "none"}:
        return None
    try:
        return int(float(text))
    except (TypeError, ValueError):
        return None


def mysql_literal(value: str) -> str:
    """Return a safely quoted literal for the mysql CLI.

    The bot only interpolates this value into a read-only SELECT. Backslashes,
    quotes, and NULs are escaped before the query is sent to the container.
    """
    return "'" + value.replace("\x00", "").replace("\\", "\\\\").replace("'", "\\'") + "'"


def json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if value is None:
        return {}
    try:
        parsed = json.loads(str(value))
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def proxy_identifiers(value: Any) -> list[str]:
    """Extract non-secret UUID-like identifiers from proxy settings JSON."""
    data = json_object(value)
    identifiers: list[str] = []

    def add(item: Any) -> None:
        if isinstance(item, str) and item and item not in identifiers:
            identifiers.append(item)

    # MySQL Marzban stores one proxy row as {"id": "..."}; newer SQLite
    # PasarGuard stores protocol objects under keys such as vless/vmess.
    for key in ("id", "uuid"):
        add(data.get(key))
    for protocol, settings in data.items():
        if isinstance(settings, dict):
            for key in ("id", "uuid"):
                item = settings.get(key)
                if isinstance(item, str) and item and item not in identifiers:
                    identifiers.append(item)
    return identifiers


def format_expiry(value: Any) -> str:
    if value is None or str(value).strip() in {"", "0", "None", "null"}:
        return "ثبت نشده"
    numeric = optional_integer(value)
    if numeric is not None and numeric > 0:
        try:
            return datetime.fromtimestamp(numeric, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        except (OverflowError, OSError, ValueError):
            pass
    return str(value)


def load_panel_database_configs() -> dict[str, dict[str, str]]:
    """Snapshot database settings once at startup; restart to reload secrets."""
    configs = {}
    for key, port, container, client, user_key, password_key in [
        ("fardad", 8000, "fardad_mysql_1", "mysql", None, "MYSQL_ROOT_PASSWORD"),
        ("aex", 8001, "aex_mariadb_1", "mariadb", "MYSQL_USER", "MYSQL_PASSWORD"),
        ("premium", 8003, "premium_mysql_1", "mysql", None, "MYSQL_ROOT_PASSWORD"),
    ]:
        values = env_file(f"/opt/panels/{key}/.env")
        if not values.get(password_key):
            raise RuntimeError(f"Missing database credential {password_key} for {key}")
        configs[key] = {
            "name": PANELS[key]["name"],
            "url": f"http://127.0.0.1:{port}/dashboard/",
            "container": container, "client": client,
            "user": values.get(user_key, "marzban") if user_key else "root",
            "password": values[password_key],
        }
    configs["n9ne"] = {
        "name": "N9NE", "url": "https://127.0.0.1:8002/dashboard/",
        "path": "/var/lib/panels/n9ne/db.sqlite3",
    }
    return configs


PANEL_DATABASE_CONFIGS = load_panel_database_configs()


def mysql_panel_config(panel_key: str) -> dict[str, str]:
    if PANELS[panel_key]["kind"] != "mysql":
        raise ValueError("Panel does not use MySQL")
    return PANEL_DATABASE_CONFIGS[panel_key].copy()


def integer(value: Any) -> int:
    try:
        return int(float(str(value)))
    except (TypeError, ValueError):
        return 0


def http_probe(url: str) -> tuple[bool, str]:
    context = INSECURE_SSL if url.startswith("https://") else None
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "panel-stats-bot/1.0"})
        with urllib.request.urlopen(request, timeout=6, context=context) as response:
            code = response.getcode()
        return 200 <= code < 500, f"HTTP {code}"
    except urllib.error.HTTPError as exc:
        return exc.code < 500, f"HTTP {exc.code}"
    except Exception as exc:
        return False, type(exc).__name__


def mysql_panel_stats(name: str, panel_url: str, container: str, client: str, user: str, password: str) -> dict[str, Any]:
    http_ok, http_detail = http_probe(panel_url)
    result: dict[str, Any] = {"name": name, "http_ok": http_ok, "http_detail": http_detail, "db_ok": False, "users": 0, "active": 0, "disabled": 0, "used": 0, "statuses": {}, "admins": 0, "nodes": {}, "node_traffic": 0}
    try:
        query = """
        SELECT 'summary',COUNT(*),COALESCE(SUM(used_traffic),0),COALESCE(SUM(status='active'),0),COALESCE(SUM(status='disabled'),0) FROM users;
        SELECT 'status',status,COUNT(*) FROM users GROUP BY status;
        SELECT 'admins',COUNT(*) FROM admins;
        SELECT 'nodes',status,COUNT(*) FROM nodes GROUP BY status;
        SELECT 'traffic',COALESCE(SUM(uplink),0)+COALESCE(SUM(downlink),0) FROM nodes;
        """
        for fields in tab_rows(docker_sql(container, client, user, password, 'marzban', query), 2):
            if fields[0] == 'summary':
                for key, value in zip(['users','used','active','disabled'], fields[1:]):
                    result[key] = integer(value)
            elif fields[0] == 'status':
                result['statuses'][fields[1]] = integer(fields[2])
            elif fields[0] == 'admins':
                result['admins'] = integer(fields[1])
            elif fields[0] == 'nodes':
                result['nodes'][fields[1]] = integer(fields[2])
            elif fields[0] == 'traffic':
                result['node_traffic'] = integer(fields[1])
        result["db_ok"] = True
    except Exception as exc:
        result["db_error"] = str(exc)[:240]
    return result


def sqlite_panel_stats(name: str, panel_url: str, path: str) -> dict[str, Any]:
    http_ok, http_detail = http_probe(panel_url)
    result: dict[str, Any] = {"name": name, "http_ok": http_ok, "http_detail": http_detail, "db_ok": False, "users": 0, "active": 0, "disabled": 0, "used": 0, "statuses": {}, "admins": 0, "nodes": {}, "node_traffic": 0}
    connection: sqlite3.Connection | None = None
    try:
        connection = sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True, timeout=2)
        row = connection.execute("SELECT COUNT(*),COALESCE(SUM(used_traffic),0),COALESCE(SUM(status='active'),0),COALESCE(SUM(status='disabled'),0) FROM users").fetchone()
        if row:
            result["users"], result["used"], result["active"], result["disabled"] = map(integer, row)
        for status, count in connection.execute("SELECT status,COUNT(*) FROM users GROUP BY status ORDER BY status"):
            result["statuses"][status or "unknown"] = integer(count)
        row = connection.execute("SELECT COUNT(*) FROM admins").fetchone()
        result["admins"] = integer(row[0] if row else 0)
        for status, count in connection.execute("SELECT status,COUNT(*) FROM nodes GROUP BY status ORDER BY status"):
            result["nodes"][status or "unknown"] = integer(count)
        row = connection.execute("SELECT COALESCE(SUM(uplink),0)+COALESCE(SUM(downlink),0) FROM nodes").fetchone()
        result["node_traffic"] = integer(row[0] if row else 0)
        result["db_ok"] = True
    except Exception as exc:
        result["db_error"] = str(exc)[:240]
    finally:
        if connection is not None:
            connection.close()
    return result


def human_bytes(value: int) -> str:
    value = max(0, int(value))
    units = ("B", "KB", "MB", "GB", "TB", "PB")
    amount = float(value)
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            return f"{amount:.1f} {unit}" if unit != "B" else f"{int(amount)} B"
        amount /= 1024
    return f"{amount:.1f} PB"


def human_count(value: Any) -> str:
    """Format a count with grouping so large panel totals remain readable."""
    return f"{integer(value):,}"


def status_label(value: Any) -> str:
    text = str(value or "unknown")
    return STATUS_LABELS.get(text, text)


def human_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, _ = divmod(seconds, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days} روز")
    if hours or days:
        parts.append(f"{hours} ساعت")
    parts.append(f"{minutes} دقیقه")
    return " ".join(parts)


def host_stats() -> dict[str, Any]:
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
    except Exception:
        uptime = 0
    memory: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in {"MemTotal", "MemAvailable"}:
                memory[key] = integer(value.strip().split()[0]) * 1024
    except Exception:
        pass
    disk = shutil.disk_usage("/")
    try:
        load = os.getloadavg()
    except OSError:
        load = (0.0, 0.0, 0.0)
    try:
        subprocess.run(["systemctl", "is-active", "--quiet", "caddy"], timeout=5, check=True)
        caddy = True
    except Exception:
        caddy = False
    return {"hostname": socket.gethostname(), "uptime": uptime, "memory_total": memory.get("MemTotal", 0), "memory_available": memory.get("MemAvailable", 0), "disk_total": disk.total, "disk_used": disk.used, "load": load, "caddy": caddy}


def docker_stats() -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        output = run_command(["docker", "ps", "--format", "{{.Names}}\t{{.Status}}"], timeout=10)
        for line in output.splitlines():
            fields = line.split("\t", 1)
            if len(fields) == 2:
                result[fields[0]] = fields[1]
    except Exception:
        pass
    return result


def panel_line(panel: dict[str, Any]) -> str:
    healthy = panel["http_ok"] and panel["db_ok"]
    nodes = panel.get("nodes", {})
    total = sum(nodes.values())
    connected = nodes.get("connected", 0)
    inactive = max(0, panel["users"] - panel["active"])
    status_items = list(panel.get("statuses", {}).items())
    node_items = list(nodes.items())
    lines = [
        f"{'✅' if healthy else '⚠️'} پنل {panel['name']}",
        f"  🌐 دسترسی: {panel['http_detail']}",
        f"  👥 کاربران: {human_count(panel['users'])}",
        f"     • فعال: {human_count(panel['active'])}",
        f"     • غیرفعال: {human_count(inactive)}",
        f"  📦 مصرف کاربران: {human_bytes(panel['used'])}",
        "  📊 وضعیت کاربران:",
    ]
    if status_items:
        lines.extend(f"     • {status_label(key)}: {human_count(value)}" for key, value in status_items)
    else:
        lines.append("     • ندارد")
    lines.extend(
        [
            f"  👤 ادمین‌ها: {human_count(panel.get('admins', 0))}",
            f"  🛰 نودها: {human_count(connected)} متصل از {human_count(total)}",
            "  📡 وضعیت نودها:",
        ]
    )
    if node_items:
        lines.extend(f"     • {status_label(key)}: {human_count(value)}" for key, value in node_items)
    else:
        lines.append("     • ندارد")
    lines.append(f"  📶 ترافیک نودها: {human_bytes(panel.get('node_traffic', 0))}")
    if not panel["db_ok"]:
        lines.append(f"  ⚠️ پایگاه‌داده: {panel.get('db_error', 'در دسترس نیست')}")
    return "\n".join(lines)


def panel_stats(panel_key: str) -> dict[str, Any]:
    if PANELS[panel_key]["kind"] == "mysql":
        cfg = mysql_panel_config(panel_key)
        return mysql_panel_stats(cfg["name"], cfg["url"], cfg["container"], cfg["client"], cfg["user"], cfg["password"])
    cfg = PANEL_DATABASE_CONFIGS[panel_key]
    return sqlite_panel_stats(cfg["name"], cfg["url"], cfg["path"])


def _user_result(
    panel_key: str,
    fields: list[str],
    proxy_type: str | None = None,
    proxy_settings: Any = None,
) -> dict[str, Any]:
    result = {
        "panel": panel_key,
        "id": optional_integer(fields[0]),
        "username": fields[1] if len(fields) > 1 and fields[1] not in {"NULL", "None"} else "",
        "status": fields[2] if len(fields) > 2 else "unknown",
        "used": optional_integer(fields[3]) or 0,
        "data_limit": optional_integer(fields[4]) if len(fields) > 4 else None,
        "expire": fields[5] if len(fields) > 5 else None,
        "created_at": fields[6] if len(fields) > 6 else None,
        "admin_id": optional_integer(fields[7]) if len(fields) > 7 else None,
        "admin_name": fields[8] if len(fields) > 8 and fields[8] not in {"NULL", "None"} else "",
        "admin_telegram_id": optional_integer(fields[9]) if len(fields) > 9 else None,
        "proxies": {},
        "note": fields[-3] if len(fields) >= 3 and fields[-3] not in {"NULL", "None"} else "",
        "online_at": fields[-2] if len(fields) >= 2 and fields[-2] not in {"NULL", "None"} else "",
        "edit_at": fields[-1] if fields and fields[-1] not in {"NULL", "None"} else "",
    }
    if proxy_type:
        ids = proxy_identifiers(proxy_settings)
        if ids:
            result["proxies"][proxy_type] = ids
    return result


def _merge_user_result(target: dict[str, Any], source: dict[str, Any]) -> None:
    for key in ("id", "username", "status", "used", "data_limit", "expire", "created_at", "admin_id", "admin_name", "admin_telegram_id", "note", "online_at", "edit_at"):
        if target.get(key) in {None, "", "unknown"} and source.get(key) not in {None, "", "unknown"}:
            target[key] = source[key]
    for protocol, identifiers in source.get("proxies", {}).items():
        target["proxies"].setdefault(protocol, [])
        for identifier in identifiers:
            if identifier not in target["proxies"][protocol]:
                target["proxies"][protocol].append(identifier)


def mysql_user_search(panel_key: str, needle: str) -> list[dict[str, Any]]:
    cfg = mysql_panel_config(panel_key)
    literal = mysql_literal(needle)
    query = f"""
        SELECT u.id,u.username,u.status,u.used_traffic,u.data_limit,u.expire,u.created_at,u.admin_id,
               a.username,a.telegram_id,p.type,p.settings,u.note,u.online_at,u.edit_at
        FROM users u
        LEFT JOIN admins a ON a.id=u.admin_id
        LEFT JOIN proxies p ON p.user_id=u.id
        WHERE LOWER(u.username)=LOWER({literal})
           OR p.settings LIKE CONCAT('%',{literal},'%')
        ORDER BY u.id DESC LIMIT 100;
    """
    grouped: dict[int, dict[str, Any]] = {}
    for fields in tab_rows(docker_sql(cfg["container"], cfg["client"], cfg["user"], cfg["password"], "marzban", query), 15):
        user_id = optional_integer(fields[0])
        if user_id is None:
            continue
        current = _user_result(panel_key, fields, fields[10] if fields[10] not in {"NULL", "None"} else None, fields[11] if len(fields) > 11 else None)
        if user_id in grouped:
            _merge_user_result(grouped[user_id], current)
        else:
            grouped[user_id] = current
    return list(grouped.values())


def sqlite_user_search(panel_key: str, needle: str) -> list[dict[str, Any]]:
    path = PANEL_DATABASE_CONFIGS[panel_key]["path"]
    results: list[dict[str, Any]] = []
    connection: sqlite3.Connection | None = None
    try:
        connection = sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True, timeout=2)
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT u.id,u.username,u.status,u.used_traffic,u.data_limit,u.expire,u.created_at,u.admin_id,
                   a.username AS admin_name,a.telegram_id,u.proxy_settings,u.note,u.online_at,u.edit_at
            FROM users u LEFT JOIN admins a ON a.id=u.admin_id
            WHERE lower(u.username)=lower(?) OR u.proxy_settings LIKE ?
            ORDER BY u.id DESC LIMIT 100
            """,
            (needle, f"%{needle}%"),
        ).fetchall()
        for row in rows:
            fields = [str(row[index]) if row[index] is not None else "NULL" for index in range(len(row))]
            item = _user_result(panel_key, fields)
            for protocol, settings in json_object(row["proxy_settings"]).items():
                identifiers = proxy_identifiers(settings)
                if identifiers:
                    item["proxies"][protocol] = identifiers
            results.append(item)
    finally:
        if connection is not None:
            connection.close()
    return results


def mysql_user_by_id(panel_key: str, user_id: int) -> dict[str, Any] | None:
    cfg = mysql_panel_config(panel_key)
    query = f"""
        SELECT u.id,u.username,u.status,u.used_traffic,u.data_limit,u.expire,u.created_at,u.admin_id,
               a.username,a.telegram_id,p.type,p.settings,u.note,u.online_at,u.edit_at
        FROM users u
        LEFT JOIN admins a ON a.id=u.admin_id
        LEFT JOIN proxies p ON p.user_id=u.id
        WHERE u.id={int(user_id)}
    """
    grouped: dict[int, dict[str, Any]] = {}
    for fields in tab_rows(docker_sql(cfg["container"], cfg["client"], cfg["user"], cfg["password"], "marzban", query), 15):
        found_id = optional_integer(fields[0])
        if found_id is None:
            continue
        current = _user_result(panel_key, fields, fields[10] if fields[10] not in {"NULL", "None"} else None, fields[11] if len(fields) > 11 else None)
        if found_id in grouped:
            _merge_user_result(grouped[found_id], current)
        else:
            grouped[found_id] = current
    return grouped.get(int(user_id))


def sqlite_user_by_id(panel_key: str, user_id: int) -> dict[str, Any] | None:
    path = PANEL_DATABASE_CONFIGS[panel_key]["path"]
    connection: sqlite3.Connection | None = None
    try:
        connection = sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True, timeout=2)
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """
            SELECT u.id,u.username,u.status,u.used_traffic,u.data_limit,u.expire,u.created_at,u.admin_id,
                   a.username AS admin_name,a.telegram_id,u.proxy_settings,u.note,u.online_at,u.edit_at
            FROM users u LEFT JOIN admins a ON a.id=u.admin_id
            WHERE u.id=?
            """,
            (int(user_id),),
        ).fetchone()
        if row is None:
            return None
        fields = [str(row[index]) if row[index] is not None else "NULL" for index in range(len(row))]
        item = _user_result(panel_key, fields)
        for protocol, settings in json_object(row["proxy_settings"]).items():
            identifiers = proxy_identifiers(settings)
            if identifiers:
                item["proxies"][protocol] = identifiers
        return item
    finally:
        if connection is not None:
            connection.close()


def user_by_id(panel_key: str, user_id: int) -> dict[str, Any] | None:
    try:
        if panel_key == "n9ne":
            return sqlite_user_by_id(panel_key, user_id)
        return mysql_user_by_id(panel_key, user_id)
    except Exception as exc:
        log(f"User lookup by ID failed for {panel_key}/{user_id}: {exc}")
        return None


def search_users(telegram_id: int, needle: str) -> list[dict[str, Any]]:
    query = needle.strip()
    if not query or len(query) > 128:
        return []
    panel_key = selected_panel(telegram_id)
    if panel_key is None:
        return []
    matches: list[dict[str, Any]] = []
    try:
        if panel_key == "n9ne":
            matches.extend(sqlite_user_search(panel_key, query))
        else:
            matches.extend(mysql_user_search(panel_key, query))
    except Exception as exc:
        log(f"User search failed for {panel_key}: {exc}")
    return matches[:12]


def format_limit(value: Any) -> str:
    numeric = optional_integer(value)
    return "نامحدود" if numeric is None or numeric == 0 else human_bytes(numeric)


def user_result_text(result: dict[str, Any]) -> str:
    lines = [
        f"👤 کاربر پنل {panel_name(result['panel'])}",
        f"ایمیل/نام کاربری: {result.get('username') or 'ثبت نشده'}",
        f"شناسه داخلی کاربر: {result.get('id') or 'نامشخص'}",
        f"وضعیت: {status_label(result.get('status'))}",
        f"مصرف: {human_bytes(result.get('used', 0))} / {format_limit(result.get('data_limit'))}",
        f"انقضا: {format_expiry(result.get('expire'))}",
    ]
    if result.get("created_at"):
        lines.append(f"تاریخ ایجاد: {result['created_at']}")
    if result.get("online_at"):
        lines.append(f"آخرین اتصال: {result['online_at']}")
    if result.get("edit_at"):
        lines.append(f"آخرین ویرایش: {result['edit_at']}")
    if result.get("note"):
        lines.append(f"یادداشت: {result['note']}")
    proxies = result.get("proxies", {})
    if proxies:
        lines.append("شناسه‌های پروکسی:")
        for protocol, identifiers in proxies.items():
            lines.append(f"  {protocol}: {', '.join(identifiers)}")
    admin_id = result.get("admin_id")
    if admin_id is None:
        lines.append("ادمین مالک: ندارد")
    else:
        admin_name = result.get("admin_name") or "(بدون نام)"
        admin_telegram = result.get("admin_telegram_id")
        telegram_text = str(admin_telegram) if admin_telegram is not None else "متصل نیست"
        lines.append(f"ادمین مالک: شناسه={admin_id}، نام={admin_name}، تلگرام={telegram_text}")
    return "\n".join(lines)


def user_callback(result: dict[str, Any], action: str) -> str:
    return f"user|{result['panel']}|{int(result['id'])}|{action}"


def user_menu_text(result: dict[str, Any]) -> str:
    return (
        f"👤 کاربر پنل {panel_name(result['panel'])}\n"
        f"{result.get('username') or 'نام کاربری ثبت نشده'}\n\n"
        "برای مشاهدهٔ جزئیات، گزینهٔ موردنظر را انتخاب کنید."
    )


def user_menu_rows(result: dict[str, Any]) -> list[list[tuple[str, str]]]:
    panel = result["panel"]
    username = result.get("username") or "ثبت نشده"
    user_id = result.get("id") or "نامشخص"
    admin_id = result.get("admin_id")
    admin_name = result.get("admin_name") or "بدون نام"
    admin_telegram = result.get("admin_telegram_id")
    telegram_text = str(admin_telegram) if admin_telegram is not None else "متصل نیست"
    rows: list[list[tuple[str, str]]] = [
        [(f"👤 کاربر {username}", user_callback(result, "overview"))],
        [
            (f"🆔 شناسه داخلی: {user_id}", user_callback(result, "identity")),
            (f"📌 وضعیت: {status_label(result.get('status'))}", user_callback(result, "status")),
        ],
        [
            (f"📦 مصرف: {human_bytes(result.get('used', 0))} / {format_limit(result.get('data_limit'))}", user_callback(result, "usage")),
            (f"⏳ انقضا: {format_expiry(result.get('expire'))}", user_callback(result, "usage")),
        ],
    ]
    identity_items: list[tuple[str, str]] = []
    if result.get("created_at"):
        identity_items.append((f"📅 ایجاد: {result['created_at']}", user_callback(result, "identity")))
    if result.get("online_at"):
        identity_items.append((f"🔌 اتصال: {result['online_at']}", user_callback(result, "connection")))
    if result.get("edit_at"):
        identity_items.append((f"✏️ ویرایش: {result['edit_at']}", user_callback(result, "connection")))
    rows.extend(_stats_pair_rows(identity_items))
    if result.get("note"):
        rows.append([(f"📝 یادداشت: {str(result['note'])[:48]}", user_callback(result, "identity"))])
    proxies = result.get("proxies", {})
    if proxies:
        rows.append([("🔑 شناسه‌های پروکسی", user_callback(result, "proxy"))])
        for protocol, identifiers in proxies.items():
            for identifier in identifiers:
                rows.append([(f"{protocol}: {identifier}", user_callback(result, "proxy"))])
    if admin_id is None:
        rows.append([("👤 ادمین مالک: ندارد", user_callback(result, "admin"))])
    else:
        rows.append([(f"👤 ادمین مالک: {admin_name}", user_callback(result, "admin"))])
        rows.append([(f"شناسه ادمین: {admin_id} | تلگرام: {telegram_text}", user_callback(result, "admin"))])
        rows.append([(BTN_ADMIN_OVERVIEW, f"admin_overview|{panel}|{admin_id}|{result['id']}")])
    rows.append([("⬅️ جستجوی دوباره", user_callback(result, "search")), (BTN_MAIN, user_callback(result, "main"))])
    return rows


def user_detail_text(result: dict[str, Any], section: str) -> str:
    panel = panel_name(result["panel"])
    if section == "identity":
        lines = [
            f"🆔 مشخصات کاربر پنل {panel}",
            f"ایمیل/نام کاربری: {result.get('username') or 'ثبت نشده'}",
            f"شناسه داخلی کاربر: {result.get('id') or 'نامشخص'}",
        ]
        if result.get("created_at"):
            lines.append(f"تاریخ ایجاد: {result['created_at']}")
        if result.get("note"):
            lines.append(f"یادداشت: {result['note']}")
    elif section == "status":
        lines = [f"📌 وضعیت کاربر پنل {panel}", f"وضعیت فعلی: {status_label(result.get('status'))}"]
    elif section == "usage":
        lines = [
            f"📦 مصرف کاربر پنل {panel}",
            f"مصرف: {human_bytes(result.get('used', 0))}",
            f"سقف مصرف: {format_limit(result.get('data_limit'))}",
            f"انقضا: {format_expiry(result.get('expire'))}",
        ]
    elif section == "connection":
        lines = [f"🔌 اتصال‌های کاربر پنل {panel}"]
        if result.get("online_at"):
            lines.append(f"آخرین اتصال: {result['online_at']}")
        if result.get("edit_at"):
            lines.append(f"آخرین ویرایش: {result['edit_at']}")
        if len(lines) == 1:
            lines.append("اطلاعاتی ثبت نشده است.")
    elif section == "proxy":
        lines = [f"🔑 شناسه‌های پروکسی کاربر پنل {panel}"]
        for protocol, identifiers in result.get("proxies", {}).items():
            for identifier in identifiers:
                lines.append(f"{protocol}: {identifier}")
        if len(lines) == 1:
            lines.append("شناسه‌ای ثبت نشده است.")
    elif section == "admin":
        admin_id = result.get("admin_id")
        if admin_id is None:
            lines = [f"👤 ادمین مالک کاربر پنل {panel}", "این کاربر ادمین مالک ندارد."]
        else:
            admin_name = result.get("admin_name") or "بدون نام"
            telegram_text = str(result.get("admin_telegram_id")) if result.get("admin_telegram_id") is not None else "متصل نیست"
            lines = [
                f"👤 ادمین مالک کاربر پنل {panel}",
                f"شناسه ادمین: {admin_id}",
                f"نام ادمین: {admin_name}",
                f"شناسه تلگرام: {telegram_text}",
            ]
    else:
        return user_menu_text(result)
    return "\n".join(lines)


def user_detail_rows(result: dict[str, Any], section: str) -> list[list[tuple[str, str]]]:
    rows: list[list[tuple[str, str]]] = [[("⬅️ بازگشت به اطلاعات کاربر", user_callback(result, "overview"))]]
    if result.get("admin_id") is not None:
        rows.append([(BTN_ADMIN_OVERVIEW, f"admin_overview|{result['panel']}|{result['admin_id']}|{result['id']}")])
    rows.append([("🔄 بروزرسانی", user_callback(result, section)), (BTN_MAIN, user_callback(result, "main"))])
    return rows


def user_search_choice_text(panel_key: str, query: str, count: int) -> str:
    return f"🔎 {count} کاربر در پنل {panel_name(panel_key)} پیدا شد. برای مشاهدهٔ اطلاعات، یکی را انتخاب کنید:\n«{query}»"


def user_search_choice_rows(results: list[dict[str, Any]]) -> list[list[tuple[str, str]]]:
    rows: list[list[tuple[str, str]]] = []
    for result in results:
        label = f"👤 {result.get('username') or 'بدون نام'} · {status_label(result.get('status'))} · #{result.get('id') or '?'}"
        rows.append([(label[:64], user_callback(result, "overview"))])
    rows.append([("🔎 جستجوی دوباره", user_callback(results[0], "search")), (BTN_MAIN, user_callback(results[0], "main"))])
    return rows


async def send_user_search(chat_id: int, telegram_id: int, needle: str) -> None:
    query = needle.strip()
    panel_key = await require_panel(chat_id, telegram_id)
    if panel_key is None:
        return
    await offload(set_state, telegram_id, 'lookup', panel_key, {'query': query})
    if len(query) < 2 or len(query) > 128:
        await send_message(chat_id, f'پنل {panel_name(panel_key)} انتخاب شد. ایمیل/نام کاربری یا UUID را (۲ تا ۱۲۸ نویسه) ارسال کنید.', [[BTN_BACK]])
        return
    await start_loading(chat_id)
    matches = await offload(search_users, telegram_id, query)
    if not matches:
        await send_message(chat_id, f'کاربری در پنل {panel_name(panel_key)} برای «{query}» پیدا نشد.', [[BTN_BACK]])
        return
    if len(matches) == 1:
        result = matches[0]
        if result.get('id') is None:
            await send_message(chat_id, user_result_text(result), [[BTN_BACK]])
            return
        await send_message(chat_id, user_menu_text(result), inline_rows=user_menu_rows(result))
        return
    await send_message(chat_id, user_search_choice_text(panel_key, query, len(matches)), inline_rows=user_search_choice_rows(matches))


def mysql_admin_overview(panel_key: str, admin_id: int) -> dict[str, Any]:
    cfg = mysql_panel_config(panel_key)
    admin_literal = str(int(admin_id))
    summary = first_row(docker_sql(cfg["container"], cfg["client"], cfg["user"], cfg["password"], "marzban", f"""
        SELECT a.id,a.username,a.telegram_id,a.users_usage,COUNT(u.id),COALESCE(SUM(u.used_traffic),0),
               COALESCE(SUM(u.status='active'),0),COALESCE(SUM(u.status='disabled'),0)
        FROM admins a LEFT JOIN users u ON u.admin_id=a.id
        WHERE a.id={admin_literal} GROUP BY a.id,a.username,a.telegram_id,a.users_usage;
    """))
    if len(summary) < 8:
        raise LookupError("admin not found")
    statuses: dict[str, int] = {}
    for fields in tab_rows(docker_sql(cfg["container"], cfg["client"], cfg["user"], cfg["password"], "marzban", f"SELECT status,COUNT(*) FROM users WHERE admin_id={admin_literal} GROUP BY status ORDER BY status;"), 2):
        statuses[fields[0] or "unknown"] = integer(fields[1])
    return {
        "panel": panel_key,
        "id": optional_integer(summary[0]),
        "name": summary[1] if summary[1] not in {"NULL", "None"} else "(بدون نام)",
        "telegram_id": optional_integer(summary[2]),
        "admin_used": optional_integer(summary[3]) or 0,
        "users": integer(summary[4]),
        "used": integer(summary[5]),
        "active": integer(summary[6]),
        "disabled": integer(summary[7]),
        "statuses": statuses,
        "panel_stats": panel_stats(panel_key),
    }


def sqlite_admin_overview(panel_key: str, admin_id: int) -> dict[str, Any]:
    path = PANEL_DATABASE_CONFIGS[panel_key]["path"]
    connection = sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True, timeout=2)
    try:
        row = connection.execute(
            """
            SELECT a.id,a.username,a.telegram_id,a.used_traffic,a.data_limit,a.status,r.name,r.is_owner,
                   COUNT(u.id),COALESCE(SUM(u.used_traffic),0),COALESCE(SUM(u.status='active'),0),COALESCE(SUM(u.status='disabled'),0)
            FROM admins a LEFT JOIN admin_roles r ON r.id=a.role_id LEFT JOIN users u ON u.admin_id=a.id
            WHERE a.id=? GROUP BY a.id,a.username,a.telegram_id,a.used_traffic,a.data_limit,a.status,r.name,r.is_owner
            """,
            (admin_id,),
        ).fetchone()
        if row is None:
            raise LookupError("admin not found")
        statuses = {str(status or "unknown"): integer(count) for status, count in connection.execute("SELECT status,COUNT(*) FROM users WHERE admin_id=? GROUP BY status ORDER BY status", (admin_id,))}
        return {
            "panel": panel_key,
            "id": optional_integer(row[0]),
            "name": row[1] or "(بدون نام)",
            "telegram_id": optional_integer(row[2]),
            "admin_used": optional_integer(row[3]) or 0,
            "data_limit": optional_integer(row[4]),
            "admin_status": row[5] or "unknown",
            "role": row[6] or "unknown",
            "is_owner": bool(row[7]),
            "users": integer(row[8]),
            "used": integer(row[9]),
            "active": integer(row[10]),
            "disabled": integer(row[11]),
            "statuses": statuses,
            "panel_stats": panel_stats(panel_key),
        }
    finally:
        connection.close()


def admin_overview(panel_key: str, admin_id: int) -> dict[str, Any]:
    if panel_key == "n9ne":
        return sqlite_admin_overview(panel_key, admin_id)
    return mysql_admin_overview(panel_key, admin_id)


def admin_overview_text(result: dict[str, Any]) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return (
        f"📊 نمای کلی ادمین پنل {panel_name(result['panel'])}\n"
        f"{result.get('name') or 'بدون نام'}\n\n"
        "برای مشاهدهٔ جزئیات، گزینهٔ موردنظر را انتخاب کنید.\n"
        f"🕒 آخرین بروزرسانی: {stamp}"
    )


def admin_callback(result: dict[str, Any], action: str, user_id: int | None = None) -> str:
    return f"admin_overview|{result['panel']}|{int(result['id'])}|{int(user_id or 0)}|{action}"


def admin_role_text(result: dict[str, Any]) -> str:
    role = result.get("role")
    text = {"owner": "مالک", "admin": "ادمین"}.get(str(role), str(role or "نامشخص"))
    if result.get("is_owner") and text != "مالک":
        text += " (مالک)"
    return text


def admin_overview_rows(result: dict[str, Any], user_id: int | None = None) -> list[list[tuple[str, str]]]:
    users = integer(result.get("users", 0))
    active = integer(result.get("active", 0))
    inactive = max(0, users - active)
    telegram_text = str(result.get("telegram_id")) if result.get("telegram_id") is not None else "متصل نیست"
    panel = result.get("panel_stats", {})
    status_items = [
        (f"{status_label(key)}: {human_count(value)}", admin_callback(result, "statuses", user_id))
        for key, value in result.get("statuses", {}).items()
    ]
    rows: list[list[tuple[str, str]]] = [
        [(f"👤 ادمین {result.get('name') or 'بدون نام'}", admin_callback(result, "identity", user_id))],
        [
            (f"🆔 شناسه: {result.get('id') or 'نامشخص'}", admin_callback(result, "identity", user_id)),
            (f"📱 تلگرام: {telegram_text}", admin_callback(result, "identity", user_id)),
        ],
    ]
    if result.get("role"):
        rows.append(
            [
                (f"🔐 نقش: {admin_role_text(result)}", admin_callback(result, "identity", user_id)),
                (f"📌 وضعیت: {status_label(result.get('admin_status', 'unknown'))}", admin_callback(result, "identity", user_id)),
            ]
        )
    rows.append([("👥 کاربران ادمین", admin_callback(result, "users", user_id))])
    rows.extend(
        _stats_pair_rows(
            [
                (f"کل: {human_count(users)}", admin_callback(result, "users", user_id)),
                (f"✅ فعال: {human_count(active)}", admin_callback(result, "users", user_id)),
                (f"⛔ غیرفعال: {human_count(inactive)}", admin_callback(result, "users", user_id)),
                (f"📦 مصرف: {human_bytes(result.get('used', 0))}", admin_callback(result, "usage", user_id)),
            ]
        )
    )
    rows.append([("📊 وضعیت کاربران", admin_callback(result, "statuses", user_id))])
    rows.extend(_stats_pair_rows(status_items or [("اطلاعاتی ثبت نشده", admin_callback(result, "statuses", user_id))]))
    rows.append([("💳 مصرف ادمین", admin_callback(result, "usage", user_id))])
    usage_items = [(f"شمارنده: {human_bytes(result.get('admin_used', 0))}", admin_callback(result, "usage", user_id))]
    if "data_limit" in result:
        usage_items.append((f"سقف: {format_limit(result.get('data_limit'))}", admin_callback(result, "usage", user_id)))
    rows.extend(_stats_pair_rows(usage_items))
    rows.append([("🩺 سلامت پنل", admin_callback(result, "panel", user_id))])
    rows.append(
        [
            (f"🌐 دسترسی: {panel.get('http_detail', 'نامشخص')}", admin_callback(result, "panel", user_id)),
            (f"🗄️ دیتابیس: {'✅ سالم' if panel.get('db_ok') else '⚠️ خطا'}", admin_callback(result, "panel", user_id)),
        ]
    )
    rows.append(
        [
            ("🔄 بروزرسانی", admin_callback(result, "refresh", user_id)),
            ("⬅️ بازگشت به کاربر" if user_id else BTN_MAIN, admin_callback(result, "back" if user_id else "main", user_id)),
        ]
    )
    if user_id:
        rows.append([(BTN_MAIN, admin_callback(result, "main", user_id))])
    return rows


def admin_detail_text(result: dict[str, Any], section: str) -> str:
    title = panel_name(result["panel"])
    users = integer(result.get("users", 0))
    active = integer(result.get("active", 0))
    if section == "identity":
        lines = [
            f"👤 مشخصات ادمین پنل {title}",
            f"نام ادمین: {result.get('name') or 'بدون نام'}",
            f"شناسه ادمین: {result.get('id') or 'نامشخص'}",
            f"شناسه تلگرام: {result.get('telegram_id') or 'متصل نیست'}",
        ]
        if result.get("role"):
            lines.extend([f"نقش: {admin_role_text(result)}", f"وضعیت: {status_label(result.get('admin_status', 'unknown'))}"])
    elif section == "users":
        lines = [
            f"👥 کاربران ادمین پنل {title}",
            f"کل کاربران: {human_count(users)}",
            f"فعال: {human_count(active)}",
            f"غیرفعال: {human_count(max(0, users - active))}",
            f"مصرف کاربران: {human_bytes(result.get('used', 0))}",
        ]
    elif section == "statuses":
        lines = [f"📊 وضعیت کاربران ادمین پنل {title}"]
        lines.extend(f"• {status_label(key)}: {human_count(value)}" for key, value in result.get("statuses", {}).items())
        if len(lines) == 1:
            lines.append("• اطلاعاتی ثبت نشده است.")
    elif section == "usage":
        lines = [
            f"💳 مصرف ادمین پنل {title}",
            f"مصرف کاربران: {human_bytes(result.get('used', 0))}",
            f"شمارنده مصرف ادمین: {human_bytes(result.get('admin_used', 0))}",
        ]
        if "data_limit" in result:
            lines.append(f"سقف مصرف ادمین: {format_limit(result.get('data_limit'))}")
    else:
        panel = result.get("panel_stats", {})
        lines = [
            f"🩺 سلامت پنل {title}",
            f"دسترسی: {panel.get('http_detail', 'نامشخص')}",
            f"پایگاه‌داده: {'✅ سالم' if panel.get('db_ok') else '⚠️ خطا'}",
        ]
        if not panel.get("db_ok") and panel.get("db_error"):
            lines.append(f"جزئیات خطا: {panel['db_error']}")
    return "\n".join(lines)


def admin_detail_rows(result: dict[str, Any], section: str, user_id: int | None = None) -> list[list[tuple[str, str]]]:
    return [
        [("⬅️ بازگشت به نمای ادمین", admin_callback(result, "overview", user_id))],
        [("🔄 بروزرسانی", admin_callback(result, section, user_id)), (BTN_MAIN, admin_callback(result, "main", user_id))],
    ]


def build_stats(panel_keys: list[str] | None = None) -> str:
    host = host_stats()
    selected = [key for key in (panel_keys or list(PANELS)) if key in PANELS]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    disk_percent = (host["disk_used"] / host["disk_total"] * 100) if host["disk_total"] else 0
    memory_used = max(0, host["memory_total"] - host["memory_available"])
    docker = docker_stats()
    expected = ["aex_marzban_1", "aex_mariadb_1", "aex_phpmyadmin_1", "fardad_marzban_1", "fardad_mysql_1", "fardad_phpmyadmin_1", "n9ne_pasarguard_1", "premium_marzban_1", "premium_mysql_1"]
    containers_up = sum(1 for name in expected if name in docker)
    lines = [
        "📊 گزارش وضعیت سرور و پنل‌ها",
        f"🕒 زمان: {now}",
        f"🖥️ میزبان: {host['hostname']}",
        f"⏱️ روشن‌بودن: {human_duration(host['uptime'])}",
        f"📈 بار سیستم: {host['load'][0]:.2f} / {host['load'][1]:.2f} / {host['load'][2]:.2f}",
        "",
        "💻 منابع و سرویس‌ها",
        f"💾 حافظه: {human_bytes(memory_used)} مصرف‌شده از {human_bytes(host['memory_total'])}",
        f"💽 دیسک: {human_bytes(host['disk_used'])} از {human_bytes(host['disk_total'])} ({disk_percent:.1f}٪)",
        f"Caddy: {'✅ فعال' if host['caddy'] else '⚠️ غیرفعال'}",
        f"🧩 کانتینرها: {human_count(containers_up)} از {human_count(len(expected))} فعال",
    ]
    if selected:
        lines.extend(["", "📋 وضعیت پنل‌ها"])
    lines.extend(panel_line(panel_stats(key)) for key in selected)
    missing = [name for name in expected if name not in docker]
    if missing:
        lines.extend(["", "⚠️ کانتینرهای مفقود: " + ", ".join(missing)])
    return "\n".join(lines)


def stats_snapshot(panel_key: str) -> dict[str, Any]:
    """Collect the selected panel and host values used by the inline stats UI."""
    expected = [
        "aex_marzban_1",
        "aex_mariadb_1",
        "aex_phpmyadmin_1",
        "fardad_marzban_1",
        "fardad_mysql_1",
        "fardad_phpmyadmin_1",
        "n9ne_pasarguard_1",
        "premium_marzban_1",
        "premium_mysql_1",
    ]
    docker = docker_stats()
    return {
        "panel": panel_stats(panel_key),
        "host": host_stats(),
        "containers_up": sum(1 for name in expected if name in docker),
        "containers_total": len(expected),
    }


def stats_callback(action: str, panel_key: str) -> str:
    return f"stats|{action}|{panel_key}"


def _stats_pair_rows(items: list[tuple[str, str]]) -> list[list[tuple[str, str]]]:
    """Turn labels into two-column inline-button rows."""
    rows: list[list[tuple[str, str]]] = []
    for index in range(0, len(items), 2):
        rows.append(items[index : index + 2])
    return rows


def stats_overview_rows(panel_key: str, snapshot: dict[str, Any]) -> list[list[tuple[str, str]]]:
    panel = snapshot["panel"]
    host = snapshot["host"]
    users = integer(panel.get("users", 0))
    active = integer(panel.get("active", 0))
    inactive = max(0, users - active)
    nodes = panel.get("nodes", {})
    connected = integer(nodes.get("connected", 0))
    total_nodes = sum(integer(value) for value in nodes.values())
    memory_total = integer(host.get("memory_total", 0))
    memory_used = max(0, memory_total - integer(host.get("memory_available", 0)))
    disk_total = integer(host.get("disk_total", 0))
    disk_used = integer(host.get("disk_used", 0))
    disk_percent = (disk_used / disk_total * 100) if disk_total else 0
    load = host.get("load", (0.0, 0.0, 0.0))
    caddy_label = "Caddy: ✅ فعال" if host.get("caddy") else "Caddy: ⚠️ غیرفعال"
    rows: list[list[tuple[str, str]]] = [
        [(f"{'✅' if panel.get('http_ok') and panel.get('db_ok') else '⚠️'} پنل {panel_name(panel_key)}", stats_callback("overview", panel_key))],
        [(f"🌐 دسترسی: {panel.get('http_detail', 'نامشخص')}", stats_callback("panel", panel_key)), (f"🗄️ پایگاه‌داده: {'✅ سالم' if panel.get('db_ok') else '⚠️ خطا'}", stats_callback("panel", panel_key))],
        [("👥 کاربران", stats_callback("users", panel_key))],
    ]
    rows.extend(
        _stats_pair_rows(
            [
                (f"کل: {human_count(users)}", stats_callback("users", panel_key)),
                (f"✅ فعال: {human_count(active)}", stats_callback("users", panel_key)),
                (f"⛔ غیرفعال: {human_count(inactive)}", stats_callback("users", panel_key)),
                (f"📦 مصرف: {human_bytes(panel.get('used', 0))}", stats_callback("usage", panel_key)),
            ]
        )
    )
    rows.append([("📊 وضعیت کاربران", stats_callback("statuses", panel_key))])
    status_items = [
        (f"{status_label(key)}: {human_count(value)}", stats_callback("statuses", panel_key))
        for key, value in panel.get("statuses", {}).items()
    ]
    rows.extend(_stats_pair_rows(status_items or [("ندارد", stats_callback("statuses", panel_key))]))
    rows.append([("🛰 نودها", stats_callback("nodes", panel_key))])
    node_items = [
        (f"{status_label(key)}: {human_count(value)}", stats_callback("nodes", panel_key))
        for key, value in nodes.items()
        if key != "connected"
    ]
    rows.extend(
        _stats_pair_rows(
            [
                (f"متصل: {human_count(connected)}", stats_callback("nodes", panel_key)),
                (f"کل: {human_count(total_nodes)}", stats_callback("nodes", panel_key)),
                *node_items,
                (f"📶 ترافیک: {human_bytes(panel.get('node_traffic', 0))}", stats_callback("traffic", panel_key)),
                (f"👤 ادمین‌ها: {human_count(panel.get('admins', 0))}", stats_callback("admins", panel_key)),
            ]
        )
    )
    rows.append([("🖥️ سرور و سرویس‌ها", stats_callback("server", panel_key))])
    rows.extend(
        _stats_pair_rows(
            [
                (f"💾 حافظه: {human_bytes(memory_used)} / {human_bytes(memory_total)}", stats_callback("server", panel_key)),
                (f"💽 دیسک: {disk_percent:.1f}٪", stats_callback("server", panel_key)),
                (f"📈 بار: {load[0]:.2f} / {load[1]:.2f} / {load[2]:.2f}", stats_callback("server", panel_key)),
                (caddy_label, stats_callback("server", panel_key)),
                (f"🧩 کانتینرها: {human_count(snapshot['containers_up'])}/{human_count(snapshot['containers_total'])}", stats_callback("server", panel_key)),
            ]
        )
    )
    rows.append([("🔄 بروزرسانی", stats_callback("refresh", panel_key)), (BTN_MAIN, stats_callback("main", panel_key))])
    return rows


def stats_overview_text(panel_key: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return f"📊 آمار پنل {panel_name(panel_key)}\n\nبرای مشاهدهٔ جزئیات، گزینهٔ موردنظر را انتخاب کنید.\n🕒 آخرین بروزرسانی: {stamp}"


def stats_detail_text(panel_key: str, snapshot: dict[str, Any], section: str) -> str:
    panel = snapshot["panel"]
    host = snapshot["host"]
    title = panel_name(panel_key)
    users = integer(panel.get("users", 0))
    active = integer(panel.get("active", 0))
    inactive = max(0, users - active)
    if section in {"users", "usage"}:
        lines = [
            f"👥 کاربران پنل {title}",
            f"کل کاربران: {human_count(users)}",
            f"فعال: {human_count(active)}",
            f"غیرفعال: {human_count(inactive)}",
            f"مصرف: {human_bytes(panel.get('used', 0))}",
        ]
    elif section == "statuses":
        lines = [f"📊 وضعیت کاربران پنل {title}"]
        lines.extend(f"• {status_label(key)}: {human_count(value)}" for key, value in panel.get("statuses", {}).items())
        if len(lines) == 1:
            lines.append("• ندارد")
    elif section == "panel":
        lines = [
            f"🩺 سلامت پنل {title}",
            f"دسترسی: {panel.get('http_detail', 'نامشخص')}",
            f"پایگاه‌داده: {'✅ سالم' if panel.get('db_ok') else '⚠️ خطا'}",
        ]
        if not panel.get("db_ok") and panel.get("db_error"):
            lines.append(f"جزئیات خطا: {panel['db_error']}")
    elif section in {"nodes", "traffic"}:
        nodes = panel.get("nodes", {})
        lines = [
            f"🛰 نودهای پنل {title}",
            f"متصل: {human_count(nodes.get('connected', 0))}",
            f"کل: {human_count(sum(integer(value) for value in nodes.values()))}",
        ]
        lines.extend(f"• {status_label(key)}: {human_count(value)}" for key, value in nodes.items() if key != "connected")
        lines.append(f"ترافیک نودها: {human_bytes(panel.get('node_traffic', 0))}")
    elif section == "admins":
        lines = [f"👤 ادمین‌های پنل {title}", f"تعداد ادمین‌ها: {human_count(panel.get('admins', 0))}"]
    else:
        memory_total = integer(host.get("memory_total", 0))
        memory_used = max(0, memory_total - integer(host.get("memory_available", 0)))
        disk_total = integer(host.get("disk_total", 0))
        disk_used = integer(host.get("disk_used", 0))
        disk_percent = (disk_used / disk_total * 100) if disk_total else 0
        load = host.get("load", (0.0, 0.0, 0.0))
        lines = [
            "🖥️ وضعیت سرور",
            f"میزبان: {host.get('hostname', 'نامشخص')}",
            f"روشن‌بودن: {human_duration(host.get('uptime', 0))}",
            f"حافظه: {human_bytes(memory_used)} مصرف‌شده از {human_bytes(memory_total)}",
            f"دیسک: {human_bytes(disk_used)} از {human_bytes(disk_total)} ({disk_percent:.1f}٪)",
            f"بار سیستم: {load[0]:.2f} / {load[1]:.2f} / {load[2]:.2f}",
            f"Caddy: {'✅ فعال' if host.get('caddy') else '⚠️ غیرفعال'}",
            f"کانتینرها: {human_count(snapshot['containers_up'])}/{human_count(snapshot['containers_total'])} فعال",
        ]
    return "\n".join(lines)


def stats_detail_rows(panel_key: str, section: str) -> list[list[tuple[str, str]]]:
    return [
        [("⬅️ بازگشت به آمار", stats_callback("overview", panel_key))],
        [("🔄 بروزرسانی", stats_callback(section, panel_key)), (BTN_MAIN, stats_callback("main", panel_key))],
    ]


def main_rows(telegram_id: int) -> list[list[str]]:
    assigned = assigned_panels(telegram_id)
    current = selected_panel(telegram_id)
    if current is None:
        return [[BTN_PANELS]] if assigned else [[BTN_MAIN]]
    rows = [[BTN_STATS, BTN_FIND_USER]]
    record = user_record(telegram_id)
    is_owner = bool(record and record["role"] == "owner")
    if is_owner and len(assigned) > 1:
        rows.append([BTN_ADMIN, BTN_CHANGE_PANEL])
    elif is_owner:
        rows.append([BTN_ADMIN])
    elif len(assigned) > 1:
        rows.append([BTN_CHANGE_PANEL])
    return rows


def panel_rows(telegram_id: int) -> list[list[str]]:
    rows = [[f"{BTN_PANEL_PREFIX}{panel_name(key)}"] for key in assigned_panels(telegram_id)]
    if selected_panel(telegram_id) is not None:
        rows.append([BTN_MAIN])
    return rows


def admin_rows(telegram_id: int) -> list[list[str]]:
    record = user_record(telegram_id)
    rows: list[list[str]] = []
    if record and record["role"] == "owner":
        rows.append([BTN_ASSIGN, BTN_REMOVE])
    rows.append([BTN_ASSIGNMENTS])
    if len(assigned_panels(telegram_id)) > 1:
        rows.append([BTN_MAIN, BTN_CHANGE_PANEL])
    else:
        rows.append([BTN_MAIN])
    return rows


async def send_main(chat_id: int, telegram_id: int, greeting: bool=False) -> None:
    assigned = await offload(assigned_panels, telegram_id)
    current = await offload(selected_panel, telegram_id)
    if current is None:
        if not assigned:
            await offload(set_state, telegram_id, 'main', None, {})
            await send_message(chat_id, 'هنوز هیچ پنلی به این کاربر تلگرام اختصاص داده نشده است.', [[BTN_MAIN]])
            return
        await send_panels(chat_id, telegram_id)
        return
    await offload(set_state, telegram_id, 'main', current, {})
    text = ('خوش آمدید. ' if greeting else '') + 'یک گزینه را انتخاب کنید.'
    text += f'\nپنل فعلی: {panel_name(current)}'
    if len(assigned) > 1:
        text += '\nبرای تغییر زمینه، «تغییر پنل» را بزنید.'
    await send_message(chat_id, text, await offload(main_rows, telegram_id))


async def send_help(chat_id: int, telegram_id: int) -> None:
    current = await offload(selected_panel, telegram_id)
    await offload(set_state, telegram_id, 'main', current, {})
    text = 'دستورها:\n/stats — سلامت، کاربران، مصرف و نودهای پنل انتخاب\u200cشده\n/find EMAIL_OR_UUID — جستجوی کاربر در پنل انتخاب\u200cشده\n/panels — انتخاب/تغییر پنل فعال\n/menu — بازگشت به منوی اصلی\n\nبرای جستجوی تعاملی، «🔎 جستجوی کاربر» را بزنید. نتیجهٔ کاربر، ادمین مالک و دکمهٔ inline نمای کلی ادمین را نشان می\u200cدهد.'
    record = await offload(user_record, telegram_id)
    if record and record['role'] == 'owner':
        text += '\n\nدستورهای مالک (پنل انتخاب\u200cشده): /assign TELEGRAM_ID، /unassign TELEGRAM_ID، /assignments'
    await send_message(chat_id, text, await offload(main_rows, telegram_id))


async def send_panels(chat_id: int, telegram_id: int) -> None:
    current = await offload(selected_panel, telegram_id)
    await offload(set_state, telegram_id, 'panels', current, {})
    keys = await offload(assigned_panels, telegram_id)
    if not keys:
        await send_message(chat_id, 'هیچ پنلی به شما اختصاص داده نشده است.', [[BTN_MAIN]])
        return
    await send_message(chat_id, 'برای ورود، یک پنل را انتخاب کنید:', await offload(panel_rows, telegram_id))


async def send_panel_menu(chat_id: int, telegram_id: int, panel_key: str) -> None:
    if panel_key not in await offload(assigned_panels, telegram_id):
        await send_message(chat_id, 'این پنل به کاربر تلگرام اختصاص داده نشده است.', await offload(panel_rows, telegram_id))
        return
    await offload(set_state, telegram_id, 'main', panel_key, {})
    await send_message(chat_id, f'وارد پنل {panel_name(panel_key)} شدید. همهٔ عملیات فقط روی همین پنل انجام می\u200cشود.', await offload(main_rows, telegram_id))


async def send_admin_menu(chat_id: int, telegram_id: int) -> None:
    record = await offload(user_record, telegram_id)
    if not record or record['role'] != 'owner':
        await offload(set_state, telegram_id, 'main', await offload(selected_panel, telegram_id), {})
        await send_message(chat_id, 'این بخش فقط برای مالک فعال است.', await offload(main_rows, telegram_id))
        return
    panel_key = await require_panel(chat_id, telegram_id)
    if panel_key is None:
        return
    await offload(set_state, telegram_id, 'admin', panel_key, {})
    await send_message(chat_id, f'مدیریت پنل {panel_name(panel_key)}:', await offload(admin_rows, telegram_id))


async def begin_assign(chat_id: int, telegram_id: int) -> None:
    record = await offload(user_record, telegram_id)
    if not record or record['role'] != 'owner':
        await offload(set_state, telegram_id, 'main', await offload(selected_panel, telegram_id), {})
        await send_message(chat_id, 'فقط مالک می\u200cتواند پنل اختصاص دهد.', await offload(main_rows, telegram_id))
        return
    panel_key = await require_panel(chat_id, telegram_id)
    if panel_key is None:
        return
    await offload(set_state, telegram_id, 'assign_user', panel_key, {})
    await send_message(chat_id, f'شناسهٔ عددی کاربر تلگرام را برای اختصاص پنل {panel_name(panel_key)} ارسال کنید.', [[BTN_BACK]])


async def begin_remove(chat_id: int, telegram_id: int) -> None:
    record = await offload(user_record, telegram_id)
    if not record or record['role'] != 'owner':
        await offload(set_state, telegram_id, 'main', await offload(selected_panel, telegram_id), {})
        await send_message(chat_id, 'فقط مالک می\u200cتواند اختصاص\u200cها را حذف کند.', await offload(main_rows, telegram_id))
        return
    panel_key = await require_panel(chat_id, telegram_id)
    if panel_key is None:
        return
    await offload(set_state, telegram_id, 'remove_user', panel_key, {})
    await send_message(chat_id, f'شناسهٔ عددی کاربر تلگرام را برای حذف اختصاص پنل {panel_name(panel_key)} ارسال کنید.', [[BTN_BACK]])


async def begin_user_search(chat_id: int, telegram_id: int) -> None:
    panel_key = await require_panel(chat_id, telegram_id)
    if panel_key is None:
        return
    await offload(set_state, telegram_id, 'lookup', panel_key, {})
    await send_message(chat_id, f'پنل {panel_name(panel_key)} انتخاب شد. ایمیل/نام کاربری یا UUID کاربر را برای جستجو ارسال کنید.', [[BTN_BACK]])


async def show_stats(chat_id: int, telegram_id: int) -> None:
    current = await require_panel(chat_id, telegram_id)
    if current is None:
        return
    await start_loading(chat_id)
    try:
        snapshot = await offload(stats_snapshot, current)
        await offload(set_state, telegram_id, 'stats', current, {})
        await send_message(chat_id, stats_overview_text(current), inline_rows=stats_overview_rows(current, snapshot))
    except Exception as exc:
        log(f'Stats view failed for {current}: {exc}')
        await offload(set_state, telegram_id, 'main', current, {})
        await send_message(chat_id, f'فعلاً دریافت آمار پنل {panel_name(current)} ممکن نیست.', await offload(main_rows, telegram_id))


async def handle_state(chat_id: int, telegram_id: int, text: str, state: str, data: dict[str, Any]) -> bool:
    if text in {BTN_MAIN, '/start', '/menu'}:
        await send_main(chat_id, telegram_id)
        return True
    if text == BTN_CHANGE_PANEL:
        await send_panels(chat_id, telegram_id)
        return True
    if text == BTN_BACK:
        if state in {'assign_user', 'remove_user'}:
            await send_admin_menu(chat_id, telegram_id)
        else:
            await send_main(chat_id, telegram_id)
        return True
    if state == 'assign_user':
        panel_key = await offload(selected_panel, telegram_id)
        if panel_key is None:
            await send_panels(chat_id, telegram_id)
            return True
        try:
            target_id = int(text.strip())
            if target_id <= 0:
                raise ValueError
        except ValueError:
            await send_message(chat_id, 'لطفاً یک شناسهٔ عددی مثبت تلگرام ارسال کنید یا «بازگشت» را بزنید.', [[BTN_BACK]])
            return True
        await offload(set_state, telegram_id, 'admin', panel_key, {})
        created = await offload(assign_panel, target_id, panel_key, telegram_id)
        text = f'پنل {panel_name(panel_key)} به کاربر {target_id} اختصاص داده شد.' if created else f'کاربر {target_id} از قبل به پنل {panel_name(panel_key)} دسترسی دارد.'
        await send_message(chat_id, text, await offload(admin_rows, telegram_id))
        return True
    if state == 'remove_user':
        panel_key = await offload(selected_panel, telegram_id)
        if panel_key is None:
            await send_panels(chat_id, telegram_id)
            return True
        try:
            target_id = int(text.strip())
            if target_id <= 0:
                raise ValueError
        except ValueError:
            await send_message(chat_id, 'لطفاً یک شناسهٔ عددی مثبت تلگرام ارسال کنید یا «بازگشت» را بزنید.', [[BTN_BACK]])
            return True
        if target_id == OWNER_ID:
            await offload(set_state, telegram_id, 'admin', panel_key, {})
            await send_message(chat_id, 'دسترسی مالک اصلی قابل حذف نیست.', await offload(admin_rows, telegram_id))
            return True
        if panel_key not in await offload(assigned_panels, target_id):
            await offload(set_state, telegram_id, 'admin', panel_key, {})
            await send_message(chat_id, 'این کاربر در پنل انتخاب\u200cشده اختصاصی ندارد.', await offload(admin_rows, telegram_id))
            return True
        await offload(set_state, telegram_id, 'admin', panel_key, {})
        removed = await offload(remove_assignment, target_id, panel_key)
        text = f'اختصاص پنل {panel_name(panel_key)} از کاربر {target_id} حذف شد.' if removed else 'این اختصاص قبلاً حذف شده بود.'
        await send_message(chat_id, text, await offload(admin_rows, telegram_id))
        return True
    if state == 'lookup':
        if text in {BTN_STATS, BTN_PANELS, BTN_FIND_USER, BTN_ADMIN, BTN_CHANGE_PANEL, BTN_BACK_PANELS}:
            return False
        await send_user_search(chat_id, telegram_id, text)
        return True
    return False


async def handle_command(chat_id: int, telegram_id: int, text: str) -> bool:
    parts = text.split()
    command = parts[0].split('@', 1)[0].lower()
    if command in {'/start', '/menu'}:
        await send_main(chat_id, telegram_id, greeting=command == '/start')
        return True
    if command == '/help':
        await send_help(chat_id, telegram_id)
        return True
    if command == '/stats':
        await show_stats(chat_id, telegram_id)
        return True
    if command == '/panels':
        await send_panels(chat_id, telegram_id)
        return True
    if command in {'/find', '/user', '/lookup'}:
        if len(parts) >= 2:
            await send_user_search(chat_id, telegram_id, ' '.join(parts[1:]))
        else:
            await begin_user_search(chat_id, telegram_id)
        return True
    if command == '/assign':
        record = await offload(user_record, telegram_id)
        if not record or record['role'] != 'owner':
            await offload(set_state, telegram_id, 'main', await offload(selected_panel, telegram_id), {})
            await send_message(chat_id, 'فقط مالک می\u200cتواند پنل اختصاص دهد.', await offload(main_rows, telegram_id))
            return True
        current = await require_panel(chat_id, telegram_id)
        if current is None:
            return True
        if len(parts) == 2:
            try:
                target_id = int(parts[1])
            except ValueError:
                target_id = 0
            if target_id > 0:
                created = await offload(assign_panel, target_id, current, telegram_id)
                await offload(set_state, telegram_id, 'admin', current, {})
                text = f'پنل {panel_name(current)} به کاربر {target_id} اختصاص داده شد.' if created else f'کاربر {target_id} از قبل به پنل {panel_name(current)} دسترسی دارد.'
                await send_message(chat_id, text, await offload(admin_rows, telegram_id))
            else:
                await offload(set_state, telegram_id, 'admin', current, {})
                await send_message(chat_id, 'نحوهٔ استفاده: /assign TELEGRAM_ID (برای پنل انتخاب\u200cشده)', await offload(admin_rows, telegram_id))
        elif len(parts) == 1:
            await begin_assign(chat_id, telegram_id)
        else:
            await offload(set_state, telegram_id, 'admin', current, {})
            await send_message(chat_id, 'نحوهٔ استفاده: /assign TELEGRAM_ID (برای پنل انتخاب\u200cشده)', await offload(admin_rows, telegram_id))
        return True
    if command == '/unassign':
        record = await offload(user_record, telegram_id)
        if not record or record['role'] != 'owner':
            await offload(set_state, telegram_id, 'main', await offload(selected_panel, telegram_id), {})
            await send_message(chat_id, 'فقط مالک می\u200cتواند اختصاص\u200cها را حذف کند.', await offload(main_rows, telegram_id))
            return True
        current = await require_panel(chat_id, telegram_id)
        if current is None:
            return True
        if len(parts) == 2 and parts[1].isdigit():
            target_id = int(parts[1])
            await offload(set_state, telegram_id, 'admin', current, {})
            if target_id == OWNER_ID:
                await send_message(chat_id, 'دسترسی مالک اصلی قابل حذف نیست.', await offload(admin_rows, telegram_id))
            elif await offload(remove_assignment, target_id, current):
                await send_message(chat_id, f'اختصاص پنل {panel_name(current)} از کاربر {target_id} حذف شد.', await offload(admin_rows, telegram_id))
            else:
                await send_message(chat_id, 'این کاربر در پنل انتخاب\u200cشده اختصاصی ندارد.', await offload(admin_rows, telegram_id))
        elif len(parts) == 1:
            await begin_remove(chat_id, telegram_id)
        else:
            await offload(set_state, telegram_id, 'admin', current, {})
            await send_message(chat_id, 'نحوهٔ استفاده: /unassign TELEGRAM_ID (برای پنل انتخاب\u200cشده)', await offload(admin_rows, telegram_id))
        return True
    if command == '/assignments':
        record = await offload(user_record, telegram_id)
        if record and record['role'] in {'owner', 'admin'}:
            current = await require_panel(chat_id, telegram_id)
            if current is not None:
                is_owner = record['role'] == 'owner'
                await offload(set_state, telegram_id, 'admin' if is_owner else 'main', current, {})
                await send_message(chat_id, await offload(assignment_report, telegram_id, current), await offload(admin_rows, telegram_id) if is_owner else await offload(main_rows, telegram_id))
        return True
    return False


async def handle_user_callback(callback: dict[str, Any], callback_id: str, telegram_id: int, chat_id: int, data: str) -> None:
    parts = data.split('|')
    if len(parts) != 4 or parts[1] not in PANELS:
        await answer_callback(callback_id, 'درخواست کاربر نامعتبر است')
        return
    panel_key = parts[1]
    user_id = optional_integer(parts[2])
    action = parts[3]
    if user_id is None:
        await answer_callback(callback_id, 'شناسهٔ کاربر نامعتبر است')
        return
    current = await offload(selected_panel, telegram_id)
    if current != panel_key:
        await answer_callback(callback_id, 'ابتدا همین پنل را انتخاب کنید')
        return
    allowed = {'overview', 'identity', 'status', 'usage', 'connection', 'proxy', 'admin', 'search', 'back', 'main'}
    if action not in allowed:
        await answer_callback(callback_id, 'بخش کاربر ناشناخته است')
        return
    if action == 'main':
        await answer_callback(callback_id)
        await clear_inline_keyboard(callback)
        await send_main(chat_id, telegram_id)
        return
    if action in {'search', 'back'}:
        await answer_callback(callback_id)
        await clear_inline_keyboard(callback)
        await begin_user_search(chat_id, telegram_id)
        return
    await answer_callback(callback_id, 'در حال دریافت اطلاعات…')
    await callback_loading(callback, chat_id)
    result = await offload(user_by_id, panel_key, user_id)
    if result is None:
        await answer_callback(callback_id, 'کاربر پیدا نشد')
        await send_message(chat_id, 'کاربر پیدا نشد.')
        return
    await answer_callback(callback_id, 'در حال دریافت اطلاعات…')
    try:
        message = callback.get('message') or {}
        message_id = integer(message.get('message_id'))
        if action == 'overview':
            text = user_menu_text(result)
            rows = user_menu_rows(result)
        else:
            text = user_detail_text(result, action)
            rows = user_detail_rows(result, action)
        if message_id:
            await edit_message(chat_id, message_id, text, rows)
        else:
            await send_message(chat_id, text, inline_rows=rows)
        record = await offload(user_record, telegram_id)
        try:
            previous_data = json.loads(record['state_data'] or '{}') if record else {}
        except (TypeError, ValueError):
            previous_data = {}
        query = str(previous_data.get('query') or result.get('username') or '')
        await offload(set_state, telegram_id, 'lookup', panel_key, {'query': query, 'user_id': user_id, 'section': action})
    except Exception as exc:
        log(f'User detail callback failed for {panel_key}/{user_id}/{action}: {exc}')
        await offload(set_state, telegram_id, 'lookup', panel_key, {})
        await send_message(chat_id, 'فعلاً نمایش اطلاعات کاربر ممکن نیست.', [[BTN_BACK]])


async def handle_stats_callback(callback: dict[str, Any], callback_id: str, telegram_id: int, chat_id: int, data: str) -> None:
    parts = data.split('|')
    if len(parts) != 3 or parts[2] not in PANELS:
        await answer_callback(callback_id, 'درخواست آمار نامعتبر است')
        return
    action, panel_key = (parts[1], parts[2])
    current = await offload(selected_panel, telegram_id)
    if current != panel_key:
        await answer_callback(callback_id, 'ابتدا همین پنل را انتخاب کنید')
        return
    allowed = {'overview', 'panel', 'users', 'usage', 'statuses', 'nodes', 'traffic', 'admins', 'server', 'refresh', 'main'}
    if action not in allowed:
        await answer_callback(callback_id, 'بخش آمار ناشناخته است')
        return
    if action == 'main':
        await answer_callback(callback_id)
        await clear_inline_keyboard(callback)
        await send_main(chat_id, telegram_id)
        return
    await answer_callback(callback_id, 'در حال بروزرسانی آمار…' if action == 'refresh' else 'در حال دریافت…')
    await callback_loading(callback, chat_id)
    try:
        snapshot = await offload(stats_snapshot, panel_key)
        message = callback.get('message') or {}
        message_id = integer(message.get('message_id'))
        if action in {'overview', 'refresh'}:
            text = stats_overview_text(panel_key)
            rows = stats_overview_rows(panel_key, snapshot)
        else:
            text = stats_detail_text(panel_key, snapshot, action)
            rows = stats_detail_rows(panel_key, action)
        if message_id:
            await edit_message(chat_id, message_id, text, rows)
        else:
            await send_message(chat_id, text, inline_rows=rows)
        await offload(set_state, telegram_id, 'stats', panel_key, {'section': action})
    except Exception as exc:
        log(f'Stats callback failed for {panel_key}/{action}: {exc}')
        await offload(set_state, telegram_id, 'main', panel_key, {})
        await send_message(chat_id, f'فعلاً دریافت آمار پنل {panel_name(panel_key)} ممکن نیست.', await offload(main_rows, telegram_id))


async def handle_callback(callback: dict[str, Any]) -> None:
    callback_id = str(callback.get('id') or '')
    sender = callback.get('from') or {}
    telegram_id = integer(sender.get('id'))
    message = callback.get('message') or {}
    chat_id = integer((message.get('chat') or {}).get('id'))
    data = str(callback.get('data') or '')
    if not callback_id or not telegram_id or (not chat_id):
        return
    await offload(upsert_user, telegram_id, sender.get('username', ''), sender.get('first_name', ''))
    if data.startswith('user|'):
        await handle_user_callback(callback, callback_id, telegram_id, chat_id, data)
        return
    if data.startswith('stats|'):
        await handle_stats_callback(callback, callback_id, telegram_id, chat_id, data)
        return
    if not data.startswith('admin_overview|'):
        await answer_callback(callback_id, 'عملیات ناشناخته')
        return
    parts = data.split('|')
    if len(parts) not in {3, 4, 5} or parts[1] not in PANELS:
        await answer_callback(callback_id, 'درخواست نمای کلی نامعتبر است')
        return
    panel_key = parts[1]
    admin_id = optional_integer(parts[2])
    if admin_id is None:
        await answer_callback(callback_id, 'شناسهٔ ادمین نامعتبر است')
        return
    raw_user_id = optional_integer(parts[3]) if len(parts) >= 4 else None
    user_id = raw_user_id if raw_user_id not in {None, 0} else None
    if len(parts) >= 4 and raw_user_id is None:
        await answer_callback(callback_id, 'شناسهٔ کاربر نامعتبر است')
        return
    action = parts[4] if len(parts) == 5 else 'overview'
    allowed = {'overview', 'refresh', 'identity', 'users', 'statuses', 'usage', 'panel', 'back', 'main'}
    if action not in allowed:
        await answer_callback(callback_id, 'بخش نمای ادمین نامعتبر است')
        return
    current = await offload(selected_panel, telegram_id)
    if current != panel_key:
        await answer_callback(callback_id, 'ابتدا همین پنل را انتخاب کنید')
        return
    if action == 'main':
        await answer_callback(callback_id)
        await clear_inline_keyboard(callback)
        await offload(set_state, telegram_id, 'main', panel_key, {})
        await send_main(chat_id, telegram_id)
        return
    if action == 'back' and user_id is not None:
        await answer_callback(callback_id)
        await callback_loading(callback, chat_id)
        result = await offload(user_by_id, panel_key, user_id)
        if result is None:
            await offload(set_state, telegram_id, 'lookup', panel_key, {})
            await send_message(chat_id, 'اطلاعات کاربر دیگر در دسترس نیست. دوباره جستجو کنید.', [[BTN_BACK]])
            return
        callback_message_id = integer(message.get('message_id'))
        if callback_message_id:
            await edit_message(chat_id, callback_message_id, user_menu_text(result), user_menu_rows(result))
        else:
            await send_message(chat_id, user_menu_text(result), inline_rows=user_menu_rows(result))
        await offload(set_state, telegram_id, 'lookup', panel_key, {'user_id': user_id, 'section': 'overview'})
        return
    await answer_callback(callback_id, 'در حال بروزرسانی…' if action == 'refresh' else 'در حال دریافت…')
    await callback_loading(callback, chat_id)
    try:
        overview = await offload(admin_overview, panel_key, admin_id)
        if user_id is not None:
            section = 'overview' if action == 'refresh' else action
            text = admin_overview_text(overview) if section == 'overview' else admin_detail_text(overview, section)
            rows = admin_overview_rows(overview, user_id) if section == 'overview' else admin_detail_rows(overview, section, user_id)
            message_id = integer(message.get('message_id'))
            if message_id:
                await edit_message(chat_id, message_id, text, rows)
            else:
                await send_message(chat_id, text, inline_rows=rows)
            record = await offload(user_record, telegram_id)
            try:
                previous_data = json.loads(record['state_data'] or '{}') if record else {}
            except (TypeError, ValueError):
                previous_data = {}
            await offload(set_state, telegram_id, 'lookup', panel_key, {'query': str(previous_data.get('query') or ''), 'user_id': user_id, 'section': f'admin_{section}'})
        else:
            await offload(set_state, telegram_id, 'admin_overview', panel_key, {'admin_id': admin_id})
            section = 'overview' if action == 'refresh' else action
            text = admin_overview_text(overview) if section == 'overview' else admin_detail_text(overview, section)
            rows = admin_overview_rows(overview) if section == 'overview' else admin_detail_rows(overview, section)
            message_id = integer(message.get('message_id'))
            if message_id:
                await edit_message(chat_id, message_id, text, rows)
            else:
                await send_message(chat_id, text, inline_rows=rows)
    except LookupError:
        if user_id is not None:
            await offload(set_state, telegram_id, 'lookup', panel_key, {})
            await send_message(chat_id, f'ادمین {admin_id} در پنل {panel_name(panel_key)} پیدا نشد.', [[BTN_BACK]])
        else:
            await offload(set_state, telegram_id, 'main', panel_key, {})
            await send_message(chat_id, f'ادمین {admin_id} در پنل {panel_name(panel_key)} پیدا نشد.', await offload(main_rows, telegram_id))
    except Exception as exc:
        log(f'Admin overview failed for {panel_key}/{admin_id}: {exc}')
        if user_id is not None:
            await offload(set_state, telegram_id, 'lookup', panel_key, {})
            await send_message(chat_id, f'فعلاً دریافت نمای کلی ادمین پنل {panel_name(panel_key)} ممکن نیست.', [[BTN_BACK]])
        else:
            await offload(set_state, telegram_id, 'main', panel_key, {})
            await send_message(chat_id, f'فعلاً دریافت نمای کلی ادمین پنل {panel_name(panel_key)} ممکن نیست.', await offload(main_rows, telegram_id))


async def handle_update(update: dict[str, Any]) -> None:
    callback = update.get('callback_query')
    if callback:
        await handle_callback(callback)
        return
    message = update.get('message') or {}
    text = (message.get('text') or '').strip()
    if not text:
        return
    sender = message.get('from') or {}
    telegram_id = integer(sender.get('id'))
    chat_id = integer((message.get('chat') or {}).get('id'))
    if not telegram_id or not chat_id:
        return
    await offload(upsert_user, telegram_id, sender.get('username', ''), sender.get('first_name', ''))
    record = await offload(user_record, telegram_id)
    state = str(record['state']) if record else 'main'
    try:
        state_data = json.loads(record['state_data'] or '{}') if record else {}
    except (TypeError, ValueError):
        state_data = {}
    if await handle_command(chat_id, telegram_id, text):
        return
    authorized = bool(record and record['role'] in {'owner', 'admin'}) or bool(await offload(assigned_panels, telegram_id))
    if not authorized:
        log(f'Ignored message from unauthorized Telegram user {telegram_id}')
        return
    if await handle_state(chat_id, telegram_id, text, state, state_data):
        return
    if text == BTN_STATS:
        await show_stats(chat_id, telegram_id)
    elif text == BTN_PANELS:
        await send_panels(chat_id, telegram_id)
    elif text == BTN_FIND_USER:
        await begin_user_search(chat_id, telegram_id)
    elif text == BTN_ADMIN:
        await send_admin_menu(chat_id, telegram_id)
    elif text == BTN_BACK_PANELS:
        await send_panels(chat_id, telegram_id)
    elif state == 'panels':
        panel_key = panel_from_button(text)
        if panel_key:
            await send_panel_menu(chat_id, telegram_id, panel_key)
        else:
            await send_panels(chat_id, telegram_id)
    elif state == 'admin':
        if text == BTN_ASSIGN:
            await begin_assign(chat_id, telegram_id)
        elif text == BTN_REMOVE:
            await begin_remove(chat_id, telegram_id)
        elif text == BTN_ASSIGNMENTS:
            await send_message(chat_id, await offload(assignment_report, telegram_id, await offload(selected_panel, telegram_id)), await offload(admin_rows, telegram_id))
        else:
            await send_admin_menu(chat_id, telegram_id)
    elif state == 'panel' and text == BTN_STATS:
        await show_stats(chat_id, telegram_id)
    else:
        await send_main(chat_id, telegram_id)


def claim_webhook_update(update_id: int) -> bool:
    """Claim an update ID once so Telegram retries cannot duplicate work."""
    with db_connect() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("SELECT value FROM bot_meta WHERE key='last_webhook_update_id'").fetchone()
        previous = optional_integer(row[0]) if row else None
        if previous is not None and update_id <= previous:
            return False
        connection.execute(
            "INSERT INTO bot_meta(key,value) VALUES('last_webhook_update_id',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(update_id),),
        )
        return True


def update_sender_id(update: dict[str, Any]) -> int:
    payload = update.get("callback_query") or update.get("message") or {}
    return integer((payload.get("from") or {}).get("id"))


ASYNC_USER_LOCKS = {}
PENDING_REFRESHES = set()
UPDATE_TASKS = set()
UPDATE_SLOTS = None


def claim_async_update(update_id):
    # IDs can arrive out of order across parallel webhook connections.
    with db_connect() as db:
        cursor = db.execute("INSERT OR IGNORE INTO processed_updates VALUES (?, extract(epoch from now())::bigint)", (update_id,))
        claimed = cursor.rowcount == 1
        return claimed


async def process_webhook_update(update):
    LOADING_STATE.message = None
    LOADING_STATE.acknowledged = None
    user_id = update_sender_id(update)
    lock, refs = ASYNC_USER_LOCKS.setdefault(user_id, [asyncio.Lock(), 0])
    ASYNC_USER_LOCKS[user_id][1] += 1
    callback = update.get('callback_query') or {}
    data = str(callback.get('data') or '')
    duplicate_key = (user_id, (callback.get('message') or {}).get('message_id'), data) if 'refresh' in data else None
    text = str((update.get('message') or {}).get('text') or '').strip()
    if not callback and (text == BTN_STATS or text.split('@', 1)[0] == '/stats'):
        duplicate_key = (user_id, 'normal-stats')
    owns_refresh = False
    try:
        update_id = optional_integer(update.get('update_id'))
        if update_id is not None and not await offload(claim_async_update, update_id):
            return
        callback_id = str((update.get('callback_query') or {}).get('id') or '')
        if callback_id:
            await answer_callback(callback_id)
            LOADING_STATE.acknowledged = callback_id
        if duplicate_key:
            if duplicate_key in PENDING_REFRESHES:
                return
            PENDING_REFRESHES.add(duplicate_key)
            owns_refresh = True
        async with lock:
            async with UPDATE_SLOTS:
                await handle_update(update)
    except Exception as exc:
        log(f"Async update failed: {type(exc).__name__}: {exc}")
    finally:
        if owns_refresh:
            PENDING_REFRESHES.discard(duplicate_key)
        pending = LOADING_STATE.message
        if pending:
            try:
                await edit_message(*pending, 'دریافت اطلاعات کامل نشد. لطفاً دوباره تلاش کنید.', [])
            except Exception:
                pass
        LOADING_STATE.message = None
        LOADING_STATE.acknowledged = None
        ASYNC_USER_LOCKS[user_id][1] -= 1
        if ASYNC_USER_LOCKS[user_id][1] == 0:
            del ASYNC_USER_LOCKS[user_id]


async def webhook_connection(reader, writer):
    async def reply(code, body):
        writer.write(f'HTTP/1.1 {code} Response\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {len(body)}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n'.encode() + body)
        await writer.drain()
    try:
        raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 10)
        lines = raw.decode('iso-8859-1').split('\r\n')
        method, target, version = lines[0].split()
        headers = {}
        for line in lines[1:]:
            if not line:
                continue
            key, value = line.split(':', 1)
            key = key.lower()
            if key in headers:
                raise ValueError('duplicate header')
            headers[key] = value.strip()
        path = urllib.parse.urlsplit(target).path
        if method == 'GET' and path == '/healthz':
            await reply(200, b'ok\n'); return
        if method != 'POST' or path != WEBHOOK_PATH:
            await reply(404, b'not found\n'); return
        if not WEBHOOK_SECRET or not hmac.compare_digest(headers.get('x-telegram-bot-api-secret-token', ''), WEBHOOK_SECRET):
            await reply(403, b'forbidden\n'); return
        if 'transfer-encoding' in headers:
            await reply(400, b'content-length required\n'); return
        length = int(headers.get('content-length', '0'))
        if not 0 < length <= 2 * 1024 * 1024:
            await reply(413, b'invalid body size\n'); return
        update = json.loads(await asyncio.wait_for(reader.readexactly(length), 15))
        if not isinstance(update, dict):
            raise ValueError('invalid update')
        if len(UPDATE_TASKS) >= 512:
            await reply(503, b'busy; retry\n'); return
        task = asyncio.create_task(process_webhook_update(update))
        UPDATE_TASKS.add(task)
        task.add_done_callback(UPDATE_TASKS.discard)
        await reply(200, b'ok\n')
    except (ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        try:
            await reply(400, b'invalid request\n')
        except Exception:
            pass
    except (ConnectionError, OSError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass


async def async_main():
    global UPDATE_SLOTS
    webhook_url = urllib.parse.urlsplit(WEBHOOK_PUBLIC_URL)
    local_http = (BOT_API_BASE != CLOUD_API_BASE and webhook_url.scheme == 'http'
                  and is_loopback(webhook_url.hostname) and webhook_url.port is not None
                  and webhook_url.path == WEBHOOK_PATH)
    local_ip = '127.0.0.1' if webhook_url.hostname == 'localhost' else webhook_url.hostname
    if not BOT_TOKEN or not OWNER_ID or not WEBHOOK_SECRET or not (WEBHOOK_PUBLIC_URL.startswith('https://') or local_http):
        log('Missing or invalid bot/webhook configuration')
        return 2
    # Blocking stdlib adapters are bounded; coroutine menu handlers never wait
    # synchronously on HTTPS, subprocesses, or SQLite.
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=32, thread_name_prefix='bot-io'))
    UPDATE_SLOTS = asyncio.Semaphore(32)
    with db_connect():
        pass
    async def maintain_updates():
        def prune():
            with db_connect() as db:
                db.execute("DELETE FROM processed_updates WHERE created_at < extract(epoch from now())::bigint - 172800")
        while True:
            await offload(prune)
            await asyncio.sleep(3600)
    maintenance = asyncio.create_task(maintain_updates())
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    identity = await offload(telegram_call, 'getMe', timeout=20)
    server = await asyncio.start_server(webhook_connection, WEBHOOK_HOST, WEBHOOK_PORT, limit=16384)
    async with server:
        await offload(telegram_call, 'setWebhook', {
            'url': WEBHOOK_PUBLIC_URL, 'secret_token': WEBHOOK_SECRET,
            'allowed_updates': '["message","callback_query"]',
            'ip_address': local_ip if local_http else os.environ.get('PANEL_BOT_PUBLIC_IP', ''),
            'max_connections': '100', 'drop_pending_updates': 'false',
        }, timeout=30)
        log(f"Async webhook active for @{identity.get('username')} at {WEBHOOK_PUBLIC_URL}")
        await stop.wait()
        maintenance.cancel()
        server.close()
        await server.wait_closed()
        if UPDATE_TASKS:
            done, pending = await asyncio.wait(list(UPDATE_TASKS), timeout=10)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
    return 0


def main():
    return asyncio.run(async_main())


if __name__ == '__main__':
    raise SystemExit(main())
