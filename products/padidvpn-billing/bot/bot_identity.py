"""Keep Telegram interaction state local to a bot in the shared SQLite database."""
import ast
import importlib.util
import re
from pathlib import Path

TRANSPORT = Path('/opt/padidvpn/bot/panel_telegram_bot.py')
SECONDARY_TOKEN_PATH = Path('/etc/padidvpn/bot-secondary.token')
BOT_STATE = re.compile(r'\b(?:bot_meta|processed_updates|processed_updates_created|'
                       r'dashboard_messages|dashboard_view_state|'
                       r'dashboard_wallet_prompts)\b')


def load_transport(path=TRANSPORT):
    spec = importlib.util.spec_from_file_location('transport', path)
    bot = importlib.util.module_from_spec(spec)
    tree = ast.parse(path.read_text(), filename=str(path))
    # Skip the retired transport's eager panel database credential loader.
    tree.body = [node for node in tree.body if not (
        isinstance(node, ast.Assign) and any(isinstance(target, ast.Name)
        and target.id == 'PANEL_DATABASE_CONFIGS' for target in node.targets))]
    exec(compile(tree, str(path), 'exec'), bot.__dict__)
    return bot


def is_owner(bot, uid, record):
    if hasattr(bot, 'OWNER_ID'):
        return uid == bot.OWNER_ID
    return bool(record and record['role'] == 'owner')


def configure_secondary(bot):
    bot_key = bot.BOT_TOKEN.partition(':')[0]
    if not bot_key.isascii() or not bot_key.isdecimal() or bot.OWNER_ID <= 0:
        raise ValueError('Invalid secondary Telegram identity')
    bot.identity_key = bot_key
    bot.seed_identities = lambda db: None
    prefix = f'tg{bot_key}_'

    def scope(statement):
        return BOT_STATE.sub(lambda token: prefix + token[0], statement)

    class SecondaryStateConnection(bot.StateConnection):
        def execute(self, sql, parameters=()):
            return super().execute(scope(sql), parameters)

        def executemany(self, sql, parameters):
            return super().executemany(scope(sql), parameters)

        def executescript(self, sql):
            return super().executescript(scope(sql))

    bot.StateConnection = SecondaryStateConnection
    initialize_database = bot.initialize_database

    def initialize():
        db = initialize_database()
        try:
            db.executescript(scope("""
                CREATE TABLE IF NOT EXISTS bot_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS processed_updates (id BIGINT PRIMARY KEY, created_at BIGINT NOT NULL);
                CREATE INDEX IF NOT EXISTS processed_updates_created ON processed_updates(created_at);
            """))
        except Exception:
            db.close()
            raise
        return db

    bot.initialize_database = initialize


def initialize_activity(bot):
    with bot.db_connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS dashboard_bot_activity (
            telegram_id BIGINT PRIMARY KEY, bot_key TEXT NOT NULL)""")


def record_activity(bot, uid):
    if not hasattr(bot, 'identity_key'):
        return
    with bot.db_connect() as db:
        current = db.execute('SELECT bot_key FROM dashboard_bot_activity WHERE telegram_id=?', (uid,)).fetchone()
        if not current or current[0] != bot.identity_key:
            db.execute("""INSERT INTO dashboard_bot_activity VALUES (?,?)
                ON CONFLICT(telegram_id) DO UPDATE SET bot_key=excluded.bot_key""", (uid, bot.identity_key))


def secondary_is_preferred(bot, uid):
    secondary = getattr(bot, 'secondary', None)
    if secondary is None:
        return False
    with bot.db_connect() as db:
        activity = db.execute('SELECT bot_key FROM dashboard_bot_activity WHERE telegram_id=?', (uid,)).fetchone()
        return bool(activity and activity[0] == secondary.identity_key)
