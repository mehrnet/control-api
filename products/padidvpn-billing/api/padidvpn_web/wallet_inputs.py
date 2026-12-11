"""Track wallet input prompts by account and Telegram reply message."""
import hashlib
import json
import time


def initialize(db):
    db.execute('''CREATE TABLE IF NOT EXISTS dashboard_wallet_prompts (
        telegram_id INTEGER PRIMARY KEY, customer_id TEXT NOT NULL, message_id INTEGER NOT NULL,
        kind TEXT NOT NULL, recipient TEXT, expires_at INTEGER NOT NULL)''')


def account_key(account):
    return hashlib.sha256(account.encode()).hexdigest()[:16]


def ask(bot, uid, account, kind, text, recipient=None, *, parse_mode=None):
    params = {'chat_id': str(uid), 'text': text, 'reply_markup': json.dumps({'force_reply': True})}
    if parse_mode:
        params['parse_mode'] = parse_mode
    response = bot.telegram_call('sendMessage', params, timeout=15)
    with bot.db_connect() as db:
        db.execute('''INSERT INTO dashboard_wallet_prompts VALUES (?,?,?,?,?,?)
            ON CONFLICT(telegram_id) DO UPDATE SET customer_id=excluded.customer_id,
            message_id=excluded.message_id,kind=excluded.kind,recipient=excluded.recipient,expires_at=excluded.expires_at''',
            (uid,account,response['message_id'],kind,recipient,int(time.time())+600))


def lookup(bot, uid, message_id):
    with bot.db_connect() as db:
        row = db.execute('SELECT * FROM dashboard_wallet_prompts WHERE telegram_id=? AND message_id=?',
                         (uid,message_id)).fetchone()
        return dict(row) if row else None


def clear(bot, uid, message_id=None):
    with bot.db_connect() as db:
        if message_id is None:
            db.execute('DELETE FROM dashboard_wallet_prompts WHERE telegram_id=?', (uid,))
        else:
            db.execute('DELETE FROM dashboard_wallet_prompts WHERE telegram_id=? AND message_id=?', (uid,message_id))
