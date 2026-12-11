"""Reveal a VPN key through the requesting user's private Telegram chat."""
from contextlib import closing
from hashlib import sha256
from hmac import compare_digest
import json
import os
from pathlib import Path
import re

from webdb import connect as web_connect

BUTTON = ('کلید API', 'settings:vpn-key')
KEY_PATTERN = re.compile(r'[0-9a-z]{6,12}:[0-9A-Za-z]{43}')


def enabled():
    return bool(os.environ.get('PANEL_BOT_VPN_CREDENTIALS_FILE'))


def read_key(uid, customer_id):
    export_path = os.environ.get('PANEL_BOT_VPN_CREDENTIALS_FILE')
    if not export_path:
        return None
    try:
        with web_connect() as db:
            link = db.execute('''SELECT a.id,a.token_hash FROM telegram_links l
                    JOIN accounts a ON a.id=l.account_id
                    WHERE l.telegram_id=? AND a.customer_ref=?''', (str(uid), customer_id)).fetchone()
        if link is None:
            return None
        entries = json.loads(Path(export_path).read_text(encoding='utf-8'))
        for entry in entries:
            if entry['customer_ref'] != customer_id or entry['account_id'] != link[0]:
                continue
            key = entry.get('credential')
            if (isinstance(key, str) and KEY_PATTERN.fullmatch(key)
                    and compare_digest(sha256(key.encode()).hexdigest(), link[1])):
                return key
    except Exception:
        return None
    return None


def reveal(bot, uid, customer_id):
    if bot.customer_id(uid) != customer_id:
        return False
    key = read_key(uid, customer_id)
    if not key or bot.customer_id(uid) != customer_id:
        return False
    keyboard = [[{'text': 'کپی کلید', 'copy_text': {'text': key}}]]
    try:
        bot.telegram_call('sendMessage', {
            'chat_id': str(uid),
            'text': f'کلید API پدید وی‌پی‌ان\n<code>{key}</code>\n\nورود به حساب: vpn.padid.net',
            'parse_mode': 'HTML',
            'protect_content': 'true',
            'disable_notification': 'true',
            'link_preview_options': '{"is_disabled":true}',
            'reply_markup': json.dumps({'inline_keyboard': keyboard}, ensure_ascii=False),
        }, timeout=10)
    except (OSError, ValueError, RuntimeError):
        return False
    return True
