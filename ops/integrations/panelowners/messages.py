"""One persistent editable dashboard per private chat; expiry uses original age."""
import asyncio
import json
import time
import urllib.error

TTL = 600


def initialize(bot):
    with bot.db_connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_messages (
            chat_id INTEGER NOT NULL, message_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL, PRIMARY KEY(chat_id,message_id))''')


def error_description(exc):
    if not isinstance(exc, urllib.error.HTTPError):
        return ''
    try:
        return str(json.loads(exc.read()).get('description', '')).lower()
    except (ValueError, OSError):
        return ''


class Messages:
    def __init__(self, bot):
        self.bot = bot

    def latest(self, chat_id):
        with self.bot.db_connect() as db:
            row = db.execute('''SELECT message_id,created_at FROM dashboard_messages
                WHERE chat_id=? ORDER BY message_id DESC LIMIT 1''', (chat_id,)).fetchone()
            return dict(row) if row else None

    def remember(self, chat_id, message_id, created_at):
        with self.bot.db_connect() as db:
            db.execute('INSERT OR IGNORE INTO dashboard_messages VALUES (?,?,?)',
                       (chat_id, message_id, created_at))

    def forget(self, chat_id, message_id):
        with self.bot.db_connect() as db:
            db.execute('DELETE FROM dashboard_messages WHERE chat_id=? AND message_id=?',
                       (chat_id, message_id))

    async def reply(self, chat_id, text, rows=None, callback_message=None):
        now = int(time.time())
        current = await self.bot.offload(self.latest, chat_id)
        if callback_message and callback_message.get('date'):
            # Adopt pre-migration messages too, retaining the real Telegram age.
            await self.bot.offload(self.remember, chat_id, callback_message['message_id'], int(callback_message['date']))
            current = await self.bot.offload(self.latest, chat_id)
        markup = self.bot.inline_keyboard(rows or [])
        if current and now - current['created_at'] < TTL:
            try:
                await self.bot.offload(self.bot.telegram_call, 'editMessageText', {
                    'chat_id': str(chat_id), 'message_id': str(current['message_id']),
                    'text': text, 'reply_markup': json.dumps(markup, ensure_ascii=False),
                    'disable_web_page_preview': 'true'}, timeout=15)
                return
            except urllib.error.HTTPError as exc:
                description = error_description(exc)
                if 'message is not modified' in description:
                    return
                if not any(reason in description for reason in [
                    'message to edit not found', "message can't be edited", 'message_id_invalid']):
                    raise
                await self.bot.offload(self.forget, chat_id, current['message_id'])
        result = await self.bot.offload(self.bot.telegram_call, 'sendMessage', {
            'chat_id': str(chat_id), 'text': text,
            'reply_markup': json.dumps(markup, ensure_ascii=False),
            'disable_web_page_preview': 'true'}, timeout=15)
        await self.bot.offload(self.remember, chat_id, int(result['message_id']), int(result.get('date') or now))
        # Only messages whose original send time has passed ten minutes qualify.
        await self.expire(chat_id)

    async def expire(self, chat_id=None):
        now = int(time.time())
        with self.bot.db_connect() as db:
            query = 'SELECT chat_id,message_id FROM dashboard_messages WHERE created_at<=?'
            params = [now - TTL]
            if chat_id is not None:
                query += ' AND chat_id=?'
                params.append(chat_id)
            rows = [dict(row) for row in db.execute(query, params)]
        for row in rows:
            try:
                await self.bot.offload(self.bot.telegram_call, 'deleteMessage', row, timeout=10)
            except urllib.error.HTTPError as exc:
                description = error_description(exc)
                if not any(reason in description for reason in ['message to delete not found', "message can't be deleted"]):
                    continue
            except (OSError, TimeoutError):
                continue
            await self.bot.offload(self.forget, row['chat_id'], row['message_id'])

    async def timer(self):
        while True:
            try:
                await self.expire()
            except Exception as exc:
                self.bot.log('Dashboard expiry deferred: ' + type(exc).__name__)
            await asyncio.sleep(30)
