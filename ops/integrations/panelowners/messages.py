"""Text commands send new replies; inline navigation reuses messages for ten minutes."""
import json
import asyncio
import uuid
import time
import urllib.error

TTL = 600
MAIN_PHOTO = 'AgACAgQAAxkBAAFXc4pq8Wt4FiBswGp5sGnmuK_KBm4howACkQ9rG8lmkVP41wuM9to1HwEAAwIAA3gAAz0E'
PANEL_PHOTO = 'AgACAgQAAxkBAAFXc5lq8W3hyqoihmaZwhshdv8Iz3k4VwACnA9rG8lmkVM_uJs3cAix0wEAAwIAA3gAAz0E' 


def initialize(bot):
    with bot.db_connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_messages (
            chat_id INTEGER NOT NULL, message_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL, PRIMARY KEY(chat_id,message_id))''')
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_view_state (
            chat_id INTEGER PRIMARY KEY, message_id INTEGER NOT NULL, revision TEXT NOT NULL,
            caption TEXT NOT NULL, markup TEXT NOT NULL)''')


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
        self.locks = {}
        self.pending = {}
        self.tasks = {}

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

    def view(self, chat_id):
        with self.bot.db_connect() as db:
            row = db.execute('SELECT * FROM dashboard_view_state WHERE chat_id=?', (chat_id,)).fetchone()
            return dict(row) if row else None

    def save_view(self, chat_id, message_id, caption, markup):
        receipt = {'chat_id': chat_id, 'message_id': message_id,
                   'revision': uuid.uuid4().hex, 'caption': caption, 'markup': markup}
        with self.bot.db_connect() as db:
            db.execute('''INSERT INTO dashboard_view_state VALUES (?,?,?,?,?)
                ON CONFLICT(chat_id) DO UPDATE SET message_id=excluded.message_id,
                revision=excluded.revision,caption=excluded.caption,markup=excluded.markup''',
                (chat_id, message_id, receipt['revision'], caption, json.dumps(markup, ensure_ascii=False)))
        return receipt

    async def reply(self, chat_id, text, rows=None, callback_message=None, photo=MAIN_PHOTO):
        lock = self.locks.setdefault(chat_id, asyncio.Lock())
        async with lock:
            return await self._reply(chat_id, text, rows, callback_message, photo)

    async def _reply(self, chat_id, text, rows, callback_message, photo):
        now = int(time.time())
        # Telegram photo captions are bounded in UTF-16 code units.
        caption = text.encode('utf-16-le')[:2040].decode('utf-16-le', errors='ignore')
        if caption != text:
            caption += '…'
        current = None
        if callback_message and callback_message.get('date'):
            await self.bot.offload(self.remember, chat_id, callback_message['message_id'], int(callback_message['date']))
            current = await self.bot.offload(self.latest, chat_id)
        markup = self.bot.inline_keyboard(rows or [])
        if current and now - current['created_at'] < TTL:
            try:
                await self.bot.offload(self.bot.telegram_call, 'editMessageMedia', {
                    'chat_id': str(chat_id), 'message_id': str(current['message_id']),
                    'media': json.dumps({'type': 'photo', 'media': photo, 'caption': caption}, ensure_ascii=False),
                    'reply_markup': json.dumps(markup, ensure_ascii=False)}, timeout=15)
                return await self.bot.offload(self.save_view, chat_id, current['message_id'], caption, markup)
            except urllib.error.HTTPError as exc:
                description = error_description(exc)
                if 'message is not modified' in description:
                    return await self.bot.offload(self.save_view, chat_id, current['message_id'], caption, markup)
                if not any(reason in description for reason in [
                    'message to edit not found', "message can't be edited", 'message_id_invalid',
                    'there is no media', 'message is not a media message']):
                    raise
                await self.bot.offload(self.forget, chat_id, current['message_id'])
        result = await self.bot.offload(self.bot.telegram_call, 'sendPhoto', {
            'chat_id': str(chat_id), 'photo': photo, 'caption': caption,
            'reply_markup': json.dumps(markup, ensure_ascii=False)}, timeout=15)
        message_id = int(result['message_id'])
        await self.bot.offload(self.remember, chat_id, message_id, int(result.get('date') or now))
        receipt = await self.bot.offload(self.save_view, chat_id, message_id, caption, markup)
        if callback_message:
            await self.expire(chat_id)
        return receipt

    def schedule_summary(self, receipt, panel, generated_ms):
        if not receipt:
            return
        chat_id = receipt['chat_id']
        self.pending[chat_id] = (receipt, panel, generated_ms)
        if chat_id not in self.tasks:
            self.tasks[chat_id] = asyncio.create_task(self._render_pending(chat_id))

    async def _render_pending(self, chat_id):
        from summary import render, replace_media
        try:
            while chat_id in self.pending:
                receipt, panel, generated_ms = self.pending.pop(chat_id)
                try:
                    png = await self.bot.offload(render, panel, generated_ms)
                    async with self.locks.setdefault(chat_id, asyncio.Lock()):
                        current = await self.bot.offload(self.view, chat_id)
                        if not current or current['revision'] != receipt['revision']:
                            continue
                        user = await self.bot.offload(self.bot.user_record, chat_id)
                        assigned = await self.bot.offload(self.bot.assigned_panels, chat_id)
                        if not (user and user['role'] == 'owner') and panel['panel_id'] not in assigned:
                            continue
                        # Preserve the exact visible caption and keyboard while changing photo bytes.
                        await self.bot.offload(replace_media, self.bot, receipt, png)
                except Exception as exc:
                    self.bot.log('Panel media replacement deferred: ' + type(exc).__name__)
        finally:
            self.tasks.pop(chat_id, None)

    async def close(self):
        self.pending.clear()
        if self.tasks:
            tasks = list(self.tasks.values())
            done, pending = await asyncio.wait(tasks, timeout=10)
            for task in pending:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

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

