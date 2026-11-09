"""Text commands send new replies; inline navigation reuses messages for ten minutes."""
import json
import asyncio
import uuid
import time
import urllib.error

TTL = 600
MAIN_PHOTO = 'AgACAgQAAxkBAAFXc4pq8Wt4FiBswGp5sGnmuK_KBm4howACkQ9rG8lmkVP41wuM9to1HwEAAwIAA3gAAz0E'


def initialize(bot):
    with bot.db_connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_messages (
            chat_id INTEGER NOT NULL, message_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL, PRIMARY KEY(chat_id,message_id))''')
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_view_state (
            chat_id INTEGER PRIMARY KEY, message_id INTEGER NOT NULL, revision TEXT NOT NULL,
            caption TEXT NOT NULL, markup TEXT NOT NULL)''')
        columns = {r[1] for r in db.execute('PRAGMA table_info(dashboard_view_state)')}
        if 'photo_key' not in columns:
            db.execute('ALTER TABLE dashboard_view_state ADD COLUMN photo_key TEXT')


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

    def save_view(self, chat_id, message_id, caption, markup, photo_key=None):
        receipt = {'chat_id': chat_id, 'message_id': message_id,
                   'revision': uuid.uuid4().hex, 'caption': caption, 'markup': markup, 'photo_key': photo_key}
        with self.bot.db_connect() as db:
            db.execute('''INSERT INTO dashboard_view_state (chat_id,message_id,revision,caption,markup,photo_key) VALUES (?,?,?,?,?,?)
                ON CONFLICT(chat_id) DO UPDATE SET message_id=excluded.message_id,
                revision=excluded.revision,caption=excluded.caption,markup=excluded.markup,photo_key=excluded.photo_key''',
                (chat_id, message_id, receipt['revision'], caption, json.dumps(markup, ensure_ascii=False), photo_key))
        return receipt

    async def _call(self, method, values):
        try:
            return await self.bot.offload(self.bot.telegram_call, method, values, timeout=15)
        except urllib.error.HTTPError as exc:
            description = error_description(exc)
            if 'message is not modified' in description:
                return None
            raise

    async def _panel_media(self, receipt, panel, generated_ms):
        from summary import render, replace_media
        try:
            png = await self.bot.offload(render, panel, generated_ms)
            user = await self.bot.offload(self.bot.user_record, receipt['chat_id'])
            assigned = await self.bot.offload(self.bot.assigned_panels, receipt['chat_id'])
            if not (user and user['role'] == 'owner') and panel['panel_id'] not in assigned:
                return None
            await self.bot.offload(replace_media, self.bot, receipt, png)
            return 'panel:' + panel['panel_id']
        except Exception as exc:
            self.bot.log('Panel image update deferred: ' + type(exc).__name__)
            return None

    async def reply(self, chat_id, text, rows=None, callback_message=None, panel=None, generated_ms=None):
        async with self.locks.setdefault(chat_id, asyncio.Lock()):
            return await self._reply(chat_id, text, rows, callback_message, panel, generated_ms)

    async def _reply(self, chat_id, text, rows, callback_message, panel, generated_ms):
        now = int(time.time())
        caption = text.encode('utf-16-le')[:2040].decode('utf-16-le', errors='ignore')
        if caption != text:
            caption += '…'
        current = None
        if callback_message and callback_message.get('date'):
            await self.bot.offload(self.remember, chat_id, callback_message['message_id'], int(callback_message['date']))
            current = await self.bot.offload(self.latest, chat_id)
        markup = self.bot.inline_keyboard(rows or [])
        previous = await self.bot.offload(self.view, chat_id)
        if current and now - current['created_at'] < TTL:
            message_id = current['message_id']
            photo_key = previous.get('photo_key') if previous and previous['message_id'] == message_id else None
            receipt = await self.bot.offload(self.save_view, chat_id, message_id, caption, markup, photo_key)
            values = {'chat_id': str(chat_id), 'message_id': str(message_id)}
            caption_request = self._call('editMessageCaption', {
                **values, 'caption': caption, 'reply_markup': json.dumps(markup, ensure_ascii=False)})
            if panel:
                # Caption goes out immediately; fresh render + media upload run
                # alongside it. Both carry identical caption/buttons, so either
                # completion order yields the same view. The chat lock prevents
                # a subsequent navigation from overtaking either request.
                results = await asyncio.gather(caption_request,
                    self._panel_media(receipt, panel, generated_ms), return_exceptions=True)
                if results[1] and not isinstance(results[1], Exception):
                    await self.bot.offload(self.save_view, chat_id, message_id, caption, markup, results[1])
                if isinstance(results[0], Exception):
                    raise results[0]
            elif photo_key == MAIN_PHOTO:
                await caption_request
            else:
                media_request = self._call('editMessageMedia', {
                    **values, 'media': json.dumps({'type': 'photo', 'media': MAIN_PHOTO, 'caption': caption}, ensure_ascii=False),
                    'reply_markup': json.dumps(markup, ensure_ascii=False)})
                results = await asyncio.gather(caption_request, media_request, return_exceptions=True)
                if not isinstance(results[1], Exception):
                    await self.bot.offload(self.save_view, chat_id, message_id, caption, markup, MAIN_PHOTO)
                for result in results:
                    if isinstance(result, Exception):
                        raise result
            return receipt
        result = await self._call('sendPhoto', {
            'chat_id': str(chat_id), 'photo': MAIN_PHOTO, 'caption': caption,
            'reply_markup': json.dumps(markup, ensure_ascii=False)})
        message_id = int(result['message_id'])
        await self.bot.offload(self.remember, chat_id, message_id, int(result.get('date') or now))
        receipt = await self.bot.offload(self.save_view, chat_id, message_id, caption, markup, MAIN_PHOTO)
        if panel:
            photo_key = await self._panel_media(receipt, panel, generated_ms)
            if photo_key:
                receipt = await self.bot.offload(self.save_view, chat_id, message_id, caption, markup, photo_key)
        if callback_message:
            await self.expire(chat_id)
        return receipt

    async def close(self):
        # Navigation calls are drained by the existing webhook transport.
        pass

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

