"""Text commands send new replies; inline navigation reuses messages for ten minutes."""
import json
import asyncio
import uuid
import time
import urllib.error


TTL = 600
MAIN_PHOTO = 'AgACAgQAAxkBAAFXc4pq8Wt4FiBswGp5sGnmuK_KBm4howACkQ9rG8lmkVP41wuM9to1HwEAAwIAA3gAAz0E'


MENU_HELP = {
    'home': 'در «پنل‌های من» می‌توانید مصرف و تمدید پنل‌های حساب را ببینید. در «مالی» می‌توانید موجودی و فاکتورها را ببینید؛ تنظیم یادآورها برای خودتان در «تنظیمات» است.',
    'settings': 'یادآورهای حساب را تنظیم کنید یا دریافت آن‌ها را برای خودتان بی‌صدا کنید.',
    'admin': 'اتصال شمارهٔ کاربری تلگرام به حساب صورتحساب را در این بخش مدیریت کنید.',
    'panels': 'یکی از پنل‌های حساب را برای دیدن مصرف، سرعت و تاریخ تمدید انتخاب کنید.',
    'panel': 'مصرف ثبت‌شده، سرعت، هزینه و تاریخ تمدید این پنل را ببینید. به‌روزرسانی، آخرین آمار منتشرشده را نمایش می‌دهد.',
    'finance': 'موجودی نقدی و هدیهٔ حساب را ببینید. از اینجا می‌توانید شارژ کنید، انتقال دهید، فاکتور بپردازید یا ریزهزینه‌ها را ببینید.',
    'topup': 'برای افزودن موجودی «شارژ جدید» را بزنید. «تاریخچه شارژ» وضعیت پرداخت‌های همین حساب را نمایش می‌دهد.',
    'topup_history': 'شارژهای همین حساب و وضعیت پرداخت هرکدام را ببینید. برای دیدن جزئیات، یک مورد را انتخاب کنید.',
    'amount': 'مبلغ شارژ را به دلار در چت بفرستید. بعد از ثبت مبلغ، ارز و شبکهٔ پرداخت را انتخاب می‌کنید.',
    'currency': 'ارزی را که می‌خواهید با آن پرداخت کنید انتخاب کنید. در مرحلهٔ بعد، شبکهٔ همان ارز را انتخاب می‌کنید.',
    'network': 'شبکهٔ پرداخت را انتخاب کنید. موقع ارسال وجه، همین شبکه را در والت خود انتخاب کنید.',
    'gateway_invoice': 'برای پرداخت، مبلغ دقیق را به والت درج‌شده و روی شبکهٔ مشخص‌شده بفرستید. وضعیت پرداخت در همین فاکتور نمایش داده می‌شود.',
    'transfer': 'مقصد انتقال از موجودی نقدی را انتخاب کنید یا شناسهٔ مشتری را وارد کنید. انتقال‌های انجام‌شده در تاریخچه دیده می‌شوند.',
    'transfer_history': 'انتقال‌های دریافتی و ارسالی این حساب را به ترتیب زمان ببینید. مبلغ هر مورد به ارز همین حساب نمایش داده می‌شود.',
    'transfer_preview': 'مبدأ، مقصد و مبلغ را بررسی کنید. انتقال پس از انتخاب «تایید انتقال» انجام می‌شود.',
    'transfer_done': 'انتقال ثبت شده است. شناسهٔ نمایش‌داده‌شده به همین انتقال مربوط است. برای دیدن سایر انتقال‌ها به تاریخچه بروید.',
    'invoices': 'فاکتورهای تمدید از جدید به قدیم نمایش داده می‌شوند. برای دیدن جزئیات یا پرداخت، فاکتور را انتخاب کنید.',
    'invoice': 'مبلغ، تاریخ و وضعیت فاکتور تمدید را ببینید. برای فاکتور پرداخت‌نشده می‌توانید از موجودی یا پرداخت مستقیم استفاده کنید.',
    'invoice_pay': 'مبلغ فاکتور پس از انتخاب دکمهٔ تأیید از موجودی نقدی کسر می‌شود. تاریخ تمدید پس از ثبت پرداخت به‌روز می‌شود.',
    'costs': 'نمودار، هزینهٔ ترافیک و تمدید هر پنل را در هفت روز اخیر به وقت تهران نشان می‌دهد. فهرست تراکنش‌ها جزئیات ثبت‌ها را دارد.',
    'transactions': 'تراکنش‌های مالی حساب از جدید به قدیم نمایش داده می‌شوند. هر مورد را برای دیدن مبلغ و موجودی پس از تراکنش انتخاب کنید.',
    'transaction': 'تغییر موجودی نقدی و هدیه و مبلغ باقی‌مانده پس از این تراکنش را ببینید.',
    'reminders': 'برای تنظیم یادآورهای تمدید، موجودی یا مصرف، بخش موردنظر را انتخاب کنید. قوانین برای حساب مشترک‌اند.',
    'balance_alerts': 'هشدار موجودی با رسیدن به مبلغ مشخص فعال می‌شود. هشدار اتمام اعتبار براساس روند مصرف اخیر محاسبه می‌شود.',
    'cash_alert': 'مبلغ‌هایی را انتخاب کنید که می‌خواهید با رسیدن موجودی نقدی به آن‌ها هشدار بگیرید. می‌توانید مبلغ دلخواه هم اضافه کنید.',
    'runway_alert': 'زمان باقی‌ماندهٔ مدنظر را انتخاب کنید. هشدار براساس موجودی و میانگین مصرف اخیر حساب محاسبه می‌شود.',
    'renewal_alerts': 'پنلی را انتخاب کنید که می‌خواهید روزهای یادآوری تمدید آن را تنظیم کنید.',
    'renewal_alert': 'مشخص کنید چند روز قبل از سررسید فاکتور یادآوری شود. یادآورها ساعت ۹ صبح به وقت تهران ارسال می‌شوند.',
    'manual_topups': 'درخواست‌های شارژ دستی را پس از بررسی شناسه و مبلغ پرداخت بررسی کنید.',
}


def navigation_row(back=None):
    main_menu = ('🏘 منوی اصلی', 'home')
    return [main_menu, ('↩️ بازگشت', back)] if back and back != 'home' else [main_menu]


def menu_footer(topic, refresh, back=None):
    controls = [('🔄 بروزرسانی', refresh), ('❓ راهنما', 'help:' + topic)]
    return [controls] if refresh == 'home' else [controls, navigation_row(back)]


def pagination_row(action, page, last):
    return [('<', f'{action}:p{page-1}' if page > 1 else 'noop'),
            (f'\u2066{page} / {last}\u2069', 'noop'),
            ('>', f'{action}:p{page+1}' if page < last else 'noop')]



CUSTOM_BUTTON_EMOJIS = {
    'خرید پنل': ('خرید پنل', '6021495890739468607'),
    'خرید اشتراک': ('خرید اشتراک', '5879585266426973039'),
    'تنظیمات': ('تنظیمات', '5877260593903177342'),
    'کلید API': ('کلید API', '6005570495603282482'),
    'پنل‌های من': ('پنل‌های من', '6019352156597919981'),
    'اشتراک‌های من': ('اشتراک‌های من', '5278771701662911430'),
    '💰 مالی': ('مالی', '5258204546391351475'),
    '🧾 یادآوری فاکتور': ('یادآوری فاکتور', '5258477770735885832'),
    '💰 یادآوری موجودی و مصرف': ('یادآوری موجودی و مصرف', '5283232570660634549'),
    '🔔 یادآوری': ('یادآوری', '5287595522993991899'),
    '🔔 لغو بی‌صدا': ('باصدا', '5260325873688518261'),
    '🔕 بی‌صدا': ('بی‌صدا', '5258267368877989660'),
    '❓ راهنما': ('راهنما', '5258474669769497337'),
    '🔄 بروزرسانی': ('بروزرسانی', '5258420634785947640'),
    '↩️ بازگشت': ('بازگشت', '5258236805890710909'),
    '🏘 منوی اصلی': ('منوی اصلی', '5257963315258204021'),
    '➕ شارژ موجودی': ('شارژ موجودی', '5258108352008823107'),
    '🔁 انتقال موجودی': ('انتقال موجودی', '5258236805890710909'),
    '🧾 فاکتورها': ('فاکتورها', '5257965174979042426'),
    '🕘 ریزهزینه‌ها': ('ریزهزینه‌ها', '5258328383183396223'),
    '💳 پرداخت از موجودی': ('پرداخت از موجودی', '5258260149037965799'),
    'پرداخت مستقیم': ('پرداخت مستقیم', '5258043150110301407'),
    '🕘 تاریخچه شارژ': ('تاریخچه شارژ', '5258419835922030550'),
    '🕘 تاریخچه انتقال': ('تاریخچه انتقال', '5258419835922030550'),
    '📋 جزئیات تراکنش‌ها': ('جزئیات تراکنش‌ها', '5249231689695115145'),
    '❌ انصراف': ('انصراف', '5258130763148172425'),
}


PREFIX_EMOJIS = {
    '✅': '5260726538302660868',
    '❌': '5260342697075416641',
    '✏️': '6039779802741739617',
    '⚠️': '6334415246442104684',
    '➕': '5274008024585871702',
    '👤': '5258011929993026890',
    '🔢': '5226513232549664618',
    '🧾': '5274008024585871702',
    '🪙': '5283232570660634549',
    '💳': '5852440446051028724',
    '⏳': '5215579104807497179',
    '⌛': '5870875489362513438',
}


DISPLAY_EMOJIS = {
    **PREFIX_EMOJIS,
    '📊': '5258330865674494479',
    '📅': '5258105663359294787',
    '📥': '5328032760344884566',
    '📤': '5244611168173052314',
    '🎁': '5283158435230147109',
    '🌐': '5319313276654329643',
    '☁️': '5280867942056108177',
    '↙️': '5244537561023539659',
    '↗️': '5257991477358763590',
}


def display_emoji(emoji):
    return f'<tg-emoji emoji-id="{DISPLAY_EMOJIS[emoji]}">{emoji}</tg-emoji>'


def button_emoji(label, fallback):
    """Render the icon assigned to a button in a Telegram HTML caption."""
    _, icon_id = CUSTOM_BUTTON_EMOJIS[label]
    return f'<tg-emoji emoji-id="{icon_id}">{fallback}</tg-emoji>'


def inline_keyboard(rows):
    keyboard = []
    for row in rows:
        buttons = []
        for item in row:
            if isinstance(item, dict):
                buttons.append(item)
                continue
            label, callback, *style = item
            button = {'text': label, 'callback_data': callback}
            base, separator, count = label.rpartition(' (')
            has_count = base in ('💰 مالی', '🧾 فاکتورها') and count.endswith(')') and count[:-1].isdigit()
            custom = CUSTOM_BUTTON_EMOJIS.get(base if has_count else label)
            if custom:
                text, icon_id = custom
                button['text'] = text + (separator + count if has_count else '')
                button['icon_custom_emoji_id'] = icon_id
            else:
                icon, separator, text = label.partition(' ')
                if separator and icon in PREFIX_EMOJIS:
                    button['text'] = text
                    button['icon_custom_emoji_id'] = PREFIX_EMOJIS[icon]
            if style:
                button['style'] = style[0]
            buttons.append(button)
        keyboard.append(buttons)
    return {'inline_keyboard': keyboard}


def initialize(bot):
    from wallet_inputs import initialize as initialize_wallet_inputs

    with bot.db_connect() as db:
        initialize_wallet_inputs(db)
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_messages (
            chat_id INTEGER NOT NULL, message_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL, PRIMARY KEY(chat_id,message_id))''')
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_view_state (
            chat_id INTEGER PRIMARY KEY, message_id INTEGER NOT NULL, revision TEXT NOT NULL,
            caption TEXT NOT NULL, markup TEXT NOT NULL)''')
        columns = {r[1] for r in db.execute('PRAGMA table_info(dashboard_view_state)')}
        if 'photo_key' not in columns:
            db.execute('ALTER TABLE dashboard_view_state ADD COLUMN photo_key TEXT')
        if 'invoice_order_id' not in columns:
            db.execute('ALTER TABLE dashboard_view_state ADD COLUMN invoice_order_id TEXT')
        if 'customer_id' not in columns:
            db.execute('ALTER TABLE dashboard_view_state ADD COLUMN customer_id TEXT')
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_invoice_notices (
            event_id TEXT PRIMARY KEY)''')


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
        self.media_tasks = set()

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

    def save_view(self, chat_id, message_id, caption, markup, photo_key=None, invoice_order_id=None, customer_id=None):
        receipt = {'chat_id': chat_id, 'message_id': message_id,
                   'revision': uuid.uuid4().hex, 'caption': caption, 'markup': markup, 'photo_key': photo_key, 'customer_id': customer_id}
        with self.bot.db_connect() as db:
            db.execute('''INSERT INTO dashboard_view_state
                (chat_id,message_id,revision,caption,markup,photo_key,invoice_order_id,customer_id) VALUES (?,?,?,?,?,?,?,?)
                ON CONFLICT(chat_id) DO UPDATE SET message_id=excluded.message_id,
                revision=excluded.revision,caption=excluded.caption,markup=excluded.markup,
                photo_key=excluded.photo_key,invoice_order_id=excluded.invoice_order_id,customer_id=excluded.customer_id''',
                (chat_id, message_id, receipt['revision'], caption,
                 json.dumps(markup, ensure_ascii=False), photo_key, invoice_order_id, customer_id))
        return receipt

    def accepts_callback(self, chat_id, message_id, customer_id, action):
        current = self.view(chat_id)
        if not current or current['message_id'] != message_id or current['customer_id'] != customer_id:
            return False
        return any(button.get('callback_data') == action
                   for row in json.loads(current['markup'])['inline_keyboard'] for button in row)

    async def _linked(self, chat_id, customer_id):
        return customer_id is None or await self.bot.offload(self.bot.customer_id, chat_id) == customer_id

    async def _call(self, method, values, *, allow_uneditable=False):
        try:
            return await self.bot.offload(self.bot.telegram_call, method, values, timeout=15)
        except urllib.error.HTTPError as exc:
            description = error_description(exc)
            if 'message is not modified' in description:
                return None
            if allow_uneditable and ('message to edit not found' in description or
                                     "message can't be edited" in description):
                return None
            raise

    async def _panel_media(self, receipt, panel, generated_ms):
        from summary import render
        panel_id = panel['panel_id']
        return await self._render_media(receipt, 'panel:' + panel_id, {panel_id}, render, panel, generated_ms)

    async def _weekly_costs_media(self, receipt, costs):
        from summary import render_weekly_costs
        panel_ids = {panel['panel_id'] for panel in costs['panels']}
        return await self._render_media(receipt, 'weekly-costs', panel_ids, render_weekly_costs, costs)

    async def _render_media(self, receipt, photo_key, panel_ids, render, *args):
        from summary import replace_media
        try:
            png = await self.bot.offload(render, *args)
            chat = receipt['chat_id']
            async with self.locks.setdefault(chat, asyncio.Lock()):
                current = await self.bot.offload(self.view, chat)
                if not current or current['revision'] != receipt['revision']:
                    return
                assigned = set(await self.bot.offload(self.bot.assigned_panels, chat))
                if not panel_ids.issubset(assigned) or not await self._linked(chat, receipt['customer_id']):
                    return
                await self.bot.offload(replace_media, self.bot, receipt, png)
                await self.bot.offload(self.save_view, chat, receipt['message_id'], receipt['caption'],
                                       receipt['markup'], photo_key, current['invoice_order_id'], receipt['customer_id'])
        except Exception as exc:
            self.bot.log('Panel image update deferred: ' + type(exc).__name__)
            return None

    def schedule_media(self, render_media, receipt, caption_fields):
        task = asyncio.create_task(render_media({**receipt, **caption_fields}))
        self.media_tasks.add(task)
        task.add_done_callback(self.media_tasks.discard)

    async def reply(self, chat_id, text, rows=None, callback_message=None, panel=None, generated_ms=None,
                    *, parse_mode=None, invoice_order_id=None, weekly_costs=None, customer_id=None):
        async with self.locks.setdefault(chat_id, asyncio.Lock()):
            if not await self._linked(chat_id, customer_id):
                return
            return await self._reply(chat_id, text, rows, callback_message, panel, generated_ms,
                                     parse_mode, invoice_order_id, weekly_costs, customer_id)

    def invoice_notice_sent(self, event_id, *, mark=False):
        with self.bot.db_connect() as db:
            if mark:
                db.execute('INSERT OR IGNORE INTO dashboard_invoice_notices(event_id) VALUES (?)', (event_id,))
                return
            return db.execute('SELECT 1 FROM dashboard_invoice_notices WHERE event_id=?', (event_id,)).fetchone() is not None

    async def deliver_invoice_status(self, chat_id, event_id, invoice, text, caption, rows, *, customer_id):
        order_id = invoice['id']
        async with self.locks.setdefault(chat_id, asyncio.Lock()):
            if not await self.bot.offload(self.invoice_notice_sent, event_id):
                if not await self._linked(chat_id, customer_id):
                    return
                await self._call('sendMessage', {'chat_id': str(chat_id), 'text': text, 'parse_mode': 'HTML'})
                await self.bot.offload(self.invoice_notice_sent, event_id, mark=True)
            current = await self.bot.offload(self.view, chat_id)
            if (not current or current['customer_id'] != customer_id
                    or current['invoice_order_id'] != order_id or not await self._linked(chat_id, customer_id)):
                return
            markup = inline_keyboard(rows)
            await self._call('editMessageCaption', {
                'chat_id': str(chat_id), 'message_id': str(current['message_id']),
                'caption': caption, 'parse_mode': 'HTML', 'reply_markup': json.dumps(markup, ensure_ascii=False),
            }, allow_uneditable=True)
            active = invoice['status'] in {'creating', 'pending', 'confirming'}
            await self.bot.offload(self.save_view, chat_id, current['message_id'], caption, markup,
                                   current['photo_key'], order_id if active else None, customer_id)

    async def _main_photo(self, method, fields, caption_fields):
        path = getattr(self.bot, 'main_photo_path', None)
        photo = getattr(self.bot, 'main_photo_id', None)
        if not photo and not path:
            photo = MAIN_PHOTO
        if method == 'sendPhoto':
            fields = {**fields, **caption_fields}
            if photo:
                return await self._call(method, {**fields, 'photo': photo})
        else:
            fields = {**fields, 'media': json.dumps({
                'type': 'photo', 'media': photo or 'attach://photo', **caption_fields}, ensure_ascii=False)}
            if photo:
                return await self._call(method, fields)
        from summary import _upload
        result = await self.bot.offload(_upload, self.bot, method, fields, path.read_bytes(),
                                        filename='panel-owners.jpg', content_type='image/jpeg')
        sizes = result.get('photo') or []
        if sizes:
            self.bot.main_photo_id = sizes[-1]['file_id']
        return result

    async def _reply(self, chat_id, text, rows, callback_message, panel, generated_ms,
                     parse_mode, invoice_order_id, weekly_costs, customer_id):
        main_photo_key = getattr(self.bot, 'main_photo_key', MAIN_PHOTO)
        now = int(time.time())
        caption = text
        if not parse_mode:
            caption = text.encode('utf-16-le')[:2040].decode('utf-16-le', errors='ignore')
            if caption != text:
                caption += '…'
        caption_fields = {'caption': caption}
        if parse_mode:
            caption_fields['parse_mode'] = parse_mode
        current = None
        if callback_message and callback_message.get('date'):
            await self.bot.offload(self.remember, chat_id, callback_message['message_id'], int(callback_message['date']))
            current = await self.bot.offload(self.latest, chat_id)
        markup = inline_keyboard(rows or [])
        previous = await self.bot.offload(self.view, chat_id)
        render_media = None
        if panel is not None:
            render_media = lambda receipt: self._panel_media(receipt, panel, generated_ms)
        elif weekly_costs is not None:
            render_media = lambda receipt: self._weekly_costs_media(receipt, weekly_costs)
        if current and now - current['created_at'] < TTL:
            message_id = current['message_id']
            same_view_scope = (previous and previous['message_id'] == message_id
                               and previous['customer_id'] == customer_id)
            photo_key = previous['photo_key'] if same_view_scope else None
            receipt = await self.bot.offload(self.save_view, chat_id, message_id, caption, markup,
                                             photo_key, invoice_order_id, customer_id)
            values = {'chat_id': str(chat_id), 'message_id': str(message_id)}
            keyboard = json.dumps(markup, ensure_ascii=False)
            if (same_view_scope and render_media is not None) or photo_key == main_photo_key:
                await self._call('editMessageCaption', {
                    **values, **caption_fields, 'reply_markup': keyboard})
            else:
                await self._main_photo('editMessageMedia', {**values, 'reply_markup': keyboard}, caption_fields)
                receipt = await self.bot.offload(self.save_view, chat_id, message_id, caption, markup,
                                                 main_photo_key, invoice_order_id, customer_id)
            if render_media is not None:
                self.schedule_media(render_media, receipt, caption_fields)
            return receipt
        result = await self._main_photo('sendPhoto', {
            'chat_id': str(chat_id), 'reply_markup': json.dumps(markup, ensure_ascii=False)}, caption_fields)
        message_id = int(result['message_id'])
        await self.bot.offload(self.remember, chat_id, message_id, int(result.get('date') or now))
        receipt = await self.bot.offload(self.save_view, chat_id, message_id, caption, markup,
                                         main_photo_key, invoice_order_id, customer_id)
        if render_media is not None:
            self.schedule_media(render_media, receipt, caption_fields)
        if callback_message:
            await self.expire(chat_id)
        return receipt

    async def close(self):
        if self.media_tasks:
            await asyncio.gather(*self.media_tasks, return_exceptions=True)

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

