"""Per-owner, per-account wallet and traffic runway alerts."""
from state import connect
import asyncio
from collections import defaultdict
from contextlib import asynccontextmanager, suppress
from decimal import Decimal
from html import escape
import hashlib
import json
import logging
import re
import sqlite3
import time

import customer_links
from bot_identity import secondary_is_preferred
from messages import button_emoji, display_emoji, menu_footer, navigation_row
from views import account_name, currency_label, html_caption_line
from wallet import amount as wallet_amount, can_manage
import renewal_reminders


COMMANDS = {'/alert_balance': 'cash', '/alert_runway': 'runway'}
BUTTON = ('🔔 یادآوری', 'alerts')
INVOICE_REMINDER_LABEL = '🧾 یادآوری فاکتور'
BALANCE_REMINDER_LABEL = '💰 یادآوری موجودی و مصرف'
SCALE = 1_000_000
RUNWAY_PRESETS = (480, 1440, 4320, 10080)
CASH_PRESETS = {'USD': (5, 10, 20, 50), 'IRT': (500_000, 1_000_000, 2_750_000, 5_000_000)}
LOG = logging.getLogger(__name__)
TRANSLATION = str.maketrans('۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩٫', '01234567890123456789.')


def initialize(bot):
    with connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_alert_rules (
            telegram_id BIGINT NOT NULL, customer_id TEXT NOT NULL,
            kind TEXT NOT NULL, threshold BIGINT NOT NULL,
            sent BIGINT NOT NULL DEFAULT 0, retry_at BIGINT NOT NULL DEFAULT 0,
            PRIMARY KEY(telegram_id,customer_id,kind,threshold))''')
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_alert_prompts (
            telegram_id BIGINT PRIMARY KEY, customer_id TEXT NOT NULL,
            message_id BIGINT NOT NULL, kind TEXT NOT NULL, expires_at BIGINT NOT NULL)''')
        renewal_reminders.initialize(db)
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_alert_mutes (
            telegram_id BIGINT NOT NULL, customer_id TEXT NOT NULL, PRIMARY KEY(telegram_id,customer_id))''')
        db.execute('''CREATE TABLE IF NOT EXISTS dashboard_alert_migrations (name TEXT PRIMARY KEY)''')
        if db.execute("INSERT OR IGNORE INTO dashboard_alert_migrations VALUES ('account-rules')").rowcount:
            db.execute('''INSERT OR IGNORE INTO dashboard_alert_rules (telegram_id,customer_id,kind,threshold)
                SELECT DISTINCT 0,customer_id,kind,threshold FROM dashboard_alert_rules WHERE telegram_id>0''')
            db.execute('''INSERT OR IGNORE INTO dashboard_renewal_rules
                SELECT DISTINCT 0,customer_id,panel_id,lead_days,1 FROM dashboard_renewal_rules
                WHERE telegram_id>0 AND enabled=1''')


def seed_renewal_rules(bot, snapshot):
    """Install account-wide 3/1 day defaults once per panel; retain later choices."""
    with connect() as db:
        for customer in snapshot['customers']:
            if not customer.get('enabled', True):
                continue
            for panel in customer['wallet']['panels']:
                renewal_reminders.ensure_invoice(db, customer['id'], panel)
                key = 'renewal-defaults:' + customer['id'] + ':' + panel['panel_id']
                if db.execute('INSERT OR IGNORE INTO dashboard_alert_migrations VALUES (?)', (key,)).rowcount:
                    db.executemany('INSERT OR IGNORE INTO dashboard_renewal_rules VALUES (0,?,?,?,1)',
                                   [(customer['id'],panel['panel_id'], days) for days in (3,1)])


def is_muted(bot, uid, account):
    with connect() as db:
        return db.execute('SELECT 1 FROM dashboard_alert_mutes WHERE telegram_id=? AND customer_id=?',
                          (uid,account)).fetchone() is not None


def muted_accounts(bot, uid):
    with connect() as db:
        return {row[0] for row in db.execute('SELECT customer_id FROM dashboard_alert_mutes WHERE telegram_id=?',
            (uid,))}


def set_muted(bot, uid, account, muted):
    with connect() as db:
        if muted:
            db.execute('INSERT OR IGNORE INTO dashboard_alert_mutes VALUES (?,?)', (uid,account))
        else:
            db.execute('DELETE FROM dashboard_alert_mutes WHERE telegram_id=? AND customer_id=?', (uid,account))


def recipients(bot, customer):
    if not customer.get('enabled', True):
        return []
    return customer_links.recipients(bot, customer['id'])


def rules_from_text(kind, text):
    parts = text.translate(TRANSLATION).split()
    if len(parts) == 1 and parts[0].lower() == 'off':
        return set()
    if not 1 <= len(parts) <= 8:
        raise ValueError('select one to eight thresholds')
    result = set()
    for part in parts:
        if kind == 'cash':
            if not re.fullmatch(r'[0-9]{1,9}(\.[0-9]{1,6})?', part):
                raise ValueError('invalid balance threshold')
            result.add(int(Decimal(part) * SCALE))
        elif (duration := re.fullmatch(r'([1-9][0-9]{0,3})([mhd])', part)):
            count, unit = duration.groups()
            minutes = int(count) * {'m': 1, 'h': 60, 'd': 1440}[unit]
            if not 5 <= minutes <= 30 * 1440:
                raise ValueError('invalid runway threshold')
            result.add(minutes)
        else:
            raise ValueError('invalid runway threshold')
    return result


def save_rules(bot, customer_id, kind, thresholds):
    with connect() as db:
        current = {r[0] for r in db.execute('''SELECT threshold FROM dashboard_alert_rules
            WHERE telegram_id=0 AND customer_id=? AND kind=?''', (customer_id, kind))}
        db.executemany('''DELETE FROM dashboard_alert_rules
            WHERE customer_id=? AND kind=? AND threshold=?''',
            [(customer_id, kind, value) for value in current - thresholds])
        db.executemany('''INSERT OR IGNORE INTO dashboard_alert_rules (telegram_id,customer_id,kind,threshold)
            VALUES (0,?,?,?)''', [(customer_id, kind, value) for value in thresholds - current])


def configured_rules(bot, customer_id):
    with connect() as db:
        rows = db.execute('''SELECT kind,threshold FROM dashboard_alert_rules
            WHERE telegram_id=0 AND customer_id=? ORDER BY threshold DESC''', (customer_id,))
        result = defaultdict(list)
        for row in rows:
            result[row[0]].append(row[1])
    return result


def update_rules(bot, customer_id, kind, add, remove=()):
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        args = customer_id, kind
        existing = {row[0] for row in db.execute('''SELECT threshold FROM dashboard_alert_rules
            WHERE telegram_id=0 AND customer_id=? AND kind=?''', args)}
        if len((existing | set(add)) - set(remove)) > max(8,len(existing)):
            return False
        db.executemany('''DELETE FROM dashboard_alert_rules
            WHERE customer_id=? AND kind=? AND threshold=?''',
            [(*args, level) for level in remove])
        db.executemany('''INSERT OR IGNORE INTO dashboard_alert_rules (telegram_id,customer_id,kind,threshold)
            VALUES (0,?,?,?)''', [(*args, level) for level in add])
    return True


def amount(units, currency):
    value = format(Decimal(units) / SCALE, 'f')
    if '.' in value:
        value = value.rstrip('0').rstrip('.')
    return f'{value} {currency_label(currency)}'


def duration(minutes):
    days, rest = divmod(max(1, int(minutes)), 1440)
    hours, rest = divmod(rest, 60)
    return ' و '.join(f'{value} {label}' for value, label in
                       ((days, 'روز'), (hours, 'ساعت'), (rest, 'دقیقه')) if value)


def measurements(customer):
    wallet = customer['wallet']
    cash = int(Decimal(wallet['cash']) * SCALE)
    funds = cash + int(Decimal(wallet['bonus']) * SCALE)
    forecast = customer.get('usage_runway')
    runway = None
    if forecast:
        charged = Decimal(forecast['cost']) * SCALE
        if charged > 0:
            runway = Decimal(max(0, funds)) * forecast['window_ms'] / charged / 60_000
    return {'cash': cash, 'runway': runway}


def allowed_for(customer, allowed):
    return customer.get('enabled', True) and can_manage(customer, allowed, False)


def callback_prefix(customer):
    return 'alerts:' + short_id(customer['id']) + ':'


def short_id(value):
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def button_rows(buttons):
    return [buttons[i:i+2] for i in range(0, len(buttons), 2)]


def checked_button(label, callback, enabled):
    return (('✅ ' if enabled else '➕ ') + label, callback + (':0' if enabled else ':1'))


def prompt_text(kind, currency):
    if kind == 'cash':
        return f'آستانهٔ موجودی را به {currency_label(currency)} در پاسخ به همین پیام بنویسید. مثال: 12.5'
    return 'زمان باقی‌مانده را در پاسخ به همین پیام بنویسید. مثلاً 12h برای ۱۲ ساعت، 2d برای ۲ روز یا 90m برای ۹۰ دقیقه.'


def prompt_custom(bot, uid, account, kind, currency):
    response = bot.telegram_call('sendMessage', {'chat_id': str(uid), 'text': prompt_text(kind, currency),
                                                'reply_markup': json.dumps({'force_reply': True})}, timeout=15)
    with connect() as db:
        db.execute('''INSERT INTO dashboard_alert_prompts VALUES (?,?,?,?,?)
            ON CONFLICT(telegram_id) DO UPDATE SET customer_id=excluded.customer_id,
            message_id=excluded.message_id,kind=excluded.kind,expires_at=excluded.expires_at''',
            (uid, account, response['message_id'], kind, int(time.time())+600))


def find_prompt(bot, uid, message_id):
    with connect() as db:
        row = db.execute('''SELECT customer_id,kind,expires_at FROM dashboard_alert_prompts
            WHERE telegram_id=? AND message_id=?''', (uid, message_id)).fetchone()
        return dict(row) if row else None


async def custom_reply(bot, reply, customer, uid, allowed, message, text):
    source = message.get('reply_to_message') or {}
    if not source.get('message_id') or not text:
        return False
    prompt = await bot.offload(find_prompt, bot, uid, source['message_id'])
    if prompt is None:
        return False
    if (prompt['customer_id'] != customer['id'] or prompt['expires_at'] <= time.time()
            or not allowed_for(customer, allowed)):
        await reply('این درخواست منقضی شده یا برای حساب دیگری است.', [[BUTTON]])
        return True
    kind = prompt['kind']
    try:
        levels = rules_from_text(kind, text)
        if len(levels) != 1:
            raise ValueError('enter one threshold')
    except ValueError:
        await reply(prompt_text(kind, customer['wallet'].get('currency', 'USD')))
        return True
    saved = await bot.offload(update_rules, bot, customer['id'], kind, levels)
    if saved:
        def clear_prompt():
            with connect() as db:
                db.execute('DELETE FROM dashboard_alert_prompts WHERE telegram_id=? AND message_id=?',
                           (uid, source['message_id']))
        await bot.offload(clear_prompt)
    await balance_rule_menu(bot, reply, customer, uid, kind,
                            'آستانه ذخیره شد.' if saved else 'حداکثر ۸ آستانه برای این گزینه قابل ثبت است.')
    return True


async def balance_rule_menu(bot, reply, customer, uid, kind, notice=''):
    prefix = callback_prefix(customer)
    currency = customer['wallet'].get('currency', 'USD')
    rules = await bot.offload(configured_rules, bot, customer['id'])
    selected = set(rules[kind])
    if kind == 'cash':
        defaults = {v*SCALE for v in CASH_PRESETS.get(currency, CASH_PRESETS['USD'])}
        labels = {v: amount(v, currency) for v in selected | defaults}
        balance = amount(measurements(customer)['cash'], currency)
        title = f'آستانه موجودی نقدی · {account_name(customer)}\nموجودی نقدی: {balance}'
    else:
        labels = {v: duration(v) for v in selected | set(RUNWAY_PRESETS)}
        value = measurements(customer)['runway']
        estimate = ('دادهٔ مصرف کافی نیست' if value is None else
                    'اعتبار به پایان رسیده' if value == 0 else duration(value))
        title = f'هشدار اتمام اعتبار · {account_name(customer)}\nزمان تقریبی باقی‌مانده: {estimate}'
    buttons = [checked_button(label, f'{prefix}{kind}:{level}', level in selected)
               for level, label in sorted(labels.items())]
    rows = button_rows(buttons)
    rows.append([('✏️ آستانه دلخواه', f'{prefix}{kind}:custom')])
    rows.extend(menu_footer(kind+'_alert', prefix+kind, prefix+'balance'))
    await reply(button_emoji(BALANCE_REMINDER_LABEL, '🪙') + ' ' + title + ('\n'+notice if notice else ''), rows, parse_mode='HTML')


async def navigate(bot, reply, customer, uid, allowed, action, command, text):
    home = navigation_row()
    if not allowed_for(customer, allowed):
        await reply('تنظیم یادآورها به دسترسی کامل به این حساب نیاز دارد.', [home])
        return
    prefix = callback_prefix(customer)
    account = customer['id']
    if command in COMMANDS:
        kind = COMMANDS[command]
        try:
            levels = rules_from_text(kind, ' '.join(text.split()[1:]))
        except ValueError:
            await balance_rule_menu(bot, reply, customer, uid, kind,
                                    'آستانه معتبر نیست. یکی از گزینه‌ها را انتخاب کنید.')
        else:
            await bot.offload(save_rules, bot, account, kind, levels)
            await balance_rule_menu(bot, reply, customer, uid, kind, 'تنظیمات ذخیره شد.')
        return
    if action == 'alerts':
        await reply(f'{button_emoji(BUTTON[0], "💬")} یادآوری · {account_name(customer)}\nقوانین برای همهٔ دارندگان دسترسی کامل این حساب مشترک‌اند.',
                    [[(INVOICE_REMINDER_LABEL, prefix+'invoices')],
                     [(BALANCE_REMINDER_LABEL, prefix+'balance')],
                     *menu_footer('reminders', 'alerts', 'settings')], parse_mode='HTML')
        return
    if not action.startswith(prefix):
        await reply('این منو برای حساب دیگری است.', [[BUTTON], home])
        return
    section, *parts = action.removeprefix(prefix).split(':')
    if section == 'balance':
        await reply(f'{button_emoji(BALANCE_REMINDER_LABEL, "🪙")} یادآوری موجودی و مصرف',
                    [[('آستانه موجودی نقدی', prefix+'cash')], [('زمان تقریبی اتمام اعتبار', prefix+'runway')],
                     *menu_footer('balance_alerts', prefix+'balance', 'alerts')], parse_mode='HTML')
    elif section in ('cash', 'runway'):
        if parts == ['custom']:
            await bot.offload(prompt_custom, bot, uid, account, section, customer['wallet'].get('currency', 'USD'))
            return
        notice = ''
        if len(parts) == 2 and parts[1] in ('0', '1') and re.fullmatch(r'[0-9]{1,15}', parts[0]):
            level = int(parts[0])
            valid = level < 10**15 if section == 'cash' else 5 <= level <= 43_200
            if valid:
                enable = parts[1] == '1'
                success = await bot.offload(update_rules, bot, account, section,
                                            [level] if enable else [], [] if enable else [level])
                if not success:
                    notice = 'حداکثر ۸ آستانه برای این گزینه قابل ثبت است.'
        await balance_rule_menu(bot, reply, customer, uid, section, notice)
    elif section in ('invoices', 'invoice'):
        await invoice_menu(bot, reply, customer, uid, parts)


async def invoice_menu(bot, reply, customer, uid, parts):
    prefix = callback_prefix(customer)
    panels = {short_id(p['panel_id']): p for p in customer['wallet']['panels']}
    panel = panels.get(parts[0]) if parts else None
    if panel is None:
        title = f'{button_emoji(INVOICE_REMINDER_LABEL, "📄")} پنل را برای یادآوری تمدید انتخاب کنید.'
        await reply(title, [[(p['name'], prefix+'invoice:'+key)] for key,p in panels.items()]
                    + menu_footer('renewal_alerts', prefix+'invoices', 'alerts'), parse_mode='HTML')
        return
    panel_id = panel['panel_id']
    if len(parts) == 3 and parts[2] in ('0','1') and parts[1] in {str(v) for v in renewal_reminders.LEAD_DAYS}:
        await bot.offload(renewal_reminders.set_rule, bot, customer['id'], panel_id,
                         int(parts[1]), parts[2]=='1')
    active = await bot.offload(renewal_reminders.active_rules, bot, customer['id'], panel_id)
    records = await bot.offload(renewal_reminders.panel_invoices, bot, customer['id'], [panel])
    record = records.get(panel_id)
    details = renewal_reminders.invoice_text(record) if record else 'تاریخ تمدید هنوز ثبت نشده است.'
    buttons = [checked_button('روز تمدید' if days == 0 else f'{days} روز قبل',
                              f'{prefix}invoice:{parts[0]}:{days}', days in active)
               for days in renewal_reminders.LEAD_DAYS]
    await reply(f'{button_emoji(INVOICE_REMINDER_LABEL, "📄")} یادآوری تمدید\n{escape(details, quote=False)}\n'
                'یادآورها ساعت ۹ صبح به وقت تهران ارسال می‌شوند.',
                button_rows(buttons) + menu_footer('renewal_alert', prefix+'invoice:'+parts[0], prefix+'invoices'), parse_mode='HTML')


def send_reminder(bot, uid, text, *, parse_mode=None, customer_id=None):
    try:
        if customer_id is not None and (bot.customer_id(uid) != customer_id or is_muted(bot, uid, customer_id)):
            return None
        params = {'chat_id': str(uid), 'text': text}
        if parse_mode:
            params['parse_mode'] = parse_mode
        sender = bot.secondary if secondary_is_preferred(bot, uid) else bot
        message = sender.telegram_call('sendMessage', params, timeout=15)
        return message if message and message.get('message_id') else None
    except (ValueError, OSError, RuntimeError):
        # Do not log the token-bearing URL or customer data.
        return None


def notify(bot, data, *, now=None):
    now = int(time.time()) if now is None else now
    if now * 1000 - data['generated_ms'] > 180_000:
        return
    customers = {c['id']: c for c in data['customers'] if c.get('enabled', True)}
    pending = defaultdict(list)
    renewals = defaultdict(list)
    with connect() as db:
        for row in db.execute('SELECT * FROM dashboard_alert_rules WHERE telegram_id=0'):
            pending[row['customer_id']].append(dict(row))
        for row in renewal_reminders.upcoming(db):
            renewals[row['customer_id']].append(row)
    for account in (pending.keys() | renewals.keys()) & customers.keys():
        customer = customers[account]
        for uid in recipients(bot, customer):
            deliver_reminders(bot, uid, customer, pending.get(account, ()), renewals.get(account, ()), now)


def deliver_reminders(bot, uid, customer, rules, renewals, now):
    account = customer['id']
    values = measurements(customer)
    due = []
    with connect() as db:
        for row in rules:
            kind, threshold = row['kind'], row['threshold']
            value = values[kind]
            if value is None:
                continue
            key = (uid, account, kind, threshold)
            where = ' WHERE telegram_id=? AND customer_id=? AND kind=? AND threshold=?'
            rearm = threshold if kind == 'cash' else Decimal(threshold) * Decimal('1.15')
            if value > rearm:
                db.execute('UPDATE dashboard_alert_rules SET sent=0,retry_at=0' + where, key)
            elif value <= threshold:
                db.execute('''INSERT OR IGNORE INTO dashboard_alert_rules (telegram_id,customer_id,kind,threshold)
                    SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM dashboard_alert_rules
                        WHERE telegram_id=0 AND customer_id=? AND kind=? AND threshold=?)''', (*key,*key[1:]))
                if db.execute('UPDATE dashboard_alert_rules SET retry_at=?' + where +
                              ' AND sent=0 AND retry_at<=?', (now + 1800, *key, now)).rowcount:
                    due.append((kind, threshold))
    panels = {p['panel_id']: p for p in customer['wallet']['panels']}
    invoices = renewal_reminders.claim(bot, uid, renewals, panels, now) if renewals else []
    if not due and not invoices:
        return
    currency = customer['wallet'].get('currency', 'USD')
    icons = []
    if invoices:
        icons.append(button_emoji(INVOICE_REMINDER_LABEL, '📄'))
    if due:
        icons.append(button_emoji(BALANCE_REMINDER_LABEL, '🪙'))
    lines = [f'{" ".join(icons)} یادآوری حساب {account_name(customer)}']
    if any(kind == 'cash' for kind, _ in due):
        levels = '، '.join(amount(v,currency) for kind, v in sorted(due, reverse=True) if kind == 'cash')
        lines.append(f'موجودی نقدی {amount(values["cash"],currency)} است و به آستانه {levels} رسیده است.')
    if any(kind == 'runway' for kind, _ in due):
        runway = values['runway']
        lines.append('اعتبار مصرف به پایان رسیده است.' if runway == 0 else
                     f'با میانگین مصرف ثبت‌شده اخیر، اعتبار مصرف حدود {duration(runway)} دیگر کافی است.')
    for _, text in invoices:
        lines.append('\n'.join(
            (display_emoji('📅') + ' ' if line.startswith('تاریخ: ') else '') + escape(line, quote=False)
            for line in text.splitlines()
        ))
    if send_reminder(bot, uid, '\n\n'.join(lines), parse_mode='HTML', customer_id=account):
        with connect() as db:
            db.executemany('''UPDATE dashboard_alert_rules SET sent=1
                WHERE telegram_id=? AND customer_id=? AND kind=? AND threshold=? AND retry_at=?''',
                [(uid, account, kind, v, now + 1800) for kind, v in due])
            renewal_reminders.mark_sent(db, invoices, now)


def notify_renewal_outcomes(bot, snapshot):
    customers = {customer['id']: customer for customer in snapshot['customers']}
    with connect() as db:
        events = db.execute("""SELECT o.invoice_id,o.outcome,o.receipt,i.customer_id,i.panel_id
            FROM dashboard_renewal_outcomes o
            JOIN dashboard_panel_invoices i ON i.id=o.invoice_id
            WHERE o.outcome='paid' OR i.status='unpaid'
            ORDER BY o.rowid""").fetchall()
    reasons = {
        'insufficient_cash': 'موجودی نقدی کافی نیست.',
        'fx_unavailable': 'نرخ تبدیل ارز در دسترس نیست.',
        'invalid_amount': 'مبلغ قابل پرداخت نیست.',
        'customer_unavailable': 'حساب یا پنل در دسترس نیست.',
    }
    for event in events:
        customer = customers.get(event['customer_id'])
        if customer is None:
            continue
        panel = next((p['name'] for p in customer['wallet']['panels']
                      if p['panel_id'] == event['panel_id']), event['panel_id'])
        receipt = json.loads(event['receipt'])
        outcome = event['outcome']
        message = ['✅ پرداخت خودکار فاکتور انجام شد.' if outcome == 'paid'
                   else '❌ پرداخت خودکار فاکتور انجام نشد.',
                   panel, f'شماره فاکتور: #R-{event["invoice_id"]:06d}']
        if outcome == 'paid':
            message.append('مبلغ پرداخت‌شده: ' + wallet_amount(receipt['amount'], receipt['currency']))
        elif outcome in reasons:
            message.append(reasons[outcome])
        if receipt.get('cash_after') is not None:
            message.append('موجودی نقدی پس از تلاش: ' + wallet_amount(receipt['cash_after'], receipt['currency']))
        body = '\n'.join(html_caption_line(line) for line in message)
        text = button_emoji(INVOICE_REMINDER_LABEL, '📄') + ' ' + body
        for uid in recipients(bot, customer):
            key = (event['invoice_id'], outcome, uid)
            now = int(time.time())
            lease = now + 300
            with connect() as db:
                claimed = db.execute("""INSERT INTO dashboard_renewal_outcome_deliveries
                    (invoice_id,outcome,telegram_id,retry_at) VALUES (?,?,?,?)
                    ON CONFLICT(invoice_id,outcome,telegram_id) DO UPDATE SET retry_at=excluded.retry_at
                    WHERE dashboard_renewal_outcome_deliveries.sent=0
                      AND dashboard_renewal_outcome_deliveries.retry_at<=?""", (*key, lease, now)).rowcount
            if claimed and send_reminder(bot, uid, text, parse_mode='HTML', customer_id=customer['id']):
                with connect() as db:
                    db.execute("""UPDATE dashboard_renewal_outcome_deliveries SET sent=1
                        WHERE invoice_id=? AND outcome=? AND telegram_id=? AND retry_at=?""",
                        (*key, lease))


async def run(bot, read_snapshot):
    def tick():
        from wallet import retry_renewals, settle_renewal

        retry_renewals(bot)
        snapshot = read_snapshot()
        seed_renewal_rules(bot, snapshot)
        for job in renewal_reminders.reserve_overdue_payments(bot, snapshot):
            settle_renewal(bot, job)
        notify_renewal_outcomes(bot, snapshot)
        notify(bot, snapshot)

    while True:
        try:
            await asyncio.to_thread(tick)
        except (OSError, ValueError, KeyError, sqlite3.Error):
            LOG.debug('Billing reminders deferred')
        await asyncio.sleep(300)


@asynccontextmanager
async def running(bot, read_snapshot):
    initialize(bot)
    worker = asyncio.create_task(run(bot, read_snapshot))
    try:
        yield
    finally:
        worker.cancel()
        with suppress(asyncio.CancelledError):
            await worker
