#!/usr/bin/env python3
"""Owner dashboard. Reuses deployed webhook transport and assignment DB only.

Old lookup, SQL panel inspection and host controls are unreachable: the update
entrypoint is replaced before the webhook starts. No panel credentials needed.
"""
import hashlib
import json
import time
from contextvars import ContextVar
from pathlib import Path

from bot_identity import TRANSPORT, load_transport, is_owner, record_activity

bot = load_transport(TRANSPORT)
from views import number, tb, home, detail, panel_rows, visible_panels
from messages import MENU_HELP, Messages, menu_footer, navigation_row
import customer_links
import vpn_credentials
import reminders
import emojipacker
from renewal_reminders import due_invoice_count
import wallet
messages = Messages(bot)

SNAPSHOT = Path('/var/lib/padidvpn/bot/owner-stats.json')


def read_snapshot():
    value = json.loads(SNAPSHOT.read_text())
    if time.time() * 1000 - value['generated_ms'] > 180_000:
        raise ValueError('snapshot expired')
    return emojipacker.apply(value)


PURCHASE_BUTTONS = {
    'buy:subscription': 'خرید اشتراک',
    'buy:panel': 'خرید پنل',
}


def visible_customers(data, panels, owner=False):
    return [c for c in data['customers'] if visible_panels(c, panels, owner)]


async def admin_menu(reply, command, text, action, data):
    accounts = {c['id']: c for c in data['customers'] if c.get('enabled', True)}
    if command in {'/link', '/unlink'}:
        args = text.split()
        if (len(args) != 3 or not args[1].isascii() or not args[1].isdecimal()
                or not 0 < int(args[1]) < 2**63 or args[2] not in accounts):
            await reply('قالب: /link TELEGRAM_ID CUSTOMER_ID یا /unlink TELEGRAM_ID CUSTOMER_ID',
                        [navigation_row('admin')])
            return
        target, customer_id = int(args[1]), args[2]
        if command == '/link':
            linked = await bot.offload(customer_links.link, bot, target, customer_id)
            notice = 'حساب متصل شد.' if linked else 'این شناسه به حساب دیگری متصل است. ابتدا اتصال قبلی را حذف کنید.'
        else:
            removed = await bot.offload(customer_links.unlink, bot, target, customer_id)
            notice = 'اتصال حذف شد.' if removed else 'این اتصال وجود ندارد.'
        await reply(notice, [navigation_row('admin')])
        return
    if action.startswith('admin:customer:'):
        customer = next((c for c in accounts.values() if admin_action(c) == action), None)
        if customer is None:
            await reply('این حساب در دسترس نیست.', [navigation_row('admin')])
            return
        linked = await bot.offload(customer_links.list_for_customer, bot, customer['id'])
        ids = ', '.join(map(str, linked)) or 'هیچ شناسه‌ای متصل نیست.'
        await reply(f'{customer["name"]}\nشناسه حساب: {customer["id"]}\nشناسه‌های متصل: {ids}\n'
                    f'/link TELEGRAM_ID {customer["id"]}\n/unlink TELEGRAM_ID {customer["id"]}',
                    menu_footer('admin', action, 'admin'))
        return
    rows = [[(c['name'], admin_action(c))] for c in accounts.values()]
    await reply('مدیریت اتصال حساب‌های صورتحساب به تلگرام', [*rows, *menu_footer('admin', 'admin', 'home')])


def admin_action(customer):
    return 'admin:customer:' + hashlib.sha256(customer['id'].encode()).hexdigest()[:24]


def deferred_callback(update):
    callback = update.get('callback_query') or {}
    action = callback.get('data') or ''
    if action == 'help' or action.startswith(('help:', 'wallet:confirm:')) or (
        action.startswith('wallet:invoices:R-') and action.endswith(':confirm')
    ):
        return callback.get('id')
    return None


def install_callback_deferral():
    pending = ContextVar('deferred_callback', default=None)
    process, answer = bot.process_webhook_update, bot.answer_callback

    async def process_update(update):
        token = pending.set(deferred_callback(update))
        try:
            return await process(update)
        finally:
            pending.reset(token)

    async def answer_callback(callback_id, text=''):
        if callback_id != pending.get():
            await answer(callback_id,text)

    bot.process_webhook_update = process_update
    bot.answer_callback = answer_callback


async def update(update):
    callback_id = deferred_callback(update)
    answered = False

    async def alert(message=None):
        nonlocal answered
        if callback_id is None or answered:
            return False
        params = {'callback_query_id':callback_id}
        if message:
            params.update(text=message[:200],show_alert='true')
        try:
            await bot.offload(bot.telegram_call,'answerCallbackQuery',params,timeout=8)
        except (OSError, ValueError, RuntimeError):
            return False
        answered = True
        return True

    try:
        await dispatch(update, alert)
    finally:
        if callback_id and not answered:
            await alert()


async def dispatch(update, alert):
    callback = update.get('callback_query')
    message = (callback or {}).get('message') or update.get('message') or {}
    sender = (callback or message).get('from') or {}
    uid = bot.integer(sender.get('id'))
    chat = message.get('chat') or {}
    cid = bot.integer(chat.get('id'))
    # Financial details must never be posted to group chats, even by an owner.
    if not uid or cid != uid or chat.get('type') != 'private':
        return
    action = str((callback or {}).get('data') or '')
    if action == 'noop':
        return
    if action == 'help' or action.startswith('help:'):
        topic = action.removeprefix('help:')
        await alert(MENU_HELP.get(topic, MENU_HELP['home']))
        return
    text = str(message.get('text') or '').strip()
    command = text.split()[0].split('@')[0] if text else ''
    if not callback and command == '/help':
        return

    scope = None

    async def reply(text, rows=None, panel=None, *, parse_mode=None, invoice_order_id=None, weekly_costs=None):
        return await messages.reply(cid, text, rows, message if callback else None,
                                    panel=panel, generated_ms=data['generated_ms'] if panel else None,
                                    parse_mode=parse_mode, invoice_order_id=invoice_order_id, weekly_costs=weekly_costs,
                                    customer_id=scope)

    await bot.offload(bot.upsert_user, uid, sender.get('username', ''), sender.get('first_name', ''))
    record = await bot.offload(bot.user_record, uid)
    owner = is_owner(bot, uid, record)
    admin_requested = action == 'admin' or action.startswith('admin:') or command in {
        '/admin', '/link', '/unlink', '/assign', '/unassign', '/assignments'}
    if admin_requested and not owner:
        return
    try:
        data = await bot.offload(read_snapshot)
    except (OSError, ValueError, KeyError):
        await reply('داده تازه در دسترس نیست. کمی بعد دوباره امتحان کنید.')
        return
    if admin_requested:
        await admin_menu(reply, command, text, action, data)
        return
    account = await bot.offload(bot.customer_id, uid)
    customer = next((c for c in data['customers'] if c['id'] == account and c.get('enabled', True)), None)
    if customer is None:
        await reply(f'هنوز یک حساب صورتحساب به شما متصل نشده است.\nشناسه تلگرام: {uid}', [])
        return
    scope = customer['id']
    if callback and action != 'home' and not await bot.offload(
            messages.accepts_callback, cid, message.get('message_id'), scope, action):
        action = 'home'
    allowed = customer_links.panel_ids(customer)
    await bot.offload(record_activity, bot, uid)
    if action == vpn_credentials.BUTTON[1]:
        if not await bot.offload(vpn_credentials.reveal, bot, uid, scope):
            await reply('کلید API این حساب در دسترس نیست.', [navigation_row('settings')])
        return
    if action in {'settings', 'settings:mute:0', 'settings:mute:1', 'customer-mute:0', 'customer-mute:1'}:
        if action.startswith('settings:mute:'):
            await bot.offload(reminders.set_muted, bot, uid, scope, action.endswith(':1'))
        muted = scope in await bot.offload(reminders.muted_accounts, bot, uid)
        toggle = ('🔔 لغو بی‌صدا', 'settings:mute:0') if muted else ('🔕 بی‌صدا', 'settings:mute:1')
        controls = [reminders.BUTTON, toggle] if reminders.allowed_for(customer, allowed) else [toggle]
        rows = [controls]
        if vpn_credentials.enabled():
            rows.append([vpn_credentials.BUTTON])
        await reply('تنظیمات\nبی‌صدا کردن یادآورها فقط برای شما در این حساب اعمال می‌شود.',
                    [*rows, *menu_footer('settings', 'settings', 'home')])
        return
    if action.startswith(('customer:', 'customer-mute:')):
        await reply('این گزینه دیگر در دسترس نیست.', [navigation_row()])
        return
    if action == 'alerts' or action.startswith('alerts:') or (not callback and command in reminders.COMMANDS):
        await reminders.navigate(bot, reply, customer, uid, allowed, action, '' if callback else command, text)
        return
    if not callback and not command.startswith('/') and message.get('reply_to_message'):
        if await reminders.custom_reply(bot, reply, customer, uid, allowed, message, text):
            return
        if await wallet.input_reply(bot, reply, customer, uid, allowed, message, text):
            return
    if action == 'wallet' or action.startswith('wallet:') or (not callback and command in wallet.COMMANDS):
        await wallet.navigate(bot, reply, customer, uid, allowed, action, command, text,
                              alert=alert)
        return
    if not callback and wallet.is_gateway_amount(text) and wallet.can_manage(customer, allowed, False):
        if await wallet.navigate(bot, reply, customer, uid, allowed, 'wallet:gw:amount', command, text):
            return
    if action in PURCHASE_BUTTONS:
        await reply(f'{PURCHASE_BUTTONS[action]}\nخرید از طریق ربات هنوز فعال نشده است.',
                    [navigation_row()])
        return
    subscriptions_label = 'اشتراک‌های من'
    if action == 'subscriptions':
        await reply('اشتراک‌های من\nفهرست اشتراک‌ها هنوز در این ربات در دسترس نیست.',
                    [navigation_row()])
        return
    panels_label = 'پنل‌های من'
    if action == 'panels' or (not callback and command == '/panels'):
        rows = panel_rows(customer, allowed)
        title = panels_label if rows else 'هنوز پنلی به این حساب اضافه نشده است.'
        await reply(title, [*rows, *menu_footer('panels', 'panels')])
        return
    if callback:
        if action.startswith(('panel:', 'image:')):
            panel_id = action.split(':', 1)[1]
            selected = next((panel for panel in visible_panels(customer, allowed, False)
                             if panel['panel_id'] == panel_id), None)
            if selected is None:
                await reply('این پنل در حساب شما در دسترس نیست.', [navigation_row('panels')])
                return
            await reply(detail(selected, data['generated_ms'], html=True), menu_footer('panel', 'panel:' + panel_id, 'panels'),
                        panel=selected, parse_mode='HTML')
            return
    rows = [
        [(subscriptions_label, 'subscriptions'), (PURCHASE_BUTTONS['buy:subscription'], 'buy:subscription')],
        [(panels_label, 'panels'), (PURCHASE_BUTTONS['buy:panel'], 'buy:panel')],
    ]
    action_row = [('تنظیمات', 'settings')]
    if wallet.can_manage(customer, allowed, False):
        count = await bot.offload(due_invoice_count, bot, customer['id'], customer['wallet']['panels'])
        label, callback_data = wallet.WALLET_BUTTON
        action_row.append((f'{label} ({count})', callback_data, 'danger') if count else wallet.WALLET_BUTTON)
    rows.append(action_row)
    rows.extend(menu_footer('home', 'home'))
    await reply(home(customer, allowed, False, data.get('billing_rate_per_tb'), html=True), rows, parse_mode='HTML')


if __name__ == '__main__':
    from messages import initialize

    customer_links.initialize(bot, read_snapshot)
    initialize(bot)
    reminders.initialize(bot)
    data = json.loads(SNAPSHOT.read_text())
    bot.PANELS = {p['panel_id']: {'name': p['name'], 'kind': 'billing'}
                  for c in data['customers'] for p in c['wallet']['panels']}
    bot.handle_update = update
    raise SystemExit(bot.main())
