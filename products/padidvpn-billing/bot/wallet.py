"""Private wallet navigation. All money changes are handled by the local ledger."""
from html import escape
from datetime import datetime
from decimal import Decimal
import json
import re
import sqlite3
import socket
import subprocess
import sys
import time
from pathlib import Path
from zoneinfo import ZoneInfo

from gateway_icons import ASSET_NETWORK_ICONS, CURRENCY_ICONS, NETWORK_ICONS
from messages import DISPLAY_EMOJIS, button_emoji, display_emoji, menu_footer, navigation_row, pagination_row
from views import account_name, currency_label, html_caption_line
import renewal_reminders
import wallet_inputs

GATEWAY_LOADER = """from padidvpn_billing.customer_gateway_topups import main
main()
"""
BACK = navigation_row('wallet')
HOME = navigation_row()
WALLET_BUTTON = ('💰 مالی', 'wallet')
COMMANDS = {'/wallet', '/transfer', '/topup'}
DECIMAL = re.compile(r'[0-9]{1,10}(?:\.[0-9]{1,6})?')
AMOUNT_INPUT = re.compile(r'[$0-9۰-۹٠-٩.,٫٬+ -]{1,24}')
PUBLIC_ID = re.compile(r'C\.[0-9a-f]{12}', re.IGNORECASE | re.ASCII)
PLAIN_INPUT = str.maketrans('۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩٫', '01234567890123456789.')
ERRORS = {
    'customer_unavailable': 'دسترسی کامل به این حساب یا شناسه مقصد در دسترس نیست.',
    'same_customer': 'مبدأ و مقصد باید متفاوت باشند.',
    'insufficient_cash': 'موجودی نقدی برای این انتقال کافی نیست.',
    'invalid_amount': 'مبلغ انتقال خارج از محدوده مجاز است.',
    'fx_unavailable': 'نرخ تبدیل در دسترس نیست. کمی بعد تلاش کنید.',
    'transfer_unavailable': 'این انتقال برای حساب انتخاب‌شده در دسترس نیست.',
    'transfer_expired': 'مهلت تایید تمام شده است. انتقال را دوباره ثبت کنید.',
    'transaction_unavailable': 'این تراکنش برای حساب انتخاب‌شده در دسترس نیست.',
    'topup_unavailable': 'ثبت یا بررسی این درخواست شارژ در دسترس نیست.',
    'invalid_reference': 'شناسه پرداخت باید ۳ تا ۱۰۰ نویسه لاتین یا عدد باشد.',
    'reference_already_used': 'این شناسه پرداخت قبلاً تایید شده است.',
    'wallet_currency_changed': 'ارز کیف پول با درخواست ثبت‌شده مطابقت ندارد.',
    'gateway_unavailable': 'درگاه پرداخت موقتاً در دسترس نیست. کمی بعد دوباره تلاش کنید.',
    'gateway_amount_invalid': 'مبلغ را به دلار، از ۰٫۱۰ تا ۱۰٬۰۰۰ و با حداکثر دو رقم اعشار وارد کنید.',
    'gateway_routes_unavailable': 'این روش پرداخت در دسترس نیست. دوباره ارز و شبکه را انتخاب کنید.',
    'gateway_order_unavailable': 'این درخواست پرداخت در دسترس نیست یا منقضی شده است.',
    'gateway_credit_limit': 'این مبلغ از ظرفیت کیف پول بیشتر است. مبلغ کمتری وارد کنید.',
}
STATUSES = {'pending': 'در انتظار بررسی', 'approved': 'تایید شد', 'rejected': 'رد شد'}
PAGE_TOKEN = re.compile(r'p([1-9][0-9]{0,5})')
CHAIN_ALIASES = {'ARB_MAINNET': 'Arbitrum One', 'AVAX_MAINNET': 'C-Chain', 'BASE_MAINNET': 'Base Mainnet',
                 'BNB_MAINNET': 'BSC', 'MATIC_MAINNET': 'Polygon PoS', 'TON_MAINNET': 'The Open Network'}
# Token standards apply to token payments on these networks, not the native coin.
TOKEN_ALIASES = {'ETH_MAINNET': ('ETH', 'ERC20'), 'BNB_MAINNET': ('BNB', 'BEP20'),
                 'TRON_MAINNET': ('TRX', 'TRC20'), 'SOL_MAINNET': ('SOL', 'SPL'),
                 'TON_MAINNET': ('TON', 'Jetton')}


def can_manage(customer, allowed, owner):
    panels = {panel['panel_id'] for panel in customer['wallet']['panels']}
    return bool(panels) and (owner or panels.issubset(allowed))


def page_number(action):
    match = PAGE_TOKEN.fullmatch(action.rsplit(':', 1)[-1])
    return int(match[1]) if match else 1


def page_action(action, page):
    return action if page == 1 else f'{action}:p{page}'


def page_rows(action, page, last):
    return [pagination_row(action, page, last)] if last > 1 else []


def controller_container():
    return 'padidvpn-wallet-bridge'


WALLET_SOCKET = Path('/opt/padidvpn/ipc/wallet.sock')


def wallet_bridge(request, timeout):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        try:
            connection.connect(str(WALLET_SOCKET))
        except (FileNotFoundError, ConnectionRefusedError):
            # Only fall back before sending anything. An admitted mutation can
            # succeed even if the response is lost.
            return False, None
        connection.sendall(json.dumps(request).encode() + b'\n')
        with connection.makefile('rb') as response:
            raw = response.readline(16 * 1024 * 1024)
        result = json.loads(raw)
        if 'bridge_error' in result:
            raise RuntimeError('Wallet backend request failed')
        return True, result['value']


def call_wallet(action, customer_id, uid, allowed, owner, **params):
    loader = """from padidvpn_billing.customer_wallet_actions import main
main()
"""
    request = {'action': action, 'customer_id': customer_id, 'params': params,
               'actor': {'id': f'telegram:{uid}', 'panels': sorted(allowed), 'owner': owner}}
    connected, result = wallet_bridge({'wallet': request}, timeout=20)
    if connected:
        return result
    response = subprocess.run(['docker', 'exec', '-i', controller_container(), 'python', '-c', loader],
                              input=json.dumps(request), text=True, capture_output=True, check=True,
                              timeout=20)
    return json.loads(response.stdout)


def gateway_command(command, payload=None):
    connected, result = wallet_bridge({'gateway': command, 'payload': payload}, timeout=18)
    if connected:
        return result
    response = subprocess.run(
        ['docker', 'exec', '-i', controller_container(), 'python', '-c', GATEWAY_LOADER, command],
        input=None if payload is None else json.dumps(payload), text=True, capture_output=True, timeout=18, check=True,
    )
    return json.loads(response.stdout) if response.stdout.strip() else None


def amount(value, currency):
    display = value.rstrip('0').rstrip('.') if '.' in value else value
    return display + ' ' + currency_label(currency)


def is_gateway_amount(text):
    return bool(AMOUNT_INPUT.fullmatch(text)) and any(char.isdecimal() for char in text)


def payment_status(view, *, now_ms=None):
    status = view['status']
    now_ms = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    if status == 'pending' and view.get('expires_at_ms', 0) <= now_ms:
        return 'مهلت ارسال گذشته، در حال بررسی پرداخت'
    return {'creating': 'در حال صدور فاکتور', 'pending': 'در انتظار پرداخت',
            'confirming': 'در انتظار تأیید و ثبت موجودی', 'credited': 'پرداخت شده',
            'expired': 'منقضی شده', 'canceled': 'لغو شده', 'failed': 'صدور فاکتور ناموفق',
            'review': 'نیازمند بررسی'}.get(status, 'در حال آماده‌سازی')


def payment_usd(view):
    whole, cents = divmod(view['usd_cents'], 100)
    return f'{whole:,}.{cents:02d} دلار'


def payment_network_alias(chain, symbol):
    native, token_alias = TOKEN_ALIASES.get(chain, (None, None))
    return token_alias if token_alias and symbol != native else CHAIN_ALIASES.get(chain)


def payment_network(name, chain, symbol):
    alias = payment_network_alias(chain, symbol)
    return f'{alias} ({name})' if alias and alias.casefold() not in name.casefold() else name


def payment_route_icon(symbol, chain):
    return ASSET_NETWORK_ICONS.get((symbol, chain)) or NETWORK_ICONS.get(chain)


def invoice_emoji(icon_id, fallback):
    return f'<tg-emoji emoji-id="{icon_id}">{fallback}</tg-emoji>' if icon_id else fallback


def payment_receipt(view):
    if view.get('purpose') and view.get('applied'):
        return 'فاکتور تمدید پرداخت شد.'
    receipt = ['افزایش موجودی: ' + amount(view['credited_amount'], view['credited_currency'])]
    if view.get('purpose'):
        receipt.insert(0,'مبلغ پرداختی به موجودی نقدی اضافه شد. تراکنش اصلی هنوز تسویه نشده است.')
    if view.get('bonus_amount'):
        bonus = amount(view['bonus_amount'], view['credited_currency'])
        eligible = amount(view['bonus_eligible_amount'], view['credited_currency'])
        receipt.append(f'🎁 هدیه مصرف ترافیک: {bonus} ({view["bonus_percent"]}٪ از {eligible})')
    return '\n'.join(html_caption_line(line) for line in receipt)


def invoice_notice(view, customer):
    reference = view.get('invoice_id') or view['id']
    text = (f'وضعیت فاکتور {escape(reference)}: {payment_status(view)}\n'
            f'{escape(payment_description(view))} {account_name(customer)} - {payment_usd(view)}')
    if view['status'] == 'credited':
        text += '\n\n' + payment_receipt(view)
    return text


def checkout_parent(view):
    number = view.get('renewal_number')
    if number:
        return 'wallet:invoices:' + number
    return 'wallet:gw:history' if view.get('invoice_id') else 'wallet'


def invoice_card(view, customer):
    status = view['status']
    now_ms = time.time_ns() // 1_000_000
    remaining_ms = view.get('expires_at_ms', 0) - now_ms
    label = payment_status(view, now_ms=now_ms)
    reference = view.get('invoice_id') or view['id']
    invoice_icon = invoice_emoji('5877694016232889921', '💳')
    description_icon = invoice_emoji('5323538339062628165', '💬')
    sections = [f'{invoice_icon} فاکتور شمارهٔ <code>{escape(reference)}</code> ({label})',
                f'{description_icon} توضیحات: {escape(payment_description(view))} {account_name(customer)} - {payment_usd(view)}']
    rows = []
    if status == 'pending' and remaining_ms > 0:
        payable, address = view['payable_amount'], view['address']
        chain, symbol = view.get('chain'), view['symbol']
        network = payment_network_alias(chain, symbol) or view['network']
        wallet_icon = invoice_emoji('5190610252302673514', '📌')
        currency_icon = payment_route_icon(symbol, chain) or CURRENCY_ICONS.get(symbol)
        amount_icon = invoice_emoji(currency_icon, '💲') if currency_icon else display_emoji('🪙')
        bank = view.get('payment_provider') == 'autobank'
        address_label = 'شماره کارت مقصد' if bank else 'آدرس کیف پول'
        currency_label = 'ریال' if bank else f'{escape(symbol)} ({escape(network)})'
        sections.append(f'{wallet_icon} <b>{address_label}:</b> <code>{escape(address)}</code>\n'
                        f'{amount_icon} <b>مبلغ:</b> <code>{escape(payable)}</code> {currency_label}')
        hours, minutes = divmod((remaining_ms + 59_999) // 60_000, 60)
        deadline = [f'{hours} ساعت'] if hours else []
        if minutes:
            deadline.append(f'{minutes} دقیقهٔ')
        sections.append('همین مبلغ دقیق را به شماره کارت بالا واریز کنید تا پرداخت به‌صورت خودکار شناسایی و ثبت شود.'
                        if bank else 'همین مبلغ دقیق را روی شبکهٔ مشخص‌شده ارسال کنید تا پرداخت به‌صورت خودکار شناسایی و ثبت شود.')
        sections.append('پرداخت را تا ' + ' و '.join(deadline) + ' دیگر انجام دهید.')
        rows.append([{'text': 'کپی مبلغ', 'copy_text': {'text': payable}},
                     {'text': 'کپی شماره کارت' if bank else 'کپی والت', 'copy_text': {'text': address}}])
    if status == 'credited':
        sections.append(payment_receipt(view))
    return '\n\n'.join(sections), [*rows, *menu_footer('gateway_invoice', 'wallet:gw:v:' + view['id'], checkout_parent(view))]


def payment_description(view):
    if view.get('purpose') == 'renewal':
        return 'پرداخت فاکتور تمدید #' + view['renewal_number']
    return 'شارژ کیف پول'


def insufficient_message(result):
    return ('موجودی نقدی کافی نیست. '
            f'{amount(result["shortfall"],result["currency"])} بیشتر نیاز دارید.')


async def gateway_navigation(reply, request, action, command, text, customer, *, initial=None):
    if initial is not None:
        value = initial
    elif action == 'wallet:gw:start' or command == '/topup':
        tokens = text.split()
        value = await request('gateway_begin', **({'amount': tokens[1]} if command and len(tokens) == 2 else {}))
    elif action == 'wallet:gw:amount':
        value = await request('gateway_amount', amount=text)
        if value and value['status'] == 'no_draft':
            return False
    elif action == 'wallet:gw:history' or action.startswith('wallet:gw:history:'):
        history = await request('gateway_history', page=page_number(action))
        if history is not None:
            page, last = history['page'], history['last']
            base = 'wallet:gw:history'
            status_buttons = {'credited': ('✅', 'success'), 'canceled': ('❌', 'danger'),
                              'expired': ('⌛', 'danger'), 'failed': ('⚠️', 'danger')}
            rows = []
            for item in history['rows']:
                emoji, style = status_buttons.get(item['status'], ('⏳', 'primary'))
                label = f'{emoji} {payment_usd(item)} · {payment_status(item)}'
                rows.append([(label, 'wallet:gw:s:' + item['id'], style)])
            await reply(f'{button_emoji("🕘 تاریخچه شارژ", "🕔")} تاریخچه شارژ' if rows else 'شارژ دیگری ثبت نشده است.',
                        [*rows, *page_rows(base, page, last),
                         *menu_footer('topup_history', page_action(base, page), 'wallet:tx')], parse_mode='HTML')
        return True
    else:
        parts = action.split(':')
        methods = {'c': 'currencies', 'a': 'networks', 'n': 'select', 's': 'check', 'x': 'cancel',
                   'r': 'draft_view', 'v': 'invoice_view'}
        expected = 5 if parts[2] in {'a', 'n', 'r'} else 4
        if len(parts) != expected or parts[2] not in methods:
            await reply(ERRORS['gateway_order_unavailable'], [BACK])
            return True
        params = {'order_id': parts[3]}
        if expected == 5:
            params['stage' if parts[2] == 'r' else 'key'] = parts[4]
        value = await request('gateway_' + methods[parts[2]], **params)
    if value is None:
        return True

    status = value['status']
    order = value['id']
    cancel = [('❌ انصراف', 'wallet:gw:x:' + order)]
    parent = checkout_parent(value)
    if status == 'amount':
        lines = ['مبلغ شارژ را به دلار بفرستید.', 'از ۰٫۱۰ تا ۱۰٬۰۰۰ دلار', 'مثال 12.50']
        tiers = value.get('bonus_tiers')
        if tiers:
            thresholds = [
                'از ' + format(Decimal(tier['usd_cents']) / 100, '.2f').removesuffix('.00') + ' دلار'
                for tier in tiers
            ]
            width = max(map(len, thresholds)) + 3
            lines.extend(['', f'{display_emoji("🎁")} هدیه مصرف ترافیک'])
            # Keep each padded row right-to-left inside the monospace span.
            for threshold, tier in zip(thresholds, tiers):
                percent = f'{tier["percent"]}٪'
                lines.append(f'<code>\u2067{threshold:<{width}}·  {percent:>4}\u2069</code>')
            lines.extend(['', 'نرخ هدیه بر اساس مبلغ پرداخت است و فقط به بخش باقی‌مانده پس از تسویه بدهی تعلق می‌گیرد.'])
        await reply('\n'.join(lines),
                    [cancel, *menu_footer('amount', f'wallet:gw:r:{order}:amount', parent)], parse_mode='HTML')
    elif status in {'currency', 'network'}:
        code = 'a' if status == 'currency' else 'n'
        buttons = []
        for item in value['options']:
            label = item['label']
            if status == 'network':
                chain, symbol = item.get('chain'), value['symbol']
                label = 'بلوبانک' if chain == 'autobank' else payment_network(label, chain, symbol)
                icon_id = payment_route_icon(symbol, chain) or DISPLAY_EMOJIS['🌐']
            else:
                icon_id = CURRENCY_ICONS.get(label)
                if label == 'IRR':
                    label = 'ریال · بلوبانک'
                    icon_id = '5783135105711084620'
            callback = f'wallet:gw:{code}:{order}:{item["key"]}'
            if icon_id:
                buttons.append({'text': label, 'callback_data': callback, 'icon_custom_emoji_id': icon_id})
            else:
                buttons.append((f'🪙 {label}', callback))
        rows = [buttons[index:index + 2] for index in range(0, len(buttons), 2)]
        prompt = 'ارز پرداخت را انتخاب کنید.' if status == 'currency' else f'شبکهٔ {value["symbol"]} را انتخاب کنید.'
        if status == 'network':
            if value['symbol'] == 'IRR':
                prompt = 'برای دریافت شماره کارت و مبلغ دقیق، بلوبانک را انتخاب کنید.'
            parent = 'wallet:gw:c:' + order
        refresh = f'wallet:gw:r:{order}:network' if status == 'network' else f'wallet:gw:c:{order}'
        heading = payment_description(value) + '\n' if value.get('purpose') else ''
        await reply(heading + payment_usd(value) + '\n' + prompt, [*rows, cancel, *menu_footer(status, refresh, parent)])
    elif value.get('invoice_id'):
        caption, rows = invoice_card(value, customer)
        await reply(caption, rows, parse_mode='HTML',
                    invoice_order_id=order if status in {'pending', 'confirming'} else None)
    elif status == 'canceled':
        await reply('درخواست شارژ لغو شد.', menu_footer('topup', f'wallet:gw:r:{order}:amount', parent))
    else:
        lines = ['شارژ کیف پول · ' + payment_usd(value), payment_status(value)]
        await reply('\n'.join(lines), menu_footer('gateway_invoice', 'wallet:gw:v:' + order, parent),
                    invoice_order_id=order if status == 'creating' else None)
    return True


async def input_reply(bot, reply, customer, uid, allowed, message, text):
    message_id = (message.get('reply_to_message') or {}).get('message_id')
    if not message_id or not text:
        return False
    prompt = await bot.offload(wallet_inputs.lookup, bot, uid, message_id)
    if not prompt:
        return False
    if prompt['kind'] not in {'recipient', 'transfer', 'topup'}:
        await bot.offload(wallet_inputs.clear, bot, uid, message_id)
        await reply('این درخواست دیگر در دسترس نیست.', [BACK])
        return True
    if (prompt['customer_id'] != customer['id'] or prompt['expires_at'] <= time.time()
            or not can_manage(customer, allowed, False)):
        await reply('این درخواست منقضی شده یا برای حساب دیگری است.', [BACK])
        return True
    await navigate(bot, reply, customer, uid, allowed, '', '', text, prompt=prompt)
    return True


async def transfer_preview(reply, request, customer, recipient, value):
    view = await request('prepare_transfer', recipient=recipient, amount=value, report_shortfall=True)
    if view is None:
        return False
    await show_transfer(reply, customer, view)
    return True


async def show_transfer(reply, customer, view):
    refresh = 'wallet:preview:' + view['id']
    if view.get('completed'):
        await reply(f'انتقال {amount(view["target_amount"], view["target_currency"])} '
                    f'به مشتری {view["target_public_id"]} ثبت شد.\nشناسه انتقال: {view["id"]}',
                    menu_footer('transfer_done', refresh, 'wallet:transfer'))
        return
    lines = [f'شناسه مقصد: {view["target_public_id"]}',
             f'کسر از مبدأ: {amount(view["source_amount"], view["source_currency"])}',
             f'واریز به مقصد: {amount(view["target_amount"], view["target_currency"])}']
    if view['fx']:
        lines.append(f'نرخ تبدیل: هر دلار {view["fx"]["irt_per_usd"]} تومان')
        lines.append('این نرخ تا پایان بازه پنج‌دقیقه‌ای معتبر است.')
    source = f'مبدأ: {account_name(customer)} ({escape(view["source_public_id"])})'
    await reply(source + '\n' + escape('\n'.join(lines), quote=False),
                [[('✅ تایید انتقال', 'wallet:confirm:' + view['id'])],
                 *menu_footer('transfer_preview', refresh, 'wallet:transfer')], parse_mode='HTML')


async def wallet_input(bot, reply, request, customer, uid, prompt, text):
    customer_id = customer['id']
    currency = customer['wallet'].get('currency', 'USD')
    value = text.translate(PLAIN_INPUT).strip()
    if prompt['kind'] == 'recipient':
        if not PUBLIC_ID.fullmatch(value):
            await reply('شناسه مقصد را به شکل C.123456789ABC در پاسخ به پیام قبلی وارد کنید.', [BACK])
            return
        await bot.offload(wallet_inputs.ask, bot, uid, customer_id, 'transfer',
                          f'مبلغ انتقال به {currency_label(currency)} را در پاسخ به همین پیام بفرستید.', value.upper())
    elif prompt['kind'] == 'transfer':
        if not DECIMAL.fullmatch(value) or not any(ch in '123456789' for ch in value):
            await reply('مبلغ مثبت را در پاسخ به پیام قبلی بفرستید.', [BACK])
            return
        if await transfer_preview(reply, request, customer, prompt['recipient'], value):
            await bot.offload(wallet_inputs.clear, bot, uid, prompt['message_id'])
    elif prompt['kind'] == 'topup':
        parts = value.split(maxsplit=1)
        if len(parts) != 2 or not DECIMAL.fullmatch(parts[0]):
            await reply('مبلغ و شناسه پرداخت را در پاسخ به پیام قبلی بفرستید.', [BACK])
            return
        if await manual_topup(reply, request, customer, *parts):
            await bot.offload(wallet_inputs.clear, bot, uid, prompt['message_id'])


async def manual_topup(reply, request, customer, value, reference):
    view = await request('request_topup', amount=value, reference=reference)
    if view is not None:
        await reply(f'درخواست شارژ {account_name(customer)}\n'
                    f'{amount(view["amount"], view["currency"])} · {STATUSES[view["status"]]}', [BACK], parse_mode='HTML')
    return view is not None


TRANSACTION_LABELS = {
    'credit': 'واریز نقدی', 'debit': 'برداشت نقدی', 'bonus_credit': 'افزایش هدیه',
    'bonus_debit': 'کسر هدیه', 'charge': 'هزینه مصرف', 'set_cash': 'تنظیم موجودی',
    'set_bonus': 'تنظیم هدیه',
}
TEHRAN = ZoneInfo('Asia/Tehran')


def transaction_date(row):
    return datetime.fromisoformat(row['created_at']).astimezone(TEHRAN).strftime('%Y-%m-%d %H:%M')


async def transaction_history(reply, request, customer, action):
    parts = action.split(':')
    if parts[2] not in {'list', 'new', 'old'}:
        row = await request('transaction', transaction_id=parts[2])
        if row:
            currency = row['currency']
            panel = next((p['name'] for p in customer['wallet']['panels'] if p['panel_id']==row['panel_id']), None)
            lines = [TRANSACTION_LABELS.get(row['kind'], row['kind']), transaction_date(row)]
            if panel:
                lines.append(panel)
            lines.extend([f'تغییر نقدی: {amount(row["cash_delta"],currency)}',
                          f'تغییر هدیه: {amount(row["bonus_delta"],currency)}',
                          f'موجودی پس از تراکنش: {amount(row["cash_after"],currency)}',
                          f'هدیه پس از تراکنش: {amount(row["bonus_after"],currency)}', row['reason'][:280]])
            page = page_number(action)
            parent = page_action('wallet:tx:list', page)
            await reply('\n'.join(lines), menu_footer('transaction', action, parent))
        return
    page = await request('transactions', page=page_number(action))
    if page is None:
        return
    records = page['rows']
    number, last = page['page'], page['last']
    base = 'wallet:tx:list'
    suffix = f':p{number}' if number > 1 else ''
    rows = [[(f'{TRANSACTION_LABELS.get(row["kind"],row["kind"])} · '
              f'{amount(row["amount"],row["currency"])} · {transaction_date(row)[5:]}',
              'wallet:tx:'+row['id']+suffix)] for row in records]
    await reply(f'{button_emoji("📋 جزئیات تراکنش‌ها", "📰")} ریزهزینه‌ها' if rows else 'ریزهزینه دیگری وجود ندارد.',
                [*rows, *page_rows(base, number, last), *menu_footer('transactions', page_action(base, number), 'wallet:tx')], parse_mode='HTML')


async def show_transfer_history(reply, request, action):
    page = await request('transfer_history', page=page_number(action))
    if page is None:
        return
    entries = page['rows']
    number, last = page['page'], page['last']
    base = 'wallet:transfer:history'
    lines = []
    for item in entries:
        direction = '↙️ دریافت از' if item['incoming'] else '↗️ ارسال به'
        counterparty = item['counterparty'] or 'شناسه نامشخص'
        when = datetime.fromisoformat(item['completed_at']).astimezone(TEHRAN).strftime('%Y-%m-%d %H:%M')
        summary = html_caption_line(f'{direction} {counterparty} · {amount(item["amount"], item["currency"])}')
        lines.append(f'{summary}\n{when}')
    text = f'{button_emoji("🕘 تاریخچه انتقال", "🕔")} تاریخچه انتقال\n\n' + (
        '\n\n'.join(lines) if lines else 'انتقالی ثبت نشده است.'
    )
    await reply(text, [*page_rows(base, number, last),
                       *menu_footer('transfer_history', page_action(base, number), 'wallet:tx')], parse_mode='HTML')


def sync_paid_renewals(bot, invoice_id=None):
    try:
        pending = renewal_reminders.pending_renewal_advances(bot, invoice_id)
    except sqlite3.Error:
        return
    for row in pending:
        try:
            receipt = json.loads(row['payment_receipt'])
            result = call_wallet('advance_renewal', row['customer_id'], 0, (), True,
                invoice_number=f'R-{row["id"]:06d}', panel_id=row['panel_id'],
                due_on=row['due_on'], ledger_id=receipt['ledger_id']).get('result', {})
            if result.get('status') in {'advanced', 'already_advanced', 'different_cycle'}:
                renewal_reminders.mark_renewal_synced(bot, row['id'])
        except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError):
            continue


def settle_renewal(bot, job):
    if job['payment_mode']=='split':
        renewal_reminders.finish_payment(bot,job,{'error':'checkout_ended'})
        return None
    uid = job['payment_actor_id']
    automatic = uid == 0 and job['payment_mode'] == 'wallet'
    try:
        if not automatic and bot.customer_id(uid) != job['customer_id']:
            renewal_reminders.finish_payment(bot, job, {'error': 'customer_unavailable'})
            return None
        panels = () if automatic else bot.assigned_panels(uid)
        if job['payment_mode']=='direct':
            view = call_wallet('gateway_checkout_state', job['customer_id'], uid, panels, automatic,
                               order_id=job['payment_attempt'])['result']
            if view.get('applied'):
                invoice_id = renewal_reminders.finish_gateway_renewal(bot, job['customer_id'], view)
                if invoice_id is not None:
                    sync_paid_renewals(bot, invoice_id)
            elif view['status'] in ('expired','canceled','failed','credited') or (
                view['status']=='missing' and time.time()-(job['payment_started'] or 0)>900
            ):
                renewal_reminders.finish_payment(bot,job,{'error':'checkout_ended'})
            return None
        response = call_wallet('pay_renewal', job['customer_id'], uid,
            panels, automatic,
            attempt_id=job['payment_attempt'], invoice_number=f'R-{job["id"]:06d}',
            panel_id=job['panel_id'], amount_usd=job['price_usd'].replace(',', ''))
        receipt = response['result']
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        return None
    if not receipt.get('ledger_id') and receipt.get('error') not in {
        'customer_unavailable', 'insufficient_cash', 'fx_unavailable', 'invalid_amount',
    }:
        return None
    renewal_reminders.finish_payment(bot, job, receipt)
    if 'ledger_id' in receipt:
        sync_paid_renewals(bot, job['id'])
    return receipt


def retry_renewals(bot):
    for job in renewal_reminders.pending_payments(bot):
        settle_renewal(bot, job)
    sync_paid_renewals(bot)


async def invoice_menu(bot, reply, customer, action, uid, request=None, alert=None):
    panels = customer['wallet']['panels']
    account = customer['id']
    parts = action.split(':')[2:]
    if parts and parts[0] != 'more' and not PAGE_TOKEN.fullmatch(parts[0]):
        page = page_number(parts[1]) if len(parts) > 1 else 1
        parent = page_action('wallet:invoices', page)
        back = navigation_row(parent)
        suffix = f':p{page}' if page > 1 else ''
        if len(parts) > 1 and PAGE_TOKEN.fullmatch(parts[1]):
            parts.pop(1)
        match = re.fullmatch(r'R-([0-9]{6,18})', parts[0])
        if not match:
            await reply('این فاکتور در دسترس نیست.', [back])
            return
        record = await bot.offload(renewal_reminders.invoice_by_id, bot, account, panels, int(match[1]))
        if record is None:
            await reply('این فاکتور در دسترس نیست.', [back])
            return
        current = record['status']
        label = renewal_reminders.INVOICE_STATUSES[current]
        text = renewal_reminders.invoice_text(record) + f'\nوضعیت: {label}'
        prefix = f'wallet:invoices:{record["number"]}{suffix}'
        if parts[1:] in (['direct'],['checkout']) and current=='unpaid' and request:
            job = await bot.offload(renewal_reminders.reserve_payment,bot,account,panels,int(match[1]),uid,'direct')
            if job:
                if job['payment_actor_id']!=uid:
                    await reply('پرداخت این فاکتور از حساب دیگری در حال پیگیری است.', [back])
                    return
                view = await request('gateway_renewal',order_id=job['payment_attempt'],invoice_number=record['number'],
                                     panel_id=job['panel_id'],amount=job['price_usd'].replace(',',''))
                if view:
                    await gateway_navigation(reply,request,'','','',customer,initial=view)
                return
        if parts[1:] == ['confirm'] and current == 'unpaid':
            job = await bot.offload(renewal_reminders.reserve_payment, bot, account, panels, int(match[1]), uid)
            if job is not None:
                receipt = await bot.offload(settle_renewal, bot, job)
                if receipt is None:
                    await reply('پرداخت در حال بررسی است. وضعیت را از همین فاکتور پیگیری کنید.',
                                menu_footer('invoice', prefix, parent))
                    return
                if receipt.get('error'):
                    if receipt.get('shortfall'):
                        message = insufficient_message(receipt)
                        if alert and await alert(message):
                            return
                    else:
                        message = ERRORS.get(receipt['error'], 'پرداخت انجام نشد.')
                    await reply(message, menu_footer('invoice', prefix, parent))
                    return
            await invoice_menu(bot, reply, customer, prefix, uid, request, alert)
            return
        if parts[1:] == ['pay'] and current == 'unpaid' and not record.get('payment_pending'):
            explanation = 'مبلغ فاکتور از موجودی نقدی همین حساب کسر می‌شود.'
            if customer['wallet'].get('currency') == 'IRT':
                explanation += ' مبلغ دلاری با نرخ ثبت‌شدهٔ فعلی به تومان تبدیل می‌شود.'
            await reply(text+'\n\n'+explanation, [[('✅ تأیید پرداخت از موجودی', prefix+':confirm','success')],
                                                    *menu_footer('invoice_pay', prefix+':pay', prefix)])
            return
        rows = []
        if record.get('payment_pending'):
            text += '\nپرداخت در حال بررسی است.'
            if record.get('checkout_mode')=='direct':
                rows.append([('💳 ادامه پرداخت',prefix+':checkout')])
        elif current == 'unpaid':
            rows.append([('💳 پرداخت از موجودی', prefix+':pay')])
            rows.append([('پرداخت مستقیم',prefix+':direct')])
        if record.get('payment'):
            receipt = record['payment']
            label = 'پرداخت' if receipt.get('method')=='gateway' else 'پرداخت از موجودی'
            text += f'\n{label}: {amount(receipt["amount"],receipt["currency"])}'
        await reply(text, [*rows, *menu_footer('invoice', prefix, parent)])
        return
    records, page, last = await bot.offload(renewal_reminders.invoice_history, bot, account, panels, page_number(action))
    base = 'wallet:invoices'
    suffix = f':p{page}' if page > 1 else ''
    today = datetime.now(TEHRAN).date()
    rows = []
    for record in records:
        due = record['due_on']
        label = f'{record["panel"]} - {due.isoformat()}'
        if record['status'] == 'unpaid':
            label += f' ({renewal_reminders.days_label((due-today).days)})'
        button = (label, 'wallet:invoices:'+record['number']+suffix)
        style = renewal_reminders.INVOICE_STYLES.get(record['status'])
        rows.append([(*button,style) if style else button])
    await reply(f'{button_emoji("🧾 فاکتورها", "📝")} فاکتورهای حساب' if rows else 'هنوز فاکتوری ثبت نشده است.',
                [*rows, *page_rows(base, page, last), *menu_footer('invoices', page_action(base, page), 'wallet')], parse_mode='HTML')


async def navigate(bot, reply, customer, uid, allowed, action, command, text, *, prompt=None, alert=None):
    if not can_manage(customer, allowed, False):
        await reply('دسترسی به بخش مالی نیازمند دسترسی به همه پنل‌های مشتری است.', [HOME])
        return
    customer_id = customer['id']

    async def request(operation, **params):
        def authorized_call():
            if bot.customer_id(uid) != customer_id:
                return {'error': 'customer_unavailable'}
            current_panels = set(bot.assigned_panels(uid))
            return call_wallet(operation, customer_id, uid, current_panels, False, **params)

        try:
            response = await bot.offload(authorized_call)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            await reply('بخش مالی در دسترس نیست. برای بررسی نتیجه، دوباره همین دکمه را بزنید.', [BACK])
            return None
        if 'error' in response:
            await reply(ERRORS.get(response['error'], 'مبلغ یا اطلاعات واردشده معتبر نیست.'), [BACK])
            return None
        result = response['result']
        if isinstance(result,dict) and result.get('error')=='insufficient_cash':
            message = insufficient_message(result)
            if not alert or not await alert(message):
                await reply(message,[BACK])
            return None
        return result

    if prompt:
        await wallet_input(bot, reply, request, customer, uid, prompt, text)
        return
    if action.startswith('wallet:gw:') or (command == '/topup' and len(text.split()) <= 2):
        return await gateway_navigation(reply, request, action, command, text, customer)
    if action == 'wallet' or command == '/wallet':
        view = await request('wallet')
        if view is None:
            return
        currency = view['currency']
        heading = (f'{button_emoji(WALLET_BUTTON[0], "💰")} مالی · {account_name(customer)}\nشناسه مشتری: {view["public_id"]}\n'
                   f'موجودی نقدی: {amount(view["cash"], currency)}\n'
                   f'{display_emoji("🎁")} هدیه: {amount(view["bonus"], currency)}')
        rows = [[('🔁 انتقال موجودی', 'wallet:transfer')]]
        if view.get('gateway_topups') or view['manual_topups']:
            rows[0].append(('➕ شارژ موجودی', 'wallet:topup'))
        count = await bot.offload(
            renewal_reminders.due_invoice_count, bot, customer_id, customer['wallet']['panels'],
        )
        invoices = (f'🧾 فاکتورها ({count})', 'wallet:invoices', 'danger') if count else (
            '🧾 فاکتورها', 'wallet:invoices',
        )
        rows.append([('🕘 ریزهزینه‌ها', 'wallet:tx'), invoices])
        rows.extend(menu_footer('finance', 'wallet'))
        await reply(heading, rows, parse_mode='HTML')
    elif action == 'wallet:invoices' or action.startswith('wallet:invoices:'):
        await invoice_menu(bot, reply, customer, action, uid, request, alert)
    elif action == 'wallet:transfer:history' or action.startswith('wallet:transfer:history:'):
        await show_transfer_history(reply, request, action)
    elif action == 'wallet:transfer':
        view = await request('wallet')
        if view is None:
            return
        prefix = f'wallet:tr:{wallet_inputs.account_key(customer_id)}:'
        rows = []
        if view.get('external_transfers'):
            rows.append([('🔢 وارد کردن شناسه مشتری', prefix+'external')])
        await reply(f'مبدأ انتقال: {account_name(customer)}\n' +
                    ('مقصد انتقال از موجودی نقدی را انتخاب کنید.' if rows else 'حساب مقصد در دسترس نیست.'),
                    [*rows, *menu_footer('transfer', 'wallet:transfer', 'wallet')], parse_mode='HTML')
    elif action.startswith('wallet:tr:'):
        parts = action.split(':')
        if len(parts) != 4 or parts[2] != wallet_inputs.account_key(customer_id):
            await reply(ERRORS['transfer_unavailable'], [BACK])
            return
        if parts[3] == 'external':
            view = await request('wallet')
            if view and view.get('external_transfers'):
                await bot.offload(wallet_inputs.ask, bot, uid, customer_id, 'recipient',
                                  'شناسه مشتری مقصد را در پاسخ به همین پیام بفرستید.')
            return
        await reply(ERRORS['customer_unavailable'], [BACK])
    elif command == '/transfer':
        tokens = text.split()
        if len(tokens) != 3 or not DECIMAL.fullmatch(tokens[2]):
            await reply('از بخش مالی مقصد انتقال را انتخاب کنید.', [[('🔁 انتقال موجودی', 'wallet:transfer')], BACK])
            return
        await transfer_preview(reply, request, customer, tokens[1], tokens[2])
    elif action.startswith(('wallet:confirm:', 'wallet:preview:')):
        operation = action.split(':', 2)[2]
        if action.startswith('wallet:confirm:'):
            view = await request('confirm_transfer', operation=operation, report_shortfall=True)
        else:
            view = await request('transfer_preview', operation=operation)
        if view is not None:
            await show_transfer(reply, customer, view)
    elif action in {'wallet:topup', 'wallet:topup:manual'}:
        view = await request('wallet')
        if view is None:
            return
        if action == 'wallet:topup' and view.get('gateway_topups'):
            return await gateway_navigation(reply, request, 'wallet:gw:start', '', '', customer)
        if not view['manual_topups']:
            await reply(ERRORS['topup_unavailable'], [BACK])
            return
        await bot.offload(wallet_inputs.ask, bot, uid, customer_id, 'topup',
                          f'مبلغ به {currency_label(view["currency"])} و شناسه پرداخت را در پاسخ به همین پیام بفرستید. '
                          'مثال: 12.50 ABC123')
    elif command == '/topup':
        tokens = text.split()
        if len(tokens) != 3 or not DECIMAL.fullmatch(tokens[1]):
            await reply('مبلغ و شناسه پرداخت را از گزینه شارژ موجودی وارد کنید.', [BACK])
            return
        await manual_topup(reply, request, customer, tokens[1], tokens[2])
    elif action == 'wallet:tx':
        costs = await request('weekly_costs')
        if costs is not None:
            await reply(f'{button_emoji("🕘 ریزهزینه‌ها", "📖")} ریزهزینه‌ها · ۷ روز اخیر\nهزینهٔ ترافیک و تمدید ثبت‌شدهٔ هر پنل به وقت تهران.',
                        [[('📋 جزئیات تراکنش‌ها', 'wallet:tx:list')],
                         [('🕘 تاریخچه انتقال', 'wallet:transfer:history'), ('🕘 تاریخچه شارژ', 'wallet:gw:history')],
                         *menu_footer('costs', 'wallet:tx', 'wallet')],
                        weekly_costs=costs, parse_mode='HTML')
    elif action.startswith('wallet:tx:'):
        await transaction_history(reply, request, customer, action)
    elif action == 'wallet:topups':
        queue = await request('topup_queue')
        if queue is None:
            return
        items = [[('🧾 ' + amount(item['amount'], item['currency']) + ' · ' + item['reference'][:32],
                   'wallet:review:' + item['id'])] for item in queue]
        await reply(f'درخواست‌های شارژ {account_name(customer)}' if items else 'درخواست معلقی وجود ندارد.',
                    [*items, *menu_footer('manual_topups', 'wallet:topups', 'wallet')], parse_mode='HTML')
    elif action.startswith('wallet:review:'):
        view = await request('topup_details', operation=action.split(':', 2)[2])
        if view is None:
            return
        rows = []
        if view['status'] == 'pending':
            rows.append([('✅ تایید پرداخت', 'wallet:approve:' + view['id']),
                         ('❌ رد درخواست', 'wallet:reject:' + view['id'])])
        rows.extend(menu_footer('manual_topups', action, 'wallet:topups'))
        await reply(f'مشتری: {account_name(customer)} ({view["public_id"]})\n'
                    f'مبلغ: {amount(view["amount"], view["currency"])}\n'
                    f'شناسه پرداخت: {view["reference"]}\n'
                    f'وضعیت: {STATUSES[view["status"]]}\n'
                    'فقط پس از بررسی پرداخت، تایید کنید.', rows, parse_mode='HTML')
    elif action.startswith(('wallet:approve:', 'wallet:reject:')):
        view = await request('review_topup', operation=action.split(':', 2)[2],
                             approve=action.startswith('wallet:approve:'))
        if view is not None:
            await reply(f'وضعیت درخواست: {STATUSES[view["status"]]}',
                        menu_footer('manual_topups', 'wallet:review:' + view['id'], 'wallet:topups'))
    else:
        await reply('این گزینه بخش مالی در دسترس نیست.', [BACK])


if __name__ == '__main__' and sys.argv[1:] == ['--poll-gateway']:
    subprocess.run(['docker', 'exec', controller_container(), 'python', '-c', GATEWAY_LOADER, '--poll'],
                   timeout=75, check=True)
