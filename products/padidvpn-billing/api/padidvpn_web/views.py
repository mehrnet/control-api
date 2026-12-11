"""Separate shared account balances from independently addressable panel views."""
from decimal import Decimal, ROUND_HALF_EVEN, ROUND_HALF_UP
from html import escape

from messages import DISPLAY_EMOJIS, button_emoji, display_emoji


RENEWAL_WARNING_DAYS = 3
PANEL_ICONS = {'xui': '5769205010646704968', 'marzban': '5769605628016206381',
               'pasarguard': '5769561441392665233'}


def account_name(customer, *, fallback=''):
    icon = customer.get('icon_custom_emoji_id')
    if customer.get('avatar_managed'):
        fallback = '👤 '
    prefix = f'<tg-emoji emoji-id="{icon}">👤</tg-emoji> ' if icon else (
        display_emoji('👤') + ' ' if fallback == '👤 ' else fallback
    )
    return prefix + escape(customer['name'], quote=False)


def account_button(customer, callback, *, suffix='', fallback=''):
    label = customer['name'] + suffix
    icon = customer.get('icon_custom_emoji_id')
    if icon:
        return {'text': label, 'callback_data': callback, 'icon_custom_emoji_id': icon}
    if customer.get('avatar_managed'):
        fallback = '👤 '
    return fallback + label, callback


def number(value, *, rounding=ROUND_HALF_EVEN):
    rounded = Decimal(str(value)).quantize(Decimal('0.01'), rounding=rounding)
    if rounded.is_zero():
        return '0'
    return format(rounded, ',.2f').rstrip('0').rstrip('.')


def tb(value):
    return 'نامشخص' if value is None else number(Decimal(value) / 10**12) + ' TB'


def visible_panels(customer, allowed, owner=False):
    return [panel for panel in customer['wallet']['panels'] if owner or panel['panel_id'] in allowed]


def panel_rows(customer, allowed, owner=False):
    buttons = []
    for panel in visible_panels(customer, allowed, owner):
        button = (panel['name'], 'panel:' + panel['panel_id'])
        style = {'active': 'success', 'suspended': 'danger'}.get(panel.get('status', 'active'))
        icon = PANEL_ICONS.get(panel.get('adapter'))
        if icon:
            markup = {'text': button[0], 'callback_data': button[1], 'icon_custom_emoji_id': icon}
            if style:
                markup['style'] = style
            buttons.append(markup)
        else:
            buttons.append((*button, style) if style else button)
    return [buttons[index:index + 2] for index in range(0, len(buttons), 2)]


def currency_label(currency):
    return {'USD': 'دلار', 'IRT': 'تومان'}.get(currency, currency)


def product_price(currency, amount, usd_amount=None):
    def dollars(value):
        return '— دلار' if value is None else number(value, rounding=ROUND_HALF_UP) + ' دلار'

    if currency == 'USD':
        return dollars(amount)
    toman = format(Decimal(amount).quantize(Decimal('1'), rounding=ROUND_HALF_UP), ',.0f')
    # Keep the native and converted amounts in this order in Persian captions.
    converted = dollars(usd_amount).replace('دلار', '\u2067دلار\u2069')
    return f'\u2066({toman} \u2067ت\u2069 | {converted})\u2069'


def usage_line(byte_count, cost, currency='USD', prices=()):
    quota = 'نامشخص' if byte_count is None else number(Decimal(byte_count) / 10**12) + ' ترابایت'
    if any(item['currency'] == 'IRT' for item in prices):
        amounts = [product_price(item['currency'], item['amount'], item.get('usd_amount')) for item in prices]
        return quota + ' ' + ' + '.join(amounts)
    if prices:
        item = prices[0]
        return f'{quota} ({product_price(item["currency"], item["amount"])})'
    amount = 'نامشخص' if cost is None else number(cost) + ' ' + currency_label(currency)
    return f'{quota} ({amount})'


def html_caption_line(line):
    icon, _, content = line.partition(' ')
    if icon == '💰':
        balance = escape(content, quote=False).replace('(⚠️ بدهکار)', f'({display_emoji("⚠️")} بدهکار)')
        return button_emoji('💰 مالی', icon) + ' ' + balance
    if icon in DISPLAY_EMOJIS:
        return display_emoji(icon) + ' ' + escape(content, quote=False)
    return escape(line, quote=False)


def home(customer, allowed, owner=False, rate_per_tb=None, *, html=False):
    wallet = customer['wallet']
    currency = wallet.get('currency', 'USD')
    panels = visible_panels(customer, allowed, owner)
    full_access = len(panels) == len(wallet['panels'])
    usage_label = '🌐 مصرف کل: ' if full_access else '🌐 مصرف پنل‌های مجاز: '
    lines = ['👤 ' + customer['name']]
    if panels and all(p.get('billed_bytes') is not None and p.get('charged') is not None for p in panels):
        total = sum(int(p['billed_bytes']) for p in panels)
        cost = sum((Decimal(p['charged']) for p in panels), Decimal(0))
        lines.append(usage_label + usage_line(total, cost, currency))
    else:
        lines.append(usage_label + 'نامشخص (منتظر تکمیل تطبیق همه پنل ها)')
    if full_access:
        cash = Decimal(wallet['cash'])
        suffix = ' (⚠️ بدهکار)' if cash < 0 else ''
        lines.append(f'💰 موجودی: {number(cash)} {currency_label(currency)}{suffix}')
        bonus = wallet.get('bonus')
        if bonus is not None:
            lines.append(f'🎁 هدیه: {number(bonus)} {currency_label(currency)}')
    else:
        lines.append('💰 موجودی مشترک: دسترسی به همه پنل های حساب لازم است.')
    lines += ['', 'مصرف و هزینه بالا از آخرین صورتحساب تطبیق شده است.']
    if any(panel.get('o3_enabled') for panel in panels):
        lines.append(f'Ozone · {product_price("USD", rate_per_tb)} / TB'
                     if rate_per_tb is not None else 'نرخ اوزون در دسترس نیست.')
    packages = {item['id']: item for panel in panels for item in panel.get('package_prices', [])}
    for item in packages.values():
        price = product_price(item['currency'], item['amount'], item.get('usd_amount'))
        lines.append(f'{item["name"]} · {price} / TB')
    if html:
        lines = [account_name(customer, fallback='👤 '), *(html_caption_line(line) for line in lines[1:])]
    return '\n'.join(lines)


def detail(panel, generated_ms, *, html=False):
    lines = [f'🎟 {panel["name"]}', '',
             '📊 مصرف: ' + usage_line(panel.get('billed_bytes'), panel.get('charged'),
                                      panel.get('currency', 'USD'), panel.get('reconciled_costs', [])), '']
    renewal = panel.get('renewal')
    if renewal:
        price = product_price('USD', renewal['monthly_usd'])
        lines.append(f"📅 تمدید پنل: {renewal['due_on']} · {price} / ماه")
        if 'o3_addon_usd' in renewal:
            base = product_price('USD', renewal['base_monthly_usd'])
            addon = product_price('USD', renewal['o3_addon_usd'])
            lines.append(f'پایه {base} + افزونه اوزون {addon}')
        lines.append('')
    live = panel.get('live')
    if live and 0 <= generated_ms - live['sample_ms'] < 90_000:
        lines += [f'📥 {number(live["tx"] * 8 / 1e6)} Mbit/s',
                  f'📤 {number(live["rx"] * 8 / 1e6)} Mbit/s']
    else:
        lines += ['📥 نامشخص', '📤 نامشخص']
    if html:
        lines = [html_caption_line(line) for line in lines]
        icon = PANEL_ICONS.get(panel.get('adapter'))
        panel_icon = f'<tg-emoji emoji-id="{icon}">💻</tg-emoji>' if icon else display_emoji('☁️')
        lines[0] = f'{panel_icon} {escape(panel["name"], quote=False)}'
    return '\n'.join(lines)
