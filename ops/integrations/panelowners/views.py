"""Separate shared account balances from independently addressable panel views."""
from decimal import Decimal


def number(value):
    return format(Decimal(str(value)), ',.2f')


def tb(value):
    return 'نامشخص' if value is None else number(Decimal(value) / 10**12) + ' TB'


def visible_panels(customers, allowed, owner=False):
    return [(customer, panel) for customer in customers for panel in customer['wallet']['panels']
            if owner or panel['panel_id'] in allowed]


def panel_rows(customers, allowed, owner=False):
    buttons = [(panel['name'], 'panel:' + panel['panel_id'])
               for _, panel in visible_panels(customers, allowed, owner)]
    return [buttons[index:index + 2] for index in range(0, len(buttons), 2)]


def billed_cost(panel):
    return '$' + number(panel['charged']) if panel.get('charged') is not None else 'هنوز تطبیق نشده'


def usage_line(byte_count, cost):
    quota = 'نامشخص' if byte_count is None else number(Decimal(byte_count) / 10**12) + ' ترابایت'
    amount = 'نامشخص' if cost is None else number(cost) + ' دلار'
    return f'{quota} ({amount})'


def home(customers, allowed, owner=False, rate_per_tb=None):
    lines = []
    for customer in customers:
        wallet = customer['wallet']
        panels = [p for p in wallet['panels'] if owner or p['panel_id'] in allowed]
        if not panels:
            continue
        lines.append('👤 ' + customer['name'])
        if all(p.get('billed_bytes') is not None and p.get('charged') is not None for p in panels):
            total = sum(int(p['billed_bytes']) for p in panels)
            cost = sum((Decimal(p['charged']) for p in panels), Decimal(0))
            lines.append('🌐 مصرف کل: ' + usage_line(total, cost))
        else:
            lines.append('🌐 مصرف کل: نامشخص (منتظر تکمیل تطبیق همه پنل ها)')
        if owner or len(panels) == len(wallet['panels']):
            cash = Decimal(wallet['cash'])
            suffix = ' (⚠️ بدهکار)' if cash < 0 else ''
            lines.append(f'💰 موجودی: {number(cash)} دلار{suffix}')
        else:
            lines.append('💰 موجودی مشترک: دسترسی به همه پنل های حساب لازم است.')
        lines.append('')
    lines += ['مصرف و هزینه بالا از آخرین صورتحساب تطبیق شده است.',
              (f'نرخ فعلی بابت هر ترابایت برابر {number(rate_per_tb)}$ میباشد.'
               if rate_per_tb is not None else 'نرخ فعلی در دسترس نیست.'),
              'برای مشاهده آمار هر پنل، روی نام آن کلیک کنید.']
    return '\n'.join(lines)


def detail(panel, generated_ms):
    lines = [f'🎟 {panel["name"]}', '',
             '📊 مصرف: ' + usage_line(panel.get('billed_bytes'), panel.get('charged')), '']
    live = panel.get('live')
    if live and 0 <= generated_ms - live['sample_ms'] < 90_000:
        lines += [f'📥 {number(live["tx"] * 8 / 1e6)} Mbit/s',
                  f'📤 {number(live["rx"] * 8 / 1e6)} Mbit/s']
    else:
        lines += ['📥 نامشخص', '📤 نامشخص']
    return '\n'.join(lines)
