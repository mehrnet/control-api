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


def home(customers, allowed, owner=False):
    lines = ['حساب من' if not owner else 'حساب ها و پنل ها', '']
    for customer in customers:
        wallet = customer['wallet']
        panels = [p for p in wallet['panels'] if owner or p['panel_id'] in allowed]
        if not panels:
            continue
        lines.append(customer['name'])
        if owner or len(panels) == len(wallet['panels']):
            cash, bonus = Decimal(wallet['cash']), Decimal(wallet['bonus'])
            state = '🔴 بدهکار' if cash < 0 else '🟢 دارای اعتبار' if cash + bonus > 0 else '⚪ تسویه شده'
            lines += [state, f'موجودی نقدی: ${number(cash)} · هدیه: ${number(bonus)}']
        else:
            lines.append('موجودی مشترک حساب فقط با دسترسی به همه پنل های آن نمایش داده می شود.')
        for panel in panels:
            lines.append(f'{panel["name"]}: {tb(panel.get("billed_bytes"))} — {billed_cost(panel)}')
        if len(panels) > 1:
            if all(p.get('billed_bytes') is not None and p.get('charged') is not None for p in panels):
                total = sum(int(p['billed_bytes']) for p in panels)
                cost = sum((Decimal(p['charged']) for p in panels), Decimal(0))
                lines.append(f'مجموع صورتحساب: {tb(total)} — ${number(cost)}')
            else:
                lines.append('مجموع صورتحساب: منتظر تکمیل تطبیق همه پنل ها')
        lines.append('')
    lines += ['مصرف و هزینه بالا از آخرین صورتحساب تطبیق شده است.',
              'برای آمار مستقل هر پنل، نام آن را انتخاب کنید.']
    return '\n'.join(lines)


def detail(panel, generated_ms):
    lines = [f'📊 {panel["name"]}', '',
             f'مصرف کل ثبت شده: {tb(panel.get("total_bytes"))}',
             f'مصرف صورتحساب: {tb(panel.get("billed_bytes"))}',
             f'هزینه این پنل: {billed_cost(panel)}', '', 'سرعت زنده']
    live = panel.get('live')
    if live and 0 <= generated_ms - live['sample_ms'] < 90_000:
        lines += [f'↓ دریافت: {number(live["rx"] * 8 / 1e6)} Mbps',
                  f'↑ ارسال: {number(live["tx"] * 8 / 1e6)} Mbps']
    else:
        lines.append('داده تازه موجود نیست')
    lines += ['', 'آخرین تطبیق: ' + str(panel.get('reconciled_at') or 'نامشخص'),
              'نرخ: $1.25 / TB · واحد TB ده دهی',
              'پوشش اندازه گیری کامل نیست؛ مصرف نامشخص تخمین زده نمی شود.']
    return '\n'.join(lines)
