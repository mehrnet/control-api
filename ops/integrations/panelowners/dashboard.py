#!/usr/bin/env python3
"""Owner dashboard. Reuses deployed webhook transport and assignment DB only.

Old lookup, SQL panel inspection and host controls are unreachable: the update
entrypoint is replaced before the webhook starts. No panel credentials needed.
"""
import importlib.util
import json
import time
from decimal import Decimal
from pathlib import Path

spec = importlib.util.spec_from_file_location('transport', '/usr/local/libexec/panel_telegram_bot.py')
bot = importlib.util.module_from_spec(spec)
# The retired transport eagerly loads panel database credentials at import.
# Compile its definitions without that obsolete database-inspection initializer.
# This keeps Telegram/state helpers compatible without granting DB access.
import ast
source = Path(spec.origin).read_text()
tree = ast.parse(source, filename=spec.origin)
tree.body = [node for node in tree.body if not (
    isinstance(node, ast.Assign) and any(isinstance(t, ast.Name)
    and t.id == 'PANEL_DATABASE_CONFIGS' for t in node.targets))]
exec(compile(tree, spec.origin, 'exec'), bot.__dict__)
SNAPSHOT = Path('/var/lib/panel-telegram-bot/owner-stats.json')


def number(value):
    return format(Decimal(str(value)), ',.2f')


def tb(value):
    return 'نامشخص' if value is None else number(Decimal(value) / 10**12) + ' TB'


def read_snapshot():
    value = json.loads(SNAPSHOT.read_text())
    if time.time() * 1000 - value['generated_ms'] > 180_000:
        raise ValueError('snapshot expired')
    return value


def visible_customers(data, panels, owner=False):
    return [c for c in data['customers'] if owner or any(p['panel_id'] in panels for p in c['wallet']['panels'])]


def render(customer, allowed, owner, generated_ms):
    wallet = customer['wallet']
    complete = owner or all(p['panel_id'] in allowed for p in wallet['panels'])
    lines = [customer['name'], '']
    if complete:
        cash, bonus = Decimal(wallet['cash']), Decimal(wallet['bonus'])
        state = '🔴 بدهکار' if cash < 0 else '🟢 دارای اعتبار' if cash + bonus > 0 else '⚪ تسویه شده'
        lines += [state, f'موجودی نقدی: ${number(cash)}', f'هدیه باقی مانده: ${number(bonus)}']
        if cash < 0:
            lines += [f'بدهی: ${number(-cash)}']
        lines += [f'اعتبار ترافیک باقی مانده: {tb(max(Decimal(0), cash + bonus) / Decimal("1.25") * 10**12)}',
                  f'اعتبار نقدی ثبت شده (خالص اصلاحات): ${number(customer["recorded_cash_credits"])}',
                  f'معادل ترافیک اعتبار ثبت شده: {tb(Decimal(customer["recorded_cash_credits"]) / Decimal("1.25") * 10**12)}',
                  f'هدیه ثبت شده (خالص اصلاحات): ${number(customer["recorded_bonus_credits"])}', '']
    else:
        lines += ['موجودی مشترک حساب فقط با دسترسی به همه پنل های آن نمایش داده می شود.', '']
    for panel in wallet['panels']:
        if not owner and panel['panel_id'] not in allowed:
            continue
        lines += [f'📊 {panel["name"]}', f'مصرف ثبت شده: {tb(panel.get("total_bytes"))}',
                  f'مصرف صورتحساب: {tb(panel.get("billed_bytes"))}',
                  'هزینه: ' + ('$' + number(panel['charged']) if panel.get('charged') is not None else 'هنوز تطبیق نشده'),
                  'آخرین تطبیق: ' + str(panel.get('reconciled_at') or 'نامشخص')]
        live = panel.get('live')
        if live and generated_ms - live['sample_ms'] < 90_000:
            lines += [f'↓ دریافت: {number(live["rx"] * 8 / 1e6)} Mbps',
                      f'↑ ارسال: {number(live["tx"] * 8 / 1e6)} Mbps']
        else:
            lines += ['سرعت زنده: داده تازه موجود نیست']
        lines.append('')
    age = max(0, int(time.time() - generated_ms / 1000))
    lines += [f'به روزرسانی داده: {age} ثانیه پیش',
              'نرخ: $1.25 / TB • هر TB برابر ۱۰۰۰ میلیارد بایت',
              'اعتبار ثبت شده شامل اصلاحات تاریخی است؛ رسید پرداخت نیست.',
              'پوشش اندازه گیری کامل نیست؛ مصرف نامشخص تخمین زده نمی شود.']
    return '\n'.join(lines)


async def update(update):
    callback = update.get('callback_query')
    message = (callback or {}).get('message') or update.get('message') or {}
    sender = (callback or message).get('from') or {}
    uid = bot.integer(sender.get('id'))
    chat = message.get('chat') or {}
    cid = bot.integer(chat.get('id'))
    # Financial details must never be posted to group chats, even by an owner.
    if not uid or cid != uid or chat.get('type') != 'private':
        return
    await bot.offload(bot.upsert_user, uid, sender.get('username', ''), sender.get('first_name', ''))
    record = await bot.offload(bot.user_record, uid)
    owner = bool(record and record['role'] == 'owner')
    allowed = set(await bot.offload(bot.assigned_panels, uid))
    text = str(message.get('text') or '').strip()
    command = text.split()[0].split('@')[0] if text else ''
    if not callback and owner and command in {'/assign', '/unassign'}:
        args = text.split()
        if len(args) != 3 or not args[1].isdigit() or args[2] not in bot.PANELS:
            await bot.send_message(cid, 'Usage: /assign TELEGRAM_ID PANEL_ID\n/unassign TELEGRAM_ID PANEL_ID')
            return
        target, panel = int(args[1]), args[2]
        if command == '/unassign' and target == bot.OWNER_ID:
            await bot.send_message(cid, 'دسترسی مالک قابل حذف نیست.')
            return
        if command == '/assign':
            await bot.offload(bot.assign_panel, target, panel, uid)
        else:
            await bot.offload(bot.remove_assignment, target, panel)
        await bot.send_message(cid, 'دسترسی به روز شد.')
        return
    if not callback and owner and command == '/assignments':
        with bot.db_connect() as db:
            rows = db.execute('SELECT telegram_id,panel_key FROM panel_assignments ORDER BY telegram_id,panel_key').fetchall()
        await bot.send_message(cid, '\n'.join(f'{r[0]}: {r[1]}' for r in rows))
        return
    if not callback and command == '/help':
        help_text = '/start — شروع\n/stats — مصرف، سرعت و موجودی\n/balance — موجودی و بدهی\n/panels — انتخاب حساب'
        if owner:
            help_text += '\n/assign TELEGRAM_ID PANEL_ID\n/unassign TELEGRAM_ID PANEL_ID\n/assignments\nPanel IDs: ' + ', '.join(bot.PANELS)
        await bot.send_message(cid, help_text)
        return
    if not callback and command == '/start':
        await bot.offload(bot.telegram_call, 'sendMessage', {
            'chat_id': str(cid), 'text': 'به آمار O³ خوش آمدید.',
            'reply_markup': json.dumps({'remove_keyboard': True})})
    if not allowed and not owner:
        await bot.send_message(cid, f'هنوز پنلی به شما اختصاص داده نشده است.\nشناسه تلگرام: {uid}\nاین شناسه را به مدیر بدهید.')
        return
    try:
        data = await bot.offload(read_snapshot)
    except (OSError, ValueError, KeyError):
        await bot.send_message(cid, 'داده تازه در دسترس نیست. موجودی یا سرعت قدیمی نمایش داده نمی شود. کمی بعد /stats را بزنید.')
        return
    customers = visible_customers(data, allowed, owner)
    if callback:
        parts = str(callback.get('data') or '').split(':')
        chosen = next((c for c in customers if parts == ['account', c['id']]), None)
        if chosen:
            await bot.edit_message(cid, message['message_id'], render(chosen, allowed, owner, data['generated_ms']),
                                   [[('🔄 به روزرسانی', 'account:' + chosen['id']), ('حساب ها', 'accounts')]])
            return
    if not customers:
        await bot.send_message(cid, 'هنوز حساب صورتحساب برای پنل های شما متصل نشده است.')
        return
    if len(customers) == 1:
        chosen = customers[0]
        await bot.send_message(cid, render(chosen, allowed, owner, data['generated_ms']),
                               inline_rows=[[('🔄 به روزرسانی', 'account:' + chosen['id'])]])
    else:
        await bot.send_message(cid, 'حساب مورد نظر را انتخاب کنید.\n/stats — آمار و موجودی\n/panels — حساب ها\n/help — راهنما',
                               inline_rows=[[(c['name'], 'account:' + c['id'])] for c in customers])


if __name__ == '__main__':
    # Register real billing panels from the signed-in controller's read model.
    data = json.loads(SNAPSHOT.read_text())
    bot.PANELS = {p['panel_id']: {'name': p['name'], 'kind': 'billing'}
                  for c in data['customers'] for p in c['wallet']['panels']}
    bot.handle_update = update
    raise SystemExit(bot.main())
