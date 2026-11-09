#!/usr/bin/env python3
"""Owner dashboard. Reuses deployed webhook transport and assignment DB only.

Old lookup, SQL panel inspection and host controls are unreachable: the update
entrypoint is replaced before the webhook starts. No panel credentials needed.
"""
import importlib.util
import json
import time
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
from views import number, tb, home, detail, panel_rows, visible_panels
from messages import Messages, MAIN_PHOTO, PANEL_PHOTO
messages = Messages(bot)

SNAPSHOT = Path('/var/lib/panel-telegram-bot/owner-stats.json')


def read_snapshot():
    value = json.loads(SNAPSHOT.read_text())
    if time.time() * 1000 - value['generated_ms'] > 180_000:
        raise ValueError('snapshot expired')
    return value


def visible_customers(data, panels, owner=False):
    return [c for c in data['customers'] if owner or any(p['panel_id'] in panels for p in c['wallet']['panels'])]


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
    async def reply(text, rows=None, photo=MAIN_PHOTO):
        return await messages.reply(cid, text, rows, message if callback else None, photo=photo)

    await bot.offload(bot.upsert_user, uid, sender.get('username', ''), sender.get('first_name', ''))
    record = await bot.offload(bot.user_record, uid)
    owner = bool(record and record['role'] == 'owner')
    allowed = set(await bot.offload(bot.assigned_panels, uid))
    text = str(message.get('text') or '').strip()
    command = text.split()[0].split('@')[0] if text else ''
    if not callback and owner and command in {'/assign', '/unassign'}:
        args = text.split()
        if len(args) != 3 or not args[1].isdigit() or args[2] not in bot.PANELS:
            await reply('Usage: /assign TELEGRAM_ID PANEL_ID\n/unassign TELEGRAM_ID PANEL_ID')
            return
        target, panel = int(args[1]), args[2]
        if command == '/unassign' and target == bot.OWNER_ID:
            await reply('دسترسی مالک قابل حذف نیست.')
            return
        if command == '/assign':
            await bot.offload(bot.assign_panel, target, panel, uid)
        else:
            await bot.offload(bot.remove_assignment, target, panel)
        await reply('دسترسی به روز شد.')
        return
    if not callback and owner and command == '/assignments':
        with bot.db_connect() as db:
            rows = db.execute('SELECT telegram_id,panel_key FROM panel_assignments ORDER BY telegram_id,panel_key').fetchall()
        await reply('\n'.join(f'{r[0]}: {r[1]}' for r in rows))
        return
    if not callback and command == '/help':
        help_text = '/start — شروع\n/stats — مصرف، سرعت و موجودی\n/balance — موجودی و بدهی\n/panels — انتخاب پنل'
        if owner:
            help_text += '\n/assign TELEGRAM_ID PANEL_ID\n/unassign TELEGRAM_ID PANEL_ID\n/assignments\nPanel IDs: ' + ', '.join(bot.PANELS)
        await reply(help_text)
        return
    if not allowed and not owner:
        await reply(f'هنوز پنلی به شما اختصاص داده نشده است.\nشناسه تلگرام: {uid}\nاین شناسه را به مدیر بدهید.')
        return
    try:
        data = await bot.offload(read_snapshot)
    except (OSError, ValueError, KeyError):
        await reply('داده تازه در دسترس نیست. موجودی یا سرعت قدیمی نمایش داده نمی شود. کمی بعد /stats را بزنید.')
        return
    customers = visible_customers(data, allowed, owner)
    if not customers:
        await reply('هنوز حساب صورتحساب برای پنل های شما متصل نشده است.')
        return
    if callback:
        action = str(callback.get('data') or '')
        if action.startswith(('panel:', 'image:')):
            panel_id = action.split(':', 1)[1]
            selected = next((panel for _, panel in visible_panels(customers, allowed, owner)
                             if panel['panel_id'] == panel_id), None)
            if selected is None:
                await reply('این پنل به شما اختصاص داده نشده است.', [[('حساب من', 'home')]])
                return
            if action.startswith('image:'):
                from summary import send
                try:
                    await bot.offload(send, bot, cid, selected, data['generated_ms'])
                except Exception as exc:
                    bot.log('Panel summary export failed: ' + type(exc).__name__)
                    await reply('ساخت تصویر کامل نشد. دوباره تلاش کنید.', [
                        [('تلاش دوباره', 'image:' + panel_id), ('بازگشت به پنل', 'panel:' + panel_id)]])
                return
            receipt = await reply(detail(selected, data['generated_ms']), [
                [('🖼 تصویر خلاصه', 'image:' + panel_id)],
                [('🔄 به روزرسانی', 'panel:' + panel_id), ('حساب من', 'home')]], photo=PANEL_PHOTO)
            messages.schedule_summary(receipt, selected, data['generated_ms'])
            return
        if action == 'help':
            await reply('نام پنل را برای مصرف و سرعت آن انتخاب کنید.\nموجودی نقدی و هدیه بین پنل های حساب مشترک است.',
                        [[('حساب من', 'home')]])
            return
        # Old accounts/account buttons return home; never expose a customer as
        # a panel or trust an account ID supplied by an older message.
    rows = panel_rows(customers, allowed, owner)
    rows.append([('🔄 به روزرسانی', 'home'), ('راهنما', 'help')])
    await reply(home(customers, allowed, owner), rows)


if __name__ == '__main__':
    data = json.loads(SNAPSHOT.read_text())
    bot.PANELS = {p['panel_id']: {'name': p['name'], 'kind': 'billing'}
                  for c in data['customers'] for p in c['wallet']['panels']}
    bot.handle_update = update
    raise SystemExit(bot.main())
