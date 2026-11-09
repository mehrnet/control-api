"""Financial formatting and tenant isolation regressions; no Telegram calls."""
import importlib.util
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

path = Path(__file__).with_name('dashboard.py')
spec = importlib.util.spec_from_file_location('dashboard', path)
dashboard = importlib.util.module_from_spec(spec)
with patch('importlib.util.spec_from_file_location', return_value=SimpleNamespace(origin='unused-transport', loader=SimpleNamespace(exec_module=lambda module: None))), patch('importlib.util.module_from_spec', return_value=SimpleNamespace()), patch.object(Path, 'read_text', return_value=''):
    spec.loader.exec_module(dashboard)


def customer():
    return {'id': 'a', 'name': 'A', 'recorded_cash_credits': '100', 'recorded_bonus_credits': '20',
            'wallet': {'cash': '-10.25', 'bonus': '0', 'panels': [
                {'panel_id': 'one', 'name': 'One', 'charged': '1.25', 'billed_bytes': 10**12,
                 'total_bytes': 2 * 10**12},
                {'panel_id': 'two', 'name': 'Secret', 'charged': None, 'billed_bytes': None}]}}


class DashboardTests(unittest.TestCase):
    def test_partial_scope_hides_shared_balance_and_sibling(self):
        value = dashboard.home([customer()], {'one'}, False)
        self.assertNotIn('-10.25', value)
        self.assertNotIn('Secret', value)
        self.assertIn('1.00 ترابایت', value)

    def test_full_scope_shows_debt_and_unknown_live_not_zero(self):
        value = dashboard.home([customer()], {'one', 'two'}, False)
        self.assertIn('-10.25 دلار', value)
        panel_value = dashboard.detail(customer()['wallet']['panels'][0], int(time.time()*1000))
        self.assertIn('📥 نامشخص', panel_value)
        self.assertIn('نامشخص', value)

    def test_customer_filter(self):
        data = {'customers': [customer()]}
        self.assertEqual(dashboard.visible_customers(data, {'other'}), [])
        self.assertEqual(len(dashboard.visible_customers(data, set(), True)), 1)

    def test_stale_snapshot_rejected(self):
        with patch.object(dashboard.SNAPSHOT.__class__, 'read_text', return_value='{"generated_ms": 1}'):
            with self.assertRaises(ValueError):
                dashboard.read_snapshot()

    def test_money_rounding(self):
        self.assertEqual(dashboard.number('1.255'), '1.26')
        self.assertEqual(dashboard.tb(10**12), '1.00 TB')


if __name__ == '__main__':
    unittest.main()

class AuthorizationTests(unittest.IsolatedAsyncioTestCase):
    async def test_group_chat_is_ignored_before_any_data_access(self):
        from unittest.mock import AsyncMock
        fake = SimpleNamespace(integer=int, offload=AsyncMock())
        with patch.object(dashboard, 'bot', fake):
            await dashboard.update({'message': {'from': {'id': 12}, 'chat': {'id': -99, 'type': 'group'}, 'text': '/stats'}})
        fake.offload.assert_not_called()

    async def test_forged_account_callback_cannot_expose_other_customer(self):
        from unittest.mock import AsyncMock
        def user_record(uid): return {'role': 'user'}
        def assigned(uid): return ['other']
        async def offload(fn, *args): return fn(*args)
        fake = SimpleNamespace(integer=int, upsert_user=lambda *a: None, user_record=user_record,
                               assigned_panels=assigned, offload=offload,
                               send_message=AsyncMock(), edit_message=AsyncMock())
        with patch.object(dashboard, 'bot', fake), patch.object(dashboard, 'messages', SimpleNamespace(reply=AsyncMock())) as messages, patch.object(dashboard, 'read_snapshot', return_value={'customers': [customer()], 'generated_ms': int(time.time()*1000)}):
            await dashboard.update({'callback_query': {'from': {'id': 12}, 'data': 'account:a',
                'message': {'message_id': 1, 'chat': {'id': 12, 'type': 'private'}}}})
        fake.edit_message.assert_not_called()
        self.assertNotIn('-10.25', str(messages.reply.call_args))

class NavigationTests(unittest.IsolatedAsyncioTestCase):
    async def dispatch(self, action, allowed):
        from unittest.mock import AsyncMock
        async def offload(fn,*args):return fn(*args)
        fake=SimpleNamespace(integer=int,upsert_user=lambda *a:None,
            user_record=lambda uid:{'role':'user'},assigned_panels=lambda uid:allowed,offload=offload)
        reply=AsyncMock()
        event={'callback_query':{'from':{'id':12},'data':action,
            'message':{'message_id':1,'date':100,'chat':{'id':12,'type':'private'}}}}
        with patch.object(dashboard,'bot',fake), patch.object(dashboard,'messages',SimpleNamespace(reply=reply,schedule_summary=lambda *args:None)), patch.object(dashboard,'read_snapshot',return_value={'customers':[customer()],'generated_ms':int(time.time()*1000)}):
            await dashboard.update(event)
        return reply.call_args

    async def test_panel_callback_opens_only_that_panel(self):
        args=await self.dispatch('panel:one',['one','two'])
        self.assertIn('One',args.args[1])
        self.assertNotIn('Secret',args.args[1])
        self.assertNotIn('-10.25 دلار',args.args[1])
        self.assertEqual(args.args[2][0][0][1],'panel:one')
        self.assertNotIn('image:',str(args.args[2]))

    async def test_forged_panel_callback_denied(self):
        args=await self.dispatch('panel:two',['one'])
        self.assertNotIn('Secret',args.args[1])
        self.assertNotIn('-10.25 دلار',args.args[1])

    async def test_home_button_has_two_independent_panel_buttons(self):
        args=await self.dispatch('home',['one','two'])
        self.assertIn('-10.25 دلار',args.args[1])
        self.assertEqual(args.args[2][0],[('One','panel:one'),('Secret','panel:two')])

    async def test_forged_image_callback_denied_before_render(self):
        args=await self.dispatch('image:two',['one'])
        self.assertNotIn('Secret',args.args[1])
        self.assertNotIn('-10.25 دلار',args.args[1])

    async def test_retired_image_button_opens_normal_panel(self):
        args=await self.dispatch('image:one',['one'])
        self.assertEqual(args.kwargs['panel']['panel_id'],'one')
        self.assertEqual(args.args[2][0][0][1],'panel:one')
        self.assertNotIn('image:',str(args.args[2]))
