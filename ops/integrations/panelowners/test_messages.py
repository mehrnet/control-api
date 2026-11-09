import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from messages import Messages, initialize


class MessageLifecycleTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        async def offload(fn, *args, **kwargs):
            return fn(*args, **kwargs)
        self.bot = SimpleNamespace(db_connect=lambda:self.db, offload=offload,
            inline_keyboard=lambda rows:{'inline_keyboard':rows},
            telegram_call=AsyncMock(return_value={'message_id':22,'date':1000}))
        # Telegram wrapper is synchronous within the transport offload pool.
        self.calls=[]
        def call(method, args, **kwargs):
            self.calls.append((method,args))
            return {'message_id':22,'date':1000}
        self.bot.telegram_call=call
        initialize(self.bot)
        self.messages=Messages(self.bot)

    def tearDown(self):
        self.db.close()

    async def test_inline_buttons_reuse_message_without_resetting_its_age(self):
        self.messages.remember(1,11,500)
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'menu',callback_message={'message_id':11,'date':500})
            await self.messages.reply(1,'detail',callback_message={'message_id':11,'date':500})
        self.assertEqual([c[0] for c in self.calls],['editMessageText','editMessageText'])
        self.assertEqual(self.messages.latest(1)['created_at'],500)

    async def test_old_message_replaced_then_deleted_at_ten_minutes(self):
        self.messages.remember(1,11,400)
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'menu',callback_message={'message_id':11,'date':400})
        self.assertEqual([c[0] for c in self.calls],['sendMessage','deleteMessage'])
        self.assertEqual(self.calls[1][1]['message_id'],11)

    async def test_timer_never_deletes_younger_message(self):
        self.messages.remember(1,11,401)
        with patch('messages.time.time',return_value=1000):
            await self.messages.expire()
        self.assertEqual(self.calls,[])

    async def test_callback_adopts_original_timestamp(self):
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'menu',callback_message={'message_id':11,'date':501})
        self.assertEqual(self.calls[0][0],'editMessageText')
        self.assertEqual(self.messages.latest(1)['created_at'],501)

    async def test_old_button_does_not_replace_newer_dashboard(self):
        self.messages.remember(1,20,900)
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'menu',callback_message={'message_id':11,'date':500})
        self.assertEqual(self.calls[0][1]['message_id'],'20')

    async def test_text_command_always_sends_new_reply(self):
        self.messages.remember(1,11,900)
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'start')
        self.assertEqual([c[0] for c in self.calls],['sendMessage'])
        self.assertEqual(self.messages.latest(1)['message_id'],22)

    async def test_text_command_does_not_delete_older_message(self):
        self.messages.remember(1,11,100)
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'start')
        self.assertEqual([c[0] for c in self.calls],['sendMessage'])
