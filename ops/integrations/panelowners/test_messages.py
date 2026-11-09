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
        self.assertEqual([c[0] for c in self.calls],['editMessageCaption','editMessageMedia','editMessageCaption'])
        self.assertEqual(self.messages.latest(1)['created_at'],500)

    async def test_old_message_replaced_then_deleted_at_ten_minutes(self):
        self.messages.remember(1,11,400)
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'menu',callback_message={'message_id':11,'date':400})
        self.assertEqual([c[0] for c in self.calls],['sendPhoto','deleteMessage'])
        self.assertEqual(self.calls[1][1]['message_id'],11)

    async def test_timer_never_deletes_younger_message(self):
        self.messages.remember(1,11,401)
        with patch('messages.time.time',return_value=1000):
            await self.messages.expire()
        self.assertEqual(self.calls,[])

    async def test_callback_adopts_original_timestamp(self):
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'menu',callback_message={'message_id':11,'date':501})
        self.assertEqual(self.calls[0][0],'editMessageCaption')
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
        self.assertEqual([c[0] for c in self.calls],['sendPhoto'])
        self.assertEqual(self.messages.latest(1)['message_id'],22)

    async def test_text_command_does_not_delete_older_message(self):
        self.messages.remember(1,11,100)
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'start')
        self.assertEqual([c[0] for c in self.calls],['sendPhoto'])

    async def test_same_home_photo_only_edits_caption(self):
        from messages import MAIN_PHOTO
        self.messages.remember(1,11,900)
        self.messages.save_view(1,11,'old',{},MAIN_PHOTO)
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'home',callback_message={'message_id':11,'date':900})
        self.assertEqual([c[0] for c in self.calls],['editMessageCaption'])

    async def test_panel_caption_and_media_run_concurrently_without_placeholder(self):
        import asyncio
        from messages import MAIN_PHOTO
        self.messages.remember(1,11,900)
        self.messages.save_view(1,11,'home',{},MAIN_PHOTO)
        caption_started=asyncio.Event();media_started=asyncio.Event()
        async def call(method,values):
            self.assertEqual(method,'editMessageCaption')
            caption_started.set()
            await asyncio.wait_for(media_started.wait(),1)
        async def media(receipt,panel,generated_ms):
            await asyncio.wait_for(caption_started.wait(),1)
            media_started.set()
            self.assertEqual(receipt['caption'],'panel caption')
            return 'panel:one'
        with patch('messages.time.time',return_value=1000),patch.object(self.messages,'_call',side_effect=call),patch.object(self.messages,'_panel_media',side_effect=media):
            await self.messages.reply(1,'panel caption',callback_message={'message_id':11,'date':900},panel={'panel_id':'one'},generated_ms=1000)
        self.assertEqual(self.messages.view(1)['photo_key'],'panel:one')
        self.assertEqual(self.calls,[])

    async def test_home_from_panel_updates_media_and_caption_in_separate_requests(self):
        self.messages.remember(1,11,900)
        self.messages.save_view(1,11,'panel',{},'panel:one')
        with patch('messages.time.time',return_value=1000):
            await self.messages.reply(1,'home',callback_message={'message_id':11,'date':900})
        self.assertEqual([c[0] for c in self.calls],['editMessageCaption','editMessageMedia'])
        self.calls.clear()
        with patch('messages.time.time',return_value=1001):
            await self.messages.reply(1,'home again',callback_message={'message_id':11,'date':900})
        self.assertEqual([c[0] for c in self.calls],['editMessageCaption'])

    async def test_no_newer_navigation_can_overtake_media_in_flight(self):
        import asyncio
        from messages import MAIN_PHOTO
        self.messages.remember(1,11,900);self.messages.save_view(1,11,'home',{},MAIN_PHOTO)
        entered=asyncio.Event();release=asyncio.Event()
        async def media(*args):
            entered.set();await release.wait();return 'panel:one'
        with patch('messages.time.time',return_value=1000),patch.object(self.messages,'_panel_media',side_effect=media):
            first=asyncio.create_task(self.messages.reply(1,'panel',callback_message={'message_id':11,'date':900},panel={'panel_id':'one'},generated_ms=1000))
            await entered.wait()
            second=asyncio.create_task(self.messages.reply(1,'home',callback_message={'message_id':11,'date':900}))
            await asyncio.sleep(0)
            self.assertFalse(second.done())
            release.set();await asyncio.gather(first,second)
        self.assertEqual(self.messages.view(1)['caption'],'home')

    async def test_failed_render_leaves_current_photo_and_caption_usable(self):
        from messages import MAIN_PHOTO
        self.bot.log=lambda text:None
        self.messages.remember(1,11,900);self.messages.save_view(1,11,'home',{},MAIN_PHOTO)
        with patch('messages.time.time',return_value=1000),patch('summary.render',side_effect=ValueError('failed')):
            await self.messages.reply(1,'panel caption',callback_message={'message_id':11,'date':900},panel={'panel_id':'one'},generated_ms=1000)
        self.assertEqual([c[0] for c in self.calls],['editMessageCaption'])
        self.assertEqual(self.messages.view(1)['photo_key'],MAIN_PHOTO)

    async def test_revoked_permission_blocks_image_delivery(self):
        from unittest.mock import Mock
        self.bot.user_record=lambda uid:{'role':'user'}
        self.bot.assigned_panels=lambda uid:[]
        self.bot.log=lambda text:None
        receipt=self.messages.save_view(1,11,'panel',{})
        edit=Mock()
        with patch('summary.render',return_value=b'PNG'),patch('summary.replace_media',edit):
            result=await self.messages._panel_media(receipt,{'panel_id':'one'},1000)
        self.assertIsNone(result);edit.assert_not_called()
