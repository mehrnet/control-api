import json
import unittest
from unittest.mock import MagicMock, patch
from types import SimpleNamespace
from summary import render, send, RENDER_URL


def png():
    return b'\x89PNG\r\n\x1a\n' + b'\0'*8 + (960).to_bytes(4,'big') + (620).to_bytes(4,'big')


class SummaryTests(unittest.TestCase):
    def test_every_call_posts_fresh_data_without_cache(self):
        response=MagicMock();response.__enter__.return_value.read.return_value=png()
        opener=MagicMock();opener.open.return_value=response
        with patch('summary.urllib.request.build_opener',return_value=opener):
            self.assertEqual(render({'panel_id':'one','total_bytes':1},1000),png())
            self.assertEqual(render({'panel_id':'one','total_bytes':2},1001),png())
        self.assertEqual(opener.open.call_count,2)
        request=opener.open.call_args.args[0]
        self.assertEqual(request.full_url,RENDER_URL)
        self.assertEqual(json.loads(request.data)['panel']['total_bytes'],2)
        self.assertNotIn('account',json.loads(request.data))

    def test_invalid_renderer_response_rejected(self):
        response=MagicMock();response.__enter__.return_value.read.return_value=b'not PNG'
        opener=MagicMock();opener.open.return_value=response
        with patch('summary.urllib.request.build_opener',return_value=opener):
            with self.assertRaises(ValueError):render({},1000)

    def test_photo_uses_same_local_bot_api_and_contains_png(self):
        bot=SimpleNamespace(API_URL='http://127.0.0.1:48801/botTEST/')
        response=MagicMock()
        response.__enter__.return_value.read.return_value=json.dumps({'ok':True,'result':{'message_id':1}}).encode()
        with patch('summary.render',return_value=b'PNG-PREVIEW'), patch('summary.urllib.request.urlopen',return_value=response) as request:
            result=send(bot,12,{'name':'Panel one'},1000)
        self.assertEqual(result['message_id'],1)
        args=request.call_args.args[0]
        self.assertEqual(args.full_url,bot.API_URL+'sendPhoto')
        self.assertIn(b'PNG-PREVIEW',args.data)
        self.assertIn(b'name="chat_id"\r\n\r\n12',args.data)
        self.assertNotIn(b'wallet',args.data)

    def test_media_only_replacement_targets_existing_photo_and_keeps_caption(self):
        from summary import replace_media
        bot=SimpleNamespace(API_URL='http://127.0.0.1:48801/botTEST/')
        response=MagicMock()
        response.__enter__.return_value.read.return_value=b'{"ok":true,"result":{"message_id":11}}'
        receipt={'chat_id':12,'message_id':11,'caption':'same caption','markup':{'inline_keyboard':[]}}
        with patch('summary.urllib.request.urlopen',return_value=response) as request:
            replace_media(bot,receipt,b'NEW-PNG')
        args=request.call_args.args[0]
        self.assertTrue(args.full_url.endswith('/editMessageMedia'))
        self.assertIn(b'same caption',args.data)
        self.assertIn(b'attach://photo',args.data)
        self.assertIn(b'name="message_id"\r\n\r\n11',args.data)
