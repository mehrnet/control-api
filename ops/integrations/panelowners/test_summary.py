import unittest
from unittest.mock import patch
from summary import document
from pathlib import Path


class SummaryTests(unittest.TestCase):
    def panel(self):
        return {'panel_id':'one','name':'AEX <CDN>','total_bytes':2*10**12,
                'billed_bytes':10**12,'charged':'1.25',
                'daily':[{'date':f'2026-11-{i+1:02}','label':f'{i+1:02} Nov',
                          'bytes':None if i==0 else 10**9*i,'partial':i==6} for i in range(7)]}

    def test_private_panel_only_escaped_and_missing_not_zero(self):
        with patch.object(Path,'read_bytes',return_value=b'font'):
            html=document(self.panel(),1794190000000)
        self.assertIn('AEX &lt;CDN&gt;',html)
        self.assertIn('2.00 TB',html)
        self.assertIn('1.00 TB',html)
        self.assertIn('$1.25',html)
        self.assertIn('No data',html)
        self.assertIn('Unavailable',html)
        self.assertEqual(html.count('class="day '),7)
        self.assertIn('Partial',html)
        self.assertIn('class="no-data-marker"',html)
        self.assertNotIn('$panel_name',html)

    def test_missing_daily_data_rejected(self):
        panel=self.panel();panel.pop('daily')
        with patch.object(Path,'read_bytes',return_value=b'font'):
            with self.assertRaises(ValueError):document(panel,0)

    def test_photo_uses_same_local_bot_api_and_contains_png(self):
        import json
        from types import SimpleNamespace
        from unittest.mock import MagicMock
        from summary import send
        bot=SimpleNamespace(API_URL='http://127.0.0.1:48801/botTEST/')
        response=MagicMock()
        response.__enter__.return_value.read.return_value=json.dumps({'ok':True,'result':{'message_id':1}}).encode()
        with patch('summary.render',return_value=b'PNG-PREVIEW'), patch('summary.urllib.request.urlopen',return_value=response) as request:
            result=send(bot,12,self.panel(),1000)
        self.assertEqual(result['message_id'],1)
        args=request.call_args.args[0]
        self.assertEqual(args.full_url,bot.API_URL+'sendPhoto')
        self.assertIn(b'PNG-PREVIEW',args.data)
        self.assertIn(b'name="chat_id"\r\n\r\n12',args.data)
        self.assertNotIn(b'wallet',args.data)
