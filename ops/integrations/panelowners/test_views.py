import unittest
from views import home, detail, panel_rows


def account():
    return {'name':'Fardad', 'wallet':{'cash':'-2.50','bonus':'0', 'panels':[
        {'panel_id':'fardad','name':'Fardad','billed_bytes':10**12,'total_bytes':2*10**12,'charged':'1.25'},
        {'panel_id':'premium','name':'Premium','billed_bytes':2*10**12,'total_bytes':3*10**12,'charged':'2.50'}]}}


class PanelViewTests(unittest.TestCase):
    def test_home_uses_billed_totals_and_exact_debt_suffix(self):
        text=home([account()],{'fardad','premium'},rate_per_tb='1.75')
        self.assertTrue(text.startswith('👤 Fardad\n🌐 مصرف کل: 3.00 ترابایت (3.75 دلار)\n💰 موجودی: -2.50 دلار (⚠️ بدهکار)\n'))
        self.assertNotIn('🔴',text)
        self.assertNotIn('🟢',text)
        self.assertIn('نرخ فعلی بابت هر ترابایت برابر 1.75$ میباشد.',text)

    def test_buttons_target_panel_ids_in_two_columns(self):
        rows=panel_rows([account()],{'fardad','premium'})
        self.assertEqual(rows,[[('Fardad','panel:fardad'),('Premium','panel:premium')]])
        other=account();other['wallet']['panels']=[{'panel_id':'n9ne','name':'N9NE'}]
        self.assertEqual([len(row) for row in panel_rows([account(),other],set(),True)],[2,1])

    def test_panel_caption_format_is_panel_only_and_pairs_billed_data(self):
        panel=account()['wallet']['panels'][1]
        panel['live']={'sample_ms':100000,'rx':3175000,'tx':263750}
        text=detail(panel,100001)
        self.assertEqual(text,'🎟 Premium\n\n📊 مصرف: 2.00 ترابایت (2.50 دلار)\n\n📥 2.11 Mbit/s\n📤 25.40 Mbit/s')
        self.assertNotIn('نرخ',text)
        self.assertNotIn('Fardad',text)

    def test_partial_scope_hides_balance_and_other_panel(self):
        text=home([account()],{'premium'})
        self.assertNotIn('-2.50',text)
        self.assertIn('2.00 ترابایت (2.50 دلار)',text)
        self.assertEqual(panel_rows([account()],{'premium'}),[[('Premium','panel:premium')]])

    def test_missing_reconciliation_does_not_create_zero_total(self):
        value=account();value['wallet']['panels'][1]['billed_bytes']=None
        self.assertIn('منتظر تکمیل',home([value],{'fardad','premium'}))

    def test_in_credit_balance_has_no_status_label(self):
        value=account();value['wallet']['cash']='20.50'
        text=home([value],{'fardad','premium'})
        self.assertIn('💰 موجودی: 20.50 دلار\n',text)
        self.assertNotIn('بدهکار',text)
        self.assertNotIn('دارای اعتبار',text)

    def test_stale_live_is_unknown_not_zero(self):
        panel=account()['wallet']['panels'][0]
        panel['live']={'sample_ms':1,'rx':1,'tx':1}
        self.assertTrue(detail(panel,100000).endswith('📥 نامشخص\n📤 نامشخص'))
