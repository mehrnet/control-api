import unittest
from decimal import Decimal
from views import home, detail, panel_rows


def account():
    return {'name':'Fardad', 'wallet':{'cash':'-2.50','bonus':'0', 'panels':[
        {'panel_id':'fardad','name':'Fardad','billed_bytes':10**12,'total_bytes':2*10**12,'charged':'1.25'},
        {'panel_id':'premium','name':'Premium','billed_bytes':2*10**12,'total_bytes':3*10**12,'charged':'2.50'}]}}


class PanelViewTests(unittest.TestCase):
    def test_home_uses_billed_values_and_shared_balance(self):
        text=home([account()],{'fardad','premium'})
        self.assertIn('$-2.50',text)
        self.assertIn('Fardad: 1.00 TB — $1.25',text)
        self.assertIn('Premium: 2.00 TB — $2.50',text)
        self.assertIn('3.00 TB — $3.75',text)
        self.assertNotIn('سرعت زنده',text)

    def test_buttons_target_panel_ids_in_two_columns(self):
        rows=panel_rows([account()],{'fardad','premium'})
        self.assertEqual(rows,[[('Fardad','panel:fardad'),('Premium','panel:premium')]])
        other=account();other['wallet']['panels']=[{'panel_id':'n9ne','name':'N9NE'}]
        self.assertEqual([len(row) for row in panel_rows([account(),other],set(),True)],[2,1])

    def test_panel_detail_never_includes_sibling_or_shared_balance(self):
        value=account()
        text=detail(value['wallet']['panels'][1],100000)
        self.assertIn('Premium',text)
        self.assertIn('3.00 TB',text)
        self.assertIn('$2.50',text)
        self.assertNotIn('Fardad',text)
        self.assertNotIn('$-2.50',text)
        self.assertNotIn('موجودی',text)

    def test_partial_scope_hides_balance_and_other_panel(self):
        text=home([account()],{'premium'})
        self.assertNotIn('$-2.50',text)
        self.assertNotIn('Fardad: 1.00 TB',text)
        self.assertEqual(panel_rows([account()],{'premium'}),[[('Premium','panel:premium')]])

    def test_missing_reconciliation_does_not_create_zero_total(self):
        value=account();value['wallet']['panels'][1]['billed_bytes']=None
        text=home([value],{'fardad','premium'})
        self.assertIn('منتظر تکمیل',text)
        self.assertNotIn('مجموع صورتحساب: 1.00',text)
