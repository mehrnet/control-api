import unittest
from run import COUNTRIES, allocation, refresh_metadata


class RefreshTests(unittest.TestCase):
    def test_unique_ranked_allocation_preserves_valid_slots_and_panel_identity(self):
        state = {country:{'variants':[{'index':n,'address':f'{i}-{n}.bcdn.w4r.app',
            'ipv4':f'192.0.2.{i*4+n}'} for n in range(1,5)]}
            for i,country in enumerate(COUNTRIES)}
        state['germany']['panels']={'aex':{'address':'abcd.example', 'ipv4':'192.0.2.1',
            'variants':[{'address':'abcd.example','target':'0-1.bcdn.w4r.app','ipv4':'192.0.2.1',
                         'sni':'cdn.example','path':'/p/example/'}]}}
        ranked=['192.0.2.1']+[f'198.51.100.{n}' for n in range(1,28)]
        targets=allocation(state,ranked,28)
        self.assertEqual(set(targets.values()),set(ranked))
        self.assertEqual(targets['0-1.bcdn.w4r.app'],'192.0.2.1')
        new=refresh_metadata(state,targets)
        panel=new['germany']['panels']['aex']
        self.assertEqual(panel['address'],'abcd.example')
        self.assertEqual(panel['variants'][0]['sni'],'cdn.example')
        self.assertEqual(panel['variants'][0]['path'],'/p/example/')
        self.assertEqual(refresh_metadata(new,targets),new)
        self.assertEqual(state['germany']['variants'][1]['ipv4'],'192.0.2.2')
        again=allocation(new,ranked,28)
        self.assertEqual(again,targets)

    def test_rejects_insufficient_or_invalid_addresses(self):
        with self.assertRaises(ValueError):allocation({},['192.0.2.1']*28,28)
        with self.assertRaises(ValueError):allocation({},['not an IP'],28)


if __name__=='__main__':unittest.main()
