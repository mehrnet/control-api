import unittest
from policy import updated, values


class PolicyTests(unittest.TestCase):
    def test_preserves_policy_stats_and_all_other_core_settings(self):
        core={'policy':{'levels':{'0':{'connIdle':180,'handshake':10,'statsUserUplink':True},
                                  '2':{'connIdle':300,'bufferSize':64}},
                        'system':{'statsOutboundDownlink':True}},
              'inbounds':[{'tag':'existing','settings':{'clients':[]}}],
              'routing':{'rules':[{'outboundTag':'o3-egress-us'}]}}
        result=updated(core)
        self.assertEqual(values(result),{'0':1800,'2':1800})
        self.assertEqual(core['policy']['levels']['0']['connIdle'],180)
        for key in ['inbounds','routing']:self.assertEqual(result[key],core[key])
        self.assertEqual(result['policy']['system'],core['policy']['system'])
        self.assertTrue(result['policy']['levels']['0']['statsUserUplink'])
        self.assertEqual(result['policy']['levels']['0']['handshake'],10)
        self.assertEqual(updated(result),result)

    def test_implicit_default_level_becomes_explicit(self):
        self.assertEqual(updated({'inbounds':[]})['policy'],{'levels':{'0':{'connIdle':1800}}})


if __name__=='__main__':unittest.main()
