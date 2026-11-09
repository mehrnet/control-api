import unittest
from copy import deepcopy
import json
from policy import updated, stream_updated, values, report


class PolicyTests(unittest.TestCase):
    def test_profile_preserves_routes_clients_and_unrelated_policy(self):
        core={'policy':{'levels':{'0':{'connIdle':1800,'handshake':10,'statsUserUplink':True},
                                  '2':{'connIdle':300,'bufferSize':64}},
                        'system':{'statsOutboundDownlink':True}},
              'inbounds':[{'tag':'existing','protocol':'vless','port':1234,
                           'settings':{'clients':[{'id':'test-identity'}]},
                           'streamSettings':{'network':'xhttp','sockopt':{'mark':42},
                            'xhttpSettings':{'path':'/p/test/','mode':'packet-up','xPaddingBytes':'50-250',
                                             'xmux':{'maxConcurrency':'8-16'}}}}],
              'outbounds':[{'tag':'o3-egress-us','protocol':'freedom','sendThrough':'10.204.1.1'}],
              'routing':{'rules':[{'outboundTag':'o3-egress-us'}]}}
        original=deepcopy(core);result=updated(core)
        self.assertEqual(core,original)
        self.assertEqual(values(result),{'0':3600,'2':3600})
        self.assertTrue(result['policy']['levels']['0']['statsUserUplink'])
        self.assertEqual(result['policy']['levels']['0']['handshake'],30)
        self.assertEqual(result['policy']['levels']['2']['bufferSize'],64)
        self.assertEqual(result['routing'],core['routing'])
        self.assertEqual(result['inbounds'][0]['settings'],core['inbounds'][0]['settings'])
        stream=result['inbounds'][0]['streamSettings']
        self.assertEqual(stream['sockopt'],{'mark':42,'tcpKeepAliveIdle':90,'tcpUserTimeout':180000})
        self.assertEqual(stream['xhttpSettings']['xmux'],{'maxConcurrency':'8-16','hKeepAlivePeriod':25})
        self.assertEqual(stream['xhttpSettings']['xPaddingBytes'],'50-250')
        self.assertEqual(result['outbounds'][0]['sendThrough'],'10.204.1.1')
        self.assertEqual(updated(result),result)
        self.assertEqual(report(result)['errors'],[])

    def test_implicit_default_level_becomes_explicit(self):
        self.assertEqual(updated({'inbounds':[]})['policy'],{'levels':{'0':{'connIdle':3600,'handshake':30}}})

    def test_nested_extra_preserves_existing_values(self):
        stream={'network':'xhttp','xhttpSettings':{'extra':json.dumps({'xPaddingBytes':'50-250','xmux':{'maxConcurrency':'16'}})}}
        result=stream_updated(stream)
        extra=json.loads(result['xhttpSettings']['extra'])
        self.assertEqual(extra,{'xPaddingBytes':'50-250','xmux':{'maxConcurrency':'16','hKeepAlivePeriod':25}})

    def test_blackhole_and_internal_api_remain_unchanged(self):
        core={'outbounds':[{'protocol':'blackhole','tag':'blocked'}],
              'inbounds':[{'protocol':'dokodemo-door','tag':'api-in'}]}
        result=updated(core)
        self.assertEqual(result['inbounds'],core['inbounds'])
        self.assertEqual(result['outbounds'],core['outbounds'])

    def test_runtime_checks_socket_options_without_client_only_xmux(self):
        core=updated({'inbounds':[{'protocol':'vless','streamSettings':{'network':'xhttp'}}]})
        del core['inbounds'][0]['streamSettings']['xhttpSettings']['xmux']
        self.assertEqual(report(core,runtime=True)['errors'],[])
        self.assertTrue(report(core)['errors'])
        core['inbounds'][0]['streamSettings']['sockopt']['tcpUserTimeout']=1
        self.assertTrue(report(core,runtime=True)['errors'])


if __name__=='__main__':unittest.main()
