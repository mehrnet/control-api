import unittest
from receiver import additions, meters


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.route = {'panel_id': 'kovira', 'container': 'worker', 'path': '/p/ztxjb0/uk/',
                      'port': 48408, 'tag': 'bcdn-uk'}
        self.addresses = {'worker': '172.31.0.16'}
        self.config = 'location ^~ /p/ztxjb0/uk/ { proxy_pass http://172.31.0.16:48408; }'

    def test_duplicate_receivers_rejected(self):
        with self.assertRaisesRegex(ValueError, 'double count'):
            meters([self.route, self.route], self.addresses, self.config)

    def test_configuration_mismatch_rejected(self):
        with self.assertRaisesRegex(ValueError, 'differs'):
            meters([self.route], self.addresses, self.config.replace(':48408', ':48308'))

    def test_reinstall_preserves_counters(self):
        items = meters([self.route], self.addresses, self.config)
        key = items[0]['meter_id'].replace('-', '_')
        self.assertEqual(additions(items, {key + '_up', key + '_down'}), [])
        rules = '\n'.join(additions(items, set()))
        self.assertIn('ip daddr 172.31.0.16 tcp dport 48408', rules)
        self.assertIn('ip saddr 172.31.0.16 tcp sport 48408', rules)
        self.assertNotIn('18080', rules)
        self.assertNotIn('flush', rules)
        self.assertNotIn('drop', rules)

    def test_named_pool_preserves_meter_identity_and_counters(self):
        old = meters([self.route], self.addresses, self.config)
        named = ('upstream o3_worker { server 172.31.0.16:48408; keepalive 16; } '
                 'location ^~ /p/ztxjb0/uk/ { proxy_pass http://o3_worker; }')
        self.assertEqual(meters([self.route], self.addresses, named), old)
        for invalid in (named.replace(':48408;', ':48308;'),
                        named.replace('keepalive 16;', 'server 172.31.0.17:48408;'),
                        named + 'upstream o3_worker { server 172.31.0.16:48408; }'):
            with self.assertRaisesRegex(ValueError, 'differs'):
                meters([self.route], self.addresses, invalid)

    def test_new_receiver_has_independent_baseline(self):
        first = meters([self.route], self.addresses, self.config)[0]
        second = meters([self.route], {'worker': '172.31.0.17'},
                        self.config.replace('.16', '.17'))[0]
        self.assertNotEqual(first['meter_id'], second['meter_id'])


if __name__ == '__main__':
    unittest.main()
