"""Reserved UK egress must not admit arbitrary routing tables or marks."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('egress', Path(__file__).parents[1] / 'ops/scripts/manage_o3_ipip.py')
egress = importlib.util.module_from_spec(spec)
spec.loader.exec_module(egress)


class EgressConfigTests(unittest.TestCase):
    def load(self, table, mark):
        config = {'role': 'physical', 'public_ipv4': '192.0.2.1', 'tunnels': [
            {'name': 'o3-uk', 'remote_ipv4': '198.51.100.1', 'local_inner': '10.203.4.1',
             'remote_inner': '10.203.4.2', 'mtu': 1472, 'table': table, 'mark': mark}]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.json'
            path.write_text(json.dumps(config))
            return egress.load(path)

    def test_reserved_tables(self):
        for index in range(1, 5):
            self.assertEqual(self.load(4100 + index, 0x3e0000 + index)['tunnels'][0]['table'], 4100 + index)

    def test_unknown_table_rejected(self):
        with self.assertRaises(ValueError):
            self.load(4105, 0x3e0005)

    def test_wrong_mark_rejected(self):
        with self.assertRaises(ValueError):
            self.load(4104, 0x3e0003)

class UkPreparationTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import Mock
        prepare_spec = importlib.util.spec_from_file_location('prepare_uk', Path(__file__).parents[1] / 'ops/scripts/prepare_uk_egress.py')
        module = importlib.util.module_from_spec(prepare_spec)
        prepare_spec.loader.exec_module(module)
        self.prepare = module.prepare
        self.routes = [
            {'panel_id': 'aex', 'public_id': 'abcd', 'path': '/p/abcd/', 'port': 48001, 'container': 'o3-p1-aex'},
            {'panel_id': 'aex', 'country': 'us', 'path': '/p/abcd/us/', 'port': 48101}]
        self.store = Mock()
        self.store.controller_setting.return_value = {'routes': self.routes}

    def test_preparation_does_not_publish_or_mutate(self):
        import copy
        before = copy.deepcopy(self.routes)
        result = self.prepare(self.store)
        self.assertEqual(result['routes'][0]['path'], '/p/abcd/uk/')
        self.assertEqual(result['routes'][0]['port'], 48401)
        self.assertEqual(result['routes'][0]['insert_after_tag'], 'bcdn-us')
        self.assertFalse(result['dns_published'])
        self.assertEqual(self.routes, before)
        self.store.save_controller_setting.assert_not_called()

    def test_missing_us_fails(self):
        self.routes.pop()
        with self.assertRaises(ValueError):
            self.prepare(self.store)

    def test_collision_fails(self):
        self.routes.append({'panel_id': 'other', 'path': '/p/other/fr/', 'port': 48401})
        with self.assertRaises(ValueError):
            self.prepare(self.store)
