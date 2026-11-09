"""Check complete-JSON recovery without importing the live runner."""
import ast
from http.client import IncompleteRead
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
import sys
from unittest.mock import patch
from types import ModuleType


class NativeReadTests(unittest.TestCase):
    def test_complete_body_with_missing_chunk_terminator(self):
        tree=ast.parse(Path(__file__).with_name('run.py').read_text())
        function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='native_read')
        namespace={'json':json}
        exec(compile(ast.Module(body=[function],type_ignores=[]),'native_read','exec'),namespace)
        class PanelError(Exception):pass
        module=ModuleType('o3_controller.client');module.PanelError=PanelError
        parent=ModuleType('o3_controller');parent.client=module
        def read(*args):
            try:raise IncompleteRead(b'{"success":true,"obj":{"xraySetting":{}}}',2)
            except IncompleteRead as cause:raise PanelError('incomplete framing') from cause
        panel=SimpleNamespace(_post_read=read,_unwrap=lambda doc,operation:doc['obj'])
        with patch.dict(sys.modules,{'o3_controller':parent,'o3_controller.client':module}):
            self.assertEqual(namespace['native_read'](panel),{'xraySetting':{}})



if __name__=='__main__':unittest.main()
