"""Offline unit tests; deliberately never import application modules."""
import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('egress_inventory_guard', ROOT / 'scripts/check_egress_inventory.py')
guard = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = guard
spec.loader.exec_module(guard)


class InventoryTests(unittest.TestCase):
    def scan(self, source):
        return guard.scan_source(source, 'sample.py')

    def test_import_and_assignment_aliases(self):
        sites = self.scan('import urllib.request as u\nfrom socket import create_connection as dial\ndef work():\n f = u.urlopen\n f("https://invalid")\n dial(("invalid", 443))\n')
        self.assertEqual({s.primitive for s in sites}, {'urllib.urlopen', 'socket.create_connection'})
        self.assertEqual({s.function for s in sites}, {'work'})

    def test_class_and_nested_function_keys(self):
        sites = self.scan('import subprocess as sp\nclass A:\n def work(self):\n  def child():\n   sp.run([])\n')
        self.assertEqual(sites[0].key, ('sample.py', 'A.work.child', 'subprocess.run'))

    def test_unknown_new_function_not_count_based(self):
        first = self.scan('import urllib.request as u\ndef known():\n u.urlopen("x")\n')
        policy = {first[0].key: 'system'}
        changed = self.scan('import urllib.request as u\ndef bypass():\n u.urlopen("x")\n')
        self.assertEqual(len(first), len(changed))
        self.assertEqual(guard.unclassified(changed, policy), changed)

    def test_new_primitive_in_known_function(self):
        sites = self.scan('import socket\nimport urllib.request as u\ndef known():\n u.urlopen("x")\n socket.socket()\n')
        self.assertEqual(len(guard.unclassified(sites, {sites[0].key: 'system'})), 1)

    def test_runtime_imports_and_http_client(self):
        sites = self.scan('from runtime_info import sample\nfrom http.client import HTTPSConnection as C\ndef work():\n C("x")\n')
        self.assertEqual({s.primitive for s in sites}, {'runtime-info-import', 'http.client.HTTPSConnection'})

    def test_opener_and_conditional_dispatch(self):
        sites = self.scan('import urllib.request as u\ndef work():\n opener = u.urlopen if True else other\n opener("x")\n u.build_opener().open("x")\n')
        self.assertTrue({'opener.invoke', 'opener.open', 'urllib.build_opener'} <= {s.primitive for s in sites})

    def test_star_import_requires_review(self):
        self.assertEqual(self.scan('from socket import *')[0].primitive, 'opaque-network-import')

    def test_policy_parses(self):
        self.assertTrue(guard.load_policy(ROOT / 'docs/proxy-slots-outbound-inventory.md'))


if __name__ == '__main__':
    unittest.main()
