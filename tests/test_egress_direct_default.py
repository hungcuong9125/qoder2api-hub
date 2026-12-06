"""Offline regression for the authorized absent-binding direct default."""
import unittest
from unittest.mock import patch

from qoder_egress import binding_from, EgressError
from qoder_accounts import Account


class DirectDefaultTests(unittest.TestCase):
    def test_absent_config_ignores_environment(self):
        with patch.dict('os.environ', {'HTTP_PROXY': 'http://invalid:1',
                                       'HTTPS_PROXY': 'http://invalid:2'}):
            self.assertEqual(binding_from({}), {'mode': 'direct'})
            self.assertEqual(binding_from(Account({'uid': 'test'}).to_dict()),
                             {'mode': 'direct'})

    def test_explicit_bindings_preserved(self):
        for mode in ('direct', 'env', 'legacy'):
            self.assertEqual(binding_from({'egress': {'mode': mode}}),
                             {'mode': mode})
        slot = {'mode': 'slot', 'slotId': '12345678-1234-1234-1234-123456789abc'}
        self.assertEqual(binding_from({'egress': slot}), slot)

    def test_malformed_present_never_defaults(self):
        for value in (None, {}, '', False, {'mode': 'unknown'},
                      {'mode': 'slot'}, {'mode': 'direct', 'slotId': 'x'}):
            with self.subTest(value=value), self.assertRaises(EgressError):
                binding_from({'egress': value})

    def test_old_proxy_field_never_defaults(self):
        for value in (None, '', {}, 'http://example.invalid:8080'):
            with self.subTest(value=value), self.assertRaisesRegex(
                    EgressError, 'legacy_proxy_migration_required'):
                binding_from({'proxy': value})


if __name__ == '__main__':
    unittest.main()
