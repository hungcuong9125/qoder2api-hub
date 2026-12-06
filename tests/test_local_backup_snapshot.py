"""Offline backup ownership regressions with synthetic files only."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import qoder_accounts as A
from qoder_proxy_slots import SlotStore, SlotStoreError


class BackupSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.previous = A._ACTIVE_POOL
        self.pool = A.AccountPool(str(self.base))
        self.account = A.Account({'uid': 'fixture', 'accessToken': 'synthetic-token'})
        self.pool.add(self.account)

    def tearDown(self):
        self.pool.egress.store.close()
        A._ACTIVE_POOL = self.previous
        self.tmp.cleanup()

    def test_live_owner_reused_without_pool_reload(self):
        with patch('qoder_proxy_slots.SlotStore', side_effect=AssertionError('second owner')):
            doc = A.local_backup_snapshot(self.base)
        self.assertEqual(doc['count'], 1)
        self.assertIs(A._ACTIVE_POOL, self.pool)
        self.assertIs(self.pool.get('fixture'), self.account)
        with self.assertRaises(SlotStoreError):
            SlotStore(self.base)

    def test_offline_owner_released_and_active_pool_unchanged(self):
        self.pool.egress.store.close()
        self.assertEqual(A.local_backup_snapshot(self.base)['count'], 1)
        self.assertIs(A._ACTIVE_POOL, self.pool)
        store = SlotStore(self.base)
        store.close()

    def test_unrelated_owner_not_bypassed(self):
        A._ACTIVE_POOL = None
        with self.assertRaises(SlotStoreError):
            A.local_backup_snapshot(self.base)

    def test_corrupt_record_aborts_snapshot(self):
        (self.base / 'bad.json').write_text('{', encoding='utf-8')
        with self.assertRaises(OSError):
            A.local_backup_snapshot(self.base)
        self.assertIs(self.pool.get('fixture'), self.account)

    def test_slot_auth_excluded(self):
        self.pool.egress.store.create(name='fixture', endpoint={'scheme':'http','host':'127.0.0.1','port':9999}, expected_revision=0, auth={'username':'slot-user','password':'slot-password'})
        encoded = json.dumps(A.local_backup_snapshot(self.base))
        self.assertNotIn('slot-password', encoded)
        self.assertNotIn('slot-user', encoded)


if __name__ == '__main__':
    unittest.main()
