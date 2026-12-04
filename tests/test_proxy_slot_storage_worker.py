"""Offline storage contract tests; all credentials are synthetic."""
import dataclasses
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from qoder_proxy_slots import SlotStore, SlotStoreError, RevisionConflict, RouteChanged, ReferenceInventory

EP = {'scheme': 'http', 'host': 'LOCALHOST.', 'port': 8080}
AUTH = {'username': 'synthetic-user', 'password': 'synthetic-password'}


class SlotStorageWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.store = SlotStore(self.root)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def create(self, **kwargs):
        return self.store.create(name='test', endpoint=EP, expected_revision=self.store.revision, **kwargs)

    def test_snapshot_redaction_revision_generation_and_reload(self):
        s = self.create(auth=AUTH)
        self.assertNotIn(AUTH['password'], repr(s))
        self.assertNotIn(AUTH['username'], repr(s.auth))
        self.assertNotIn('auth', self.store.list_slots()[0])
        with self.assertRaises(dataclasses.FrozenInstanceError):
            s.name = 'changed'
        renamed = self.store.update(s.id, expected_revision=1, name='new')
        self.assertEqual(renamed.generation, 1)
        with self.assertRaises(RevisionConflict):
            self.store.update(s.id, expected_revision=1, enabled=False)
        changed = self.store.update(s.id, expected_revision=2, enabled=False)
        self.assertEqual(changed.generation, 2)
        with self.assertRaises(SlotStoreError):
            self.store.admit(s.id)
        self.assertTrue(s.enabled)
        self.store.close()
        self.store = SlotStore(self.root)
        self.assertEqual(self.store.snapshot(s.id), changed)
        self.assertEqual(self.store.revision, 3)

    def test_secret_endpoint_policy(self):
        s = self.create(auth=AUTH)
        other = dict(EP, host='other.invalid')
        with self.assertRaisesRegex(SlotStoreError, 'secret_endpoint_changed'):
            self.store.update(s.id, expected_revision=1, endpoint=other)
        same = self.store.update(s.id, expected_revision=1, endpoint=dict(EP, host='localhost'))
        self.assertEqual(same.generation, 1)
        with self.assertRaisesRegex(SlotStoreError, 'clear_confirmation'):
            self.store.update(s.id, expected_revision=2, endpoint=other, auth_action='clear')
        changed = self.store.update(s.id, expected_revision=2, endpoint=other, auth_action='clear', confirm_clear=True)
        self.assertIsNone(changed.auth)
        with self.assertRaises(RouteChanged):
            self.store.admit(s.id, 1)
        self.assertEqual(s.auth.password, AUTH['password'])

    def test_required_secret_and_invalid_endpoints(self):
        s = self.create(requires_secret=True)
        with self.assertRaisesRegex(SlotStoreError, 'secret_required'):
            self.store.admit(s.id)
        for scheme in ('http', 'socks5', 'socks5h'):
            slot = self.store.create(name='ipv6', endpoint={'scheme': scheme, 'host': '[::1]', 'port': 1080}, expected_revision=self.store.revision)
            self.assertEqual(slot.endpoint.host, '::1')
        for ep in (dict(EP, scheme='https'), dict(EP, host='u:p@host'), dict(EP, port=True), dict(EP, host='bad/path')):
            with self.assertRaises(SlotStoreError):
                self.store.create(name='bad', endpoint=ep, expected_revision=self.store.revision)

    def test_delete_inventory_retired_ids(self):
        s = self.create()
        for refs in (ReferenceInventory(False), ReferenceInventory(True, account_ids=('disabled-account',)), ReferenceInventory(True, login_ids=('login',)), ReferenceInventory(True, operation_ids=('stream',))):
            with self.assertRaises(SlotStoreError):
                self.store.delete(s.id, expected_revision=1, references=lambda _: refs)
        self.store.delete(s.id, expected_revision=1, references=lambda _: ReferenceInventory(True))
        self.assertIn(s.id, json.loads(self.store.path.read_text())['retiredIds'])
        self.assertNotEqual(self.create().id, s.id)
        with self.assertRaisesRegex(SlotStoreError, 'slot_missing'):
            self.store.admit(s.id)

    def test_fault_boundaries_and_reconciliation(self):
        s = self.create()
        for phase in ('before_temp', 'before_file_fsync', 'before_replace', 'after_replace', 'after_directory_fsync'):
            before = self.store.revision
            def fail(p):
                if p == phase:
                    raise OSError('synthetic failure')
            self.store._fault_hook = fail
            with self.assertRaises(SlotStoreError):
                self.store.update(s.id, expected_revision=before, name=phase)
            self.store._fault_hook = None
            committed = phase.startswith('after_')
            self.assertEqual(self.store.revision, before + int(committed))
            disk = json.loads(self.store.path.read_text())
            self.assertEqual(disk['revision'], self.store.revision)
            self.assertEqual(list(self.store.directory.glob('.slots-*')), [])

    def test_corrupt_and_unknown_schema_preserve_evidence(self):
        self.store.close()
        for content in ('not-json', '{"schemaVersion":99}', '{"schemaVersion":1,"schemaVersion":1}'):
            path = self.root / '.egress' / 'slots.json'
            path.write_text(content)
            self.store = SlotStore(self.root)
            self.assertFalse(self.store.status()['available'])
            with self.assertRaises(SlotStoreError):
                self.create()
            self.assertEqual(path.read_text(), content)
            self.store.close()

    def test_ownership_lock_subprocess(self):
        code = 'from qoder_proxy_slots import SlotStore,SlotStoreError\nimport sys\ntry: SlotStore(sys.argv[1])\nexcept SlotStoreError: sys.exit(23)\n'
        result = subprocess.run([sys.executable, '-c', code, str(self.root)], capture_output=True)
        self.assertEqual(result.returncode, 23, result.stderr)
        self.store.close()
        self.store = SlotStore(self.root)

    @unittest.skipIf(os.name == 'nt', 'POSIX permission and symlink assertions')
    def test_permissions_and_symlink_rejection(self):
        self.create()
        self.assertEqual(self.store.directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)
        self.store.close()
        self.store.path.unlink()
        target = self.root / 'evidence'
        target.write_text('untouched')
        self.store.path.symlink_to(target)
        self.store = SlotStore(self.root)
        self.assertFalse(self.store.status()['available'])
        self.assertEqual(target.read_text(), 'untouched')

    def test_missing_file_and_failed_reconciliation_block(self):
        s = self.create()
        def fault(phase):
            if phase == 'after_replace':
                self.store.path.write_text('corrupt synthetic state')
                raise OSError('injected')
        self.store._fault_hook = fault
        with self.assertRaisesRegex(SlotStoreError, 'commit_uncertain'):
            self.store.update(s.id, expected_revision=1, name='changed')
        self.assertFalse(self.store.status()['available'])
        with self.assertRaises(SlotStoreError):
            self.store.admit(s.id)

    def test_process_crash_before_and_after_replace(self):
        s = self.create()
        self.store.close()
        code = ('import os,sys\nfrom qoder_proxy_slots import SlotStore\n'
                's=SlotStore(sys.argv[1])\n'
                'def crash(p):\n if p==sys.argv[2]: os._exit(41)\n'
                's._fault_hook=crash\n'
                's.update(sys.argv[3],expected_revision=s.revision,name=sys.argv[2])\n')
        for phase in ('before_replace', 'after_replace'):
            result = subprocess.run([sys.executable, '-c', code, str(self.root), phase, s.id], capture_output=True)
            self.assertEqual(result.returncode, 41, result.stderr)
            self.store = SlotStore(self.root)
            self.assertEqual(self.store.snapshot(s.id).name, 'test' if phase == 'before_replace' else phase)
            self.store.close()
        self.store = SlotStore(self.root)

    def test_concurrent_revision_serialization(self):
        s = self.create()
        barrier = threading.Barrier(8)
        outcomes = []
        def worker(n):
            barrier.wait()
            try:
                self.store.update(s.id, expected_revision=1, name=str(n))
                outcomes.append('ok')
            except RevisionConflict:
                outcomes.append('stale')
        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(outcomes.count('ok'), 1)
        self.assertEqual(outcomes.count('stale'), 7)


if __name__ == '__main__':
    unittest.main()
