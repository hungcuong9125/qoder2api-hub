"""Integration specifications: real pool, synthetic temporary state, no network."""
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import qoder_accounts as qa
from qoder_egress import EgressCoordinator, ROUTE_LOCK
from qoder_proxy_slots import SlotStore, SlotStoreError


class AccountPersistenceIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        for obj, name in ((socket.socket, 'connect'), (socket, 'getaddrinfo')):
            patch = mock.patch.object(obj, name, side_effect=AssertionError('network forbidden'))
            patch.start()
            self.addCleanup(patch.stop)
        self.old_pool = qa._ACTIVE_POOL
        self.addCleanup(setattr, qa, '_ACTIVE_POOL', self.old_pool)
        self.pool = qa.AccountPool(str(self.root))
        self.coordinator_initialized_by_pool = getattr(self.pool, 'egress', None) is not None
        # Explicit wiring isolates persistence specs; a separate test below
        # fails if production AccountPool initialization is still missing.
        if not self.coordinator_initialized_by_pool:
            self.store = SlotStore(self.root, route_lock=ROUTE_LOCK)
            self.pool.egress = EgressCoordinator(self.pool, self.store)
        else:
            self.store = self.pool.egress.store
        self.addCleanup(self.store.close)

    def test_pool_initializes_coordinator(self):
        self.assertTrue(self.coordinator_initialized_by_pool,
                        'AccountPool must initialize pool.egress; fixture wiring is not integration')

    def account(self, uid='test-account', **extra):
        data = {'uid': uid, 'realm': 'intl', 'accessToken': 'synthetic-token', 'enabled': True}
        data.update(extra)
        return qa.Account(data)

    def disk(self, uid='test-account'):
        return json.loads((self.root / (uid + '.json')).read_text())

    def slot(self):
        return self.store.create(name='synthetic', endpoint={'scheme': 'http', 'host': 'localhost', 'port': 8080}, expected_revision=self.store.revision)

    def stale_save(self, account):
        try:
            account.save(str(self.root))
        except Exception as exc:
            # Only documented safe rejection codes may substitute for a no-op.
            self.assertIn(getattr(exc, 'code', str(exc)), ('superseded_account', 'account_missing', 'stale_account', 'account_deleted'))

    def test_old_save_after_replacement_cannot_overwrite(self):
        old = self.pool.add(self.account())
        new = self.pool.add(self.account(accessToken='synthetic-new'))
        before = self.disk()
        old.access_token = 'synthetic-stale'
        self.stale_save(old)
        self.assertIs(self.pool.get(old.uid), new)
        self.assertEqual(self.disk(), before)

    def test_old_save_after_bind_retains_committed_route_revision(self):
        old = self.pool.add(self.account())
        slot = self.slot()
        self.pool.egress.bind_account(old.uid, {'mode': 'slot', 'slotId': slot.id}, expected_revision=0)
        before = self.disk()
        self.assertEqual(before['egressRevision'], 1)
        self.assertEqual(before['egress'], {'mode': 'slot', 'slotId': slot.id})
        old.egress = {'mode': 'direct'}
        old.egress_revision = 0
        self.stale_save(old)
        self.assertEqual(self.disk(), before)

    def test_bind_commit_and_supersede_exclude_concurrent_stale_save(self):
        old = self.pool.add(self.account())
        slot = self.slot()
        entered, completed = threading.Event(), threading.Event()
        failures = []
        original = qa.Account.save
        def stale():
            entered.set()
            try: original(old, str(self.root))
            except Exception as exc: failures.append(exc)
            finally: completed.set()
        workers = []
        def save(candidate, directory):
            result = original(candidate, directory)
            if candidate is not old:
                worker = threading.Thread(target=stale)
                workers.append(worker); worker.start()
                self.assertTrue(entered.wait(1))
                # The replacement is on disk but superseding has not happened.
                # The outer save lock must still prevent the old writer entering.
                self.assertFalse(completed.wait(.15))
            return result
        with mock.patch.object(qa.Account, 'save', save):
            self.pool.egress.bind_account(old.uid, {'mode':'slot','slotId':slot.id}, 0)
        for worker in workers: worker.join(2)
        self.assertTrue(completed.is_set())
        self.assertEqual(failures, [])
        self.pool.load()
        self.assertEqual(self.pool.get(old.uid).egress, {'mode':'slot','slotId':slot.id})
        self.assertEqual(self.pool.get(old.uid).egress_revision, 1)

    def test_operations_reclaimed_without_inventory_calls(self):
        import gc
        account = self.pool.add(self.account())
        for _ in range(1000):
            route = self.pool.egress.account_route(account)
        del route
        gc.collect()
        self.assertEqual(self.pool.egress.operations, {})

    def test_old_save_after_delete_never_resurrects(self):
        old = self.pool.add(self.account())
        self.assertTrue(self.pool.remove(old.uid))
        self.stale_save(old)
        self.assertIsNone(self.pool.get(old.uid))
        self.assertFalse((self.root / (old.uid + '.json')).exists())

    def test_candidate_failure_never_publishes_new_or_replacement(self):
        old = self.pool.add(self.account())
        before = self.disk()
        for candidate in (self.account(accessToken='synthetic-new'), self.account('new-account')):
            with mock.patch.object(qa.os, 'replace', side_effect=OSError('synthetic pre-replace failure')):
                with self.assertRaises(Exception):
                    self.pool.add(candidate)
            self.assertIs(self.pool.get(old.uid), old)
            self.assertIsNone(self.pool.get('new-account'))
            self.assertEqual(self.disk(), before)
            self.assertFalse((self.root / 'new-account.json').exists())

    def test_malformed_present_egress_retained_by_ordinary_save(self):
        values = (None, 'slot', {}, {'mode': 'unknown'}, {'mode': 'slot'})
        for n, bad in enumerate(values):
            uid = 'malformed-' + str(n)
            data = {'uid': uid, 'realm': 'intl', 'accessToken': 'synthetic', 'egress': bad, 'egressRevision': 7}
            (self.root / (uid + '.json')).write_text(json.dumps(data))
        self.pool.load()
        for n, bad in enumerate(values):
            uid = 'malformed-' + str(n)
            account = self.pool.get(uid)
            self.assertIsNotNone(account, 'invalid routes must remain visible')
            account.save(str(self.root))
            self.assertIn('egress', self.disk(uid))
            self.assertEqual(self.disk(uid)['egress'], bad)
            self.assertEqual(self.disk(uid)['egressRevision'], 7)
            with self.assertRaises(Exception):
                self.pool.egress.account_route(account)

    def test_disabled_persisted_reference_refuses_slot_delete(self):
        slot = self.slot()
        (self.root / 'disabled.json').write_text(json.dumps({'uid': 'disabled', 'enabled': False, 'egress': {'mode': 'slot', 'slotId': slot.id}}))
        with self.assertRaises(SlotStoreError):
            self.store.delete(slot.id, expected_revision=self.store.revision, references=self.pool.egress.reference_inventory)
        self.assertEqual(self.store.snapshot(slot.id).id, slot.id)

    def test_unreadable_persisted_reference_refuses_slot_delete(self):
        slot = self.slot()
        (self.root / 'unreadable.json').write_text('{invalid synthetic json')
        with self.assertRaises(SlotStoreError):
            self.store.delete(slot.id, expected_revision=self.store.revision, references=self.pool.egress.reference_inventory)

    def test_unsafe_reserved_and_casefold_collision_rejected(self):
        self.pool.add(self.account('safe_id'))
        self.pool.add(self.account('CaseAccount'))
        for uid in ('safe/id', 'caseaccount', 'egress', 'proxy-slots', 'CON', ''):
            with self.subTest(uid=uid):
                with self.assertRaises(Exception):
                    self.pool.add(self.account(uid))
        self.assertEqual(self.disk('safe_id')['uid'], 'safe_id')

    def test_barrier_save_bind_delete_lock_order_and_no_resurrection(self):
        old = self.pool.add(self.account())
        slot = self.slot()
        barrier = threading.Barrier(3, timeout=3)
        errors = []
        def worker(action):
            try:
                barrier.wait()
                action()
            except Exception as exc:
                errors.append(exc)
        actions = (
            lambda: old.save(str(self.root)),
            lambda: self.pool.egress.bind_account(old.uid, {'mode': 'slot', 'slotId': slot.id}, expected_revision=0),
            lambda: self.pool.remove(old.uid),
        )
        threads = [threading.Thread(target=worker, args=(a,), daemon=True) for a in actions]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        if any(t.is_alive() for t in threads):
            # Avoid blocking tearDown on a deliberately detected lock inversion.
            self._cleanups.clear()
            self.fail('lock inversion/deadlock: bounded joins expired')
        for exc in errors:
            self.assertIn(getattr(exc, 'code', str(exc)), ('superseded_account', 'account_missing', 'stale_account', 'account_deleted'))
        self.assertIsNone(self.pool.get(old.uid))
        self.stale_save(old)
        self.assertFalse((self.root / (old.uid + '.json')).exists())


if __name__ == '__main__':
    unittest.main()
