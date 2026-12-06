"""Probe adapter policy tests: synthetic transport, never contact the public target."""
import contextlib
import tempfile
import unittest
from unittest import mock
import qoder_accounts as A
import qoder_transport as T
from qoder_egress import system_open, EgressError
from qoder_proxy_slots_admin import ProxySlotsAdmin, TARGET, BASE
from qoder_proxy_slots_gateway import probe

class ProbeIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.pool = A.AccountPool(self.tmp.name); self.addCleanup(self.pool.egress.store.close)
        self.store = self.pool.egress.store
        self.slot = self.store.create(name='fixture', endpoint={'scheme':'http','host':'127.0.0.1','port':1080},
            auth={'username':'synthetic-user','password':'synthetic-secret'}, expected_revision=self.store.revision)
        self.api = ProxySlotsAdmin(self.pool.egress, self.store, probe=probe, endpoint_policy=lambda e: True)
    def test_fixed_get_target_credential_separation_and_shared_rate_limit(self):
        @contextlib.contextmanager
        def transport(req, **kw):
            self.assertEqual(req.full_url, TARGET)
            self.assertEqual(req.get_method(), 'GET')
            self.assertIsNone(req.data)
            self.assertNotIn('authorization', {h.lower() for h in req.headers})
            self.assertNotIn('proxy-authorization', {h.lower() for h in req.headers})
            self.assertFalse(kw['follow_redirects']); self.assertEqual(kw['timeout'], 10)
            self.assertEqual(kw['route'].endpoint.password, 'synthetic-secret')
            self.assertEqual(kw['route'].slot_id, self.slot.id)
            kw['route'].admit(kw['route'])
            yield mock.Mock(status=200, read=mock.Mock(return_value=b'{"ip_address":"192.0.2.1","region":"Test region","country":"VN"}'))
        with mock.patch.object(T, 'open_url', side_effect=transport) as network:
            path = BASE+'/'+self.slot.id+'/test'
            result = self.api.dispatch('POST', path, {'revision':self.store.revision}, authorized=True)
            self.assertEqual(result[0],200); self.assertTrue(result[1]['ok'])
            self.assertNotIn('synthetic', str(result))
            self.assertEqual(self.api.dispatch('POST', path, {'revision':self.store.revision}, authorized=True)[0],429)
            self.assertEqual(network.call_count,1)
    def test_draft_uses_typed_snapshot_without_persistence(self):
        revision = self.store.revision
        @contextlib.contextmanager
        def transport(req, **kw):
            self.assertEqual(req.full_url, TARGET)
            self.assertEqual(kw['route'].endpoint.host, '127.0.0.1')
            self.assertEqual(kw['route'].endpoint.password, 'draft-secret')
            kw['route'].admit(kw['route'])
            yield mock.Mock(status=200, read=mock.Mock(return_value=b'{"ip_address":"192.0.2.1","region":"Test region","country":"VN"}'))
        with mock.patch.object(T, 'open_url', side_effect=transport) as network:
            result = self.api.dispatch('POST', BASE+'/test', {
                'endpoint': {'scheme':'http','host':'127.0.0.1','port':1080},
                'auth': {'username':'draft-user','password':'draft-secret'}}, authorized=True)
            self.assertEqual(result[0], 200)
            self.assertTrue(result[1]['ok'])
            network.assert_called_once()
        self.assertEqual(self.store.revision, revision)

    def test_arbitrary_target_and_redirect_probe_rejected(self):
        with mock.patch.object(T, 'open_url') as network:
            for target, redirects in [('https://attacker.invalid/',False),(TARGET,True)]:
                self.assertFalse(probe(self.slot,target=target,follow_redirects=redirects,timeout=10,admit=lambda:None))
            self.assertEqual(self.api.dispatch('POST',BASE+'/'+self.slot.id+'/test',{'revision':self.store.revision,'target':'https://attacker.invalid/'},authorized=True)[0],400)
            network.assert_not_called()
    def test_connection_failure_redacted_without_fallback(self):
        with mock.patch.object(T, 'open_url', side_effect=RuntimeError('synthetic-secret')) as network:
            result = self.api.dispatch('POST',BASE+'/'+self.slot.id+'/test',{'revision':self.store.revision},authorized=True)
            self.assertEqual(result[1], {'ok':False,'code':'probe_failed'})
            self.assertEqual(network.call_count,1)
    def test_system_classification_precedes_network(self):
        with mock.patch('urllib.request.urlopen') as network:
            with self.assertRaises(EgressError): system_open('https://fixture.invalid/',purpose='account')
            network.assert_not_called()
            system_open('https://fixture.invalid/',purpose='updater',timeout=7)
            network.assert_called_once_with('https://fixture.invalid/',timeout=7)

if __name__ == '__main__': unittest.main()
