import json
import os
import tempfile
import unittest

from qoder_proxy_slots import SlotStore, ReferenceInventory
from qoder_proxy_slots_admin import ProxySlotsAdmin, BASE, TARGET


class Coordinator:
    def __init__(self):
        self.refs = ReferenceInventory(True)
        self.bound = None

    def reference_inventory(self, slot_id):
        return self.refs

    def bind_account(self, uid, egress, expected_revision):
        self.bound = (uid, egress, expected_revision)


class AdminTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SlotStore(os.path.realpath(self.temp.name))
        self.coordinator = Coordinator()
        self.admin = ProxySlotsAdmin(self.coordinator, self.store)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def call(self, method='GET', path=BASE, body=None, **context):
        return self.admin.dispatch(method, path, body, authorized=True, **context)

    def create(self, scheme='http'):
        status, data, _ = self.call('POST', body={'revision': self.store.revision,
            'name': '<img onerror=alert(1)>', 'endpoint': {'scheme': scheme,
            'host': 'localhost', 'port': 8080}, 'authAction': 'replace',
            'auth': {'username': 'synthetic-user', 'password': 'synthetic-password'}})
        self.assertEqual(status, 201)
        self.assertNotIn('synthetic', json.dumps(data))
        return data['slots'][-1]['id']

    def test_crud_revision_metadata(self):
        sid = self.create()
        path = BASE + '/' + sid
        self.assertEqual(self.call('PATCH', path, {'revision': 0, 'enabled': False})[0], 409)
        self.assertEqual(self.call('PATCH', path, {'revision': 1, 'enabled': False})[0], 200)
        exported = self.call('GET', BASE + '/export')[1]
        self.assertNotIn('auth', exported['slots'][0])
        self.assertEqual(exported['slots'][0]['bindingCount'], 0)
        self.coordinator.refs = ReferenceInventory(True, ('disabled-account',))
        self.assertEqual(self.call('DELETE', path, {'revision': 2})[0], 409)
        self.coordinator.refs = ReferenceInventory(False)
        self.assertEqual(self.call('DELETE', path, {'revision': 2})[0], 400)
        self.coordinator.refs = ReferenceInventory(True)
        self.assertEqual(self.call('DELETE', path, {'revision': 2})[0], 200)

    def test_auth_origin_options_no_cors(self):
        for method in ('GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'):
            result = self.admin.dispatch(method, BASE, {}, authorized=False)
            self.assertEqual(result[0], 401)
            result = self.call(method, origin='https://hostile.test', expected_origin='https://panel.test')
            self.assertEqual(result[0], 403)
            self.assertFalse(any(k.lower().startswith('access-control-') for k in result[2]))
        self.assertEqual(self.call('OPTIONS')[0], 405)
        self.assertEqual(self.call(origin='null', expected_origin='null')[0], 403)
        self.assertEqual(self.call(origin='https://panel.test', expected_origin='https://panel.test')[0], 200)

    def test_endpoint_secret_policy(self):
        sid = self.create()
        path = BASE + '/' + sid
        patch = {'revision': 1, 'endpoint': {'scheme': 'http', 'host': 'other.test', 'port': 8080}}
        self.assertEqual(self.call('PATCH', path, patch)[0], 400)
        patch['confirmEndpointChange'] = True
        self.assertEqual(self.call('PATCH', path, patch)[1]['error'], 'secret_endpoint_changed')
        patch.update(authAction='clear', confirmClear=True)
        self.assertEqual(self.call('PATCH', path, patch)[0], 200)
        self.assertIsNone(self.store.snapshot(sid).auth)

    def test_protocols_bounded_and_binding(self):
        for scheme in ('http', 'socks5', 'socks5h'):
            self.create(scheme)
        self.assertEqual(self.call('POST', body={'junk': 'x' * 17000})[0], 400)
        self.assertEqual(self.call(path=BASE + '?password=synthetic')[0], 404)
        self.assertEqual(self.call('POST', BASE + '/bind', {'uid': 'fake', 'egress': {'mode': 'direct'}, 'accountRevision': 7})[0], 200)
        self.assertEqual(self.coordinator.bound, ('fake', {'mode': 'direct'}, 7))

    def test_probe_fixed_policy_rate_and_redaction(self):
        sid = self.create()
        path = BASE + '/' + sid + '/test'
        self.assertEqual(self.call('POST', path, {'revision': 1})[0], 503)
        calls = []
        def probe(snapshot, **kwargs):
            calls.append(kwargs)
            kwargs['admit']()
            return True
        self.admin = ProxySlotsAdmin(self.coordinator, self.store, probe=probe,
                                    endpoint_policy=lambda ep: ep.host == 'localhost')
        self.assertEqual(self.call('POST', path, {'revision': 1})[1]['code'], 'reachable')
        self.assertEqual(calls[0]['target'], TARGET)
        self.assertIs(calls[0]['follow_redirects'], False)
        self.assertEqual(self.call('POST', path, {'revision': 1})[0], 429)
        self.admin = ProxySlotsAdmin(self.coordinator, self.store, probe=probe, endpoint_policy=lambda ep: False)
        self.assertEqual(self.call('POST', path, {'revision': 1})[0], 400)
        self.assertEqual(len(calls), 1)
        def broken(*a, **kw):
            raise RuntimeError('synthetic-password')
        self.admin = ProxySlotsAdmin(self.coordinator, self.store, probe=broken, endpoint_policy=lambda ep: True)
        result = self.call('POST', path, {'revision': 1})
        self.assertEqual(result[0], 503)
        self.assertNotIn('synthetic', json.dumps(result))


if __name__ == '__main__':
    unittest.main()
