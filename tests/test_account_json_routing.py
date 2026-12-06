"""Real loopback HTTP transport through canonical account methods; no real tokens."""
import concurrent.futures
import http.server
import json
import os
import tempfile
import threading
import unittest
from unittest.mock import patch

import qoder_accounts as A
from qoder_transport import TransportError
from qoder_egress import EgressError
from qoder_proxy_slots import SlotStoreError


class Endpoint(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.seen.append((self.path, dict(self.headers)))
        code = self.server.code
        if self.server.hook:
            self.server.hook()
        body = json.dumps({'via': self.server.label, 'token': 'synthetic-result', 'expires_in': 600000,
                           'userQuota': {'total': 1000, 'used': 100, 'remaining': 900},
                           'isQuotaExceeded': False}).encode()
        self.send_response(code)
        if code == 302:
            self.send_header('Location', self.server.redirect)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.do_GET()


class AccountJSONRouting(unittest.TestCase):
    def setUp(self):
        self.previous = A._ACTIVE_POOL
        self.tmp = tempfile.TemporaryDirectory()
        self.pool = A.AccountPool(self.tmp.name)
        self.servers = []
        self.origin = self.server('origin')
        self.p1, self.p2 = self.server('proxy-one'), self.server('proxy-two')
        self.url = 'http://127.0.0.1:%s' % self.origin.server_port
        self.a = self.account('fixture-a', self.p1)
        self.b = self.account('fixture-b', self.p2)
        validator = A.validate_public_http_url
        self.validation = patch.object(A, 'validate_public_http_url', side_effect=lambda url: validator(url, allow_local=True))
        self.validation.start()
        self.candidates = patch.object(A, 'openapi_candidates', return_value=[self.url])
        self.candidates.start()

    def server(self, label):
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Endpoint)
        srv.label, srv.seen, srv.code, srv.hook = label, [], 200, None
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        self.servers.append((srv, thread))
        return srv

    def account(self, uid, proxy=None):
        data = {'uid': uid, 'accessToken': 'synthetic-token', 'realm': 'cn'}
        if proxy:
            slot = self.pool.egress.store.create(name=uid, endpoint={'scheme': 'http', 'host': '127.0.0.1', 'port': proxy.server_port}, expected_revision=self.pool.egress.store.revision)
            data['egress'] = {'mode': 'slot', 'slotId': slot.id}
        account = A.Account(data)
        self.pool.add(account)
        cfg = dict(account.realm_config(), openapi=self.url)
        account.realm_config = lambda: cfg
        return account

    def tearDown(self):
        self.validation.stop()
        self.candidates.stop()
        for srv, thread in self.servers:
            srv.shutdown()
            srv.server_close()
            thread.join()
        self.pool.egress.store.close()
        A._ACTIVE_POOL = self.previous
        self.tmp.cleanup()

    def test_two_accounts_background_methods_and_headers(self):
        def work(account):
            result = account._openapi_json('/quota', headers={'Authorization': 'Bearer synthetic', 'X-Cosy-Test': 'signed-unchanged'})
            self.assertTrue(account._post_token(self.url + '/refresh', {'refresh_token': 'synthetic'}, 'job'))
            self.assertTrue(account.fetch_credits()['ok'])
            return result[0]['via']
        with concurrent.futures.ThreadPoolExecutor(2) as executor:
            self.assertEqual(list(executor.map(work, [self.a, self.b])), ['proxy-one', 'proxy-two'])
        self.assertEqual(len(self.p1.seen), 3)
        self.assertEqual(len(self.p2.seen), 3)
        self.assertEqual(self.origin.seen, [])
        self.assertEqual(self.p1.seen[0][1]['Authorization'], 'Bearer synthetic')
        self.assertEqual({k.lower(): v for k, v in self.p1.seen[0][1].items()}['x-cosy-test'], 'signed-unchanged')

    def test_proxy_failure_no_direct_or_credential_penalty(self):
        self.p1.code = 407
        self.assertFalse(self.a._post_token(self.url + '/refresh', {}, 'job'))
        self.assertTrue(self.a.enabled)
        self.assertEqual(self.a.access_token, 'synthetic-token')
        self.assertEqual(len(self.p1.seen), 1)
        self.assertEqual(self.origin.seen, [])
        self.assertIn('proxy_auth_failed', self.a.last_error)

    def test_direct_ignores_environment(self):
        direct = self.account('fixture-direct')
        with patch.dict(os.environ, {'http_proxy': 'http://127.0.0.1:%s' % self.p1.server_port, 'HTTP_PROXY': 'http://127.0.0.1:%s' % self.p1.server_port, 'NO_PROXY': '', 'no_proxy': ''}):
            self.assertEqual(direct._http_json(self.url)['via'], 'origin')
        self.assertEqual(self.p1.seen, [])

    def test_disabled_and_invalid_reject_before_validator(self):
        store = self.pool.egress.store
        store.update(self.a.egress['slotId'], expected_revision=store.revision, enabled=False)
        with patch.object(A, 'validate_public_http_url') as validate:
            with self.assertRaises(SlotStoreError):
                self.a._http_json(self.url)
            self.a.egress = {'mode': 'slot', 'slotId': 'invalid'}
            with self.assertRaises(EgressError):
                self.a._http_json(self.url)
            validate.assert_not_called()
        self.assertEqual(self.origin.seen, [])

    def test_retry_cannot_switch_to_new_generation(self):
        self.p1.code = 503
        store = self.pool.egress.store
        def change():
            store.update(self.a.egress['slotId'], expected_revision=store.revision, endpoint={'scheme': 'http', 'host': '127.0.0.1', 'port': self.p2.server_port})
        self.p1.hook = change
        with self.assertRaises(SlotStoreError):
            self.a._http_json(self.url, retries=2, backoff=0)
        self.assertEqual(len(self.p1.seen), 1)
        self.assertEqual(self.p2.seen, [])
        self.assertEqual(self.origin.seen, [])

    def test_signed_no_redirect_and_post_not_replayed(self):
        self.p1.code, self.p1.redirect = 302, self.url + '/redirected'
        with self.assertRaises(A.urllib.error.HTTPError) as denied:
            self.a._http_json(self.url, data=b'{}', headers={'X-Cosy-Test': 'signed'}, follow_redirects=False)
        denied.exception.close()
        self.p1.code = 503
        with self.assertRaises(A.urllib.error.HTTPError) as failed:
            self.a._http_json(self.url, data=b'{}', retries=3, backoff=0)
        failed.exception.close()
        self.assertEqual(len(self.p1.seen), 2)
        self.assertEqual(self.origin.seen, [])

    def test_connection_refused_cannot_reach_origin(self):
        import socket
        with socket.socket() as reserved:
            reserved.bind(('127.0.0.1', 0))
            closed_port = reserved.getsockname()[1]
        store = self.pool.egress.store
        store.update(self.a.egress['slotId'], expected_revision=store.revision,
                     endpoint={'scheme': 'http', 'host': '127.0.0.1', 'port': closed_port})
        with self.assertRaises(TransportError):
            self.a._http_json(self.url, timeout=1)
        self.assertEqual(self.origin.seen, [])

    def test_unregistered_account_cannot_use_common_legacy_opener(self):
        detached = A.Account({'uid': 'detached'})
        with patch.object(A, '_opener_for_request') as legacy:
            with self.assertRaises(EgressError):
                detached._http_json(self.url)
            legacy.assert_not_called()


if __name__ == '__main__':
    unittest.main()
