"""Offline selected-account core integration; real sockets, synthetic identities."""
import contextlib
import http.server
import json
import os
import socket
import tempfile
import threading
import unittest
from unittest import mock

ROOT = tempfile.TemporaryDirectory(prefix='core-egress-import-')
os.environ.update(ACCOUNTS_DIR=ROOT.name+'/accounts', QD_PROXY_USAGE_DIR=ROOT.name+'/usage',
                  QD_LOG_DIR=ROOT.name+'/logs', QD_NATIVE_IDENTITY='0')
from _suite_head import bootstrap
P, A = bootstrap()
import qoder_official_web as W
import qoder_transport as T
from test_transport_worker import running, Proxy

class Endpoint(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self): self.respond()
    def do_POST(self): self.respond()
    def respond(self):
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.seen.append((self.path, dict(self.headers)))
        code = self.server.code
        if self.server.after_request:
            self.server.after_request()
        if code == 0:
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return
        self.send_response(code)
        if code == 302: self.send_header('Location', self.server.redirect)
        stream = '/stream' in self.path or P.CHAT_PATH in self.path
        body = b'data: first\n\ndata: second\n\n' if stream else b'{"chat":[{"key":"fixture-model"}],"pageItems":[]}'
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if code == 200 and stream:
            self.wfile.write(b'data: first\n\n'); self.wfile.flush()
            self.server.release.wait(3)
            self.wfile.write(b'data: second\n\n')
        else: self.wfile.write(body)

@contextlib.contextmanager
def endpoint():
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Endpoint)
    srv.daemon_threads = True
    srv.seen, srv.code, srv.redirect = [], 200, 'http://127.0.0.1:1/redirected'
    srv.release = threading.Event()
    srv.after_request = None
    thread = threading.Thread(target=srv.serve_forever, daemon=True); thread.start()
    try: yield srv
    finally:
        srv.release.set(); srv.shutdown(); srv.server_close(); thread.join(3)

class CoreRoutes(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack(); self.addCleanup(self.stack.close)
        self.tmp = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.pool = A.AccountPool(self.tmp)
        self.stack.callback(self.pool.egress.store.close)
        self.origin, self.p1, self.p2 = [self.stack.enter_context(endpoint()) for _ in range(3)]
        self.url = 'http://localhost:%d' % self.origin.server_port
        self.a = self.account('account-a', self.p1)
        self.b = self.account('account-b', self.p2)
        session = mock.Mock()
        session.headers.side_effect = lambda *args, **kwargs: {'X-Signed-Fixture': 'kept'}
        patches = [mock.patch.object(P, 'POOL', self.pool),
            mock.patch.object(P, 'ACCOUNTS_DIR', self.tmp),
            mock.patch.object(P.SESSIONS, 'get', return_value=session),
            mock.patch.object(P, 'gateway_candidates', side_effect=lambda *a, **k: [self.url]),
            mock.patch.object(P, 'validate_public_http_url', side_effect=lambda u: P_VALID(u, allow_local=True)),
            mock.patch.object(A, 'validate_public_http_url', side_effect=lambda u: A_VALID(u, allow_local=True)),
            mock.patch.object(P, 'build_qoder_body', return_value={'messages': [], 'parameters': {}}),
            mock.patch.object(P, 'assign_prefix_session'),
            mock.patch.object(P, 'resolve_request_model', return_value='fixture-model'),
            mock.patch.object(W, 'service_origin', return_value=self.url)]
        for patch in patches: self.stack.enter_context(patch)
    def account(self, uid, proxy, scheme='http'):
        store = self.pool.egress.store
        slot = store.create(name=uid, endpoint={'scheme':scheme,'host':'127.0.0.1','port':proxy.server_address[1]}, expected_revision=store.revision)
        account = A.Account({'uid':uid,'realm':'cn','accessToken':'synthetic','egress':{'mode':'slot','slotId':slot.id}})
        self.pool.add(account)
        return account
    def chat(self, account=None):
        return P.open_upstream({'model':'fixture-model','messages':[]}, target_realm='cn', only_account=account)
    def test_chat_stream_two_accounts_without_buffering(self):
        with mock.patch.dict(os.environ, {'NO_PROXY':'*'}):
            for account, proxy in [(self.a,self.p1),(self.b,self.p2)]:
                response, used, _ = self.chat(account)
                with response:
                    self.assertIs(used, account)
                    self.assertFalse(proxy.release.is_set())
                    self.assertEqual(response.readline(), b'data: first\n')
                    proxy.release.set()
                    self.assertIn(b'data: second', response.read())
                self.assertEqual(len(proxy.seen),1)
                self.assertEqual({k.lower(): v for k, v in proxy.seen[0][1].items()}['x-signed-fixture'], 'kept')
        self.assertEqual(self.origin.seen, [])
    def test_models_and_official_web_use_selected_account(self):
        for account, proxy in [(self.a,self.p1),(self.b,self.p2)]:
            with mock.patch.object(self.pool, 'pick', return_value=account):
                self.assertEqual(P.read_dynamic_models('cn')[0][0], 'fixture-model')
            self.assertTrue(W.search(account, 'fixture')['ok'])
            self.assertEqual(len(proxy.seen),2)
        self.assertEqual(self.origin.seen, [])
    def test_proxy_failure_does_not_fallback_or_disable(self):
        self.p1.code = 407
        with self.assertRaises(T.TransportError): self.chat(self.a)
        with mock.patch.object(self.pool, 'pick', return_value=self.a):
            self.assertEqual(P.read_dynamic_models('cn'), [])
        self.assertFalse(W.search(self.a, 'fixture')['ok'])
        self.assertEqual(len(self.p1.seen),3)
        self.assertEqual(self.p2.seen, [])
        self.assertEqual(self.origin.seen, [])
        self.assertTrue(self.a.enabled)
    def test_uncertain_chat_delivery_is_not_replayed(self):
        self.p1.code = 0
        with self.assertRaises(T.TransportError) as caught:
            self.chat(self.a)
        self.assertTrue(caught.exception.delivery_uncertain)
        self.assertEqual(len(self.p1.seen), 1)
        self.assertEqual(self.p2.seen, [])
        self.assertEqual(self.origin.seen, [])

    def test_models_host_retry_keeps_snapshot(self):
        self.p1.code = 503
        store = self.pool.egress.store
        self.p1.after_request = lambda: store.update(self.a.egress['slotId'],
            expected_revision=store.revision, enabled=False)
        with mock.patch.object(self.pool, 'pick', return_value=self.a), \
             mock.patch.object(P, 'gateway_candidates', return_value=[self.url, self.url]):
            self.assertEqual(P.read_dynamic_models('cn'), [])
        self.assertEqual(len(self.p1.seen), 1)
        self.assertEqual(self.origin.seen, [])

    def test_origin_auth_failover_uses_new_accounts_route(self):
        self.p1.code = 401
        self.p2.release.set()
        with mock.patch.object(self.pool, 'pick', return_value=self.a), \
             mock.patch.object(self.pool, 'pick_for_session', side_effect=[self.a, self.b]), \
             mock.patch.object(P, '_realm_ready_total', return_value=2):
            response, used, _ = self.chat()
            with response: response.read()
        self.assertIs(used, self.b)
        self.assertEqual(len(self.p1.seen), 1)
        self.assertEqual(len(self.p2.seen), 1)
        self.assertEqual(self.origin.seen, [])

    def test_absent_binding_direct_ignores_environment(self):
        account = A.Account({'uid':'direct', 'realm':'cn','accessToken':'synthetic'})
        self.pool.add(account)
        self.origin.release.set()
        with mock.patch.dict(os.environ, {'http_proxy':'http://127.0.0.1:%d' % self.p1.server_port,
                                         'HTTP_PROXY':'http://127.0.0.1:%d' % self.p2.server_port}):
            response, _, _ = self.chat(account)
            with response: response.read()
        self.assertEqual(len(self.origin.seen), 1)
        self.assertEqual(self.p1.seen + self.p2.seen, [])

    def test_socks_account_chat_local_and_remote_handshakes(self):
        for scheme, host, atyp in [('socks5', 'localhost', (1,4)),
                                   ('socks5h', 'gateway.qoder.com.cn', (3,))]:
            with running(Proxy) as proxy:
                proxy.scheme, proxy.auth, proxy.target = scheme, False, self.origin.server_address
                account = self.account(scheme, proxy, scheme)
                self.url = ('http://' + host if scheme == 'socks5h' else
                            'http://%s:%d' % (host, self.origin.server_port))
                original = socket.getaddrinfo
                lookups = []
                def lookup(name, *args, **kwargs):
                    lookups.append(name)
                    if name == 'gateway.qoder.com.cn':
                        raise AssertionError('SOCKS5H target resolved locally')
                    return original(name, *args, **kwargs)
                with mock.patch('socket.getaddrinfo', side_effect=lookup):
                    response, _, _ = self.chat(account)
                    with response:
                        self.assertEqual(response.readline(), b'data: first\n')
                        self.origin.release.set()
                        response.read()
                self.assertIn(proxy.events[-1][0], atyp)
                if scheme == 'socks5': self.assertIn('localhost', lookups)
                else: self.assertNotIn('gateway.qoder.com.cn', lookups)

    def test_official_web_no_redirect_or_replay(self):
        for code in [302,503]:
            self.p1.code = code
            self.assertFalse(W.search(self.a, 'fixture')['ok'])
        self.assertEqual(len(self.p1.seen),2)
        self.assertEqual(self.origin.seen, [])

P_VALID, A_VALID = P.validate_public_http_url, A.validate_public_http_url

if __name__ == '__main__': unittest.main()
