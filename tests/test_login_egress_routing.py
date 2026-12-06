"""Synthetic OAuth/PAT exchanges over real loopback transports; no real accounts."""
import contextlib
import http.server
import json
import os
import tempfile
import threading
import unittest
from unittest import mock
import qoder_accounts as A
from qoder_egress import EgressError
from qoder_transport import TransportError

class Endpoint(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self): self.respond()
    def do_POST(self): self.respond()
    def respond(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.seen.append((self.path, dict(self.headers), body))
        if self.server.callback: self.server.callback()
        data = {'id':self.server.uid, 'name':'fixture'} if A.PATH_USERINFO in self.path else {'token':'synthetic-token','user_id':self.server.uid}
        raw = json.dumps(data).encode()
        self.send_response(self.server.code)
        self.send_header('Location', 'http://127.0.0.1:1/never')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers(); self.wfile.write(raw)

@contextlib.contextmanager
def server():
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Endpoint)
    srv.seen, srv.callback, srv.code, srv.uid = [], None, 200, 'login-fixture'
    thread = threading.Thread(target=srv.serve_forever, daemon=True); thread.start()
    try: yield srv
    finally: srv.shutdown(); srv.server_close(); thread.join(3)

class LoginRoutes(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack(); self.addCleanup(self.stack.close)
        self.tmp = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.pool = A.AccountPool(self.tmp); self.stack.callback(self.pool.egress.store.close)
        self.origin, self.proxy = [self.stack.enter_context(server()) for _ in range(2)]
        cfg = dict(A.get_realm_config('cn'))
        cfg['openapi'] = 'http://127.0.0.1:%d' % self.origin.server_port
        cfg['website'] = cfg['openapi']
        self.stack.enter_context(mock.patch.object(A, 'realm_config_for', return_value=cfg))
        self.stack.enter_context(mock.patch.object(A.AccountPool, '_local_machine_id', return_value='synthetic-machine'))
        self.validate = self.stack.enter_context(mock.patch.object(A, 'validate_public_http_url', side_effect=lambda u: u))
        store = self.pool.egress.store
        self.slot = store.create(name='fixture', endpoint={'scheme':'http','host':'127.0.0.1','port':self.proxy.server_port}, expected_revision=store.revision)
        self.binding = {'mode':'slot','slotId':self.slot.id}
    def start(self): return self.pool.start_login(egress=self.binding)['state']
    def change(self, **kwargs):
        s = self.pool.egress.store
        s.update(self.slot.id, expected_revision=s.revision, **kwargs)
    def test_oauth_and_pat_use_pinned_proxy_and_persist(self):
        with mock.patch.dict(os.environ, {'NO_PROXY':'*','HTTP_PROXY':'http://127.0.0.1:1'}):
            state = self.start()
            self.assertEqual(self.pool.poll_login(state)['status'], 'ok')
            self.assertEqual(self.pool.get('login-fixture').egress, self.binding)
            self.assertEqual(len(self.proxy.seen), 2)
            imported = self.pool.import_pat('pt-synthetic', egress=self.binding)
            self.assertEqual(imported.egress, self.binding)
        self.assertEqual(len(self.proxy.seen), 4)
        self.assertEqual(self.origin.seen, [])
        self.assertEqual(self.pool.egress.logins, {})
        self.assertEqual(json.loads((__import__('pathlib').Path(self.tmp)/'login-fixture.json').read_text())['egress'], self.binding)
    def test_missing_route_defaults_direct_but_missing_helper_route_rejected(self):
        with mock.patch.dict(os.environ, {'HTTP_PROXY':'http://127.0.0.1:1'}):
            self.assertEqual(self.pool.import_pat('pt-synthetic').egress, {'mode':'direct'})
        self.assertEqual(len(self.origin.seen), 2)
        self.validate.reset_mock()
        with self.assertRaises(TransportError): A.http_json('https://diagnostic.invalid/')
        self.validate.assert_not_called()
    def test_disabled_changed_expired_and_cancelled_before_dns(self):
        for change in ('disabled','changed','expired','cancelled'):
            with self.subTest(change=change):
                if change != 'disabled': self.change(enabled=True)
                state = self.start()
                if change == 'disabled': self.change(enabled=False)
                if change == 'changed': self.change(endpoint={'scheme':'socks5h','host':'127.0.0.1','port':self.proxy.server_port})
                if change == 'expired': self.pool.logins[state]['created'] = 0
                if change == 'cancelled': self.pool.cancel_login(state)
                self.validate.reset_mock()
                try: self.assertNotEqual(self.pool.poll_login(state)['status'], 'ok')
                except EgressError: pass
                self.validate.assert_not_called()
        self.assertEqual(self.proxy.seen, [])
    def test_activation_rechecks_generation_and_cancellation(self):
        for kind in ('disable','cancel'):
            self.change(enabled=True)
            state = self.start()
            self.proxy.callback = lambda: (self.change(enabled=False) if kind == 'disable' else self.pool.cancel_login(state)) if A.PATH_USERINFO in self.proxy.seen[-1][0] else None
            try: self.assertNotEqual(self.pool.poll_login(state)['status'], 'ok')
            except EgressError: pass
            self.assertIsNone(self.pool.get('login-fixture'))
    def test_pat_activation_and_existing_binding_conflict(self):
        self.pool.add(A.Account({'uid':'login-fixture','realm':'cn','egress':{'mode':'direct'}}))
        before = self.pool.get('login-fixture')
        with self.assertRaisesRegex(EgressError, 'existing_account_binding_conflict'):
            self.pool.import_pat('pt-synthetic', egress=self.binding)
        self.assertIs(self.pool.get('login-fixture'), before)
        self.assertEqual(before.egress, {'mode':'direct'})
        self.assertEqual(self.pool.egress.logins, {})
    def test_pat_slot_change_after_exchange_blocks_userinfo_and_activation(self):
        self.proxy.callback = lambda: self.change(enabled=False)
        with self.assertRaises(Exception): self.pool.import_pat('pt-synthetic', egress=self.binding)
        self.assertEqual(len(self.proxy.seen), 1)
        self.assertIsNone(self.pool.get('login-fixture'))
        self.assertEqual(self.pool.egress.logins, {})

    def test_pat_expiry_at_activation_blocks_persistence(self):
        def expire():
            if A.PATH_USERINFO in self.proxy.seen[-1][0]:
                for entry in self.pool.egress.logins.values(): entry['expires'] = 0
        self.proxy.callback = expire
        with self.assertRaisesRegex(EgressError, 'login_expired'):
            self.pool.import_pat('pt-synthetic', egress=self.binding)
        self.assertIsNone(self.pool.get('login-fixture'))
        self.assertEqual(self.pool.egress.logins, {})

    def test_transient_poll_connect_failure_retains_same_login_then_recovers(self):
        import errno
        state = self.start()
        route = self.pool.logins[state]['route']
        with mock.patch('socket.create_connection', side_effect=ConnectionResetError(errno.ECONNRESET, 'fixture')) as connect:
            self.assertEqual(self.pool.poll_login(state)['status'], 'pending')
            self.assertEqual(connect.call_count, 2)
        self.assertIs(self.pool.logins[state]['route'], route)
        self.assertEqual(self.proxy.seen, [])
        self.assertEqual(self.pool.poll_login(state)['status'], 'ok')
        self.assertEqual(len(self.proxy.seen), 2)
        self.assertEqual(self.origin.seen, [])

    def test_pat_first_connect_reset_recovers_on_same_slot_without_direct(self):
        import errno
        import socket
        original = socket.create_connection
        addresses = []
        def connect(address, *args, **kwargs):
            addresses.append(address)
            if len(addresses) == 1:
                raise ConnectionResetError(errno.ECONNRESET, 'fixture')
            return original(address, *args, **kwargs)
        with mock.patch('socket.create_connection', side_effect=connect):
            account = self.pool.import_pat('pt-synthetic', egress=self.binding)
        self.assertEqual(account.egress, self.binding)
        self.assertEqual(addresses, [('127.0.0.1', self.proxy.server_port)] * 3)
        self.assertEqual(len(self.proxy.seen), 2)  # one exchange, one userinfo
        self.assertEqual(self.origin.seen, [])

    def test_ambiguous_poll_failure_cancels_without_replay(self):
        state = self.start()
        with mock.patch('qoder_transport.open_url', side_effect=TransportError('origin_exchange_failed', 'origin_headers', True)) as opened:
            self.assertEqual(self.pool.poll_login(state)['status'], 'error')
            self.assertEqual(opened.call_count, 1)
        self.assertNotIn(state, self.pool.logins)
        self.assertEqual(self.pool.egress.logins, {})

    def test_pat_failed_proxy_and_redirect_no_fallback_or_replay(self):
        for code in (407,302,503):
            self.proxy.code = code
            n = len(self.proxy.seen)
            with self.assertRaises(Exception): self.pool.import_pat('pt-synthetic', egress=self.binding)
            self.assertEqual(len(self.proxy.seen), n+1)
            self.assertEqual(self.origin.seen, [])
            self.assertEqual(self.pool.egress.logins, {})

if __name__ == '__main__': unittest.main()
