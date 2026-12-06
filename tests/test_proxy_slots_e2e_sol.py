"""Standalone offline HTTP admin -> account binding -> core routing exercise.
Run: python3 tests/test_proxy_slots_e2e_sol.py -v
No production credentials, internet, service startup, or production writes.
"""
import contextlib
import http.client
import http.server
import ipaddress
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = tempfile.TemporaryDirectory(prefix='slots-sol-')
os.environ.update(ACCOUNTS_DIR=ROOT.name+'/accounts', QD_PROXY_USAGE_DIR=ROOT.name+'/usage',
                  QD_LOG_DIR=ROOT.name+'/logs', QD_NATIVE_IDENTITY='0')
sys.path.insert(0, os.path.dirname(__file__))
from _suite_head import bootstrap
P, A = bootstrap()
import qoder_settings as S

class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self): self.respond()
    def do_POST(self): self.respond()
    def respond(self):
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        if self.command == 'POST':
            chunk = {'id':'fixture', 'object':'chat.completion.chunk', 'model':'fixture-model',
                     'choices':[{'index':0,'delta':{'content':'offline-ok'},'finish_reason':None}]}
            done = {'choices':[{'index':0,'delta':{},'finish_reason':'stop'}]}
            body = ''.join('data: '+json.dumps({'statusCodeValue':200, 'body':json.dumps(frame)})+'\n\n'
                           for frame in (chunk, done)).encode()
            body += b'data: {"body":"[DONE]"}\n\n'
        else:
            body = b'{"chat":[{"key":"fixture-model"}]}'
        self.send_response(self.server.code)
        self.send_header('Content-Type', 'text/event-stream' if self.command == 'POST' else 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

@contextlib.contextmanager
def server(handler):
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
    srv.daemon_threads = True
    srv.seen, srv.code = [], 200
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try: yield srv
    finally:
        srv.shutdown(); srv.server_close(); thread.join(3)

class Handler(P.Handler):
    def log_message(self, *args): pass

class SlotsHTTP(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.tmp = self.stack.enter_context(tempfile.TemporaryDirectory(prefix='slots-sol-case-'))
        # Deny all non-loopback DNS and connections, including accidental fallbacks.
        lookup, connect = socket.getaddrinfo, socket.socket.connect
        def local_lookup(host, *args, **kwargs):
            if host not in ('localhost', '127.0.0.1', '::1'):
                raise AssertionError('offline harness blocked DNS: '+str(host))
            return lookup(host, *args, **kwargs)
        def local_connect(sock, address):
            if not isinstance(address, tuple) or not ipaddress.ip_address(address[0]).is_loopback:
                raise AssertionError('offline harness blocked connection: '+str(address))
            return connect(sock, address)
        self.stack.enter_context(mock.patch('socket.getaddrinfo', side_effect=local_lookup))
        self.stack.enter_context(mock.patch.object(socket.socket, 'connect', local_connect))
        self.pool = A.AccountPool(self.tmp)
        self.stack.callback(self.pool.egress.store.close)
        self.account = A.Account({'uid':'sol-account', 'realm':'cn', 'accessToken':'synthetic-only'})
        self.pool.add(self.account)
        self.origin, self.proxy = [self.stack.enter_context(server(Origin)) for _ in range(2)]
        self.url = 'http://127.0.0.1:%d' % self.origin.server_port
        session = mock.Mock()
        session.headers.return_value = {'X-Signed-Fixture':'synthetic-only'}
        validator = P.validate_public_http_url
        patches = [mock.patch.object(P, 'POOL', self.pool),
            mock.patch.object(P, 'ACCOUNTS_DIR', self.tmp),
            mock.patch.object(P, 'API_KEY', 'sol-api-key'),
            mock.patch.object(P, 'configured_keys', return_value=[]),
            mock.patch.object(P, 'CURRENT_REALM', 'cn'),
            mock.patch.object(P.SESSIONS, 'get', return_value=session),
            mock.patch.object(P, 'gateway_candidates', return_value=[self.url]),
            mock.patch.object(P, 'validate_public_http_url', side_effect=lambda u: validator(u, allow_local=True)),
            mock.patch.object(P, 'build_qoder_body', return_value={'messages':[], 'parameters':{}}),
            mock.patch.object(P, 'assign_prefix_session'),
            mock.patch.object(P, 'resolve_request_model', return_value='fixture-model'),
            mock.patch.object(P.Handler, '_model_precheck', return_value=None),
            # Deterministically select the synthetic account, not a scheduler test.
            mock.patch.object(self.pool, 'pick', side_effect=lambda *a, **k: self.pool.get('sol-account')),
            mock.patch.object(self.pool, 'pick_for_session', side_effect=lambda *a, **k: self.pool.get('sol-account')),
            # Bypass catalog caches, retaining actual core models transport.
            mock.patch.object(P, 'fetch_models', side_effect=lambda **kw: P.read_dynamic_models('cn'))]
        for patch in patches: self.stack.enter_context(patch)
        S.set_panel_password(self.tmp, 'sol-panel-password')
        panel = S.PanelSessions(lambda: self.tmp)
        self.stack.enter_context(mock.patch.object(P, 'PANEL', panel))
        self.panel = {'X-Panel-Token':panel.create()}
        self.api = {'Authorization':'Bearer sol-api-key', 'X-Realm':'cn'}
        self.gateway = self.stack.enter_context(server(Handler))

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.gateway.server_port, timeout=8)
        try:
            conn.request(method, path, None if body is None else json.dumps(body), headers or {})
            res = conn.getresponse()
            return res.status, res.read(), dict(res.getheaders())
        finally: conn.close()

    def bind(self, mode):
        base = '/api/proxy-slots'
        status, raw, _ = self.request('GET', base, headers=self.panel)
        self.assertEqual(status, 200, raw)
        state = json.loads(raw)
        egress = {'mode':'direct'}
        if mode == 'slot':
            status, raw, _ = self.request('POST', base, {'revision':state['revision'],
                'name':'offline proxy', 'authAction':'clear', 'endpoint':{'scheme':'http','host':'127.0.0.1','port':self.proxy.server_port}}, self.panel)
            self.assertEqual(status, 201, raw)
            egress = {'mode':'slot','slotId':json.loads(raw)['slots'][0]['id']}
        revision = next(a['egressRevision'] for a in state['accounts'] if a['uid']=='sol-account')
        status, raw, _ = self.request('POST', base+'/bind', {'uid':'sol-account',
            'accountRevision':revision, 'egress':egress}, self.panel)
        self.assertEqual(status, 200, raw)
        self.account = self.pool.get('sol-account')
        self.assertEqual(self.account.egress['mode'], mode)

    def chat(self):
        return self.request('POST', '/v1/chat/completions', {'model':'fixture-model',
            'messages':[{'role':'user','content':'offline fixture'}], 'stream':True}, self.api)

    def models(self):
        return self.request('GET', '/v1/models', headers=self.api)

    def assert_success(self):
        status, raw, _ = self.models()
        self.assertEqual(status, 200, raw)
        self.assertIn('fixture-model', [m['id'] for m in json.loads(raw)['data']])
        status, raw, _ = self.chat()
        self.assertEqual(status, 200, raw)
        self.assertIn(b'offline-ok', raw)
        self.assertIn(b'[DONE]', raw)

    def test_http_binding_routes_models_and_chat(self):
        self.bind('slot')
        with mock.patch.dict(os.environ, {'NO_PROXY':'*', 'no_proxy':'*'}):
            self.assert_success()
        self.assertEqual([m for m, _, _ in self.proxy.seen].count('POST'), 1)
        self.assertGreaterEqual([m for m, _, _ in self.proxy.seen].count('GET'), 1)
        self.assertEqual(self.origin.seen, [])
        self.assertTrue(all(path.startswith(self.url) for _, path, _ in self.proxy.seen))

    def test_direct_binding_ignores_environment_proxy(self):
        self.bind('slot')
        self.bind('direct')
        proxy_url = 'http://127.0.0.1:%d' % self.proxy.server_port
        with mock.patch.dict(os.environ, {'HTTP_PROXY':proxy_url, 'http_proxy':proxy_url,
                                         'ALL_PROXY':proxy_url, 'NO_PROXY':'', 'no_proxy':''}):
            self.assert_success()
        self.assertEqual([m for m, _, _ in self.origin.seen].count('POST'), 1)
        self.assertGreaterEqual([m for m, _, _ in self.origin.seen].count('GET'), 1)
        self.assertEqual(self.proxy.seen, [])

    def test_failed_proxy_never_uses_direct(self):
        self.bind('slot')
        self.proxy.code = 407
        status, raw, _ = self.models()
        # Core deliberately degrades a failed dynamic listing to an empty list.
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)['data'], [])
        status, raw, _ = self.chat()
        self.assertGreaterEqual(status, 400, raw)
        self.assertNotIn(b'offline-ok', raw)
        self.assertEqual(len(self.proxy.seen), 2)
        self.assertEqual(self.origin.seen, [])
        self.assertTrue(self.account.enabled)
        self.assertEqual(self.account.egress['mode'], 'slot')

    def test_auth_boundaries_before_egress(self):
        for headers in ({}, self.api):
            status, _, response_headers = self.request('GET', '/api/proxy-slots', headers=headers)
            self.assertEqual(status, 401)
            self.assertNotIn('Access-Control-Allow-Origin', response_headers)
        status, _, _ = self.request('GET', '/api/proxy-slots', headers=dict(self.panel, Origin='https://evil.invalid'))
        self.assertEqual(status, 403)
        for path, method, body in [('/v1/models','GET',None),
                ('/v1/chat/completions','POST',{'model':'fixture-model','messages':[]})]:
            status, _, _ = self.request(method, path, body, {'Authorization':'Bearer wrong-key'})
            self.assertEqual(status, 401)
        self.assertEqual(self.origin.seen + self.proxy.seen, [])

if __name__ == '__main__':
    try: unittest.main(verbosity=2)
    finally: ROOT.cleanup()
