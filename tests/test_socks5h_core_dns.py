"""Real core requests via a fake remote-DNS proxy; no origin DNS or secrets."""
import socket
import unittest
from unittest import mock

import test_core_egress_routing as core
from test_core_egress_routing import P, A, W, P_VALID, A_VALID
from test_transport_worker import running, Proxy
from test_login_egress_routing import server as login_server
from qoder_egress import EgressError
from urllib.error import HTTPError


class RemoteDNSCore(unittest.TestCase):
    account = core.CoreRoutes.account
    chat = core.CoreRoutes.chat

    def setUp(self):
        core.CoreRoutes.setUp(self)
        # Restore genuine public URL validators (not the localhost exemptions in
        # the general core fixture). These must never resolve remote-DNS names.
        self.stack.enter_context(mock.patch.object(P, 'validate_public_http_url', P_VALID))
        self.stack.enter_context(mock.patch.object(A, 'validate_public_http_url', A_VALID))
        self.proxy = self.stack.enter_context(running(Proxy))
        self.proxy.scheme, self.proxy.auth = 'socks5h', False
        self.proxy.target = self.origin.server_address
        self.remote = self.account('remote-dns', self.proxy, 'socks5h')
        store = self.pool.egress.store
        store.update(self.remote.egress['slotId'], expected_revision=store.revision,
            endpoint={'scheme':'socks5h', 'host':'proxy.fixture.invalid',
                      'port':self.proxy.server_address[1]})
        self.url = 'http://gateway.qoder.com.cn'
        self.stack.enter_context(mock.patch.object(W, 'service_origin', return_value=self.url))
        self.lookups = []
        original = socket.getaddrinfo
        def lookup(host, *args, **kw):
            self.lookups.append(host)
            if host == 'proxy.fixture.invalid':
                return original('127.0.0.1', *args, **kw)
            if host == '127.0.0.1':  # fixture proxy's local relay only
                return original(host, *args, **kw)
            raise AssertionError('origin DNS forbidden: ' + str(host))
        self.stack.enter_context(mock.patch('socket.getaddrinfo', side_effect=lookup))

    def assert_remote(self, host, count):
        self.assertEqual(len(self.proxy.events), count)
        self.assertTrue(all(e[0] == 3 for e in self.proxy.events))
        self.assertIn(host.encode(), [e[1] for e in self.proxy.events])
        self.assertNotIn(host, self.lookups)
        self.assertIn('proxy.fixture.invalid', self.lookups)
        self.assertTrue(set(self.lookups) <= {'proxy.fixture.invalid','127.0.0.1'})

    def test_json_models_official_web_and_streaming_chat_without_origin_dns(self):
        self.assertIn('pageItems', self.remote._http_json('http://openapi.qoder.sh/test'))
        with mock.patch.object(self.pool, 'pick', return_value=self.remote):
            self.assertEqual(P.read_dynamic_models('cn')[0][0], 'fixture-model')
        self.assertTrue(W.search(self.remote, 'fixture')['ok'])
        response, used, _ = self.chat(self.remote)
        with response:
            self.assertIs(used, self.remote)
            self.assertEqual(response.readline(), b'data: first\n')
            self.assertFalse(self.origin.release.is_set())
            self.origin.release.set()
            self.assertIn(b'data: second', response.read())
        self.assert_remote('gateway.qoder.com.cn', 4)

    def test_oauth_poll_userinfo_and_pat_exchange_remote_dns(self):
        origin = self.stack.enter_context(login_server())
        self.proxy.target = origin.server_address
        cfg = dict(A.get_realm_config('cn'))
        cfg.update(openapi='http://openapi.qoder.com.cn', website='https://qoder.com.cn')
        with mock.patch.object(A, 'realm_config_for', return_value=cfg), \
             mock.patch.object(A.AccountPool, '_local_machine_id', return_value='synthetic'):
            state = self.pool.start_login(egress=self.remote.egress)['state']
            self.assertEqual(self.pool.poll_login(state)['status'], 'ok')
            imported = self.pool.import_pat('pt-synthetic', egress=self.remote.egress)
            self.assertEqual(imported.egress, self.remote.egress)
        self.assert_remote('openapi.qoder.com.cn', 4)

    def test_untrusted_names_literals_ports_and_url_confusion_rejected_pre_dns(self):
        urls = ['http://127.0.0.1/', 'http://169.254.169.254/', 'http://[::1]/',
            'http://[::ffff:127.0.0.1]/', 'http://8.8.8.8/', 'http://2130706433/',
            'http://0177.0.0.1/', 'http://localhost/', 'http://qoder.sh/',
            'http://openapi.qoder.sh.attacker.invalid/', 'http://evilopenapi.qoder.sh/',
            'http://openapi.qoder.sh./', 'http://openapi.qoder.sh:8080/',
            'http://openapi.qoder.sh@attacker.invalid/',
            'http://user:pass@openapi.qoder.sh/', 'ftp://openapi.qoder.sh/',
            'http://openapi.qoder.sh/#fragment', 'http://openapi.qoder.sh/\npath',
            'http://openapi.qoder.sh' + chr(92) + '@attacker.invalid/']
        for url in urls:
            with self.subTest(url=url), self.assertRaises(EgressError):
                self.remote._http_json(url, retries=1)
        self.assertEqual(self.lookups, [])
        self.assertEqual(self.proxy.events, [])

    def test_redirect_target_policy_before_next_connection(self):
        self.origin.code = 302
        for target in ['http://127.0.0.1/private',
                       'http://openapi.qoder.sh.attacker.invalid/']:
            self.origin.redirect = target
            before = len(self.proxy.events)
            with self.assertRaises(EgressError):
                self.remote._http_json(self.url+'/redirect', retries=1)
            self.assertEqual(len(self.proxy.events), before+1)
        self.assert_remote('gateway.qoder.com.cn', 2)

    def test_chat_and_official_web_refuse_redirect_without_second_connection(self):
        self.origin.code = 302
        self.origin.redirect = 'http://openapi.qoder.sh/redirected'
        with self.assertRaises(HTTPError) as caught:
            self.chat(self.remote)
        caught.exception.close()
        self.assertFalse(W.search(self.remote, 'fixture')['ok'])
        self.assert_remote('gateway.qoder.com.cn', 2)

    def test_login_refuses_redirect_without_second_connection(self):
        origin = self.stack.enter_context(login_server())
        origin.code = 302
        self.proxy.target = origin.server_address
        cfg = dict(A.get_realm_config('cn'))
        cfg.update(openapi='http://openapi.qoder.com.cn', website='https://qoder.com.cn')
        with mock.patch.object(A, 'realm_config_for', return_value=cfg), \
             mock.patch.object(A.AccountPool, '_local_machine_id', return_value='synthetic'):
            state = self.pool.start_login(egress=self.remote.egress)['state']
            self.assertEqual(self.pool.poll_login(state)['status'], 'error')
            with self.assertRaisesRegex(ValueError, 'login_upstream_rejected'):
                self.pool.import_pat('pt-synthetic', egress=self.remote.egress)
        self.assert_remote('openapi.qoder.com.cn', 2)

    def test_admission_change_blocks_redirect_before_dns_or_next_socket(self):
        store = self.pool.egress.store
        self.origin.code, self.origin.redirect = 302, 'http://openapi.qoder.sh/final'
        self.origin.after_request = lambda: store.update(self.remote.egress['slotId'],
            expected_revision=store.revision, enabled=False)
        from qoder_proxy_slots import SlotStoreError
        with self.assertRaises(SlotStoreError):
            self.remote._http_json(self.url+'/redirect', retries=1)
        self.assert_remote('gateway.qoder.com.cn', 1)

    def test_allowed_redirect_remote_dns_and_signed_no_redirect(self):
        self.origin.code, self.origin.redirect = 302, 'http://openapi.qoder.sh/final'
        self.origin.after_request = lambda: setattr(self.origin, 'code', 200)
        self.assertIn('pageItems', self.remote._http_json(self.url+'/redirect', retries=1))
        self.assert_remote('openapi.qoder.sh', 2)
        self.origin.code, self.origin.after_request = 302, None
        with self.assertRaises(HTTPError) as caught:
            self.remote._http_json(self.url+'/signed', follow_redirects=False, retries=1)
        caught.exception.close()
        self.assertEqual(len(self.proxy.events), 3)


if __name__ == '__main__': unittest.main()
