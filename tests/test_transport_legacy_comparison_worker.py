"""Reproduction of the release-blocking legacy semantics/admission conflict.

Tests patch process globals only within test scopes. Production transport never
installs or mutates urllib's opener. All wire traffic stays on loopback.
"""
import dataclasses
import os
import unittest
from unittest.mock import patch

from test_transport_worker import running, Proxy, Origin
import qoder_transport as t


class LegacyComparison(unittest.TestCase):
    owner = t.RouteOwner('system', 'comparison', 'test-only')

    def setUp(self):
        self.route = t.TransportRoute(self.owner, 'legacy', legacy_policy='urllib')

    def proposed(self, url, **kw):
        return t.open_url(url, route=self.route, owner=self.owner,
                          experimental_legacy=True, **kw)

    def test_no_opt_in_blocks_before_dns(self):
        with patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS')):
            with self.assertRaises(t.TransportError) as caught:
                t.open_url('http://example.invalid', route=self.route, owner=self.owner)
        self.assertEqual(caught.exception.code, 'legacy_compatibility_unapproved')

    def test_first_use_cache_lifetime_diverges(self):
        with running(Proxy) as first, running(Proxy) as second:
            for proxy in (first, second):
                proxy.scheme, proxy.auth = 'http', False
            a = {'http': 'http://127.0.0.1:%d' % first.server_address[1]}
            b = {'http': 'http://127.0.0.1:%d' % second.server_address[1]}
            with patch.object(t.urllib.request, '_opener', None), patch.object(t, '_legacy_opener', None), patch.object(t.urllib.request, 'proxy_bypass', return_value=False):
                with patch.object(t.urllib.request, 'getproxies', return_value=a):
                    with self.proposed('http://example.invalid') as response:
                        response.read()
                self.assertIsNone(t.urllib.request._opener)
                with patch.object(t.urllib.request, 'getproxies', return_value=b):
                    with t.urllib.request.urlopen('http://example.invalid') as response:
                        response.read()
                self.assertEqual(len(first.events), 1)
                self.assertEqual(len(second.events), 1)

    def test_cached_mapping_bypass_and_encoded_auth(self):
        with running(Proxy) as proxy, running(Origin) as origin:
            proxy.scheme, proxy.auth = 'http', False
            mapping = {'http': 'http://user%40:pass%3A%40@127.0.0.1:' + str(proxy.server_address[1])}
            opener = t.urllib.request.build_opener(t.urllib.request.ProxyHandler(mapping))
            url = 'http://127.0.0.1:%d/events' % origin.server_address[1]
            with patch.object(t.urllib.request, '_opener', opener), patch.object(t.urllib.request, 'getproxies', side_effect=AssertionError('cached mapping expected')):
                for bypass in (False, True):
                    with patch.object(t.urllib.request, 'proxy_bypass', return_value=bypass):
                        for fn in (t.urllib.request.urlopen, self.proposed):
                            with fn(url) as response:
                                response.read()
            self.assertEqual(len(proxy.events), 2)
            for event in proxy.events:
                self.assertIn(b'Proxy-Authorization: Basic dXNlckA6cGFzczpA', event)
            self.assertEqual(len(origin.events), 2)

    def test_original_redirect_initial_admission_only(self):
        with running(Origin) as origin:
            url = 'http://127.0.0.1:%d/redirect' % origin.server_address[1]
            opener = t.urllib.request.build_opener(t.urllib.request.ProxyHandler({}))
            calls = []
            # Candidate original-opener adapter: precisely demonstrates why an
            # initial admission wrapper does not satisfy v3 for redirects.
            with patch.object(t.urllib.request, '_opener', opener):
                calls.append('initial admission')
                with t.urllib.request.urlopen(url) as response:
                    response.read()
                self.assertEqual(len(origin.events), 2)
                self.assertEqual(len(calls), 1)
                route = dataclasses.replace(self.route, admit=lambda route: calls.append('per-hop'))
                with t.open_url(url, route=route, owner=self.owner, experimental_legacy=True) as response:
                    response.read()
                self.assertEqual(len(calls), 3)
                self.assertIs(t.urllib.request._opener, opener)

    def test_custom_redirect_handler_diverges(self):
        class Custom(t.urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        with running(Origin) as origin:
            url = 'http://127.0.0.1:%d/redirect' % origin.server_address[1]
            opener = t.urllib.request.build_opener(t.urllib.request.ProxyHandler({}), Custom())
            with patch.object(t.urllib.request, '_opener', opener):
                with self.assertRaises(t.urllib.error.HTTPError) as original:
                    t.urllib.request.urlopen(url)
                original.exception.close()
                self.assertEqual(original.exception.code, 302)
                with self.assertRaises(t.TransportError) as proposed:
                    self.proposed(url)
                self.assertEqual(proposed.exception.code, 'legacy_opener_unsupported')
                self.assertEqual(len(origin.events), 1)


if __name__ == '__main__':
    unittest.main()
