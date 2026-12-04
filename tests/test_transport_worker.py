"""Loopback-only transport tests; no external services or credentials."""
import contextlib
import dataclasses
import http.server
import os
import pathlib
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import qoder_transport as t


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@contextlib.contextmanager
def running(handler, tls=None, ipv6=False):
    class IPv6Server(Server):
        address_family = socket.AF_INET6
    server = (IPv6Server if ipv6 else Server)(('::1' if ipv6 else '127.0.0.1', 0), handler)
    server.events = []
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def recv(sock, n):
    data = b''
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError()
        data += part
    return data


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.events.append(dict(self.headers))
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', '/events')
            self.end_headers()
            return
        body = b'data: one\n\ndata: two\n\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Proxy(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(3)
        if self.server.scheme.startswith('socks'):
            greeting = recv(sock, 2)
            methods = recv(sock, greeting[1])
            sock.sendall(b'\x05' + (b'\x02' if self.server.auth else b'\x00'))
            if self.server.auth:
                version, size = recv(sock, 2)
                user = recv(sock, size)
                password = recv(sock, recv(sock, 1)[0])
                self.server.events.append((user, password))
                sock.sendall(b'\x01\x00')
            ver, cmd, reserved, atyp = recv(sock, 4)
            length = {1: 4, 4: 16}.get(atyp)
            if atyp == 3:
                length = recv(sock, 1)[0]
            address = recv(sock, length)
            port = struct.unpack('!H', recv(sock, 2))[0]
            self.server.events.append((atyp, address, port))
            sock.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x01')
        else:
            data = b''
            while not data.endswith(b'\r\n\r\n'):
                data += recv(sock, 1)
            self.server.events.append(data)
            if not data.startswith(b'CONNECT '):
                body = b'proxied'
                sock.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n' + body)
                return
            sock.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
        with socket.create_connection(self.server.target) as upstream:
            while True:
                readable, _, _ = select.select([sock, upstream], [], [], 3)
                if not readable:
                    return
                for source in readable:
                    try:
                        data = source.recv(65536)
                        if not data:
                            return
                        (upstream if source is sock else sock).sendall(data)
                    except (ConnectionResetError, BrokenPipeError):
                        return


class TransportTests(unittest.TestCase):
    owner = t.RouteOwner('account', 'test-account', 'models')

    def route(self, server, scheme='http', auth=False):
        server.scheme, server.auth = scheme, auth
        ep = t.ProxyEndpoint(scheme, '127.0.0.1', server.server_address[1],
                             'u:@' if auth else None, 'p:@' if auth else None)
        if scheme == 'http' and auth:
            ep = dataclasses.replace(ep, username='user@')
        return t.TransportRoute(self.owner, 'slot', ep, lambda route: None)

    def test_route_guards_before_dns(self):
        with patch('socket.getaddrinfo', side_effect=AssertionError('DNS forbidden')):
            for route in (None, t.TransportRoute(self.owner, 'direct')):
                with self.assertRaises(t.TransportError):
                    t.open_url('http://example.invalid', route=route, owner=self.owner)
            route = t.TransportRoute(self.owner, 'direct', admit=lambda r: None)
            with self.assertRaises(t.TransportError):
                t.open_url('http://example.invalid', route=route, owner=t.RouteOwner('system', 'x', 'clock'))

    def test_http_forward_ignores_no_proxy_and_auth_hidden(self):
        with running(Proxy) as proxy, patch.dict(os.environ, {'NO_PROXY': '*'}):
            route = self.route(proxy, auth=True)
            with t.open_url('http://does-not-resolve.invalid/x', route=route, owner=self.owner) as r:
                self.assertEqual(r.read(), b'proxied')
            self.assertIn(b'GET http://does-not-resolve.invalid/x HTTP/1.1', proxy.events[0])
            self.assertIn(b'Proxy-Authorization: Basic ', proxy.events[0])
            self.assertNotIn('p:@', repr(route))

    def test_socks_dns_auth_ipv6_and_stream(self):
        with running(Origin) as origin:
            for scheme, host, atyp, auth in [('socks5h', 'unresolved.invalid', 3, True),
                                             ('socks5', 'localhost', None, False),
                                             ('socks5h', '::1', 4, False)]:
                with self.subTest(scheme=scheme, host=host), running(Proxy) as proxy:
                    proxy.target = origin.server_address
                    route = self.route(proxy, scheme, auth)
                    url = 'http://%s/events' % ('[%s]' % host if ':' in host else host)
                    original = socket.getaddrinfo
                    def lookup(name, *args, **kwargs):
                        if name == 'unresolved.invalid':
                            raise AssertionError('remote DNS target resolved locally')
                        return original(name, *args, **kwargs)
                    with patch('socket.getaddrinfo', side_effect=lookup):
                        with t.open_url(url, route=route, owner=self.owner) as r:
                            self.assertEqual(r.readline(), b'data: one\n')
                            self.assertIn(b'data: two', r.read())
                    self.assertIn(proxy.events[-1][0], [atyp] if atyp else [1, 4])
                    self.assertNotIn('Proxy-Authorization', origin.events[-1])

    def test_env_dynamic_and_direct_ignores_environment(self):
        with running(Proxy) as proxy, running(Origin) as origin:
            proxy.scheme, proxy.auth = 'http', False
            url = 'http://127.0.0.1:%d/events' % origin.server_address[1]
            route = t.TransportRoute(self.owner, 'env', admit=lambda r: None)
            endpoint = 'http://127.0.0.1:%d' % proxy.server_address[1]
            with patch.dict(os.environ, {'http_proxy': endpoint}, clear=True):
                with t.open_url(url, route=route, owner=self.owner) as response:
                    self.assertEqual(response.read(), b'proxied')
                direct = dataclasses.replace(route, mode='direct')
                with t.open_url(url, route=direct, owner=self.owner) as response:
                    self.assertIn(b'data: one', response.read())
            with patch.dict(os.environ, {}, clear=True):
                with t.open_url(url, route=route, owner=self.owner) as response:
                    self.assertIn(b'data: one', response.read())
            self.assertEqual(len(proxy.events), 1)
            self.assertEqual(len(origin.events), 2)

    def test_legacy_global_cache_and_custom_handler_rejection(self):
        with running(Proxy) as proxy:
            proxy.scheme, proxy.auth = 'http', False
            endpoint = 'http://127.0.0.1:%d' % proxy.server_address[1]
            opener = t.urllib.request.build_opener(t.urllib.request.ProxyHandler({'http': endpoint}))
            route = t.TransportRoute(self.owner, 'legacy', admit=lambda r: None, legacy_policy='urllib')
            with patch.object(t.urllib.request, '_opener', opener), patch.object(t.urllib.request, 'proxy_bypass', return_value=False):
                with patch.dict(os.environ, {'http_proxy': 'http://127.0.0.1:1'}):
                    with t.open_url('http://unresolved.invalid/', route=route, owner=self.owner, experimental_legacy=True) as response:
                        self.assertEqual(response.read(), b'proxied')
                self.assertIs(t.urllib.request._opener, opener)
            class Custom(t.urllib.request.HTTPRedirectHandler):
                pass
            custom = t.urllib.request.build_opener(Custom())
            with patch.object(t.urllib.request, '_opener', custom), patch('socket.getaddrinfo', side_effect=AssertionError('DNS forbidden')):
                with self.assertRaises(t.TransportError) as caught:
                    t.open_url('http://unresolved.invalid/', route=route, owner=self.owner, experimental_legacy=True)
                self.assertEqual(caught.exception.code, 'legacy_opener_unsupported')

    def test_ipv6_proxy_listener(self):
        probe = socket.socket(socket.AF_INET6)
        try:
            probe.bind(('::1', 0))
        except OSError:
            self.skipTest('IPv6 loopback unavailable')
        finally:
            probe.close()
        with running(Origin) as origin:
            for scheme in ('http', 'socks5', 'socks5h'):
                with self.subTest(scheme=scheme), running(Proxy, ipv6=True) as proxy:
                    proxy.target = origin.server_address
                    route = self.route(proxy, scheme)
                    route = dataclasses.replace(route, endpoint=dataclasses.replace(route.endpoint, host='::1'))
                    with t.open_url('http://127.0.0.1/events', route=route, owner=self.owner) as r:
                        self.assertEqual(r.status, 200)
                        self.assertTrue(r.read())

    def test_tls_connect_and_socks_verified(self):
        with tempfile.TemporaryDirectory() as temp:
            cert, key = temp + '/cert.pem', temp + '/key.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=localhost',
                            '-addext', 'subjectAltName=DNS:localhost'],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(cert, key)
            client_context = ssl.create_default_context(cafile=cert)
            with running(Origin, server_context) as origin:
                for scheme in ('http', 'socks5', 'socks5h'):
                    with self.subTest(scheme=scheme), running(Proxy) as proxy:
                        proxy.target = origin.server_address
                        route = self.route(proxy, scheme, True)
                        with t.open_url('https://localhost/events', route=route, owner=self.owner,
                                        ssl_context=client_context) as r:
                            self.assertEqual(list(r), [b'data: one\n', b'\n', b'data: two\n', b'\n'])
                        self.assertNotIn('Proxy-Authorization', origin.events[-1])
                        with self.assertRaises(t.TransportError) as caught:
                            t.open_url('https://localhost/events', route=route, owner=self.owner)
                        self.assertEqual(caught.exception.phase, 'origin_tls')

    def test_redirect_admission_and_denial(self):
        with running(Origin) as origin:
            calls = []
            route = t.TransportRoute(self.owner, 'direct', admit=lambda r: calls.append(r))
            url = 'http://127.0.0.1:%d/redirect' % origin.server_address[1]
            with t.open_url(url, route=route, owner=self.owner) as r:
                self.assertIn(b'data: two', r.read())
            self.assertEqual(len(calls), 2)
            with self.assertRaises(t.urllib.error.HTTPError) as caught:
                t.open_url(url, route=route, owner=self.owner, follow_redirects=False)
            caught.exception.close()
            self.assertEqual(len(calls), 3)

    def test_407_timeout_and_revoked_admission(self):
        class Reject(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.recv(4096)
                self.request.sendall(b'HTTP/1.1 407 Auth required\r\nContent-Length: 0\r\n\r\n')
        with running(Reject) as proxy:
            route = self.route(proxy)
            with self.assertRaises(t.TransportError) as caught:
                t.open_url('https://target.invalid', route=route, owner=self.owner)
            self.assertEqual(caught.exception.code, 'proxy_auth_failed')
            self.assertFalse(caught.exception.delivery_uncertain)
        def revoked(route):
            raise t.TransportError('route_changed', 'admission')
        route = t.TransportRoute(self.owner, 'direct', admit=revoked)
        with patch('socket.getaddrinfo', side_effect=AssertionError('DNS forbidden')):
            with self.assertRaises(t.TransportError) as caught:
                t.open_url('http://target.invalid', route=route, owner=self.owner)
            self.assertEqual(caught.exception.code, 'route_changed')
        class Stall(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.recv(4096)
                threading.Event().wait(0.2)
        with running(Stall) as proxy:
            route = self.route(proxy)
            with self.assertRaises(t.TransportError) as caught:
                t.open_url('http://target.invalid', route=route, owner=self.owner, timeout=0.05)
            self.assertEqual(caught.exception.phase, 'origin_headers')
            self.assertTrue(caught.exception.delivery_uncertain)

    def test_failed_proxy_never_falls_back(self):
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()
        route = t.TransportRoute(self.owner, 'slot', t.ProxyEndpoint('http', '127.0.0.1', port), lambda r: None)
        with running(Origin) as origin:
            with self.assertRaises(t.TransportError) as caught:
                t.open_url('http://127.0.0.1:%d/' % origin.server_address[1], route=route, owner=self.owner)
            self.assertEqual(caught.exception.phase, 'proxy_connect')
            self.assertEqual(origin.events, [])


if __name__ == '__main__':
    unittest.main()
