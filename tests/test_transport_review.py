"""Offline reviewer regressions: idle streams and strictly pre-send retries."""
import errno
import http.server
import socket
import threading
import time
import unittest
from unittest import mock
import qoder_transport as T
from test_transport_worker import running


class Body(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self): self.do_POST()
    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.events.append(self.path)
        if self.path == '/reset':
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Content-Length', '6' if self.path == '/stall' else '54')
        self.end_headers()
        try:
            if self.path == '/stall':
                self.wfile.write(b'a'); self.wfile.flush()
                self.server.release.wait(2)
                return
            for _ in range(6):
                self.wfile.write(b'data: x\n\n'); self.wfile.flush()
                time.sleep(.12)
        except (OSError, ValueError): pass


class TransportReview(unittest.TestCase):
    def setUp(self):
        self.owner = T.RouteOwner('account', 'fixture', 'chat')
        self.admissions = []
        self.route = T.TransportRoute(self.owner, 'direct', admit=self.admissions.append)
    def open(self, url, **kwargs):
        return T.open_url(url, route=self.route, owner=self.owner, **kwargs)

    def test_dripping_stream_outlives_total_timeout(self):
        with running(Body) as server:
            start = time.monotonic()
            with self.open('http://127.0.0.1:%d/drip' % server.server_address[1], timeout=.35) as response:
                self.assertTrue(response._timer.finished.is_set())
                self.assertEqual(b''.join(response), b'data: x\n\n' * 6)
                self.assertGreater(time.monotonic()-start, .5)
                self.assertIsNone(response._connection._deadline_socket)
            self.assertEqual(response._socket.fileno(), -1)

    def test_stalled_read_times_out_and_closes_socket(self):
        with running(Body) as server:
            server.release = threading.Event()
            response = self.open('http://127.0.0.1:%d/stall' % server.server_address[1], timeout=.2)
            try:
                self.assertEqual(response.read(1), b'a')
                with self.assertRaises(T.TransportError) as caught:
                    response.read(1)
                self.assertTrue(caught.exception.delivery_uncertain)
                self.assertEqual(caught.exception.phase, 'origin_body')
                self.assertEqual(response._socket.fileno(), -1)
                self.assertTrue(response._response.isclosed())
            finally:
                server.release.set(); response.close()

    def test_first_tcp_reset_retries_same_route_before_post_send(self):
        with running(Body) as server:
            original = socket.create_connection
            calls = []
            def connect(*args, **kwargs):
                calls.append(args[0])
                if len(calls) == 1: raise ConnectionResetError(errno.ECONNRESET, 'fixture')
                return original(*args, **kwargs)
            request = __import__('urllib.request', fromlist=['Request']).Request(
                'http://127.0.0.1:%d/drip' % server.server_address[1], data=b'synthetic')
            with mock.patch('socket.create_connection', side_effect=connect):
                with self.open(request, timeout=2) as response: self.assertEqual(response.read(), b'data: x\n\n' * 6)
            self.assertEqual(calls, [calls[0], calls[0]])
            self.assertEqual(self.admissions, [self.route, self.route])
            self.assertEqual(server.events, ['/drip'])

    def test_no_replay_after_request_sent(self):
        with running(Body) as server:
            with self.assertRaises(T.TransportError) as caught:
                self.open('http://127.0.0.1:%d/reset' % server.server_address[1], timeout=1)
            self.assertTrue(caught.exception.delivery_uncertain)
            self.assertFalse(caught.exception.retryable)
            self.assertEqual(server.events, ['/reset'])
            self.assertEqual(len(self.admissions), 1)

    def test_retry_bounded_and_not_for_config_or_auth(self):
        with mock.patch('socket.create_connection', side_effect=ConnectionResetError(errno.ECONNRESET, 'fixture')) as connect:
            with self.assertRaises(T.TransportError): self.open('http://fixture.invalid', timeout=1)
            self.assertEqual(connect.call_count, 2)
        for exc in (T.TransportError('proxy_auth_failed', 'proxy_auth'),
                    T.TransportError('invalid_binding', 'config'),
                    PermissionError(errno.EACCES, 'fixture')):
            with mock.patch('socket.create_connection', side_effect=exc) as connect:
                with self.assertRaises(T.TransportError): self.open('http://fixture.invalid', timeout=1)
                self.assertEqual(connect.call_count, 1)

    def test_retry_readmits_and_stale_route_prevents_second_socket(self):
        def admit(route):
            self.admissions.append(route)
            if len(self.admissions) == 2: raise ValueError('route_changed')
        self.route = T.TransportRoute(self.owner, 'direct', admit=admit)
        with mock.patch('socket.create_connection', side_effect=ConnectionResetError(errno.ECONNRESET, 'fixture')) as connect:
            with self.assertRaisesRegex(ValueError, 'route_changed'): self.open('http://fixture.invalid', timeout=1)
            self.assertEqual(connect.call_count, 1)
