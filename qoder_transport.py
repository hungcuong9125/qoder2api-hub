"""Explicit-route, standard-library HTTP / SOCKS transport. No global patches.

HTTP proxy credentials are unencrypted on the proxy leg. socks5 resolves target
names locally; socks5h sends names to the proxy. No retries or connection pool.
"""
import base64
import errno
import dataclasses
import http.client
import ipaddress
import socket
import ssl
import struct
import time
import threading
import urllib.error
import urllib.parse
import urllib.request


class TransportError(urllib.error.URLError):
    def __init__(self, code, phase, delivery_uncertain=False, retryable=False):
        self.code = code
        self.phase = phase
        self.delivery_uncertain = delivery_uncertain
        self.retryable = retryable
        super().__init__(code)


@dataclasses.dataclass(frozen=True)
class RouteOwner:
    kind: str
    identity: str
    purpose: str


@dataclasses.dataclass(frozen=True)
class ProxyEndpoint:
    scheme: str
    host: str
    port: int
    username: str = dataclasses.field(default=None, repr=False)
    password: str = dataclasses.field(default=None, repr=False)


@dataclasses.dataclass(frozen=True)
class TransportRoute:
    owner: RouteOwner
    mode: str
    endpoint: ProxyEndpoint = None
    admit: object = dataclasses.field(default=None, repr=False, compare=False)
    slot_id: str = None
    generation: int = None
    legacy_policy: str = 'env'


def _fail(code, phase='config', uncertain=False, retryable=False):
    raise TransportError(code, phase, uncertain, retryable) from None


def _validate(route, owner):
    if not isinstance(route, TransportRoute) or not isinstance(owner, RouteOwner):
        _fail('route_required')
    if route.owner != owner or owner.kind not in ('account', 'login', 'system'):
        _fail('route_owner_mismatch')
    if not owner.identity or not owner.purpose:
        _fail('route_owner_invalid')
    if owner.kind != 'system' and not callable(route.admit):
        _fail('admission_required')
    if route.mode not in ('legacy', 'env', 'direct', 'slot'):
        _fail('route_mode_invalid')
    if route.legacy_policy not in ('env', 'urllib'):
        _fail('legacy_policy_invalid')
    if route.mode == 'slot':
        _validate_endpoint(route.endpoint)
    elif route.endpoint is not None:
        _fail('unexpected_endpoint')


def _validate_endpoint(ep):
    if not isinstance(ep, ProxyEndpoint) or ep.scheme not in ('http', 'socks5', 'socks5h'):
        _fail('proxy_scheme_unsupported')
    if (not isinstance(ep.host, str) or not ep.host or any(c in ep.host for c in '/@[]\\\r\n\x00')
            or not isinstance(ep.port, int) or isinstance(ep.port, bool) or not 0 < ep.port < 65536):
        _fail('proxy_endpoint_invalid')
    if (ep.username is None) != (ep.password is None):
        _fail('proxy_auth_invalid')
    if ep.username is not None:
        if not isinstance(ep.username, str) or not isinstance(ep.password, str):
            _fail('proxy_auth_invalid')
        if ep.scheme == 'http' and ':' in ep.username:
            _fail('proxy_auth_invalid')
        if ep.scheme.startswith('socks') and not all(0 < len(v.encode('utf-8')) < 256 for v in (ep.username, ep.password)):
            _fail('proxy_auth_invalid')


def _authority(host, port):
    return ('[%s]:%s' if ':' in host else '%s:%s') % (host, port)


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        _fail('deadline_exceeded', 'timeout', True)
    return remaining


def _recv(sock, count, deadline):
    data = b''
    while len(data) < count:
        sock.settimeout(_remaining(deadline))
        chunk = sock.recv(count - len(data))
        if not chunk:
            _fail('proxy_protocol_error', 'proxy_handshake')
        data += chunk
    return data


def _socks(sock, ep, host, port, deadline):
    auth = ep.username is not None
    sock.sendall(b'\x05\x01' + (b'\x02' if auth else b'\x00'))
    if _recv(sock, 2, deadline) != (b'\x05\x02' if auth else b'\x05\x00'):
        _fail('proxy_auth_failed' if auth else 'proxy_protocol_error', 'proxy_auth')
    if auth:
        user, password = ep.username.encode('utf-8'), ep.password.encode('utf-8')
        sock.sendall(b'\x01' + bytes([len(user)]) + user + bytes([len(password)]) + password)
        if _recv(sock, 2, deadline) != b'\x01\x00':
            _fail('proxy_auth_failed', 'proxy_auth')
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is None and ep.scheme == 'socks5':
        try:
            address = ipaddress.ip_address(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0])
        except OSError:
            _fail('target_dns_failed', 'target_dns')
    if address is not None:
        target = bytes([1 if address.version == 4 else 4]) + address.packed
    else:
        name = host.encode('idna')
        if not 0 < len(name) < 256:
            _fail('target_invalid')
        target = b'\x03' + bytes([len(name)]) + name
    sock.sendall(b'\x05\x01\x00' + target + struct.pack('!H', port))
    reply = _recv(sock, 4, deadline)
    if reply[0] != 5 or reply[2] != 0:
        _fail('proxy_protocol_error', 'proxy_handshake')
    if reply[1] != 0:
        _fail('proxy_destination_rejected', 'proxy_destination')
    size = {1: 4, 4: 16}.get(reply[3])
    if reply[3] == 3:
        size = _recv(sock, 1, deadline)[0]
    if size is None:
        _fail('proxy_protocol_error', 'proxy_handshake')
    _recv(sock, size + 2, deadline)


_legacy_opener = None


def _legacy_proxy_map():
    """Reuse standard urllib's cached mapping without mutating its global opener.

    If urllib has not initialized its opener, keep a local standard opener.
    This first-use distinction is deliberate and requires rollout review.
    Custom global handlers cannot preserve per-hop admission, so fail closed.
    """
    global _legacy_opener
    opener = urllib.request._opener
    if opener is None:
        if _legacy_opener is None:
            _legacy_opener = urllib.request.build_opener()
        opener = _legacy_opener
    standard = {urllib.request.ProxyHandler, urllib.request.UnknownHandler,
                urllib.request.HTTPHandler, urllib.request.HTTPDefaultErrorHandler,
                urllib.request.HTTPRedirectHandler, urllib.request.FTPHandler,
                urllib.request.FileHandler, urllib.request.DataHandler,
                urllib.request.HTTPSHandler, urllib.request.HTTPErrorProcessor}
    if type(opener) is not urllib.request.OpenerDirector or any(type(h) not in standard for h in opener.handlers):
        _fail('legacy_opener_unsupported')
    proxy_handlers = [h for h in opener.handlers if type(h) is urllib.request.ProxyHandler]
    if len(proxy_handlers) > 1:
        _fail('legacy_opener_unsupported')
    return dict(proxy_handlers[0].proxies) if proxy_handlers else {}


def _endpoint_for(route, url):
    if route.mode == 'slot':
        return route.endpoint
    if route.mode == 'direct':
        return None
    if route.mode == 'legacy' and route.legacy_policy == 'urllib':
        proxies = _legacy_proxy_map()
        bypass = urllib.request.proxy_bypass
    else:
        proxies = urllib.request.getproxies_environment()
        bypass = lambda host: urllib.request.proxy_bypass_environment(host, proxies)
    parsed = urllib.parse.urlsplit(url)
    raw = proxies.get(parsed.scheme) or proxies.get('all')
    if not raw or bypass(parsed.netloc):
        return None
    try:
        proxy = urllib.parse.urlsplit(raw if '://' in raw else 'http://' + raw)
        ep = ProxyEndpoint(proxy.scheme, proxy.hostname, proxy.port or 80,
                           urllib.parse.unquote(proxy.username) if proxy.username is not None else None,
                           urllib.parse.unquote(proxy.password) if proxy.password is not None else None)
        _validate_endpoint(ep)
        return ep
    except (ValueError, TypeError):
        _fail('proxy_endpoint_invalid')


def _basic(ep):
    return base64.b64encode((ep.username + ':' + ep.password).encode('utf-8')).decode('ascii')


class _Connection(http.client.HTTPConnection):
    def __init__(self, host, port, *, route, endpoint, secure, deadline, context):
        super().__init__(host, port, timeout=_remaining(deadline))
        self.route, self.endpoint = route, endpoint
        self.secure, self.deadline, self.context = secure, deadline, context
        self.deadline_timer = None
        self._deadline_socket = None
        self._deadline_lock = threading.Lock()

    def cancel_deadline(self):
        with self._deadline_lock:
            if self.deadline_timer is not None:
                self.deadline_timer.cancel()
            self._deadline_socket = None

    def connect(self):
        ep = self.endpoint
        phase = 'proxy_connect' if ep else 'origin_connect'
        # Do not translate coordinator errors into network failures.
        if self.route.admit is not None:
            self.route.admit(self.route)
        try:
            target = (ep.host, ep.port) if ep else (self.host, self.port)
            self.sock = socket.create_connection(target, _remaining(self.deadline))
            self._deadline_socket = self.sock
            def expire():
                with self._deadline_lock:
                    if self._deadline_socket is not None:
                        try:
                            self._deadline_socket.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
            self.deadline_timer = threading.Timer(_remaining(self.deadline), expire)
            self.deadline_timer.daemon = True
            self.deadline_timer.start()
            if ep and ep.scheme.startswith('socks'):
                phase = 'proxy_handshake'
                _socks(self.sock, ep, self.host, self.port, self.deadline)
            elif ep and self.secure:
                phase = 'proxy_connect_response'
                authority = _authority(self.host, self.port)
                headers = 'CONNECT %s HTTP/1.1\r\nHost: %s\r\n' % (authority, authority)
                if ep.username is not None:
                    headers += 'Proxy-Authorization: Basic %s\r\n' % _basic(ep)
                self.sock.sendall((headers + '\r\n').encode('ascii'))
                response = http.client.HTTPResponse(self.sock)
                response.begin()
                status = response.status
                response.close()
                if status == 407:
                    _fail('proxy_auth_failed', 'proxy_auth')
                if status != 200:
                    _fail('proxy_destination_rejected', 'proxy_destination')
            if self.secure:
                phase = 'origin_tls'
                self.sock.settimeout(_remaining(self.deadline))
                self.sock = self.context.wrap_socket(self.sock, server_hostname=self.host,
                                                     do_handshake_on_connect=False)
                self._deadline_socket = self.sock
                self.sock.do_handshake()
        except TransportError:
            if self.deadline_timer is not None:
                self.deadline_timer.cancel()
            self.close()
            raise
        except (OSError, http.client.HTTPException) as exc:
            self.cancel_deadline()
            self.close()
            transient = (phase in ('proxy_connect', 'origin_connect') and
                         (isinstance(exc, TimeoutError) or
                          getattr(exc, 'errno', None) in (errno.ECONNRESET,
                              errno.ECONNREFUSED, errno.ETIMEDOUT,
                              errno.EHOSTUNREACH, errno.ENETUNREACH)))
            _fail('origin_tls_failed' if phase == 'origin_tls' else 'connection_failed',
                  phase, retryable=transient)


class _Stream:
    def __init__(self, response, connection, idle_timeout, url):
        self._response, self._connection = response, connection
        self._idle_timeout = idle_timeout
        self.url = url
        self.headers = response.headers
        self.status = self.code = response.status
        self.reason = response.reason
        self._socket = connection.sock

    def _read(self, method, *args):
        try:
            if self._response.isclosed():
                return b''
            if self._socket is not None:
                self._socket.settimeout(self._idle_timeout)
            return getattr(self._response, method)(*args)
        except TransportError:
            self.close()
            raise
        except (OSError, http.client.HTTPException):
            self.close()
            _fail('origin_stream_failed', 'origin_body', True)

    def read(self, amount=None):
        return self._read('read', amount)

    def read1(self, amount=-1):
        return self._read('read1', amount)

    def readline(self, limit=-1):
        return self._read('readline', limit)

    def __iter__(self):
        return self

    def __next__(self):
        line = self.readline()
        if not line:
            raise StopIteration
        return line

    def getcode(self):
        return self.status

    def geturl(self):
        return self.url

    def info(self):
        return self.headers

    def close(self):
        timer = getattr(self, '_timer', None)
        if timer is not None:
            timer.cancel()
        self._response.close()
        self._connection.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def open_url(request, *, route, owner, timeout=30, follow_redirects=True,
             validate_url=None, redirect_handler=None, ssl_context=None,
             experimental_legacy=False):
    """Open a fresh admitted connection; never retry uncertain delivery.

    validate_url(url) runs on every URL before admission/DNS. redirect_handler
    may be the existing VPC HTTPRedirectHandler; its redirect_request method
    remains authoritative. ssl_context must verify certificates and hostnames.
    The deadline spans connection setup, headers and redirects (OS DNS calls
    are not cancellable). After headers, body reads use a per-socket idle timeout.
    At most one transient TCP-connect retry is allowed, before any request send.
    """
    _validate(route, owner)
    if route.mode == 'legacy' and route.legacy_policy == 'urllib' and not experimental_legacy:
        _fail('legacy_compatibility_unapproved')
    if not isinstance(timeout, (int, float)) or not 0 < timeout < float('inf'):
        _fail('timeout_invalid')
    context = ssl_context or ssl.create_default_context()
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        _fail('tls_verification_required')
    deadline = time.monotonic() + timeout
    req = urllib.request.Request(request) if isinstance(request, str) else request
    if not isinstance(req, urllib.request.Request):
        _fail('request_invalid')
    redirects = redirect_handler or urllib.request.HTTPRedirectHandler()
    for hop in range(11):
        try:
            parsed = urllib.parse.urlsplit(req.full_url)
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == 'https' else 80)
            if (parsed.scheme not in ('http', 'https') or not host
                    or parsed.username is not None or parsed.password is not None
                    or any(c in host for c in '\r\n\x00')):
                _fail('target_invalid')
            host = host.encode('idna').decode('ascii')
        except (ValueError, UnicodeError):
            _fail('target_invalid')
        if validate_url is not None:
            validate_url(req.full_url)
        ep = _endpoint_for(route, req.full_url)
        conn = _Connection(host, port, route=route, endpoint=ep,
                           secure=parsed.scheme == 'https', deadline=deadline, context=context)
        headers = {k: v for k, v in req.header_items()
                   if k.lower() not in ('proxy-authorization', 'proxy-connection', 'connection', 'host')}
        headers['Host'] = _authority(host, port) if parsed.port else ('[%s]' % host if ':' in host else host)
        headers['Connection'] = 'close'
        target = urllib.parse.urlunsplit(('', '', parsed.path or '/', parsed.query, ''))
        if ep and ep.scheme == 'http' and parsed.scheme == 'http':
            target = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or '/', parsed.query, ''))
            if ep.username is not None:
                headers['Proxy-Authorization'] = 'Basic ' + _basic(ep)
        timer = None
        try:
            for attempt in range(2):
                try:
                    conn.connect()
                    break
                except TransportError as exc:
                    if (attempt or exc.delivery_uncertain or not exc.retryable
                            or exc.phase not in ('proxy_connect', 'origin_connect')):
                        raise
                    time.sleep(min(0.05, _remaining(deadline)))
            conn.sock.settimeout(_remaining(deadline))
            timer = conn.deadline_timer
            conn.request(req.get_method(), target, body=req.data, headers=headers)
            # Keep a socket reference because getresponse() releases it for close responses.
            sock = conn.sock
            response = conn.getresponse()
            conn.cancel_deadline()
            sock.settimeout(timeout)
            stream = _Stream(response, conn, timeout, req.full_url)
            stream._socket = sock
            stream._timer = timer
        except TransportError:
            if timer is not None:
                timer.cancel()
            conn.close()
            raise
        except (OSError, http.client.HTTPException):
            if timer is not None:
                timer.cancel()
            conn.close()
            _fail('origin_exchange_failed', 'origin_headers', True)
        if ep and ep.scheme == 'http' and parsed.scheme == 'http' and response.status == 407:
            stream.close()
            _fail('proxy_auth_failed', 'proxy_auth')
        if response.status in (301, 302, 303, 307, 308) and response.getheader('Location'):
            if not follow_redirects:
                raise urllib.error.HTTPError(req.full_url, response.status, response.reason, response.headers, stream)
            newurl = urllib.parse.urljoin(req.full_url, response.getheader('Location'))
            try:
                next_req = redirects.redirect_request(req, stream, response.status, response.reason, response.headers, newurl)
            except Exception:
                stream.close()
                raise
            if next_req is None or hop == 10:
                raise urllib.error.HTTPError(req.full_url, response.status, 'redirect denied', response.headers, stream)
            # urllib historically propagates Authorization across hosts; do not leak it.
            old_origin = (parsed.scheme, host, port)
            dest = urllib.parse.urlsplit(newurl)
            new_origin = (dest.scheme, dest.hostname, dest.port or (443 if dest.scheme == 'https' else 80))
            if old_origin != new_origin:
                for key in ('Authorization', 'Cookie'):
                    next_req.remove_header(key)
            stream.close()
            req = next_req
            continue
        if response.status >= 400:
            raise urllib.error.HTTPError(req.full_url, response.status, response.reason, response.headers, stream)
        return stream
