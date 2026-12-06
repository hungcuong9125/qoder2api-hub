"""Panel adapter and credential-free probe; release review is still pending."""
import os
import json
from pathlib import Path
from urllib.parse import urlsplit

from qoder_proxy_slots_admin import ProxySlotsAdmin


def trusted_origin(handler):
    """Never trust Host or forwarded headers as the origin allowlist."""
    configured = os.environ.get('QD_PANEL_ORIGIN', '').rstrip('/')
    if configured:
        return configured
    origin = handler.headers.get('Origin')
    if not handler._client_is_loopback():
        return None
    port = handler.server.server_port
    allowed = {'http://%s%s' % (host, '' if port == 80 else ':' + str(port))
               for host in ('localhost', '127.0.0.1', '[::1]')}
    return origin if origin in allowed else None


def probe(snapshot, *, target, follow_redirects, timeout, admit):
    from qoder_transport import ProxyEndpoint, RouteOwner, TransportRoute, open_url
    from qoder_proxy_slots_admin import TARGET
    from urllib.request import Request
    from urllib.error import HTTPError
    if target != TARGET or follow_redirects:
        return False
    owner = RouteOwner('system', 'gateway', 'proxy-probe')
    ep = snapshot.endpoint
    auth = snapshot.auth
    route = TransportRoute(owner, 'slot',
        endpoint=ProxyEndpoint(ep.scheme, ep.host, ep.port,
                               auth.username if auth else None,
                               auth.password if auth else None),
        admit=lambda route: admit(), slot_id=snapshot.id, generation=snapshot.generation)
    try:
        with open_url(Request(TARGET, method='GET'), route=route, owner=owner,
                      timeout=timeout, follow_redirects=False) as response:
            if not 200 <= response.status < 300:
                return False
            raw = response.read(16385)
            if len(raw) > 16384:
                return False
            data = json.loads(raw)
            if not isinstance(data, dict):
                return False
            return {'ok': True, 'info': {key: str(data[key])[:200] for key in
                ('ip_address', 'region', 'country') if data.get(key) is not None}}
    except HTTPError as exc:
        # A redirect from the fixed HTTPS target proves transport reachability.
        # Do not follow it: the probe must never contact a different destination.
        reachable = exc.code in (301, 302, 303, 307, 308)
        exc.close()
        return reachable
    except Exception:
        return False


def dispatch(handler, pool):
    # Reject before consuming any untrusted body; close persistent connections
    # so an unread request cannot become a subsequent request line.
    handler.close_connection = True
    headers = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}
    if not handler._panel_ok():
        return handler._json(401, {'error': 'unauthorized'}, extra_headers=headers)
    origin = handler.headers.get('Origin')
    expected = trusted_origin(handler)
    if origin is not None and (origin == 'null' or origin != expected):
        return handler._json(403, {'error': 'origin_forbidden'}, extra_headers=headers)
    if handler.command == 'OPTIONS':
        return handler._json(405, {'error': 'method_not_allowed'}, extra_headers=headers)
    try:
        payload = handler._read_payload(max_bytes=16384) if handler.command in ('POST', 'PATCH', 'DELETE') else None
    except Exception:
        return handler._json(400, {'error': 'invalid_payload'}, extra_headers=headers)
    try:
        coordinator = pool.egress
        # Reuse per-coordinator state so concurrency/rate limits span requests.
        with coordinator.lock:
            if not hasattr(coordinator, '_panel_api'):
                coordinator._panel_api = ProxySlotsAdmin(coordinator, coordinator.store,
                    probe=probe, endpoint_policy=lambda endpoint: True)
            api = coordinator._panel_api
        status, body, response_headers = api.dispatch(
            handler.command, handler.path, payload, authorized=True,
            origin=origin, expected_origin=expected)
        if status == 200 and handler.command == 'GET' and handler.path == '/api/proxy-slots':
            from qoder_egress import binding_from, EgressError
            accounts = []
            with coordinator.lock, pool._lock:
                for account in pool.accounts:
                    try:
                        binding = binding_from(account.to_dict())
                        error = None
                    except EgressError:
                        binding, error = None, 'invalid_binding'
                    accounts.append({'uid': account.uid,
                                     'nickname': account.nickname,
                                     'egress': binding,
                                     'egressRevision': account.egress_revision,
                                     'error': error})
            body.update(accounts=accounts, releaseApproved=False, preview=True)
        return handler._json(status, body, extra_headers=response_headers)
    except Exception:
        return handler._json(503, {'error': 'admin_unavailable'}, extra_headers=headers)


def serve_asset(handler):
    # One literal file only; never use request data as a filesystem path.
    try:
        body = Path(__file__).with_name('proxy-slots.js').read_bytes()
    except OSError:
        return handler._error(404, 'asset unavailable')
    handler.send_response(200)
    handler.send_header('Content-Type', 'application/javascript; charset=utf-8')
    handler.send_header('X-Content-Type-Options', 'nosniff')
    handler.send_header('Cache-Control', 'no-cache')
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)
