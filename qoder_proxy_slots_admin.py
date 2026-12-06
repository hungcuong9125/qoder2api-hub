"""Framework-independent panel API. Caller must bound HTTP body before JSON parsing.

request context must come from validated header-only panel auth and a configured
trusted origin, never a reflected Host header. Responses never authorize CORS.
Probe callback(snapshot, *, target, follow_redirects, timeout, admit) must enforce
admit before every connection, honor timeout and return a bool, never a body.
"""
from types import SimpleNamespace
import json
import re
import threading
import time

from qoder_proxy_slots import SlotStoreError, ReferenceInventory

BASE = '/api/proxy-slots'
TARGET = 'https://ipv4-check-perf.radar.cloudflare.com/api/info'
HEADERS = {'Cache-Control': 'no-store', 'Content-Type': 'application/json',
           'X-Content-Type-Options': 'nosniff'}
SAFE_ERRORS = frozenset(('stale_revision', 'route_changed', 'slot_missing',
    'slot_disabled', 'secret_required', 'secret_endpoint_changed',
    'clear_confirmation_required', 'invalid_auth_action', 'invalid_auth',
    'invalid_endpoint', 'invalid_schema', 'inventory_incomplete', 'slot_referenced',
    'store_unavailable', 'commit_uncertain', 'persistence_failed'))


class ProxySlotsAdmin:
    def __init__(self, coordinator, store, probe=None, endpoint_policy=None,
                 clock=time.monotonic):
        self.coordinator, self.store = coordinator, store
        self.probe, self.endpoint_policy = probe, endpoint_policy
        self.clock = clock
        self._probe_lock = threading.Lock()
        self._next_probe = 0

    def dispatch(self, method, path, payload=None, *, authorized=False,
                 origin=None, expected_origin=None):
        def response(status, body):
            return status, body, dict(HEADERS)
        if authorized is not True:
            return response(401, {'error': 'unauthorized'})
        if origin is not None and (not expected_origin or origin == 'null' or origin != expected_origin):
            return response(403, {'error': 'origin_forbidden'})
        if method == 'OPTIONS':
            return response(405, {'error': 'method_not_allowed'})
        try:
            if not isinstance(path, str) or len(path) > 200 or '?' in path or '#' in path:
                return response(404, {'error': 'not_found'})
            if payload is None:
                payload = {}
            if not isinstance(payload, dict) or len(json.dumps(payload, allow_nan=False)) > 16384:
                return response(400, {'error': 'invalid_payload'})
            status, body = self._dispatch(method, path, payload)
            return response(status, body)
        except SlotStoreError as exc:
            code = exc.code if exc.code in SAFE_ERRORS else 'invalid_request'
            status = 409 if code in ('stale_revision', 'slot_referenced', 'route_changed') else 400
            return response(status, {'error': code})
        except (ValueError, TypeError, KeyError, RecursionError):
            return response(400, {'error': 'invalid_payload'})
        except Exception:
            # Never serialize arbitrary exception strings, callback bodies or snapshots.
            return response(503, {'error': 'admin_unavailable'})

    @staticmethod
    def _keys(p, allowed, required=()):
        if set(p) - set(allowed) or set(required) - set(p):
            raise ValueError('fields')

    @staticmethod
    def _revision(p, key='revision'):
        n = p[key]
        if type(n) is not int or n < 0:
            raise ValueError('revision')
        return n

    def _metadata(self):
        # Inventory and revision must describe one serialized point in time.
        with self.store.route_lock:
            slots = self.store.list_slots()
            for s in slots:
                refs = self.coordinator.reference_inventory(s['id'])
                s['bindingCount'] = len(refs.account_ids) if isinstance(refs, ReferenceInventory) and refs.complete else None
            return {'revision': self.store.revision, 'slots': slots}

    def _dispatch(self, method, path, p):
        if path in (BASE, BASE + '/export') and method == 'GET':
            self._keys(p, ())
            return 200, self._metadata()
        if path == BASE + '/test' and method == 'POST':
            self._keys(p, ('endpoint', 'auth', 'slotId'), ('endpoint',))
            from qoder_proxy_slots import _endpoint, _auth, ProxyEndpoint, ProxyAuth
            endpoint = ProxyEndpoint(**_endpoint(p['endpoint']))
            raw_auth = _auth(p.get('auth'))
            auth = ProxyAuth(**raw_auth) if raw_auth is not None else None
            if p.get('slotId'):
                saved = self.store.snapshot(p['slotId'])
                if 'auth' not in p:
                    auth = saved.auth
            if self.probe is None or self.endpoint_policy is None:
                return 503, {'error': 'probe_unavailable'}
            if not self._probe_lock.acquire(False):
                return 429, {'error': 'probe_rate_limited'}
            try:
                if self.clock() < self._next_probe:
                    return 429, {'error': 'probe_rate_limited'}
                self._next_probe = self.clock() + 5
                snapshot = SimpleNamespace(endpoint=endpoint, auth=auth, id='draft', generation=0)
                def admit():
                    if self.endpoint_policy(endpoint) is not True:
                        raise SlotStoreError('invalid_endpoint')
                admit()
                result = self.probe(snapshot, target=TARGET, follow_redirects=False, timeout=10, admit=admit)
                ok = result is True or (isinstance(result, dict) and result.get("ok") is True)
                return 200, {'ok': ok, 'code': 'reachable' if ok else 'probe_failed', **({'info': result.get('info', {})} if ok and isinstance(result, dict) else {})}
            finally:
                self._probe_lock.release()
        if path == BASE + '/bind' and method == 'POST':
            self._keys(p, ('uid', 'egress', 'accountRevision'), ('uid', 'egress', 'accountRevision'))
            if not isinstance(p['uid'], str) or not 1 <= len(p['uid']) <= 200:
                raise ValueError('uid')
            e = p['egress']
            if not isinstance(e, dict) or e.get('mode') not in ('legacy', 'env', 'direct', 'slot'):
                raise ValueError('egress')
            self._keys(e, ('mode', 'slotId') if e['mode'] == 'slot' else ('mode',), ('mode',))
            if e['mode'] == 'slot' and not self._slot_id(e.get('slotId')):
                raise ValueError('slot')
            self.coordinator.bind_account(p['uid'], e, self._revision(p, 'accountRevision'))
            return 200, {'ok': True}
        if path == BASE and method == 'POST':
            self._keys(p, ('revision', 'name', 'endpoint', 'enabled', 'authAction', 'auth', 'requiresSecret'), ('revision', 'name', 'endpoint', 'authAction'))
            action = p['authAction']
            if action not in ('replace', 'clear') or (action == 'clear' and 'auth' in p) or (action == 'replace' and not p.get('auth')):
                raise ValueError('auth')
            with self.store.route_lock:
                self.store.create(name=p['name'], endpoint=p['endpoint'], expected_revision=self._revision(p), auth=p.get('auth'), enabled=p.get('enabled', True), requires_secret=p.get('requiresSecret', False))
                return 201, self._metadata()
        suffix = path[len(BASE) + 1:] if path.startswith(BASE + '/') else ''
        parts = suffix.split('/')
        if not self._slot_id(parts[0]):
            return 404, {'error': 'not_found'}
        slot_id = parts[0]
        if len(parts) == 2 and parts[1] == 'test' and method == 'POST':
            self._keys(p, ('revision',), ('revision',))
            return self._test(slot_id, self._revision(p))
        if len(parts) != 1:
            return 404, {'error': 'not_found'}
        with self.store.route_lock:
            if method == 'DELETE':
                self._keys(p, ('revision',), ('revision',))
                self.store.delete(slot_id, expected_revision=self._revision(p), references=self.coordinator.reference_inventory)
            elif method == 'PATCH':
                self._keys(p, ('revision', 'name', 'enabled', 'endpoint', 'authAction', 'auth', 'confirmClear', 'confirmEndpointChange', 'requiresSecret'), ('revision',))
                if 'endpoint' in p and p['endpoint'] != vars(self.store.snapshot(slot_id).endpoint) and p.get('confirmEndpointChange') is not True:
                    raise ValueError('endpoint_confirmation')
                self.store.update(slot_id, expected_revision=self._revision(p), name=p.get('name'), enabled=p.get('enabled'), endpoint=p.get('endpoint'), auth_action=p.get('authAction', 'preserve'), auth=p.get('auth'), confirm_clear=p.get('confirmClear', False), requires_secret=p.get('requiresSecret'))
            else:
                return 405, {'error': 'method_not_allowed'}
            return 200, self._metadata()

    @staticmethod
    def _slot_id(value):
        return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', value) is not None

    def _test(self, slot_id, revision):
        if self.probe is None or self.endpoint_policy is None:
            return 503, {'error': 'probe_unavailable'}
        if not self._probe_lock.acquire(False):
            return 429, {'error': 'probe_rate_limited'}
        try:
            now = self.clock()
            if now < self._next_probe:
                return 429, {'error': 'probe_rate_limited'}
            self._next_probe = now + 5
            with self.store.route_lock:
                if revision != self.store.revision:
                    raise SlotStoreError('stale_revision')
                snapshot = self.store.admit(slot_id)
            def admit():
                current = self.store.admit(slot_id, snapshot.generation)
                if self.endpoint_policy(current.endpoint) is not True:
                    raise SlotStoreError('invalid_endpoint')
                return current
            admit()
            result = self.probe(snapshot, target=TARGET, follow_redirects=False,
                            timeout=10, admit=admit)
            ok = result is True or (isinstance(result, dict) and result.get("ok") is True)
            return 200, {'ok': ok, 'code': 'reachable' if ok else 'probe_failed', **({'info': result.get('info', {})} if ok and isinstance(result, dict) else {})}
        finally:
            self._probe_lock.release()
