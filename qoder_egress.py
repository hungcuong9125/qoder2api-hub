"""Explicit account/login egress coordination; never ambient routing authority."""
import copy
import json
import os
import threading
import time
import uuid
import weakref
from pathlib import Path

from qoder_transport import ProxyEndpoint, RouteOwner, TransportRoute

ROUTE_LOCK = threading.RLock()


class EgressError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def binding_from(data):
    """Absent is direct; explicit invalid or old proxy data never falls back."""
    if 'egress' not in data:
        if 'proxy' in data:
            raise EgressError('legacy_proxy_migration_required')
        return {'mode': 'direct'}
    value = data['egress']
    if not isinstance(value, dict) or set(value) - {'mode', 'slotId'}:
        raise EgressError('invalid_binding')
    mode = value.get('mode')
    if mode not in ('legacy', 'env', 'direct', 'slot'):
        raise EgressError('invalid_binding')
    if mode == 'slot':
        sid = value.get('slotId')
        if not isinstance(sid, str):
            raise EgressError('invalid_binding')
        try:
            if str(uuid.UUID(sid)) != sid:
                raise ValueError()
        except ValueError:
            raise EgressError('invalid_binding') from None
        return {'mode': mode, 'slotId': sid}
    if 'slotId' in value:
        raise EgressError('invalid_binding')
    return {'mode': mode}


def system_route(purpose, legacy_policy='urllib'):
    if purpose not in ('clock', 'updater', 'model-catalog', 'health-probe',
                       'agent-provider', 'external-web'):
        raise EgressError('unclassified_system_purpose')
    owner = RouteOwner('system', 'gateway', purpose)
    return TransportRoute(owner, 'legacy', legacy_policy=legacy_policy)


class EgressCoordinator:
    def __init__(self, pool, store, require_proxy=False, clock=time.monotonic):
        self.pool = pool
        self.store = store
        self.lock = store.route_lock
        self.require_proxy = bool(require_proxy)
        self.clock = clock
        self.logins = {}
        self.operations = {}
        self.blocked = set()

    def _canonical(self, account):
        if (getattr(account, '_superseded', False) or
                self.pool.get(account.uid) is not account):
            raise EgressError('superseded_account')
        if account.uid in self.blocked:
            raise EgressError('account_storage_uncertain')
        return account

    def _binding(self, account):
        return binding_from(account.to_dict())

    def _route(self, binding, owner, validate, legacy_policy):
        mode = binding['mode']
        if self.require_proxy and mode != 'slot':
            raise EgressError('proxy_required')
        sid = binding.get('slotId')
        slot = self.store.admit(sid) if sid else None
        endpoint = None
        if slot:
            endpoint = ProxyEndpoint(slot.endpoint.scheme, slot.endpoint.host,
                                     slot.endpoint.port,
                                     slot.auth.username if slot.auth else None,
                                     slot.auth.password if slot.auth else None)
        op = uuid.uuid4().hex
        def admit(route):
            with self.lock:
                validate()
                if self.require_proxy and route.mode != 'slot':
                    raise EgressError('proxy_required')
                if sid:
                    self.store.admit(sid, route.generation)
        route = TransportRoute(owner, mode, endpoint=endpoint, admit=admit,
                               slot_id=sid,
                               generation=slot.generation if slot else None,
                               legacy_policy=legacy_policy)
        self.operations[op] = (sid, weakref.ref(route))
        return route

    def account_route(self, account, purpose='account', legacy_policy='env'):
        with self.lock:
            self._canonical(account)
            binding = self._binding(account)
            revision = getattr(account, 'egress_revision', 0)
            was_enabled = bool(account.enabled)
            if binding['mode'] == 'slot' and account.realm_config().get('vpc_instance'):
                raise EgressError('vpc_proxy_unsupported')
            def validate():
                self._canonical(account)
                if was_enabled and not account.enabled:
                    raise EgressError('account_disabled')
                if (getattr(account, 'egress_revision', 0) != revision or
                        self._binding(account) != binding):
                    raise EgressError('route_changed')
            return self._route(binding, RouteOwner('account', account.uid, purpose),
                               validate, legacy_policy)

    def start_login(self, binding=None, ttl=600, identity=None):
        with self.lock:
            identity = identity or uuid.uuid4().hex
            binding = binding_from({'egress': binding}) if binding is not None else {'mode': 'direct'}
            entry = {'binding': binding, 'expires': self.clock() + ttl}
            self.logins[identity] = entry
            def validate():
                if self.logins.get(identity) is not entry:
                    raise EgressError('login_cancelled')
                if self.clock() >= entry['expires']:
                    self.logins.pop(identity, None)
                    raise EgressError('login_expired')
            try:
                route = self._route(binding, RouteOwner('login', identity, 'login'), validate, 'env')
                entry['route'] = route
                return route
            except Exception:
                self.logins.pop(identity, None)
                raise

    def cancel_login(self, identity):
        with self.lock:
            self.logins.pop(identity, None)

    def validate_login(self, route):
        try:
            route.admit(route)
        except Exception:
            self.cancel_login(route.owner.identity)
            raise

    def login_binding(self, route):
        with self.lock:
            self.validate_login(route)
            return copy.deepcopy(self.logins[route.owner.identity]['binding'])

    def reference_inventory(self, slot_id):
        return self.references(slot_id)

    def bind_account(self, uid, egress, expected_revision):
        from qoder_proxy_slots import RevisionConflict
        binding = binding_from({'egress': egress})
        with self.lock, self.pool._lock:
            account = self.pool.get(uid)
            if account is None:
                raise EgressError('account_missing')
            self._canonical(account)
            if getattr(account, 'egress_revision', 0) != expected_revision:
                raise RevisionConflict()
            if self.require_proxy and binding['mode'] != 'slot':
                raise EgressError('proxy_required')
            if binding['mode'] == 'slot':
                self.store.admit(binding['slotId'])
                if account.realm_config().get('vpc_instance'):
                    raise EgressError('vpc_proxy_unsupported')
            replacement = copy.copy(account)
            replacement.egress = binding
            replacement.egress_revision = expected_revision + 1
            # save() must publish only after durable replace and reconcile any
            # post-replace failure. This method never mutates the old object.
            try:
                replacement.save(self.pool.dir)
            except Exception:
                self.blocked.add(uid)
                raise EgressError('account_storage_uncertain') from None
            account._superseded = True
            self.pool.accounts[self.pool.accounts.index(account)] = replacement
            return {'uid': uid, 'egress': copy.deepcopy(binding),
                    'egressRevision': replacement.egress_revision}

    def references(self, slot_id):
        from qoder_proxy_slots import ReferenceInventory
        with self.lock:
            account_ids = []
            complete = True
            root = Path(self.pool.dir)
            for path in root.glob('*.json'):
                try:
                    if path.is_symlink():
                        raise ValueError()
                    data = json.loads(path.read_text(encoding='utf-8'))
                    if not isinstance(data, dict):
                        raise ValueError()
                    if data.get('egress', {}).get('slotId') == slot_id:
                        account_ids.append(str(data.get('uid') or path.name))
                except Exception:
                    complete = False
            for identity, entry in list(self.logins.items()):
                if self.clock() >= entry['expires']:
                    self.logins.pop(identity, None)
            for key, (_, ref) in list(self.operations.items()):
                if ref() is None:
                    self.operations.pop(key, None)
            return ReferenceInventory(
                complete=complete, account_ids=tuple(account_ids),
                login_ids=tuple(k for k, v in self.logins.items()
                                if v['binding'].get('slotId') == slot_id),
                operation_ids=tuple(k for k, (sid, ref) in self.operations.items()
                                    if sid == slot_id and ref() is not None))
