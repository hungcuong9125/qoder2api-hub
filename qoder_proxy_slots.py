"""Private, single-owner proxy slot persistence; no network or account writes.

Coordinator contract: hold route_lock before pool/save locks, persist unbinding
before deletion, and supply complete persisted (including disabled) account,
login and operation references. No network work is permitted under these locks.
Windows ownership uses msvcrt byte locks; private ACL setup uses PowerShell.
"""
import copy
import ipaddress
import json
import os
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path


class SlotStoreError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class RevisionConflict(SlotStoreError):
    def __init__(self):
        super().__init__('stale_revision')


class RouteChanged(SlotStoreError):
    def __init__(self):
        super().__init__('route_changed')


@dataclass(frozen=True)
class ProxyEndpoint:
    scheme: str
    host: str
    port: int


@dataclass(frozen=True, repr=False)
class ProxyAuth:
    username: str
    password: str

    def __repr__(self):
        return 'ProxyAuth(<redacted>)'


@dataclass(frozen=True)
class SlotSnapshot:
    id: str
    generation: int
    name: str
    enabled: bool
    endpoint: ProxyEndpoint
    auth: object = field(repr=False)
    requires_secret: bool
    created_at: float
    updated_at: float


@dataclass(frozen=True)
class ReferenceInventory:
    complete: bool
    account_ids: tuple = ()
    login_ids: tuple = ()
    operation_ids: tuple = ()


def _endpoint(value):
    if isinstance(value, ProxyEndpoint):
        value = vars(value)
    if not isinstance(value, dict) or set(value) != {'scheme', 'host', 'port'}:
        raise SlotStoreError('invalid_endpoint')
    scheme, host, port = value['scheme'], value['host'], value['port']
    if scheme not in ('http', 'socks5', 'socks5h') or not isinstance(host, str):
        raise SlotStoreError('invalid_endpoint')
    if not host or len(host) > 253 or any(c.isspace() or c in '/@?#%\\' or ord(c) < 32 for c in host):
        raise SlotStoreError('invalid_endpoint')
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        try:
            host = host.rstrip('.').encode('idna').decode('ascii').lower()
        except UnicodeError:
            raise SlotStoreError('invalid_endpoint') from None
        if not host or any(not part or len(part) > 63 or part.startswith('-') or part.endswith('-') or any(not (c.isalnum() or c == '-') for c in part) for part in host.split('.')):
            raise SlotStoreError('invalid_endpoint')
    if type(port) is not int or not 1 <= port <= 65535:
        raise SlotStoreError('invalid_endpoint')
    return {'scheme': scheme, 'host': host, 'port': port}


def _auth(value):
    if isinstance(value, ProxyAuth):
        value = vars(value)
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {'username', 'password'}:
        raise SlotStoreError('invalid_auth')
    if any(not isinstance(v, str) or len(v) > 4096 or any(ord(c) < 32 for c in v) for v in value.values()):
        raise SlotStoreError('invalid_auth')
    return dict(value)


def _uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except (ValueError, AttributeError):
        return False


class SlotStore:
    def __init__(self, accounts_dir, route_lock=None, fault_hook=None):
        self.route_lock = route_lock if route_lock is not None else threading.RLock()
        self._fault_hook = fault_hook
        self._owner = None
        self._blocked = False
        self._missing = True
        self._closed = False
        root = Path(accounts_dir).absolute()
        # macOS ships /var as a root-owned alias. Accept only that exact
        # system alias, not arbitrary aliases in the account/storage chain.
        import sys
        if sys.platform == 'darwin' and root.parts[:2] == ('/', 'var'):
            alias = Path('/var')
            st = alias.lstat()
            target = Path('/private/var')
            if (alias.is_symlink() and os.readlink(str(alias)) == 'private/var'
                    and st.st_uid == 0 and not target.is_symlink()
                    and target.is_dir() and target.stat().st_uid == 0
                    and not target.stat().st_mode & 0o022):
                root = target.joinpath(*root.parts[2:])
        self.directory = root / '.egress'
        self.path = self.directory / 'slots.json'
        self._state = {'schemaVersion': 1, 'revision': 0, 'retiredIds': [], 'slots': []}
        try:
            # Reject symlinks along the complete existing parent chain.
            for p in (self.directory,) + tuple(self.directory.parents):
                if p.is_symlink():
                    raise SlotStoreError('unsafe_path')
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not self.directory.is_dir():
                raise SlotStoreError('unsafe_path')
            self._secure(self.directory, directory=True)
            lockpath = self.directory / 'owner.lock'
            self._check_path(lockpath)
            fd = os.open(str(lockpath), os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            self._owner = os.fdopen(fd, 'r+b', buffering=0)
            self._secure(lockpath)
            if os.name == 'nt':
                import msvcrt
                if os.fstat(fd).st_size == 0:
                    self._owner.write(b'0')
                self._owner.seek(0)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self.path.exists():
                self._missing = False
                try:
                    self._state = self._load()
                except Exception:
                    self._blocked = True
            else:
                self._check_path(self.path)
        except SlotStoreError:
            self.close()
            raise
        except Exception:
            self.close()
            raise SlotStoreError('store_unavailable') from None

    def _secure(self, path, directory=False):
        if os.name == 'nt':
            # Construct a fresh protected DACL: do not retain explicit grants.
            # Path is passed in the child environment, never interpolated as code.
            kind = 'DirectorySecurity' if directory else 'FileSecurity'
            inheritance = 'ContainerInherit,ObjectInherit' if directory else 'None'
            script = (
                "$ErrorActionPreference='Stop';"
                "$sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User;"
                "$acl=New-Object System.Security.AccessControl." + kind + ";"
                "$acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false);"
                "$rule=New-Object System.Security.AccessControl.FileSystemAccessRule"
                "($sid,'FullControl','" + inheritance + "','None','Allow');"
                "$acl.AddAccessRule($rule);"
                "Set-Acl -LiteralPath $env:QODER_SLOT_ACL_PATH -AclObject $acl;"
            )
            env = dict(os.environ, QODER_SLOT_ACL_PATH=str(path))
            result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if result.returncode:
                raise SlotStoreError('permissions_unavailable')
        else:
            if path.stat().st_uid != os.getuid():
                raise SlotStoreError('unsafe_owner')
            os.chmod(str(path), 0o700 if directory else 0o600)

    def _check_path(self, path):
        if path.is_symlink():
            raise SlotStoreError('unsafe_path')
        if path.exists():
            st = path.stat()
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise SlotStoreError('unsafe_path')

    def close(self):
        with self.route_lock:
            self._closed = True
            if self._owner is not None:
                self._owner.close()
                self._owner = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def _ready(self):
        if not self._missing and (not self.path.exists() or self.path.is_symlink()):
            self._blocked = True
        if self._closed or self._blocked:
            raise SlotStoreError('store_unavailable')

    def _fault(self, phase):
        if self._fault_hook:
            self._fault_hook(phase)

    def _validate(self, state):
        if not isinstance(state, dict) or set(state) != {'schemaVersion', 'revision', 'retiredIds', 'slots'} or type(state['schemaVersion']) is not int or state['schemaVersion'] != 1:
            raise SlotStoreError('invalid_schema')
        if type(state['revision']) is not int or state['revision'] < 0:
            raise SlotStoreError('invalid_schema')
        retired, slots = state['retiredIds'], state['slots']
        if not isinstance(retired, list) or not isinstance(slots, list) or any(not _uuid(v) for v in retired) or len(set(retired)) != len(retired):
            raise SlotStoreError('invalid_schema')
        seen = set(retired)
        for s in slots:
            required = {'id', 'generation', 'name', 'enabled', 'endpoint', 'requiresSecret', 'createdAt', 'updatedAt'}
            if not isinstance(s, dict) or not required <= set(s) or set(s) - required - {'auth'}:
                raise SlotStoreError('invalid_schema')
            if not _uuid(s['id']) or s['id'] in seen:
                raise SlotStoreError('invalid_schema')
            seen.add(s['id'])
            if type(s['generation']) is not int or s['generation'] < 1 or not isinstance(s['name'], str) or not s['name'].strip() or len(s['name']) > 200:
                raise SlotStoreError('invalid_schema')
            if type(s['enabled']) is not bool or type(s['requiresSecret']) is not bool:
                raise SlotStoreError('invalid_schema')
            for key in ('createdAt', 'updatedAt'):
                if type(s[key]) not in (int, float) or not 0 <= s[key] < 1e12:
                    raise SlotStoreError('invalid_schema')
            if _endpoint(s['endpoint']) != s['endpoint']:
                raise SlotStoreError('invalid_schema')
            _auth(s.get('auth'))
        return state

    def _load(self):
        self._check_path(self.path)
        self._secure(self.path)
        with self.path.open('r', encoding='utf-8') as f:
            def unique(pairs):
                result = {}
                for k, v in pairs:
                    if k in result:
                        raise SlotStoreError('invalid_schema')
                    result[k] = v
                return result
            return self._validate(json.load(f, object_pairs_hook=unique))

    def _commit(self, state):
        self._validate(state)
        temp = None
        replaced = False
        try:
            self._check_path(self.path)
            self._fault('before_temp')
            fd, temp = tempfile.mkstemp(prefix='.slots-', dir=str(self.directory))
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                self._secure(Path(temp))
                json.dump(state, f, ensure_ascii=True, allow_nan=False, separators=(',', ':'))
                f.flush()
                self._fault('before_file_fsync')
                os.fsync(f.fileno())
            self._fault('before_replace')
            os.replace(temp, str(self.path))
            replaced = True
            self._fault('after_replace')
            if os.name != 'nt':
                dfd = os.open(str(self.directory), os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            self._fault('after_directory_fsync')
            self._state = state
            self._missing = False
        except Exception:
            if replaced:
                try:
                    self._state = self._load()
                    self._missing = False
                except Exception:
                    self._blocked = True
            raise SlotStoreError('commit_uncertain' if replaced else 'persistence_failed') from None
        finally:
            if temp and os.path.exists(temp):
                os.unlink(temp)

    @property
    def revision(self):
        with self.route_lock:
            self._ready()
            return self._state['revision']

    def status(self):
        with self.route_lock:
            return {'available': not (self._closed or self._blocked), 'code': 'store_unavailable' if self._closed or self._blocked else ('store_missing' if self._missing else 'ok')}

    def _find(self, slot_id, state=None):
        for s in (self._state if state is None else state)['slots']:
            if s['id'] == slot_id:
                return s
        raise SlotStoreError('slot_missing')

    def _snapshot(self, s):
        a = s.get('auth')
        return SlotSnapshot(s['id'], s['generation'], s['name'], s['enabled'], ProxyEndpoint(**s['endpoint']), ProxyAuth(**a) if a is not None else None, s['requiresSecret'], s['createdAt'], s['updatedAt'])

    def snapshot(self, slot_id):
        with self.route_lock:
            self._ready()
            return self._snapshot(self._find(slot_id))

    def admit(self, slot_id, generation=None):
        with self.route_lock:
            s = self.snapshot(slot_id)
            if not s.enabled:
                raise SlotStoreError('slot_disabled')
            if s.requires_secret and (s.auth is None or not s.auth.password):
                raise SlotStoreError('secret_required')
            if generation is not None and generation != s.generation:
                raise RouteChanged()
            return s

    def list_slots(self):
        with self.route_lock:
            self._ready()
            return [{k: copy.deepcopy(s[k]) for k in ('id', 'generation', 'name', 'enabled', 'endpoint', 'requiresSecret', 'createdAt', 'updatedAt')} for s in self._state['slots']]

    def _stage(self, expected_revision):
        self._ready()
        if type(expected_revision) is not int or expected_revision != self._state['revision']:
            raise RevisionConflict()
        state = copy.deepcopy(self._state)
        state['revision'] += 1
        return state

    def create(self, *, name, endpoint, expected_revision, auth=None, requires_secret=False, enabled=True):
        with self.route_lock:
            state = self._stage(expected_revision)
            used = set(state['retiredIds']) | {s['id'] for s in state['slots']}
            slot_id = str(uuid.uuid4())
            while slot_id in used:
                slot_id = str(uuid.uuid4())
            now = time.time()
            a = _auth(auth)
            if type(requires_secret) is not bool:
                raise SlotStoreError('invalid_schema')
            s = {'id': slot_id, 'generation': 1, 'name': name, 'enabled': enabled, 'endpoint': _endpoint(endpoint), 'requiresSecret': requires_secret or a is not None, 'createdAt': now, 'updatedAt': now}
            if a is not None:
                s['auth'] = a
            state['slots'].append(s)
            self._commit(state)
            return self._snapshot(s)

    def update(self, slot_id, *, expected_revision, name=None, enabled=None, endpoint=None, auth_action='preserve', auth=None, confirm_clear=False, requires_secret=None):
        with self.route_lock:
            state = self._stage(expected_revision)
            s = self._find(slot_id, state)
            old = copy.deepcopy(s)
            if endpoint is not None:
                s['endpoint'] = _endpoint(endpoint)
            if auth_action not in ('preserve', 'replace', 'clear'):
                raise SlotStoreError('invalid_auth_action')
            if auth_action == 'preserve':
                if auth is not None or (s['endpoint'] != old['endpoint'] and old.get('auth') is not None):
                    raise SlotStoreError('secret_endpoint_changed')
            elif auth_action == 'replace':
                s['auth'] = _auth(auth)
                if s['auth'] is None:
                    raise SlotStoreError('secret_required')
                s['requiresSecret'] = True
            else:
                if auth is not None or (old.get('auth') is not None and confirm_clear is not True):
                    raise SlotStoreError('clear_confirmation_required')
                s.pop('auth', None)
                s['requiresSecret'] = False
            if requires_secret is not None:
                if type(requires_secret) is not bool:
                    raise SlotStoreError('invalid_schema')
                s['requiresSecret'] = requires_secret or s.get('auth') is not None
            if name is not None:
                s['name'] = name
            if enabled is not None:
                s['enabled'] = enabled
            if any(s.get(k) != old.get(k) for k in ('endpoint', 'auth', 'enabled', 'requiresSecret')):
                s['generation'] += 1
            s['updatedAt'] = time.time()
            self._commit(state)
            return self._snapshot(s)

    def delete(self, slot_id, *, expected_revision, references):
        with self.route_lock:
            state = self._stage(expected_revision)
            self._find(slot_id, state)
            try:
                refs = references(slot_id)
                if not isinstance(refs, ReferenceInventory) or refs.complete is not True:
                    raise SlotStoreError('inventory_incomplete')
                if any(not isinstance(v, tuple) for v in (refs.account_ids, refs.login_ids, refs.operation_ids)):
                    raise SlotStoreError('inventory_incomplete')
                if refs.account_ids or refs.login_ids or refs.operation_ids:
                    raise SlotStoreError('slot_referenced')
            except SlotStoreError:
                raise
            except Exception:
                raise SlotStoreError('inventory_incomplete') from None
            # Reentrant callbacks must not be able to overwrite a committed mutation.
            if self._state['revision'] != expected_revision:
                raise RevisionConflict()
            state['slots'] = [s for s in state['slots'] if s['id'] != slot_id]
            state['retiredIds'].append(slot_id)
            self._commit(state)
