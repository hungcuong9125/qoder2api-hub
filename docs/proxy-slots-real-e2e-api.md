# Isolated E2E API sequence — operator only, NOT RUN

Prerequisites: follow `proxy-slots-real-e2e.md`, running on 127.0.0.1:18790;
exactly one approved disabled account, no production paths. This is an interactive
Python session in another terminal, not an agent action. Stop on any assertion or
HTTP failure. Do not retry chat automatically. No response containing credentials
should be printed. `TEST_UID`, `TEST_REALM` and `SMOKE` are operator-provided values.

## Authentication and request helper

Run `python3 -i` in the worktree and enter the following blocks separately. The
helper bypasses ambient proxies only for requests to the loopback gateway; upstream
account routing is still controlled by the slot.

```python
import getpass, json, os, pathlib, urllib.request, urllib.error
BASE = 'http://127.0.0.1:18790'
UID, REALM = os.environ['TEST_UID'], os.environ['TEST_REALM']
assert REALM in ('cn', 'intl')
KEY = (pathlib.Path(os.environ['SMOKE']) / 'api-key').read_text().strip()
local = urllib.request.build_opener(urllib.request.ProxyHandler({}))
TOKEN = None

def request(path, method='GET', body=None, panel=True, stream=False):
    assert path.startswith('/') and not path.startswith('//')
    headers = {'Content-Type':'application/json', 'Origin':BASE}
    if panel and TOKEN:
        headers['X-Panel-Token'] = TOKEN
    if not panel:
        headers.update(Authorization='Bearer '+KEY, **{'X-Realm':REALM})
    req = urllib.request.Request(BASE+path,
        data=None if body is None else json.dumps(body).encode(),
        headers=headers, method=method)
    try:
        response = local.open(req, timeout=60)
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        raise RuntimeError('HTTP status '+str(code)) from None
    if stream:
        return response
    with response:
        return json.load(response)

login = request('/panel/login', 'POST', {'password':getpass.getpass('Panel password: ')})
TOKEN = login['token']
del login
metadata = request('/api/proxy-slots')
accounts = [a for a in metadata['accounts'] if a['uid'] == UID]
assert len(metadata['accounts']) == 1 and len(accounts) == 1
```

Only `X-Panel-Token` authorizes management; a Bearer API key or query token does
not. `Origin` must equal the configured trusted origin. Metadata has no slot auth.

## Create and bind HTTP slot (no account network request)

```python
before = {s['id'] for s in metadata['slots']}
endpoint = {'scheme':'http', 'host':input('Proxy host (no URL/auth): ').strip(),
            'port':int(input('Proxy port: '))}
body = {'revision':metadata['revision'], 'name':'isolated-real-e2e',
        'endpoint':endpoint, 'enabled':True, 'authAction':'clear'}
if input('Proxy requires credentials? [y/N] ').lower() == 'y':
    body.update(authAction='replace', auth={
        'username':getpass.getpass('Proxy username: '),
        'password':getpass.getpass('Proxy password: ')})
created = request('/api/proxy-slots', 'POST', body)
del body
new_slots = [s for s in created['slots'] if s['id'] not in before]
assert len(new_slots) == 1
SLOT = new_slots[0]['id']
bound = request('/api/proxy-slots/bind', 'POST', {
    'uid':UID, 'accountRevision':accounts[0]['egressRevision'],
    'egress':{'mode':'slot','slotId':SLOT}})
assert bound['ok']
metadata = request('/api/proxy-slots')
account = next(a for a in metadata['accounts'] if a['uid'] == UID)
assert account['egress'] == {'mode':'slot','slotId':SLOT}
```

Use fresh revisions after edits. A stale update returns 409; refresh and inspect,
never blindly overwrite. Missing/disabled/invalid bindings must not become Direct.

## One fixed probe, then model discovery and one chat

The probe intentionally contacts `https://www.qoder.com/` through the HTTP proxy.
It is a HEAD, sends no account token, follows no redirects and is limited to ten
seconds. Allow at least five seconds between probes; do not loop on failures.

```python
probe = request('/api/proxy-slots/'+SLOT+'/test', 'POST',
                {'revision':metadata['revision']})
assert probe.get('ok') is True, 'STOP: probe unsuccessful'
```

The orchestrator must now confirm the proxy observation, then enable the account
and run the following single bounded block. `finally` disables the account even
if discovery or streaming fails. A client timeout is not proof that an already
admitted upstream request stopped; do not immediately retry.

```python
request('/accounts/set', 'POST', {'uid':UID, 'enabled':True})
try:
    models = request('/v1/models/refresh', panel=False)
    assert models.get('ok') is True and models.get('ids'), 'STOP: no live models'
    print('Live discovery succeeded; choose an authorized low-cost model.')
    print(models['ids'][:10])
    MODEL = input('Exact model ID from live discovery: ').strip()
    assert MODEL in models['ids']
    assert input('Send ONE potentially billable chat? type YES: ') == 'YES'
    done, chunks = False, 0
    with request('/v1/chat/completions', 'POST', {
        'model':MODEL, 'messages':[{'role':'user','content':'Reply only OK.'}],
        'max_tokens':16, 'stream':True}, panel=False, stream=True) as response:
        for line in response:
            if not line.startswith(b'data:'):
                continue
            data = line[5:].strip()
            if data == b'[DONE]':
                done = True
                break
            event = json.loads(data)
            assert 'error' not in event, 'STOP: SSE error event'
            chunks += 1
    assert done and chunks > 0, 'STOP: incomplete stream'
    print('One chat stream completed; verify correlated proxy evidence.')
finally:
    request('/accounts/set', 'POST', {'uid':UID, 'enabled':False})
```

Do not treat `/v1/models` static/cache output or HTTP 200 SSE alone as acceptance.
Verify the proxy observed signed model and chat requests, and no direct origin
connections. If runtime-info/identity is blocked, preserve it and report the safe
error; do not generate replacement identity or weaken the slot policy.

## Optional one negative model check; then stop

With the account disabled, get a fresh store revision and disable the slot:

```python
metadata = request('/api/proxy-slots')
request('/api/proxy-slots/'+SLOT, 'PATCH',
        {'revision':metadata['revision'], 'enabled':False})
request('/accounts/set', 'POST', {'uid':UID, 'enabled':True})
try:
    blocked = request('/v1/models/refresh', panel=False)
    assert blocked.get('ok') is False
finally:
    request('/accounts/set', 'POST', {'uid':UID, 'enabled':False})
```

This endpoint may return HTTP 200 with `ok:false`; verify zero additional upstream
connections in proxy/network observation. Do not issue another chat. Leave the slot
disabled and stop the isolated foreground process with Ctrl-C. Keep a redacted
report of probe/model/chat/negative-test outcomes; real E2E remains pending until
the orchestrator performs these steps and records observations.
