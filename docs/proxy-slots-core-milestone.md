# Proxy slots: chat, models and official-web milestone

Scope: integrated account-owned chat/model discovery/official-web transport in
`feat/proxy-slots-complete`. NOT whole-feature release approval. Dashboard preview
warnings remain; OAuth/PAT pre-account routing and activation binding are pending.
Existing account JSON, dashboard, backup and Docker packaging edits are preserved.

## Implementation

- `qoder_egress.account_snapshot`: requires a canonical account from the supplied
  pool and admits before any URL validator can perform DNS.
- `admitted_validator`: rechecks the same immutable route before each validation.
- `read_dynamic_models`: one account snapshot across candidate-host retries;
  typed routing/transport failures stop discovery, never fall back to urllib.
- `open_upstream`: one snapshot per selected account attempt, retained across
  host/queue retries. Ordinary origin-auth failover resolves the next account's
  own route. Typed transport failure (including uncertain POST delivery) releases
  the team lease and escapes rather than entering generic transient retries.
- Chat and model requests keep the session signer, verified TLS, request timeout,
  and streaming response object; no response buffering was introduced. Redirects
  are disabled for public and VPC requests. Unsupported VPC+slot remains blocked.
- Official web pins a credential copy together with its canonical route. The web
  tool cache uses that same copy for both cache identity and signing; copying an
  account without carrying a route no longer accidentally detaches its owner.
  Resumed tools pass the canonical account to this snapshot boundary. External
  pinned webtools transport is unchanged. Official POSTs retain no redirects and
  no replay. Failed HTTP responses are closed after diagnostic extraction.

## Approved network seams

Only previously inventoried production callsites changed in this milestone:

| Function | Before | After | Existing network-line count |
| --- | --- | --- | ---: |
| `read_dynamic_models` | VPC opener/public urllib selection + invocation | `open_url` with account snapshot | 3 |
| `open_upstream` | VPC opener / public urllib branches | `open_url` with account snapshot | 2 |
| `qoder_official_web._request` | `http_json` without route | explicit route and owner | 1 |

The webtools/resume changes are snapshot hooks, not new network primitives.
Inventory classifications were updated for the two `seam.open_url` callers.
`_diag_campaign.py` was not changed. Its legacy common-helper path is NOT covered
by this milestone: the common helper still permits staged non-account callers.
This is a remaining routing-enforcement gap, not a diagnostic bypass approval or
an assertion that the complete process is isolated. The later missing-route
cutover must fail closed for that diagnostic without adding an exception.

## Validation (local synthetic fixtures only)

`python3 -m unittest discover -s tests -p 'test_core_egress_routing.py'`: 9 passed.
Real loopback origin and two independent proxies exercise actual `open_upstream`,
model discovery and official-web requests, not mocked opener routing:

- separate account/proxy paths and streaming first line before stream completion;
- model discovery and official web on each account's chosen proxy;
- 407 failure with no direct-origin request and no account-disable penalty;
- uncertain chat delivery is attempted once, without alternate-proxy/direct retry;
- ordinary origin 401 failover uses the second account's own proxy;
- disabled slot between model host retries blocks the stale snapshot;
- missing binding goes direct despite proxy environment variables;
- SOCKS5 performs local target DNS; SOCKS5H sends a domain handshake without
  resolving the fixture target locally;
- official-web 302 and 503 each result in one attempt, without redirect/replay.

Other passing commands:

- `python3 scripts/check_egress_inventory.py`: 68 callsites, 0 unclassified.
- unittest discovery: `test_account_json_routing.py` 8; `test_transport*.py` 15;
  `test_egress*.py` 22; `test_proxy_slot*.py` 19;
  `test_local_backup_snapshot.py` 5.
- `python3 tests/_test_proxy_slots_gateway.py`: 22 checks.
- `node tests/_test_proxy_slots_ui.js`: passed.
- `node tests/_test_account_vpc_panel.js`: 39 checks.
- Python original regression scripts: `_test_account_vpc.py` 81,
  `_test_official_web.py` 26, `_test_issue162_stream_transport.py` 98,
  `_test_account_checkin_status.py` 19, `_test_credits_refresh.py` 27,
  `_test_shared_quota_only.py` 35, `_test_quota_guard.py` 12,
  `_test_quota_envelope.py` 21, `_test_campaign_copy.py` 7,
  `_test_proxy_invariant.py` 3.
- `env no_proxy=fixture.invalid NO_PROXY=fixture.invalid python3 tests/_test_proxy_policy.py`:
  9 checks. The unnormalized ambient-environment run failed two assertions because
  local proxy bypass was active; the controlled fixture environment makes its
  legacy env-proxy assertions deterministic. That production policy was not edited.
- `git diff --check`: passed.

Original fixtures now register synthetic accounts in a real registry, instead of
bypassing canonical-account checks. The raw urllib invariant falls from 3 to 2;
only the existing system update and health-probe calls remain in qoder_proxy.py.

## Remaining gates

No production restart, real-account traffic, merge/push, child agent or independent
review. Tested on the local interpreter, not the full supported OS/Python matrix.
Core loopback tests use HTTP targets; existing transport tests cover TLS/CONNECT.
OAuth/PAT and activation binding, full missing-route enforcement, system/legacy
compatibility, strict runtime-info audit, probe activation and final review remain
separate gates. Do not remove preview warnings or call the complete feature ready.
For dashboard preview workflow and origin configuration, see
`proxy-slots-ui-preview.md`.
