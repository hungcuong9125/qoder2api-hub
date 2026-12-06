# Proxy slots outbound inventory and implementation handoff

Implementation helper audit, not independent signoff. Snapshot of existing seams
before lead integration; line numbers are navigation hints, function keys survive
line movement. Read with v2, overriding v3, and implementation record (HTTP plus
SOCKS5/SOCKS5h required). No live secrets, accounts, network, or restarts used.

## Existing network-call changes and 25-line gate

In `qoder_accounts.py`, change these **13** calls from `http_json` to the canonical
account wrapper `self._http_json` (not a thread-local routing default):

- `Account._post_token`: 2735
- `Account._openapi_json`: 3022
- `Account.campaigns`: 3089
- `Account.campaign_reward`: 3193
- `Account.claim_campaign`: 3213
- `Account._other_realm_quota_hint`: 3536
- `Account.probe_credits_endpoints`: 3586
- `Account._fetch_credits_via_source`: 3682
- `Account.fetch_credits`: 3711 and 3718
- `Account.fetch_plan`: 3939
- `Account.pro_eligibility`: 3955
- `Account.pro_claim`: 3970

Login: `AccountPool.poll_login` 4933 raw opener, 4968 userinfo; `import_pat`
5016 exchange, 5028 userinfo: **4** call lines, all require the same pinned login
owner and admission, generation cancellation and activation revalidation.
`start_login` creates PKCE/browser URL and session; it still needs lifecycle hooks
although it is not an HTTP call line. Browser approval is outside gateway routing.

Other account seams: `qoder_official_web._request` 62 (**1**);
`qoder_proxy.open_upstream` 9541/9543 (**2** legacy alternatives);
`qoder_proxy.read_dynamic_models` selected opener assignment near 3313 and its
invocation must be counted after inspecting the final diff (the callable is
selected by a conditional expression, not a direct urlopen AST call).
`qoder_accounts.http_json` 1881 is the common opener (**1**). Thus 21 direct
existing call lines plus model selection/invocation hooks leave little room under
25. System clock 1857, updater/check-for-update and DNS prevalidation also require
explicit classification/ordering; do not exclude them from budget without reviewer
agreement. Count changed existing network-bearing lines in final diff, not only
new wrapper definitions. Exceeding 25 triggers architecture reassessment, not
implicit context routing. DNS validation itself is outbound: route/owner rejection
must precede `validate_public_http_url` DNS, including proxy-side-DNS SOCKS routes.

## Error audit: release blockers

There are no literal `except URLError` handlers in the baseline production source;
URLError is inspected in `qoder_accounts._retryable` (1761) and
`qoder_proxy._is_transient_transport` (8194). That is not evidence of safety:
`TransportError` subclasses URLError, and broad `except Exception` handlers dominate.
Review typed egress errors *before* existing generic transient classification,
HTTPError auth decisions, raw `str(exc)` UI persistence, and retry loops.

- `http_json` retries and logs exceptions: avoid signed POST replay with uncertain
  delivery and preserve operation deadline/admission across retries.
- `Account._post_token` can disable credentials on auth errors; slot/407/connect
  errors must not enter that path. `fetch_credits`, endpoint probing and cross-realm
  quota hints must not turn proxy failures into account quota state/fallback routes.
- `AccountPool.poll_login` catches broad exceptions and userinfo failures; route
  cancellation must escape rather than activate an incompletely checked account.
  `import_pat` has the same userinfo catch risk.
- `open_upstream`, account failover and stream handling must distinguish pre-output
  retry from uncertain delivery and post-SSE-output errors. Proxy credentials must
  not appear in error strings, retries, `lastError`, or panel errors.

## Persistence and lock audit: release blockers

Baseline `Account.save` takes only `_SAVE_LOCK`, serializes the caller object and
uses one fixed `.tmp`; it has `_superseded` protection but no canonical egress
revision merge, fsync or cross-process ownership. `AccountPool.add`,
`set_all_enabled` and `set_vpc` hold pool lock before save (`set_vpc` also explicitly
holds save lock); `set_enabled` obtains an object then saves outside pool lock.
`remove` deletes account paths. Background saves exist in refresh (2771), campaign
claim/checkin (3256/3410/3512/3521), credits (3667/3931), plan (3947), plus proxy
error/task/settings handlers. All must preserve canonical committed binding even
when a stale object finishes a background request. Adding route lock inside save
without adjusting pool-first callers introduces inversion. Required order:
ROUTE_LOCK -> pool._lock -> _SAVE_LOCK; no network while held. Include import,
replacement, disabled accounts, unreadable files, delete and active login refs.
Reserved UID list lacks `egress` and `proxy-slots` at baseline. Private store must
not be reached through account UID normalization, static routes or exports.

## Panel, export and deployment gates

`Handler._panel_token` is header-only `X-Panel-Token`; `_panel_ok` checks session
against password binding. It is not a general CSRF framework. Management routes
must be included in `_is_panel_route` and excluded in `cors_origin_allowed`,
including OPTIONS, unauthorized errors and successful responses. Explicitly test
hostile Origin (with and without a valid header), query tokens, API-key-only access,
and same-origin workflow. Do not assume a wildcard CORS helper is harmless.
Separate JS needs exact static path allowlisting, never directory serving; reject
traversal to `.egress`. HTTP `/accounts/export` currently forbids credential export;
`build_export_document`/`account_to_export` allowlist metadata. Local privileged
backup is a separate existing path: new slot auth must not leak into either export.
Render names with textContent; preserve/replace/clear and endpoint-change secret
rules require tests; fixed probe targets and concurrency bounds remain mandatory.

README declares Python 3.9+. CI matrix is Linux 3.9 and Linux/macOS 3.12; Docker is
3.11 Alpine. Local audit interpreter is 3.15, not proof of any target version.
Private owner locks/ACLs require Windows tests too; Unix mode bits are not Windows
ACL evidence. HTTP CONNECT internals differ across Python versions; real TLS,
SOCKS auth/address families, streaming, timeout and no-direct observations must
run on supported targets. No silent minimum-version increase.

## Runtime-info, pinned tools and downgrade blockers

`run_runtime_info` executes an opaque native bridge with 25s subprocess timeout.
`_sample_identity` and `local_vm_status` call it; account machine headers/imports
and panel diagnostics can reach these paths. Parent proxy environment is not a
route guarantee for a native child. Until verified offline, strict routing must
block unsupported native network behavior or isolate the child, without changing
machine identity. Merely classifying this entry does not waive the release gate.

`qoder_webtools` resolves/pins public IPs and uses direct socket connections plus
verified TLS: retain SSRF behavior, do not replace with proxy DNS. External search
backend `_json_request` has its own proxy policy, distinct from account routes.
Redis, updates, health probes and clock are SYSTEM, not account work. Developer
CLI diagnostics/installers are inventoried separately, not covered by runtime
account isolation. Dynamic Python calls/native libraries remain outside AST proof.

Downgrade **cannot** rely on `enabled=False`: `Account.checkin_eligible` explicitly
permits `checkinWhenDisabled=True`. Quota refresher and usage-driven workers check
enabled, but scheduled checkin permits disabled accounts. Stop service and either
clear both legacy controls durably and verify every old-version manual/background
path, or quarantine bound account files outside the old loader with a protected reversible manifest. Test the exact old version before claiming safety.

## Guard contract and reviewed primitive keys

Run `python3 scripts/check_egress_inventory.py` and `python3 -m unittest discover -s tests -p test_egress_inventory.py`. The guard never imports application code. New module/function/primitive keys fail closed. Counts are informational only; another call to the same classified primitive in the same function is covered by that function policy. Dynamic getattr, container dispatch, reassignment and native extension effects require manual review. Classification is not route enforcement or release approval.

| Module | Function | Primitive | Classification |
| --- | --- | --- | --- |
| `_diag_campaign.py` | `main` | `seam.http_json` | developer |
| `_diag_gateway.py` | `check_port` | `candidate.connect` | developer |
| `_diag_gateway.py` | `check_port` | `socket.getaddrinfo` | developer |
| `_diag_gateway.py` | `check_port` | `socket.socket` | developer |
| `_diag_gateway.py` | `http` | `urllib.urlopen` | developer |
| `_diag_gateway.py` | `main` | `urllib.urlopen` | developer |
| `_install_umid.py` | `download_tarball` | `urllib.urlopen` | developer |
| `_install_umid.py` | `resolve_tarball` | `urllib.urlopen` | developer |
| `_verify_models.py` | `_validate_fetch_url` | `socket.getaddrinfo` | developer |
| `_verify_models.py` | `fetch_models` | `urllib.urlopen` | developer |
| `qoder_accounts.py` | `Account._fetch_credits_via_source` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account._openapi_json` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account._other_realm_quota_hint` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account._post_token` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account.campaign_reward` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account.campaigns` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account.claim_campaign` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account.fetch_credits` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account.fetch_plan` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account.pro_claim` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account.pro_eligibility` | `seam._http_json` | account |
| `qoder_accounts.py` | `Account.probe_credits_endpoints` | `seam._http_json` | account |
| `qoder_accounts.py` | `AccountPool._import_pat_routed` | `seam.http_json` | login |
| `qoder_accounts.py` | `AccountPool._poll_login_routed` | `seam.open_url` | login |
| `qoder_proxy_slots_gateway.py` | `probe` | `seam.open_url` | system |
| `qoder_accounts.py` | `AccountPool._poll_login_routed` | `seam.http_json` | login |
| `qoder_accounts.py` | `_opener_for_request` | `urllib.build_opener` | system |
| `qoder_accounts.py` | `_sample_identity` | `seam.run_runtime_info` | opaque-runtime |
| `qoder_accounts.py` | `http_json` | `opener.open` | account |
| `qoder_accounts.py` | `http_json` | `seam.open_url` | account |
| `qoder_accounts.py` | `Account._http_json` | `seam.http_json` | account |
| `qoder_accounts.py` | `local_vm_status` | `seam.run_runtime_info` | opaque-runtime |
| `qoder_accounts.py` | `run_runtime_info` | `subprocess.run` | opaque-runtime |
| `qoder_accounts.py` | `upstream_clock_skew` | `seam.system_open` | system |
| `qoder_egress.py` | `system_open` | `opener.open` | system |
| `qoder_egress.py` | `system_open` | `urllib.urlopen` | system |
| `qoder_accounts.py` | `validate_public_http_url` | `socket.getaddrinfo` | system |
| `qoder_agents.py` | `fetch_models_from_gateway` | `seam.system_open` | system |
| `qoder_external_web.py` | `_json_request` | `opener.open` | external |
| `qoder_external_web.py` | `_json_request` | `urllib.build_opener` | external |
| `qoder_official_web.py` | `_request` | `seam.http_json` | account |
| `qoder_proxy.py` | `Handler.do_GET` | `seam.run_runtime_info` | opaque-runtime |
| `qoder_proxy.py` | `check_for_update` | `seam.system_open` | system |
| `qoder_proxy.py` | `local_ip_addresses` | `candidate.connect` | system |
| `qoder_proxy.py` | `local_ip_addresses` | `socket.getaddrinfo` | system |
| `qoder_proxy.py` | `local_ip_addresses` | `socket.socket` | system |
| `qoder_proxy.py` | `main._probe_health` | `seam.system_open` | system |
| `qoder_proxy.py` | `open_upstream` | `seam.open_url` | account |
| `qoder_proxy.py` | `validate_public_http_url` | `socket.getaddrinfo` | system |
| `qoder_proxy_slots.py` | `SlotStore._secure` | `subprocess.run` | system |
| `qoder_session_cache.py` | `RedisClient.execute` | `socket.create_connection` | system |
| `qoder_transport.py` | `_Connection.connect` | `http.client.HTTPResponse` | transport |
| `qoder_transport.py` | `_Connection.connect` | `http.client.HTTPResponse().begin` | transport |
| `qoder_transport.py` | `_Connection.connect` | `http.client.HTTPResponse().close` | transport |
| `qoder_transport.py` | `_Connection.connect` | `socket.create_connection` | transport |
| `qoder_transport.py` | `_socks` | `socket.getaddrinfo` | transport |
| `qoder_transport.py` | `open_url` | `candidate.connect` | transport |
| `qoder_transport.py` | `open_url` | `candidate.request` | transport |
| `qoder_updater.py` | `_download` | `seam.system_open` | system |
| `qoder_updater.py` | `latest_release` | `seam.system_open` | system |
| `qoder_updater.py` | `schedule_restart._run` | `subprocess.Popen` | system |
| `qoder_webtools.py` | `_PinnedHTTPConnection.__init__` | `http.client.HTTPConnection.__init__` | external-pinned |
| `qoder_webtools.py` | `_PinnedHTTPConnection.connect` | `socket.create_connection` | external-pinned |
| `qoder_webtools.py` | `_PinnedHTTPSConnection.__init__` | `http.client.HTTPSConnection.__init__` | external-pinned |
| `qoder_webtools.py` | `_PinnedHTTPSConnection.connect` | `socket.create_connection` | external-pinned |
| `qoder_webtools.py` | `_pinned_open` | `candidate.request` | external-pinned |
| `qoder_webtools.py` | `_resolve_public_ip` | `socket.getaddrinfo` | external-pinned |

| `qoder_proxy.py` | `read_dynamic_models` | `seam.open_url` | account |
| `qoder_transport.py` | `_legacy_proxy_map` | `urllib.build_opener` | transport |

## Exact conservative line budget handoff

| Existing network-bearing changes | Lines | Cumulative |
| --- | ---: | ---: |
| Account wrappers enumerated above | 13 | 13 |
| Login http_json | 3 | 16 |
| Login raw poll opener | 1 | 17 |
| Official web | 1 | 18 |
| Chat raw VPC opener and raw urlopen branches (both count) | 2 | 20 |
| read_dynamic_models opener branches 3311/3313 and invoke 3314 | 3 | 23 |
| Common http_json opener 1881 | 1 | 24 |
| upstream_clock_skew opener 1857 | 1 | 25 |
| proxy check_for_update 4253 / main._probe_health 15941 | 2 | 27 |
| updater latest_release 83 / _download 95 | 2 | 29 |
| agents fetch_models_from_gateway 1122 | 1 | 30 |

This is a conservative changed-existing-network-line accounting, not unique HTTP
operation count. DNS validation ordering changes and other system socket/process
seams are additional if edited. Parent architecture approval is required before
exceeding 25. Final diff remains authoritative. Runtime strict-policy gate belongs
at run_runtime_info before subprocess.run (746), covering _sample_identity (1055),
local_vm_status (788) and panel Handler.do_GET (12187). Do not only gate the HTTP
wrapper: desktop identity/header and imported credential paths reach the bridge.
