# Proxy slots implementation record

Status: implementation in progress on `feat/proxy-slots-v3`; NOT release approved.

Read `proxy-slots-design-v2.md` together with overriding `proxy-slots-design-v3.md`.
The user's implementation authorization supersedes their review-only language.

## Authorized protocol amendment
HTTP and SOCKS5 are both required now. `socks5` means local target DNS;
`socks5h` means proxy-side target DNS. SOCKS must implement real username/password
authentication and IPv4, IPv6 and domain handshakes, bounded timeouts, verified
TLS and streaming SSE. Fail closed; never monkeypatch global sockets or silently
fall back to direct routing. HTTPS proxy endpoints remain unsupported (distinct
from HTTPS destinations through HTTP CONNECT). Old design reviews do NOT approve
the new SOCKS backend. Independent claude-review/claude-sonnet-5-5 implementation
review and fix loop will be requested by the parent only after implementation.

## Authorized direct-default amendment

The user explicitly supersedes the v2/v3 missing-binding legacy contract:
new accounts and existing accounts without routing configuration use **direct**,
ignoring environment and OS proxy settings. No migration confirmation is needed
for absent configuration. Gateway login defaults to direct; an explicitly chosen
slot must be pinned before OAuth/PAT network work and persisted on activation.
The UI offers only No proxy (Direct) and Proxy slot (HTTP/SOCKS5/SOCKS5H).
Explicit existing bindings are not erased. Malformed present routing and old
explicit proxy fields must remain visible and fail closed; explicit legacy proxy
migration ambiguity is still unresolved. This amendment does not authorize the
experimental legacy transport, global urllib changes, or fallback from a failed,
disabled or missing slot. Explicit legacy/env bindings remain preserved, not
silently converted. The legacy blocker below now applies only to explicit legacy
configuration, not accounts with absent routing configuration.

## Ownership and interfaces
Lead owns coordinator `qoder_egress.py`, account/login lifecycle and core hooks.
Transport worker owns new `qoder_transport.py`, optional `qoder_socks.py` and
transport-only tests. Persistence worker owns new `qoder_proxy_slots.py` and
store-only tests. Workers do not commit; lead serializes the git index.

Store API: `SlotStore(accounts_dir, route_lock=None, fault_hook=None)`, shared
RLock, revision checks, immutable private SlotSnapshot, public metadata allowlist,
OS owner lock, create/update/delete/admit/close. Delete requires complete persisted
account and live login/operation reference inventory. Coordinator holds route lock
before pool and save locks; no network under these locks.

Transport API: frozen RouteOwner(kind, identity, purpose), immutable TransportRoute
with mode, endpoint, admission callback, slot ID/generation and legacy opener
policy. `open_url(request, *, route, owner, timeout=30, follow_redirects=True)`
requires matching explicit owner before DNS. Account/login routes require admission
on every connection; system routes require a classified purpose. Legacy env-only
and cached/global urllib semantics remain distinct; explicit env is dynamic env-only.

## Open architecture decisions — release blocked

The baseline inventory requires at least 30 existing network-bearing lines to
change (13 account JSON, 3 login JSON, 1 login poll, 1 official web, 2 chat
branches, 3 catalog opener/invocation, 1 common JSON opener, 1 clock, and 5
system calls). Pre-DNS validation hooks are additional. Core network changes
were paused for parent architecture reassessment of the 25-line budget.
The parent has now APPROVED a bounded extension for these 30 enumerated
network-bearing lines plus necessary pre-DNS admission hooks. The 25-line
figure is a review trigger, not a correctness cap. UI/storage changes and
pre-DNS hooks are counted separately. Any additional unenumerated network
seams require renewed assessment. This approves implementation scope only,
not inventory completeness or release. Exact paths/functions and before/after
diffs must accompany integration. No coverage will be omitted to fit.

Opaque runtime-info must fail closed before subprocess launch for strict/slot
paths pending audit. Identity/import/panel callers must be mapped; blocked
reasons must remain typed and visible. Preserve stored identity: no replacement
identity generation, account dropping, fingerprint changes or alternate helper
fallback to bypass the block. Unrelated legacy behavior remains unchanged where
safe. Operational impacts and unresolved initialization constraints are release
gates, not isolation waivers.

Legacy urllib compatibility is unresolved. Reconstructing a cached ProxyHandler
mapping is NOT approved as exact compatibility or a release-ready replacement.
The parent rejected that assumption. Experimental transport code must not be
wired as a silent legacy replacement. Required evidence compares OS/env cache
lifetime, bypass, authentication, redirects and custom handlers with baseline.
A dedicated original-opener adapter could preserve semantics with initial
admission, but internal redirects would lack the required per-connection
admission; that exception is NOT approved. Explicit operator migration to env
or new transport is another alternative, not an automatic migration. No global
opener/socket mutation is allowed. Targeted original-reviewer amendment signoff
is required; final independent implementation review remains a separate gate.

## Release gates
All v2/v3 gates remain required, including Python/platform support, real local fake
HTTP/SOCKS/TLS/SSE tests, fail-closed network observation, persistence crash/stress,
login TTL/generation changes, secret exfiltration, CSRF/CORS/XSS, complete outbound
inventory and URLError review, strict policy toggles, and offline downgrade safety.
Unrun or failing gates are blockers, not implicit waivers. No production restart,
real account/secret access, push, main modification or merge is authorized.
