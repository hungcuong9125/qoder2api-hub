# Account JSON routing milestone — unreleased

Account._http_json now resolves the live canonical account through
EgressCoordinator.account_route and passes its immutable route plus matching
owner to the common JSON helper. The same route object is used for every JSON
retry and redirect. Admission precedes URL-validator DNS and is repeated by the
transport before connection. Detached/superseded account objects cannot obtain
an ambient/direct escape. Missing binding is Direct, independent of environment
and OS proxy settings. Explicit legacy/env configuration is blocked pending
operator migration; invalid, missing and disabled slots fail closed.

## Approved seam changes

The 13 enumerated account JSON call lines now use self._http_json:
_post_token (device/job refresh and existing-account PAT fallback), _openapi_json
(check-in and campaigns), campaigns, campaign_reward, claim_campaign,
_other_realm_quota_hint, probe_credits_endpoints, _fetch_credits_via_source,
fetch_credits (two calls), fetch_plan, pro_eligibility and pro_claim.
The common opener now selects open_url only when an explicit route/owner is
supplied. The inventory records that implementation branch and the new wrapper;
no unrelated outbound callsite or diagnostic was added or reclassified.

Headers, JSON decoding, HTTPError bodies/status and the existing VPC redirect
handler are retained. follow_redirects=False remains authoritative. Routed
non-idempotent requests are not automatically replayed; typed transport failures
are not retried by the JSON helper. Before retrying an HTTP error, its response
is closed. _openapi_json returns a safe route error without trying alternate
hosts for typed egress/transport failures. Other business-level response and
cache handling remains unchanged. One snapshot covers one JSON invocation;
separate higher-level calls can acquire fresh snapshots. There is no global
socket/opener/environment mutation or network activity under coordinator locks.

## Offline evidence

`python3 -m unittest discover -s tests -p 'test_account_json_routing.py'`
uses real loopback HTTP listeners as two independent forward proxies and a
separately observed direct origin. Concurrent background calls execute actual
account JSON, refresh and quota methods. Tests cover distinct proxy observations,
unchanged signed/authorization headers, 407 without credential disable, refused
proxy connections without origin contact, direct ignoring environment proxies,
pre-DNS rejection, generation changes during retries, no signed redirects,
non-idempotent replay prevention and detached-account rejection.

Existing standalone business tests that patched http_json were adapted to the
canonical-account requirement: credits/shared-quota fixtures register synthetic
accounts; the credit-delta unit test stubs Account._http_json. None of those mocks
is the evidence for routing isolation; real-socket integration tests provide it.

## Remaining release gates

The optional legacy common-helper branch remains solely to stage unmigrated
callers. OAuth poll/userinfo, pre-account PAT exchange/userinfo, official web,
chat/models and system callers have not been migrated in this milestone.
_diag_campaign.py is unchanged and is NOT covered by account routing; do not run
that diagnostic as an account isolation path. Mandatory-route enforcement across
all callers is a subsequent integration gate, not an isolation claim today.
Higher-level multi-request operation snapshots, complete persistence lock audit,
login activation and real probe integration remain subsequent work. Existing
HTTP/SOCKS transport unit tests are separate from this HTTP account integration
proof; this milestone does not claim new end-to-end SOCKS account coverage.
Dashboard preview warnings and unavailable probe are intentionally retained.
No production restart or release approval is authorized by these results.
