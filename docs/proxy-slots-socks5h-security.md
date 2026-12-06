# SOCKS5H destination validation and upgrade warning

## Upgrade warning: absent routing means Direct

**User-approved behavior: an account or gateway login with no routing configuration
uses Direct, ignoring environment and OS proxies.** This differs from the original
ambient-proxy behavior. Before enabling upgraded accounts, explicitly bind a slot
where proxy egress is required. Do not rely on HTTP_PROXY, HTTPS_PROXY or OS settings
to route account traffic. Explicit invalid/legacy bindings remain blocked; they
are not silently reset. A failed or disabled slot never falls back to Direct.
This amendment is intentional and was not reversed by the security fix.

## SOCKS5H trust boundary

Account/login URL validation now uses `qoder_egress.validate_route_url`, shared by
JSON (including redirect destinations), chat, model discovery, OAuth poll and
userinfo, PAT exchange/userinfo, and official-web requests. Admission and explicit
owner validation occur first. For a SOCKS5H slot, destination names are NOT sent
to the local resolver. Proxy endpoint resolution is still permitted and necessary.
SOCKS5 retains local target DNS; Direct and HTTP-slot validation retain the existing
public-address checks.

Remote DNS cannot enforce a local public-IP check on the proxy's eventual answer.
Consequently this is a **closed service-name policy**, not arbitrary-URL SSRF
protection. The allowed hosts are exactly:

- openapi.qoder.com.cn, gateway.qoder.com.cn, qoder.com.cn
- openapi.qoder.sh, api1.qoder.sh, api2.qoder.sh, api3.qoder.sh
- center.qoder.sh, qoder.com

No suffix/wildcard matching, imported domains or environment endpoint overrides
expand this list. IP literals (including public IPs), localhost, alternate numeric
IP representations, unknown hosts, userinfo, control characters, backslashes,
fragments and nonstandard ports are rejected before DNS/socket work. Only HTTP
and HTTPS with their corresponding default port are supported. Built-in production
endpoints remain HTTPS with certificate verification unchanged; this patch does
not rewrite HTTPS to HTTP. Local tests deliberately use HTTP with synthetic data.
Custom endpoints using unlisted names or nonstandard ports are unavailable through
SOCKS5H. VPC + slot remains unsupported and rejected before network work.

The operator must trust the chosen proxy and its resolver. They can map even an
allowed service name to a private IP; the gateway cannot observe or verify that
remote mapping. HTTPS certificate verification remains an additional protection,
not proof that the remote destination address is public. There is no assertion of
OS-wide isolation, DNSSEC, stable exit IP, or arbitrary-URL SSRF safety here.

## Redirects and errors

Unsigned JSON requests that permit redirects reapply the same policy on every new
URL and re-admit the original snapshot before any new connection. Allowed redirects
continue using remote DNS; rejected targets or disabled/stale slots cannot open a
second connection. Signed JSON, chat, models, login and official-web no-redirect
policies remain in effect. A chat redirect regression also exposed a bare `raise`
outside an active exception handler; it now raises the saved HTTPError rather than
an unrelated RuntimeError. No new network seam was added.

## Offline verification

`python3 -m unittest discover -s tests -p test_socks5h_core_dns.py` runs eight tests
against loopback fake SOCKS and HTTP servers. The resolver hook raises for every
origin name; only the fake proxy name and numeric loopback fixture relay are
allowed. Tests exercise real account JSON, model discovery, streaming chat,
official web, OAuth poll/userinfo and PAT exchange/userinfo. SOCKS handshakes must
carry domain addresses (ATYP 3), proxy-name resolution must occur, and origin DNS
lookups must stay at zero. Tests cover malicious literals, suffix confusion,
allowed/disallowed redirects, signed no-redirect behavior and slot disable during
a redirect. No production credentials or live endpoints are used.

Additional regressions: test_core_egress_routing.py, test_account_json_routing.py,
test_login_egress_routing.py, test_transport*.py, test_egress*.py,
_test_account_vpc.py, _test_official_web.py, _test_issue162_stream_transport.py,
_test_proxy_slots_gateway.py and _test_proxy_slots_ui.js. Real-account E2E,
independent review and platform release gates remain separate and pending.
