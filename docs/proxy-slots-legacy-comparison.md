# Transport legacy comparison — release-blocking evidence

Status: experimental evidence only; **not approved legacy compatibility**. Parent rejected reconstructed proxy mapping as a replacement for original urllib behavior. `open_url` rejects `legacy` + `legacy_policy='urllib'` with `legacy_compatibility_unapproved` unless explicitly passed `experimental_legacy=True`. Core/production callers must not pass this experimental flag. Existing core transport remains lead-owned.

## Reproduction

Run `python3 -m unittest discover -s tests -p 'test_transport*worker.py' -v`.

Local result: 15 tests pass on installed Python 3.13, 3.14 and 3.15. Python 3.9, 3.10, 3.11 and 3.12 are not installed here; these remain declared-support release gaps. Test certificates are generated temporarily with local OpenSSL. No external destination or real account secret is used.

`tests/test_transport_legacy_comparison_worker.py` compares original `urllib.request.urlopen` against the experimental transport using local fake HTTP proxies and origins:

| Property | Evidence / difference |
|---|---|
| Existing standard global cached proxy map | Both use the installed opener's existing mapping rather than freshly reading env/OS configuration. |
| First-use cache lifetime | Experimental use with no global opener caches a private standard opener without installing it. A later original urlopen initializes its own global opener using newer configuration. Test observes requests at two distinct proxies. This is a concrete compatibility divergence. |
| OS/environment discovery | Standard `getproxies` discovery is mocked with two distinct mappings to reproduce cache lifetime deterministically. Native macOS/Windows settings were not changed or exhaustively validated. |
| Bypass | With the same existing proxy map, tests exercise `proxy_bypass` true/false and observe matching origin/proxy selection. This is not proof for every native OS bypass pattern. |
| Encoded proxy credentials | Original and experimental send matching Basic auth for URL-encoded username/password in the cached mapping. Slot transport uses separate typed credential fields instead of URL credentials. |
| Redirects | Original follows a two-connection redirect with only one admission in a naive outer wrapper. Experimental calls admission twice. The reproduction does not install or mutate handlers in transport code. |
| Custom handlers | Original custom no-redirect handler returns HTTP 302. Experimental transport rejects its custom opener before network with `legacy_opener_unsupported`, rather than silently discarding it. Other custom handlers are not claimed compatible. |

Test-only monkeypatches are scoped fixtures and restore original process state. Production transport never calls `install_opener`, changes the global opener, changes environment variables, or monkeypatches socket/urllib.

## Original-opener adapter investigation

A thin adapter can validate route/owner and invoke admission once, then call the original `urllib.request.urlopen`. It preserves original global opener cache, OS discovery, custom handlers, authentication handlers and their own redirect behavior. However, redirects and handler-driven retry/auth exchanges happen inside the original opener. An outer wrapper cannot observe and admit each new connection, nor reliably run the requested redirect/URL validator on each hop. The comparison test demonstrates two origin connections for one admission.

That adapter is **not implemented as an approved transport exception**. Approving initial-admission-only would amend v3; it requires original design reviewers and parent authorization. Shared handler mutation would introduce cross-request routing/policy races and is not an acceptable workaround. Arbitrary installed custom handlers can perform their own network operations, so even cloning a handler graph is not a general enforcement proof.

## Bounded alternatives for reviewers

1. Keep original legacy urllib seams unchanged and explicitly block feature release/integration until reviewers resolve their admission contract. Do not label the experimental reconstruction compatible.
2. Authorize an explicit initial-admission-only legacy adapter with precise limitations. This is a design exception, not an implementation detail, and is currently unapproved.
3. Require operator-previewed, explicit migration of affected bindings to `env`, `direct`, or `slot`. `env` dynamically reads environment-only configuration; it does not preserve OS/global urllib semantics. Never silently remap absent legacy fields.

## Independent transport evidence and remaining limits

`tests/test_transport_worker.py` exercises HTTP forward proxy, successful HTTP CONNECT with verified TLS, successful socks5 and socks5h TLS tunnels, local versus remote target DNS, SOCKS auth, IPv6 target wire encoding and actual IPv6 proxy listeners, streaming event lines, redirect re-admission/denial, certificate rejection, 407, timeout, failed proxy with zero origin requests, slot NO_PROXY bypass prevention, and missing/mismatched/revoked routes before DNS. There is no retry, direct fallback, pooling, or global monkeypatch.

A connection deadline watchdog now covers SOCKS/CONNECT/TLS handshake and origin headers/body; each streaming read also checks the shared deadline. Blocking OS `getaddrinfo` is not cancellable by this stdlib implementation. This limitation must not be represented as an absolute wall-clock DNS deadline guarantee. HTTP-proxy Basic authentication is unencrypted on the proxy leg. Native OS policy behavior, the full Python 3.9+ matrix, Windows behavior, and full core lifecycle integration remain unverified here.
