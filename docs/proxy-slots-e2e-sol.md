# Offline slot-to-core HTTP harness

Run from the repository root, in its own Python process:

```sh
python3 tests/test_proxy_slots_e2e_sol.py -v
python3 -m py_compile tests/test_proxy_slots_e2e_sol.py
```

Observed result: **4 tests passed**, 4.597 seconds; syntax compilation passed.
Follow-up combined discovery also passed **94 tests in 42.677 seconds**:

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

The independently observed pair of `502 empty upstream stream` failures matched
an intermediate fixture version that sent raw OpenAI chunks. The completed
fixture wraps each chunk as `{"statusCodeValue":200,"body":"<JSON chunk>"}`
and ends with `{"body":"[DONE]"}`, matching production `iter_inner_sse` and
the existing HTTP stream fixture in `tests/_test_session_output_http.py`.
Both previously failing cases now pass standalone and in full discovery.
HTTP 200, `offline-ok`, and `[DONE]` success assertions remain intact; no
production behavior was changed or bypassed in stream decoding.
No production files or existing tests were edited.

## Exercised integration

The real `qoder_proxy.Handler` runs on an ephemeral loopback HTTP server. Tests
create a slot through `POST /api/proxy-slots`, bind a synthetic account through
`POST /api/proxy-slots/bind`, then call `/v1/models` and streaming
`/v1/chat/completions` over HTTP. Actual `read_dynamic_models`, `open_upstream`,
egress snapshots, slot persistence, and transport remain in use.

- **Slot routing:** models and chat hit a fake HTTP proxy, with absolute-form
  request targets. The separate fake direct origin sees zero requests, even
  with `NO_PROXY=*`.
- **Direct:** bind slot first, then explicitly rebind Direct. Environment proxy
  variables cannot divert either models or chat from the fake direct origin.
- **Failed proxy:** fake proxy returns HTTP 407. Models return HTTP 200 with an
  empty dynamic list; chat returns an HTTP error. Exactly two failed proxy
  requests occur, zero direct-origin requests occur, and the account remains
  enabled and slot-bound. This is an expected negative-path success, not an
  integration failure.
- **Auth:** missing panel session and API-key-only panel access return 401;
  hostile Origin with a valid panel session returns 403; wrong API credentials
  on models/chat return 401. Rejected requests produce no origin/proxy traffic.

## Isolation and intentional fixture seams

All accounts, slot storage, logs, and usage use temporary directories. Accounts
and tokens are synthetic. The harness does not invoke application `main()` or
restart services. Socket lookup/connect guards reject non-loopback destinations
during cases. Servers and storage are closed with an ExitStack.

Fixtures replace signing, request-body construction, gateway candidates,
scheduler selection, model resolution/precheck, and catalog caching. Public URL
validation is allowed to accept local fixture endpoints. `fetch_models` delegates
to the real dynamic discovery function rather than the production cache/fallback
catalog. Successful chat can perform an additional model lookup; assertions
require exactly one chat POST and at least one models GET rather than assuming
exactly two total requests. The upstream emits Qoder SSE envelopes containing
OpenAI chunks; production unwrapping and response streaming are retained.

The fake HTTP proxy terminates requests and returns fixture bodies; it is not a
forwarding/CONNECT/SOCKS proxy. These tests do not certify real proxy credentials,
TLS tunnels, SOCKS handshakes, real provider signing, scheduler failover, the
production catalog cache policy, browser UI behavior, or live provider access.
Standalone execution is simplest because bootstrap sets process-level
module/environment configuration. Combined `test_*.py` discovery was also
explicitly verified successfully; arbitrary import orders are not certified.

## API findings and failure classification

No missing production seam was found for this scope. Create requires
`authAction: "clear"` for an unauthenticated slot. Binding can replace the
in-memory account object, so scheduler fixtures fetch the current pool account
instead of retaining a stale pre-bind reference.

Initial development runs failed due to harness assumptions: missing authAction,
a stale account reference, raw OpenAI SSE instead of Qoder envelopes, and an
extra model lookup. These fixture issues were corrected only in the new test.
The final run has no failing or skipped tests. The embedded-catalog warning is
nonfatal and does not indicate an internet request or incomplete slot integration.
This is implementation-support evidence, not an independent final review.
