# Bounded real E2E handoff — NOT RUN

The user authorized one HTTP proxy and one already logged-in account. Only the
orchestrator provisions secrets and runs these commands. No real E2E result is
available. Local synthetic tests are not evidence that this particular proxy or
account works. Never use the live checkout's accounts, settings, logs or port.

## 1. Prepare private, independent state

```sh
cd /Volumes/DataSSD/HomeWork/TOOLS/qoder2api-hub-proxy-complete
export SMOKE="$(mktemp -d /tmp/qoder-proxy-e2e.XXXXXXXX)"
umask 077
mkdir -p "$SMOKE/accounts" "$SMOKE/logs" "$SMOKE/usage" "$SMOKE/home"
export PYTHON="$(command -v python3)"
"$PYTHON" - <<'PY'
import os, pathlib, secrets
p = pathlib.Path(os.environ['SMOKE']) / 'api-key'
p.write_text(secrets.token_urlsafe(32)); p.chmod(0o600)
PY
"$PYTHON" qoder_proxy.py --accounts-dir "$SMOKE/accounts" --set-panel-password
```

Keep the generated directory path in a private operator session. Set a fresh panel
password interactively; do not pass passwords in process arguments or shell history.
The API key above belongs only to this disposable gateway, not the account/proxy.

**Orchestrator provisioning checkpoint:** place exactly one approved account JSON
in `$SMOKE/accounts`, with `enabled:false` and `checkinWhenDisabled:false`. Preserve
its UID, tokens, endpoint realm and stored machine/device identity. Do not copy
production settings, routing policy, scheduler state, or the entire accounts tree.
Do not regenerate identity to evade a runtime-info block. If existing identity
requires companion state, the orchestrator must provision that approved state or
stop. Use a normal public CN/Intl account, not unsupported slot+VPC configuration.
Do not change the source account. Avoid concurrent refresh against the same token
from production; a copied refresh token is not an independent account. Record the
UID and realm in the operator's bash session (not in git):
`export TEST_UID='approved-account-uid' TEST_REALM='cn'` (use `intl` if applicable).
Export `SMOKE` in the API-client terminal too, using the private directory path
created above. Do not leave the example UID unchanged.

## 2. Launch only the isolated process

First confirm port 18790 is free (`lsof -nP -iTCP:18790 -sTCP:LISTEN`). Do not stop
any existing listener; choose another unused port and update every base/origin below.
Run in the foreground, with the fresh password already initialized:

```sh
env -i PATH="$PATH" HOME="$SMOKE/home" \
  API_KEY="$(< "$SMOKE/api-key")" \
  QD_LOG_DIR="$SMOKE/logs" QD_PROXY_USAGE_DIR="$SMOKE/usage" \
  QD_PANEL_ORIGIN=http://127.0.0.1:18790 \
  QD_PROXY_DEFAULT_REALM="$TEST_REALM" QD_SESSION_CACHE=memory \
  QD_CACHE_KEEPALIVE=0 QD_UPDATE_DISABLE=1 QD_QUEUE_MAX_ROUNDS=0 \
  "$PYTHON" qoder_proxy.py --isolated-smoke \
    --host 127.0.0.1 --port 18790 \
    --accounts-dir "$SMOKE/accounts" --usage-dir "$SMOKE/usage" \
    --pid-file "$SMOKE/gateway.pid"
```

`--isolated-smoke` is a bounded acceptance launch mode: it does not start scheduled
check-in, usage-driven quota refresh, quota-limit workers, cache keepalive, startup
model warmup, desktop credential discovery or the upstream clock measurement.
It requires explicit separate account/usage/log paths and loopback. Normal launch
behavior is unchanged. The normal local duplicate-listener check still runs.
Do not enable scheduler/keepalive or use unrelated dashboard actions in this mode.
It is not a sandbox: explicit authenticated endpoints still perform their normal
work. Fresh tokens may still require one lazy account refresh as part of a model
or chat request. Model host alternatives and existing provider behavior mean one
client request is not a guarantee of exactly one upstream packet/request.

Use `curl --noproxy '*' --max-time 3 http://127.0.0.1:18790/healthz` for local
readiness. This is not an upstream request. Open the dashboard on this exact base
URL, authenticate, and confirm the integration-preview warning and sole disabled
account. Do not open live production's dashboard for this test.

## 3. Bind, probe, and make the bounded model/chat requests

Follow `proxy-slots-real-e2e-api.md`. That companion includes exact request bodies,
header authentication, revisions, fixed-target probe, model refresh and one streaming
chat. HTTP proxy credentials and panel passwords are entered via `getpass`, never
placed in request URLs, shell argv, saved response dumps, or this document.

Accept only if the proxy operator observes the intended fixed probe and account
model/chat destinations through the authorized HTTP proxy; account traffic must
not appear on direct origin connections. A 200 model-list response alone is not
proof: `/v1/models` can use the static/cache catalog. Require `ok:true` from the
explicit refresh plus correlated proxy evidence. A successful SSE must include a
normal terminal event; HTTP 200 alone is not enough. Record only redacted status,
time, selected model, slot/account identifiers and proxy observations.

If a slot/identity/transport problem occurs, stop rather than switching to Direct,
reimporting credentials, creating an identity, repeating paid chat, or weakening TLS.
One negative model-refresh check after slot disable is permitted as described in
the companion. Do not run an additional successful chat automatically.

## 4. Stop and retain safe evidence

Disable the test account in the isolated manager, then Ctrl-C the foreground
isolated instance. Never use broad stop scripts or killall. Confirm only port 18790
closed. Retain redacted evidence; private account/slot/token files remain secrets.
Do not paste them into a report, commit them, or copy mutated isolated credentials
back to production. The orchestrator decides secure retention/removal and handles
any account refresh-token lifecycle impact. Production is not restarted or modified.

Current evidence: synthetic launch tests execute main() using empty temporary state
and a local socket while rejecting background threads, desktop discovery and clock
requests. Synthetic handler/core/transport tests remain separate from real acceptance.
