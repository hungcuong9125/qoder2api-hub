# Proxy slots: login and probe integration milestone

Status: integrated local preview, **not release approved**. This record supersedes
older milestone statements that gateway login and probes are unavailable. Earlier
UI/core milestone documents describe intermediate states, not the current feature.

## Implemented

- Dashboard OAuth/PAT forms select Direct or an enabled HTTP/SOCKS5/SOCKS5H slot
  before submitting. Missing choice is Direct, independent of environment proxies.
- Gateway starts a typed login route before polling/exchange. Poll and userinfo use
  that snapshot with admission before URL validation/DNS and every connection.
  OAuth/PAT requests do not follow redirects. PAT POST is not automatically replayed.
- Activation revalidates generation, expiry, cancellation and saved account binding
  under route-lock then pool-lock. Conflicting existing bindings reject activation;
  reimport does not silently replace the committed account route. Matching bindings
  are preserved. Even an existing implicit Direct account must use Direct on
  reimport; change its saved binding explicitly before reimporting through a slot.
- Cancellation, terminal failure and successful activation release login references.
  Slot disable/edit and expiry prevent later admissions. Already-admitted requests
  may finish; this is not an emergency stream cutoff.
- Admin probe sends credential-free HEAD to exactly https://www.qoder.com/ through
  the selected slot, no redirects, ten-second timeout. Proxy authentication remains
  in the transport endpoint, not origin headers. Results contain only reachability
  and safe codes; probe bodies/errors are not exposed. The cached admin instance
  retains its five-second rate/concurrency guard across handler requests.
- Account common JSON helper now requires explicit route and owner before DNS.
  `_diag_campaign.py` is unchanged and intentionally fails closed at that helper.
- The six approved system call lines (clock, update check, health probe, updater
  metadata/download and agent-provider models) use a classified `system_open` seam.
  It deliberately retains their original urllib/env behavior, separate from account
  and login transport. It is not an account compatibility fallback.

## Evidence and reproduction

From the isolated worktree, all the following completed successfully:

```
python3 -m unittest discover -s tests -p test_login_egress_routing.py
python3 -m unittest discover -s tests -p test_proxy_probe_integration.py
python3 -m unittest discover -s tests -p test_core_egress_routing.py
python3 -m unittest discover -s tests -p test_account_json_routing.py
python3 -m unittest discover -s tests -p 'test_transport*.py'
python3 -m unittest discover -s tests -p 'test_egress*.py'
python3 -m unittest discover -s tests -p 'test_proxy_slot*.py'
python3 -m unittest discover -s tests -p test_local_backup_snapshot.py
python3 tests/_test_proxy_slots_gateway.py
node tests/_test_proxy_slots_ui.js
python3 tests/_test_account_vpc.py
node tests/_test_account_vpc_panel.js
python3 tests/_test_auth_matrix.py
python3 tests/_test_panel_secure_defaults.py
python3 tests/_test_panel_session_persist.py
python3 tests/_test_official_web.py
python3 tests/_test_issue162_stream_transport.py
python3 tests/_test_account_checkin_status.py
python3 tests/_test_credits_refresh.py
python3 tests/_test_shared_quota_only.py
python3 tests/_test_quota_guard.py
python3 tests/_test_quota_envelope.py
python3 tests/_test_campaign_copy.py
python3 tests/_test_proxy_invariant.py
env no_proxy=fixture.invalid NO_PROXY=fixture.invalid python3 tests/_test_proxy_policy.py
python3 scripts/check_egress_inventory.py
git diff --check
```

Login tests: 8; probe policy tests: 4; core: 9; account JSON: 8; transport: 15;
egress: 22; slot storage/admin: 19; local backup: 5. Gateway checks: 22;
VPC checks: 81; VPC dashboard checks: 39. Inventory: 70 calls, zero unclassified.
The new probe policy tests replace transport with a synthetic response; they do
not contact the public destination. Login and core tests use loopback fake
origins/proxies with synthetic credentials. No real account verification occurred.

## Dashboard verification on a disposable deployment

1. Sign in with an initialized panel password. Open Accounts, then Proxy Slots.
   The manager keeps an integration-preview/release-review warning visible.
2. Create a slot, select HTTP/SOCKS5/SOCKS5H, host and port. For authentication,
   choose Replace and enter synthetic test credentials. Saved responses never return
   credentials; changing endpoint requires confirmation and appropriate auth action.
3. Select a synthetic account, choose Direct or a slot, and bind. Refresh to verify
   the persisted revision. Stale revisions must reject instead of overwriting.
4. Use Test connection only when authorized to contact the fixed public destination.
   Reachability is not account validity, IP uniqueness or a privacy guarantee.
5. Open OAuth/PAT and choose the route before starting. Browser OAuth approval uses
   the browser connection, not the gateway slot. Do not use real accounts for review.
6. Against synthetic fixtures, disable/edit the slot during login. A subsequent poll
   or activation must fail; restart explicitly. Try reimport with a conflicting
   binding: it must reject and leave the existing account binding unchanged.
7. Confirm no panel token/API-key-only/query-token access, hostile Origin access,
   private-directory static access or secret echo. Remote browser deployments need
   an explicitly configured trusted `QD_PANEL_ORIGIN` per the UI preview document.

## Remaining limitations and approval boundaries

- Independent review, declared Python/platform matrix, Windows ACL validation and
  downgrade/quarantine proof remain release gates. Local results are not matrix proof.
- Opaque runtime-info remains subject to the existing strict/slot block and audit;
  this change does not authorize bypass or claim OS-enforced process-wide isolation.
- Explicit legacy/env migration compatibility is not approved as account transport.
  Do not silently replace an explicit legacy route with Direct.
- Diagnostic `_diag_campaign.py` cannot currently call the common helper. Restoring
  it requires approval for that specific extra caller, with explicit canonical
  account ownership, admission and tests; no bypass or edit was made here.
- New probe transport is a dedicated fixed-destination management operation, not a
  change to an extra legacy account caller. Its inventory classification is system.
- Tests verify controlled handlers/core routes and loopback transport. They do not
  constitute a production canary or a guarantee of unique/stable proxy exit IPs.
- No service restart, merge, push, real-account request or child-agent work occurred.
