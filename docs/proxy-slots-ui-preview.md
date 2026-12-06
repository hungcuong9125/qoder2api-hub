# Proxy Slots configuration preview

This milestone exposes storage administration, NOT outbound traffic enforcement.
Saved Direct/slot bindings do not yet control account traffic. Do not use this
preview as an isolation boundary. OAuth/PAT routing and probes are unavailable.

## Dashboard workflow

1. Use an isolated development instance with synthetic accounts; sign into the panel.
2. Open Accounts, then **Manage Proxy Slots / account bindings**.
3. Create a slot using HTTP, SOCKS5, or SOCKS5H and an endpoint without credentials.
   Credential fields are write-only; edit offers preserve, replace and clear.
4. Select an account, choose Direct or a slot, and click Bind account. Revisions
   are loaded automatically; concurrent stale changes are rejected. Refresh to retry.
5. Edit, enable/disable, or delete slots. Referenced slots cannot be deleted.
   Test is explicitly disabled in this milestone.

The manager is inline, not a new modal. Names are rendered with textContent.
Passwords are cleared before awaiting saves. Errors use generic safe text; slot
metadata and account route revisions are returned, never account tokens or slot auth.

## Authentication and deployment

`/api/proxy-slots` and child endpoints require the existing header-only panel
session for all methods. API keys and query tokens are not accepted. No CORS
headers are emitted, including errors and OPTIONS. Bodies are bounded to 16 KiB.
An Origin header must match the trusted panel origin. For remote panels or TLS
reverse proxies, set `QD_PANEL_ORIGIN=https://panel.example` to the exact browser
origin (no path). Do not derive it from user-supplied Host/Forwarded headers.
Loopback access defaults to localhost/127.0.0.1/[::1] HTTP origins at the listener
port; header-authenticated non-browser clients may omit Origin.

Only the literal `/proxy-slots.js` asset path is served, without directory serving.
Dockerfile includes the existing foundation modules, gateway adapter and asset.
The live checkout's separate Dockerfile modification is not altered.

## Verification and known limits

- `python3 tests/_test_proxy_slots_gateway.py`: actual HTTP Handler, temporary
  account/store/session, auth/origin/CORS, CRUD/bind conflicts, redaction, static
  asset and dashboard hooks. No upstream requests.
- `node tests/_test_proxy_slots_ui.js`: mounted JS with a small DOM fixture,
  preview warning, safe rendering, revision-bearing Direct/slot binding, failures
  and secret clearing. This is not a full browser visual/accessibility test.
- `python3 -m unittest discover -s tests -p 'test_proxy_slots_admin.py'`
- `node tests/_test_admin_dashboard.js`
- `python3 scripts/check_egress_inventory.py`

The baseline local backup ownership regression is now fixed: backup captures
persisted account files under ROUTE_LOCK -> pool lock -> save lock, reusing a
live matching owner without replacing/reloading the pool. Offline capture still
acquires and releases exclusive SlotStore ownership; another owner fails closed.
`tests/_test_panel_secure_defaults.py` now passes all 66 checks. Five dedicated
`test_local_backup_snapshot.py` tests cover owner reuse/release, unrelated owner
rejection, corrupt account records and exclusion of slot authentication secrets.
Core outbound routing remains unimplemented; this remains a configuration preview.

No core outbound network seam or diagnostic caller was changed. No production
restart, Docker build, real account traffic test or full browser test was performed.
