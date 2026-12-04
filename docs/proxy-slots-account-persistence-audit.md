# Proxy slots: account persistence audit

## Scope and status

Read-only inspection of `qoder_accounts.py`, requested and accepted by the lead. This document records findings and a proposed minimal integration plan, not an implementation or release signoff. Line numbers refer to the inspected version and may move as the lead integrates changes. The lead owns all existing source changes. This documentation task does not change the completed slot store or tests.

The lead independently reran the 11 slot-store tests successfully. Those tests do **not** establish correctness of account persistence, coordinator integration, background saves, or Windows durability. The parent subsequently approved a bounded extension to 30 inventoried network callsites plus separately counted pre-DNS admission hooks. This is implementation scope approval, not release approval; newly discovered callsites require further assessment. Exact compatibility with arbitrary legacy global urllib handlers is separately unresolved; fail-closed handling is not proof of unchanged legacy behavior.

## Findings

1. **`Account.save()` (2210):** sanitizes UID into a filename, uses a fixed `.json.tmp` name, serializes under `_SAVE_LOCK`, and calls `os.replace()`. It lacks file/directory fsync and restrictive file creation. The `_superseded` check is not canonical registry validation. A fixed temporary path can follow a symlink. Calling `resolve()` before checking parent symlinks conceals their presence.
2. **`Account.delete()` (2233):** trusts `self.path`, checks existence, and removes it without coordinator/save locking, path ownership validation, or directory fsync.
3. **`AccountPool.load()` (4370):** clears the live registry before scanning root JSON files, excludes only `settings.json` and `active_realm.json`, follows file symlinks, skips unreadable files, and accepts duplicate UIDs. Its result cannot serve as a complete deletion-reference inventory. Unknown or unreadable persisted accounts must not disappear from reference safety decisions.
4. **`AccountPool.add()` (4405):** publishes a replacement/new account before saving. Persistence failure can leave uncommitted runtime state. Replaced objects are not marked superseded, so an old refresh can overwrite the replacement. Existing route bindings must not be lost during credential reimport.
5. **`AccountPool.remove()` (4427):** deletes then removes the object, but does not tombstone/invalidate it. A background task retaining the old object can recreate its file later.
6. **`set_enabled()` (4739):** changes the live object before durable save. **`set_all_enabled()` (4781)** holds pool lock then saves, mutates live objects first, and can partially commit a batch. Do not claim batch atomicity.
7. **`set_vpc()` (4749):** holds pool lock, then `_SAVE_LOCK`, then calls `replacement.save()`. Adding `ROUTE_LOCK` only inside `save()` creates lock inversion against coordinator paths. `copy.copy(existing)` also copies any future owner/revision/stale markers; replacement handling must be explicit. Its existing persist-before-publish intent needs post-replace reconciliation on uncertain failure.
8. **OAuth final activation (`poll_login()`, around 4997):** holds the pool lock and calls `add()`. This is another outer lock-order hook; merely changing `add()` or `save()` is insufficient. Network polling/userinfo must remain outside these locks.
9. **`import_rows()` (4816):** checks existence before separately calling `add()`. Concurrent insertion can defeat `overwrite=False`; existence/overwrite validation and insertion must be serialized together.
10. **`normalise_import_row()` (5469):** silently sanitizes UIDs and omits route fields. Distinct identities can collapse to one filename. Reimport must preserve committed routing by default; invalid present routing must not silently become absent/legacy.

### Background persistence sites

Direct `Account.save()` calls found in token refresh (2771), campaign codes (3256), campaign blocked state (3410), quota anomaly (3512), check-in stamp (3521), composition credits (3667), credits (3931), and plan (3947). A centralized canonical save hook can cover these. Reject stale objects rather than merging unrelated stale tokens/quota into a newer replacement. These are audit locations, not a guarantee that callers outside this module have been exhaustively checked.

## Minimal durable integration plan

1. Inject the same reentrant `ROUTE_LOCK` into coordinator, store, and account persistence. Lock order is always **ROUTE_LOCK -> owning pool lock -> save lock**. Apply the outer route lock to pool load/add/remove/set-enabled/set-VPC/bulk-enable and final OAuth activation. Audit external callers that may already hold pool/save locks. No network under these locks.
2. Associate accounts with their actual owning pool, not merely global `_ACTIVE_POOL`. Public save/delete validate `pool.get(uid) is self` and reject superseded/deleted identities before serialization. Safe typed failure is preferable to a misleading successful stale save.
3. Ordinary background saves serialize a copied document and overlay coordinator-committed `egress` and `egressRevision`; never trust stale instance fields to change routing. Preserve the distinction between absent legacy fields and invalid present fields. Only an explicit binding transaction may change routing, with expected account/store revision checks.
4. Provide a private coordinator persistence path for unpublished candidates, with an expected-current identity check under the same locks. Avoid a general public bypass flag. Persist the candidate first, then publish it, mark its predecessor superseded, and clear the predecessor's path. Handle copied stale/owner markers deliberately.
5. Use unique same-directory temporary files with restrictive permissions, write/flush/fsync, atomic replace, and directory fsync where supported. Publish memory only after commit. After replace, an error requires reloading the committed document and reconciling canonical state, or blocking the affected UID. Never blindly roll runtime state back to an older document.
6. Deletion validates canonical identity/path, durably unlinks and syncs the directory, then tombstones/removes the object under the route lock. An uncertain deletion must reconcile or block; stale saves must never recreate it.
7. Reimport and credential replacement preserve the existing committed binding unless an explicit validated binding transaction changes it. Serialize overwrite checks with commit. For OAuth/PAT activation, revalidate the pinned login route/generation immediately before durable activation; release references only after the appropriate completion/cancel/expiry outcome.
8. Keep single-resource ordering: persist a slot before binding an account; persist unbinding before deleting a slot. Do not claim cross-file atomicity. Deletion inventory includes disabled persisted accounts plus login/operation references and refuses unknown/unreadable inventory.

## UID, path, permission, and portability requirements

- Sanitization is non-injective (`a/b` and `a_b`); case differences can collide on Windows and common macOS filesystems. Empty UID saves currently generate filenames without fixing the identity. Reject unsafe/noncanonical IDs at every entrypoint, including OAuth, PAT, desktop import, ordinary import, and load. Bound lengths and detect casefold collisions.
- Reserve `egress` and `proxy-slots`, existing system names, and Windows device basenames (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`). Verify a destination's persisted UID matches the intended owner. Require filename/UID correspondence or an explicit locked migration; otherwise saving a loaded account can leave a second stale file.
- Do not silently rename/discard invalid existing records. Expose blocked inventory safely and refuse deletion when completeness is unknown. Classify root JSON against an explicit system-file allowlist. `.egress` is naturally outside a nonrecursive JSON scan but must also be explicitly excluded from static serving/default export/import.
- Validate the root and existing parent chain before resolving paths. Reject symlinks, hardlinks, nonregular targets, foreign ownership, and Windows junction/reparse points. Derive deletion paths from validated ownership rather than trusting arbitrary `account.path`.
- Use restrictive, uniquely created temporary files rather than the fixed `.tmp` path. Protect the account root and enforce exclusive writer ownership: lstat followed by replace alone is not protection against a hostile local user racing directory entries. Use directory-relative descriptors and `O_NOFOLLOW` where available.
- On POSIX, flush/fsync the file before replace and fsync the parent directory after replace/unlink. Permission failures must fail closed.
- Windows requires tested ACL and ownership-lock behavior. Readers or antivirus may make replacement fail. Standard `os.replace()` plus file fsync does not demonstrate POSIX-equivalent directory crash durability. Document the supported Windows durability primitive and verify it on a Windows runner; do not silently claim directory fsync equivalence or substitute permissive chmod behavior.

## Required integration regressions

1. Barrier-controlled old background save versus binding edit: durable `egress`/`egressRevision` cannot regress.
2. Old save versus reimport/VPC replacement: stale identity cannot overwrite canonical credentials, endpoint, or routing.
3. Old save versus deletion: deleted files cannot be resurrected.
4. Concurrent import with `overwrite=False`: the losing import must not replace the newly committed account.
5. Failure before replace leaves prior canonical state intact; failure after replace reconciles durable state or visibly blocks admission. Repeat for deletion and final activation.
6. Disabled persisted accounts, accounts skipped by normal loading, active logins, and open-operation references prevent unsafe slot deletion. Unknown/corrupt/duplicate inventory refuses deletion.
7. UID normalization/casefold collisions, reserved names, empty IDs, mismatched filename identity, symlink temporary/target paths, hardlinks, and Windows reparse paths cannot overwrite another resource.
8. Malformed present routing survives ordinary saves as blocked data; it cannot silently become omitted legacy routing. Credential reimport preserves committed bindings by default.
9. Concurrent account save/bind/delete respects ROUTE_LOCK -> pool -> save order without deadlock. Network work remains outside locks. Include token refresh, quota, campaign/check-in, and plan save paths.
10. Login route change/disable/cancel/expiry races are revalidated at activation and release references correctly. Durable slot-before-bind and unbind-before-delete ordering is crash-tested without claiming multi-file atomicity.
11. POSIX permission/directory durability and Windows ACL/lock/replace behavior are verified on their actual target platforms. Record unsupported or untested guarantees explicitly.

## Handoff

The detailed findings were sent to the lead before this document was requested. The lead implements account persistence separately; this audit is guidance, not evidence that the hooks already exist. No existing sources, store implementation, production state, git index, or commits were modified by this documentation task. Integration regressions above remain required; the isolated slot-store suite does not replace them.
