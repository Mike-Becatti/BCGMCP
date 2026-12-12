# Offline schema-7 account onboarding

This procedure is separate from the historical schema-6 chat migration. It
retains schema 7, raises policy 3 to 4, preserves the original two accounts and
adds exactly three reviewed accounts. Candidate policy and recipient files live
only in ignored protected configuration. Never build this slice from an in-flight
feature tree: use the clean committed baseline archive and its verified image.

Before execution, verify the reviewed policy, recipients and plan digests against
the review record. `onboarding_maintenance.py` checks those inputs again and binds
them into an authenticated maintenance record. Both candidate reviews and the
exact-image synthetic execution rehearsal must be closed before live use.

1. Inspect the actual project, images, activation generation and all writers.
   Stop the app, email worker and reconciler together. No pending/claimed/executing
   delivery or proposal may remain. Retain sidecar, ingress and egress containers,
   all volumes and images. Do not remove orphans or run broad Compose up/down.
2. Mount the complete frozen data/security/delivery/activation volumes read-only
   under `/source/{data,security,delivery,activation}`. Mount old policy 3 as
   `/policy/old.json`, old two-recipient file as `/policy/old-recipients.json`,
   reviewed candidates as `/policy/{candidate.json,recipients.json,plan.json}`.
   Use the already provisioned context, delivery and backup HMAC files read-only;
   no provider, connector or OpenAI secret is needed. Use `--network none`.
3. With the exact **old running image**, mount fresh protected writable scratch
   and backup volumes. Set `HOME_PWA_MAINTENANCE_APPROVED=1` and run
   `python /drill/onboarding_maintenance.py capture`. Mount this helper and its
   unchanged `chat_maintenance.py` dependency read-only. It copies complete
   directories including WAL/SHM into scratch, resolves the signed generation,
   invokes the old image's verified backup, verifies HMAC/digests/integrity for
   all three snapshots, authenticates old policy **and** recipient configuration,
   and verifies frozen source files did not change. Never use immutable SQLite
   against mutable source databases or copy just `.sqlite3` files.
4. With the clean baseline schema-7 image, use those authenticated backups and a
   fresh writable `/rehearsal` volume. Run the helper's `rehearse` command. Require
   unchanged durable row digests/counts, retained old principal/membership/role
   tuples, exactly three approved additions and all existing sessions revoked.
   New private IDs/configuration must never be printed in evidence.
5. Only after execution review closes, mount the actual existing active volumes
   at their normal paths with the original activation marker and already
   provisioned keys. Run `upgrade` with both maintenance approval and
   `HOME_PWA_ONBOARDING_LIVE_APPROVED=1`. The helper refuses generation/data drift,
   seeds the existing active generation and repeats preservation checks. It does
   not fresh-bootstrap, replace the activation pointer or downgrade databases.
6. Publish exactly the reviewed ignored policy/recipient files using the protected
   no-overwrite/staged operator procedure. Reload app, signer, worker and
   reconciler to the same approved schema-7 image/configuration; retain sidecar
   state and fixed-origin egress proxy. Verify health, private HTTPS routing,
   exact five-recipient isolation, expected roles and own-only routine catalogs.
   The Home-only member receives no routine grant. Do not create test emails;
   ordinary mapped users can request their own code through the login page.

If any step fails, keep writers stopped. The authenticated old policy, old
recipient file and coordinated snapshots are the rollback inputs. Restore through
the existing **matching old-image offline sanitation and signed-generation
publication** protocol. Verify the restored complete generation before reloading
old configuration. Never downgrade the upgraded database in place, copy three
DBs sequentially into service paths, or edit `current.json` manually. Recovery
invalidates sessions/challenges; unresolved operations need owner reconciliation.

`run-onboarding-drill.ps1 -SyntheticDisposableEnvironment -OldImage <sha256-id>
-BaselineImage <sha256-id>` exercises capture and rehearsal using public fixture
keys, an existing session and committed WAL, with no production mounts/network.
It retains all disposable evidence volumes/containers. Focused negative tests
cover identity/role/registry/grant drift, recipient omissions, same-count history
rewrites and authenticated configuration tampering.
