# Trello marker provisioning review plan

Status: planning and synthetic tests only. This document grants no provider-write
authority. Confidential expected names, proposed human references, inventory IDs
and the exact board ID are held in ignored protected operational evidence.

## Scope

Use dedicated visibility markers and one assignment marker per approved person.
Visibility is independent of assignment; shared cards may be assigned or
unassigned. Labels avoid requiring a separate paid provider seat for each person.
Runtime authority comes only from canonical stable-ID mappings and grants.
Neither a marker name nor a member display name establishes identity.

Do not retag, rename, move or otherwise edit existing cards during provisioning.
Unmapped labels remain unknown to the task classifier until separately approved
as categories. Unknown/mixed assignment and unknown members remain denied.

## Reviewed operator sequence

1. Confirm the exact stable board ID against the locked configured board before
   reading the board's label/member inventory. Reject closed or different boards.
2. Freeze the private proposed specs and inventory in an ignored owner/SYSTEM-only
   directory. Verify each file's protected ACL and read-only attribute. The
   `marker_evidence` CLI performs GETs only and prints only counts.
3. Review the proposed unique exact marker names, subject references and technical
   plan. `plan_marker_labels` rejects duplicate normalized spec names, duplicate
   provider names, foreign-board labels, and any same-name existing label whose
   exact ID has not been explicitly approved. No adoption by name.
4. After review closure and scoped authorization, re-read the exact board and
   inventory. If the reviewed facts differ, stop for reconciliation before POST.
5. Create each missing marker in one `POST /labels` provider operation with exactly
   `name=<approved exact name>`, `color=blue`, and `idBoard=<expected stable ID>`.
   Blue is presentation only and never participates in authority. These are the
   required parameters in the [official label API](https://developer.atlassian.com/cloud/trello/rest/api-group-labels/),
   checked December 12, 2026. Validate the returned stable ID, board and name, then
   GET that exact label ID and verify again. Store a validated `MarkerReceipt`.
6. A timeout, lost response or missing/conflicting result is ambiguous. Do not
   automatically retry creation or infer cleanup authority from a name search.
   Reconciliation must establish the exact created identity first.
7. On rerun, pass only explicit previously approved IDs or validated receipts as
   `approved_existing_ids`. A matching name without that ID remains a collision.
   A renamed/missing approved ID stops the plan; no repair or overwrite is implied.
8. Identity binds verified marker IDs to the approved canonical principals and
   sharing scopes in a separately approved policy version. Preserve existing
   markers and do not migrate old cards automatically.

There is deliberately no provider POST function in the planning module or evidence
CLI. `marker_executor` contains the separately reviewed operator dispatch path;
its presence does not authorize a live invocation.
Test artifacts may be mutated/cleaned only by exact IDs validated and recorded in
that test run, never by prefix/name search. Production marker IDs are not test
cleanup targets.

## Synthetic coverage

Tests cover fresh plans, exact-ID receipt reruns, unknown existing name collisions,
normalized duplicate names, wrong/closed boards, cross-board inventory, stale
approved identities, ambiguous response/readback, GET-only capture, private output
redaction, ACL-primitive invocation and refusal to overwrite existing evidence.

## Bounded executor

`home_mcp_server.integrations.tasks.marker_executor` requires the exact full board
ID, SHA256 of the protected spec/plan/transport input files, canonical commitment
to the seven approved marker entries, and SHA256 of the executor's own source.
The CLI requires `--execute-reviewed-plan`; it performs no action by default.
The seven roles/keys are exactly two visibility markers and five approved
assignment subjects. Any changed hash, role, entry count, endpoint or parameter
set fails before provider IO. This is an operator setup action, not family UI
confirmation evidence and not a policy/configuration parser.

Transport is fixed to configured-board alias resolution, exact approved-board
label inventory GET, `POST /labels` with exactly name/color/idBoard, and GET of
exact returned or previously verified receipt IDs. No cards, members, keys,
rename/delete, arbitrary paths or names-as-authority are accepted. Preexisting
inventory must still match the reviewed snapshot, excluding only markers already
proven by this journal's receipts. Unrelated inventory changes stop the executor.

The ignored protected journal path is deterministic per stable board under
`apps/family-pwa/data/marker-executor/`. Independent processes use an exclusive
Windows file lock. Each marker's dispatch record is exclusively created, flushed,
fsynced, protected and verified before POST. A verified exact-ID readback creates
a separate immutable protected receipt record. Files are never overwritten.

A dispatch record without a receipt, an ambiguous record, failed readback, or
receipt-persistence failure blocks every automatic rerun. Crashes leave that same
barrier. A known stop before the next dispatch can resume only from verified
receipt IDs; a completed rerun validates all seven exact IDs and creates nothing.
There is no retry/adoption/cleanup bypass or new journal-path flag. Source or
approval drift is rejected. Durable file/ACL operations must succeed before an
effect; this does not provide a provider-side transaction or protect against a
privileged owner deliberately changing trusted local security state.

Executor tests use synthetic providers only. They cover review hashes and all
seven roles, transport allowlisting, exact-ID reruns, pre-dispatch persistence
failure, lost responses, process interruption, post-write receipt failure, stale
inventory, tampered receipts, independent-instance Windows locking and protected
input rejection. Live invocation remains held until bounded review closure.
