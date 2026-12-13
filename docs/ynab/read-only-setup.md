# Owner-only YNAB setup handoff

Source reviewed on December 13, 2026: BCGMCP, GitHub default branch `main`,
commit `3f0a31aeb7e8204caf60f0bc7e7c188c2e928292`. This is a source/setup
handoff, not a deployment or current-account verification. No private settings,
credential files, scope values, or financial records were inspected for it.

## Inputs you must confirm privately

| Input | Required decision or value | Current boundary |
|---|---|---|
| Source account | Your own YNAB account that can access the intended plan | No service-account creation, other person's PAT, or automatic account selection |
| Plan | The approved **My Budget**, identified by its concrete plan ID | One configured ID; a matching display name alone is insufficient |
| Credential source | An owner-protected process environment or local credential file | Never shared with the family runtime, client/browser configuration, or this document |
| Launch context | Owner's local stdio process and trusted MCP client | Separate from family login, family PWA, and family deployment |
| Live acceptance | Owner's explicit consent for specified reads and the destination of returned financial data | Required separately; this document does not authorize live calls |

The code reads the lock from `ynab-scope.json`, or a trusted
`HOME_MCP_YNAB_SCOPE_FILE` override. It validates a concrete ID and matches returned
plan IDs; it does not prove offline that an ID belongs to the account owner or that its name is
My Budget. You must confirm that mapping privately using your own account. Do not
discover it by listing all plans through an unrelated token or trying other accounts.
The lock's existing contents were not read for this handoff. No lock change is
requested. A missing/invalid lock fails closed before tools are served.

## Authentication and permissions actually used

The active connector sends a bearer credential to YNAB's HTTPS API. YNAB describes
PATs as individual account-owner credentials and documents OAuth `read-only` as a
separate authorization scope. See [Personal Access Tokens](https://api.ynab.com/#personal-access-tokens)
and [OAuth read-only scope](https://api.ynab.com/#read-only-scope).

Home MCP currently loads the credential as `YNAB_PAT`; it does not request OAuth
consent, inspect an upstream grant, or establish that this PAT has read-only or
single-plan provider permissions. Treat it as potentially broader than this client.
The enforced restriction here is the client's fixed GET-only route allowlist plus
the exact local plan lock. A compromised token used outside this client is not
contained by those local restrictions. The YNAB API includes mutation endpoints;
read-only local code does not remove them from the provider. See [API usage](https://api.ynab.com/#usage).

The official hosted YNAB MCP is a different connection with its own permission
selection ([official MCP connections](https://api.ynab.com/#mcp-server)). This code
does not use that connection. Its `official` backend is disabled under the plan
lock. No OAuth application, callback, client secret, browser consent flow, or new
account is needed for the current local connector; none is proposed here.

## Manual preparation and owner launch

1. Confirm the account and existing approved plan-ID lock privately. Stop if the
   intended plan or account differs; credential replacement must not silently
   become an account/budget switch.
2. If no suitable owner credential exists, leave setup pending for the account owner to obtain
   one through YNAB's supported account settings. This handoff neither creates a
   token nor asks you to disclose it to an agent. Do not create a new account or
   token just to run the offline checks below.
3. Provision the value privately into **one** supported owner source:
   an owner-process `YNAB_PAT` environment variable, or `config/ynab/.env` with the
   `YNAB_PAT` key. Use an owner-controlled secret-entry mechanism or protected local
   editor, not a token-in-command-line example, chat, screenshot, browser/PWA form,
   repository file, shell transcript, or shared MCP launch configuration.
4. Protect the source with the host's owner-only access controls and keep it out of
   family subprocesses and shared backups. The local file is plaintext and ignored
   by Git; ignoring it does not encrypt it or enforce an ACL. This connector has no
   secret-store adapter, encrypted storage, or ACL-provisioning step. Verify host
   protection manually before provisioning; do not assume it is implemented here.
5. Check source precedence privately: a present process `YNAB_PAT` takes precedence
   over the file, even if blank. An empty/invalid value fails startup rather than
   falling back. The shared root `.env` is not a supported YNAB PAT source.
   Do not run the legacy migration helper as a readiness check.
6. Use the existing local launcher/MCP registration in an **owner** context.
   `run.ps1` supplies `HOME_MCP_PROFILE=owner` when omitted. Direct
   `python -m home_mcp_server` requires an explicit `HOME_MCP_PROFILE=owner`.
   The active backend is `direct`; `local-api` is a compatibility alias for the
   same in-process client, not a loopback gateway. Keep synthetic/test endpoint
   settings out of a real owner launch. A new worker must be started after a
   credential change; an already-running worker keeps its loaded credential.

These are future owner-operated setup steps, not actions performed by this
documentation task. Normal owner startup validates local settings and scope but
does not itself prove network access. The client uses the fixed production API
URL, rejects redirects, and has no separate gateway or public listener. Its finite
timeout defaults to 30 seconds and must be greater than zero and at most 120.

## Exact owner tool surface

| Tool | Read performed |
|---|---|
| `ynab_list_plans` | Only the configured plan, projected to summary metadata; it does not request the broad plans list |
| `ynab_list_categories` | Category groups/categories for the same locked plan |
| `ynab_get_month_summary` | Totals and category Available values for that plan and `current` or `YYYY-MM-01` |

Omitted plan arguments and compatibility aliases resolve to the concrete lock;
other IDs and arbitrary routes are rejected locally. Signed integer milliunits
remain signed, including negative Available balances. The month summary formats
them to three decimal places; see [response contract](response-contract.md).
YNAB defines a milliunit as one thousandth of a currency unit
([number formats](https://api.ynab.com/#numbers)).

No YNAB transaction/category writes, delete, account switch, token creation,
refresh, or revocation tool exists in this owner surface. Other integrations'
write settings do not grant YNAB writes. `HOME_MCP_YNAB_ACCESS` is not an upstream
PAT permission grant or a way to expand these three implemented reads.

Personal finance remains strictly absent from the **family** runtime, including
for a family administrator. Family startup follows the security-runtime path,
does not initialize the owner YNAB connector or load its PAT/scope, and rejects
YNAB tool registrations and descriptors. Do not copy the owner credential into
family configuration or use the owner profile to bypass family permissions.
Family sharing/financial grants are not implemented or authorized by this handoff.

## Offline readiness you can review

Review the source revision and the committed public fake tests first. From the
repository root, this existing explicit module is the credential-free check:

```powershell
python -B -W error -m unittest tests.integrations.ynab.test_response_contract -v
```

It uses dummy settings and a mocked lock/transport, blocks configuration reads and
socket connections in its owner-entry-point exercise, and checks protocol-error
redaction, non-finite JSON rejection, exact signed amounts, the read-only catalog,
cross-plan/write-tool denial, and continued stdio service. It does not validate
your actual credential or configured plan. Do not substitute root test discovery,
a migration, a setup form, the live verification helper, or a real tool call.
No test or project runtime was executed during this documentation-only task.

Keep these states distinct:

| State | Evidence required |
|---|---|
| Configured | You confirm a protected credential source, approved concrete plan lock, and owner launch settings; not inspected here |
| Offline ready | Synthetic checks pass against the exact selected source; not a provider connection |
| Connected | An expressly approved read succeeds from the intended running owner process |
| Verified | That process/revision, account/plan mapping, three-tool restriction, and accepted read results are recorded together |

Historical successful reads do not establish any of these states for a newly
deployed revision or newly rotated token. The reviewed branch is not evidence of
what is currently deployed or loaded in an existing Codex worker.

## Future live acceptance: separate consent required

Before any live call, you must identify the owner context, approve the source and
running worker to be tested, confirm My Budget's pinned identity privately, and
approve the exact read set and where financial output may appear. Account/key
work remains your manual responsibility. Do not attach production settings to a
synthetic check or start an authorization flow as a test fallback.

After that approval, the acceptance sequence is: inspect only the YNAB catalog
for exactly the three tools above and locked plan schemas; read the single plan;
then read categories and one approved month. Confirm the plan identity privately
and signed Available formatting without publishing financial payloads. Scope
negative checks can use a public fake ID to confirm local rejection; do not probe
other real plans, perform writes, or test the token against provider mutation routes.
Refresh/relaunch the owner worker when needed before attributing results to new
source. Record source/worker evidence and pass/fail flags rather than rows or secrets.

## Failures, rotation, and unfinished work

HTTP failures retain only a sanitized status code; protocol/network failures use
a generic unavailable message. Invalid JSON/non-finite numbers fail closed.
Sensitive response details and protocol exception chains are suppressed, and the
PAT is excluded from settings representations. Successful tool results still
contain real financial data: error redaction is not successful-payload anonymization.

An authorization failure is not permission to create another token/account or
change the plan lock. Stop and have the account owner check the intended account, token status,
and provider access privately. No automatic retry, token refresh, credential
rotation, provider revocation, or account fallback is implemented in this client.

YNAB says PATs do not expire automatically and can be revoked in Developer
Settings ([PAT lifecycle](https://api.ynab.com/#personal-access-tokens)). For a
suspected exposure, you should revoke the affected token promptly and stop the
owner worker; removing a local file alone does not revoke provider access. For
routine replacement, you privately provision the replacement source, replace
the worker, separately authorize acceptance, and revoke the obsolete token.
Recheck environment precedence so an old inherited value is not reused. Provider
revocation and replacement are manual, not Home MCP features.

Account/budget switching, shared financial authorization, automated secret
management and writes remain outside this setup. A different account or budget
needs a separate approved scope/configuration change and new acceptance; there is
no interactive switcher or automatic enrollment. This document adds no grants,
roles, accounts, keys, code, configuration, or activation.

## Source evidence and limits

The implementation statements were checked against committed
`home_mcp_server/integrations/ynab/client.py`, `scope.py`, the selected startup/tool
declarations in `home_mcp_server/server.py`, family exclusion checks in `runtime.py`,
`run.ps1`, credential-free examples, `tests/integrations/ynab/test_response_contract.py`,
and existing public setup/response documentation at the revision above. Public
YNAB authentication/permission/lifecycle documentation linked here was read on
December 13, 2026. This review did not inspect local secret/scope values, run
tests, call a provider API or financial tool, create credentials, or verify a
deployment. Only this handoff document and an ignored evidence manifest were added.
