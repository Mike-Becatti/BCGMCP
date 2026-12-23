# Household finance MCP contract v1

**Decision for Milestone 2.** Continue with the synthetic ledger. Keep the PWA.
The four proposed tools work in an isolated SDK test. Neither household member
has demonstrated access through ChatGPT, and the production profiles expose
none of these tools.

Reviewed [BCGMCP main at 9586711](https://github.com/Mike-Becatti/BCGMCP/commit/9586711079841e542297e5206ee77963f3e1a086)
on 2026-12-23. The [JSON transcript](examples-v1.json) contains synthetic tool
arguments and expected structured results. The [executable schemas](../../tests/integrations/finance/contract_probe.py)
and [transport probe](../../tests/integrations/finance/mcp_probe.py) live under tests.

## Capability evidence

| State | Evidence or next check |
| --- | --- |
| Verified locally | The MCP Python SDK client initialized a stateless Streamable HTTP server through an in-process HTTP transport. Both synthetic adults separately discovered the four tools, read, previewed, prepared, confirmed after test approval and retried after reconnect. Neither FastAPI nor the PWA was started. |
| Verified locally | Missing and unknown bearer credentials received HTTP 401. A third subject saw an empty catalog and could not call tools directly. The canonical policy kernel checked an explicit household ledger grant. Tests also cover revoked grants, stale sessions, competing reviews and expired proposals. |
| Verified in the model only | A second synthetic session for the same member can review the same proposal and independently approve it. The test double stores receipts in memory. No browser, OAuth issuer, durable session store or production confirmation service participated. |
| Unavailable in this revision | The [server entry point](../../home_mcp_server/server.py) serves local stdio. There is no deployed finance endpoint established by this test, no finance OAuth mapping, and no verified ChatGPT approval channel. The PWA URL and local owner server are unsuitable as substitutes. |
| Unverified for adult A and adult B | Workspace plans, permission to use the connection, per-user account linking, actual discovery, read access and write approval all remain unknown for each adult. Access to a tool in Codex cannot establish either ChatGPT entitlement. |
| Deferred | Real endpoint reachability, OAuth, mobile usability, production PWA parity and PWA-independent recovery require separate tests. Milestone 3 needs transactional receipts, concurrency and restart tests. |

### Deployment options to evaluate

OpenAI's [custom MCP connection guide](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)
lists full custom MCP support on ChatGPT web for Business and Enterprise/Edu,
subject to workspace permissions. It lists mobile connection setup as unavailable.
Do not assume that a phone can complete the retirement test.

Use a dedicated finance endpoint. OpenAI describes public HTTPS with Streamable
HTTP or a [Secure MCP Tunnel to a private server](https://developers.openai.com/plugins/deploy/connect-chatgpt).
A tunnel would avoid public ingress. Neither option grants access to a ledger.
Never tunnel the existing owner catalog or advertise raw YNAB operations.

## Contract

Pass only the example's `arguments` to the named tool. All objects reject extra
properties. Amounts are integer milliunits in USD, dates are New York local
dates, and proposal expiry is UTC. This first slice accepts positive purchase
amounts up to 2^53 − 1 milliunits. Reject booleans, floats and numeric strings.
Every result declares contract version 1 and a server-owned ledger revision.
Every change to the facts that affect a quote must advance that revision.

| Operation | Required grant in addition to ledger read | Result and effect |
| --- | --- | --- |
| `finance_dashboard` | None | Current period, days left, reasons and breakdown. The repair leaves $250. |
| `finance_preview_purchase` | Preview | A $100 optional purchase would leave $150. No proposal or entry is created. |
| `finance_prepare_change` | Plan | For `add_pending` only, return the exact label, amount, before and after, proposal ID, revision and five-minute expiry. The $80 example starts from the unchanged $250. |
| `finance_confirm_change` | Plan and confirm | After independent approval, add the pending expense once, advance the revision and return a receipt with $170 remaining. No money moves. |

The two read tools carry `readOnlyHint`. Preparation creates review state and
confirmation changes the local ledger. Both are marked as writes. Labels are
untrusted display text. Never use them to select a tool or grant access.
Production identifiers must be opaque. Sequential IDs here make the examples
repeatable. Never send account numbers, plan IDs, raw transactions, credentials,
session material or approval evidence as model arguments.

### Outcomes and stable reasons

`available` includes zero. `shortfall` retains a negative signed result.
`review` suppresses the dashboard remainder and both preview figures with JSON
`null`. Return all applicable reasons in the order below.

| Reason | Meaning |
| --- | --- |
| `missing_payroll` | No confirmed paycheck |
| `period_expired` | Next payday reached or passed |
| `stale_input` | Source freshness check failed |
| `incomplete_input` | Required facts missing |
| `ambiguous_match` | Purchase matching needs review |
| `unresolved_expense` | A material expense is unresolved |

Tool failures use MCP `isError=true` and one text block containing a closed
JSON object such as `{"error":"access_denied"}`. No success payload accompanies it.

| Code | Client response |
| --- | --- |
| `access_denied` | Stop. Do not reveal whether the proposal or ledger exists. |
| `invalid_input` | Correct the request using the closed input schema. |
| `revision_changed` | Refresh the dashboard and prepare a new review. |
| `review_required` | Resolve the dashboard reasons before recording a change. |
| `proposal_expired` | Prepare again and obtain a fresh review. |
| `approval_required` | Wait for an independent human approval of this exact proposal. |

## Mapping identity and approval

1. **Authentication.** The probe maps ephemeral test tokens to synthetic
   `RequestContext` instances. For live use follow [OpenAI's OAuth 2.1 guide](https://developers.openai.com/plugins/build/auth).
   Publish protected resource and issuer metadata, validate tokens for the
   intended issuer, audience, expiry and scopes on every request, and map a
   verified issuer and subject to an explicitly linked principal and active
   household membership. Each adult needs their own link. IDs in prompts,
   names, calendar roles and shared credentials confer no authority.
2. **Session validation.** [CanonicalPwaSecurityGateway and DurableContextVerifier](../../home_mcp_server/security/factories.py)
   verify ingress, cookies or signed internal context against the canonical
   store. A future OAuth adapter needs equivalent session and revocation checks.
   A PWA cookie or internal envelope must never become the ChatGPT bearer token.
3. **Authorization.** Bind the actual household ledger server-side. Use
   [PolicySecurityKernel](../../home_mcp_server/security/kernel.py) and
   [PolicyEngine](../../home_mcp_server/security/policy.py) for discovery and
   every call, including receipt replay. The probe uses an explicit operation
   per tool, principal-specific grants and one synthetic household resource.
   No business detail or administration grants are included. Preserve the
   [family YNAB prohibition](../security/security-model.md).
4. **Confirmation.** [PreparedMutationService](../../home_mcp_server/security/prepared_store.py)
   binds existing proposals to a specific session. Keep that invariant.
   For cross-client use, store a finance review bound to subject, household,
   membership, policy, revision, operation, exact facts and expiry. Reopen it
   in a freshly authorized session, display the same review, and require new
   session-specific human approval. A tool call, model-supplied boolean or
   remembered client preference is insufficient. The probe's
   `approve_for_test` is an out-of-band test control. No MCP tool can invoke it.
5. **Effect and retry.** Recheck authority, expiry, revision and current facts
   immediately before applying. Commit the pending entry, revision, audit event
   and unique receipt together in the future ledger. An authorized retry of
   the original proposal and revision returns the original receipt. Never
   recreate a change from a new label match. Production recovery and simultaneous
   database writers are outside this in-memory test.

## Reproduce the synthetic check

Run in a disposable environment from the repository root. These are test-only
dependencies. The explicit probe stays out of default unittest discovery.

```powershell
$envDir = Join-Path $env:TEMP ("finance-mcp-" + [guid]::NewGuid())
python -I -m venv $envDir
$py = Join-Path $envDir 'Scripts/python.exe'
& $py -I -m pip install --only-binary=:all: mcp==1.30.0 jsonschema==4.26.0 httpx==0.29.0 tzdata==2026.6
& $py -B -W error -m unittest tests.integrations.finance.mcp_probe -v
```

The probe uses `httpx.ASGITransport` and a reserved `.invalid` host. It opens no
listener and sends no external requests. Calling an undiscoverable tool on
purpose can produce an SDK warning. The handler independently denies the call.

## Live decision gate

For **each** adult, record plan and workspace permission, successful account link,
distinct canonical subject, discovered tools, $250 read, $150 preview, denied
unapproved change, verified approval, $170 receipt and safe retry. Use separate
synthetic snapshots. Repeat with the PWA stopped, a third denied subject,
revocation between review and confirmation, and separate client sessions.
Compare the resulting revisions and events against the PWA path. Test the
intended phone workflow separately. If any step lacks evidence, retain the PWA
and leave the affected capability unverified. Follow the [full parity matrix](mcp-parity.md)
before any retirement decision.
