# Paycheck dashboard · Milestone 5

The prototype uses a temporary ledger and synthetic adults. It adds no tools to
the existing owner or family catalogs. No live YNAB reads, deployments, grants
or ChatGPT connections are enabled. Milestone 6 adds separately enabled
[reviewed changes](workflows.md). The Milestone 2 examples remain test doubles.

## Read contract

The [broker](../../home_mcp_server/finance/broker.py) selects the open period
for today's New York date in one SQLite read transaction. The [closed schemas](../../home_mcp_server/finance/contract.py)
define the v1 responses. All money is in integer USD milliunits. A client may
use the following three operations without any PWA process running.

| MCP operation | Optional family API | Result |
| --- | --- | --- |
| `finance_dashboard` with `{}` | GET `/api/finance/dashboard` | As-of date, next payday, days left, breakdown, signed remainder and revision |
| `finance_explain` with `{"revision":2}` | GET `/api/finance/explain?revision=2` | Payday, last successful import, posted total, reserve and protected coverage, unmatched pending count and total, unlinked repayments and household contributions |
| `finance_preview_purchase` with `{"revision":2,"currency":"USD","amount":100000}` | POST `/api/finance/preview` with the same JSON and `X-Home-PWA-CSRF: 1` | Before and after a hypothetical $100 purchase, with no entry, proposal or payment |

Milestone 10 adds `repayment_total` and `contribution_total` to the explanation.
Both are informational receipts for this period. Linked refunds already reduce
posted spending and are excluded from both totals. See the
[household rules](household-pilot.md#repayments-without-receipts-and-household-contributions).

Use the actual dashboard revision for follow-up calls. The example ledger
opens at revision 2 after one import and one period opening. Never combine
responses from different revisions or as-of dates. A revision conflict
requires a refresh. The PWA also rejects inconsistent review states.

The broker requires an explicit maximum import age. The tests use 12 hours.
A failed import, missing or future timestamp, or reaching that age means
`stale_input`. Review keeps the breakdown visible and suppresses the remainder
and both preview amounts. Ambiguous pending matches also require review.
The workspace clears its displayed data after five minutes, when hidden,
on logout or session expiry, and on leaving Finance. Returning loads fresh
figures. No financial results go into chat history, the service worker cache
or local storage.

## Composition and access

1. In the private service, construct `FinanceBroker(ledger, verifier, policy, max_age=...)`.
   Bind the ledger to the canonical household UUID. Supply the durable context
   verifier and a callable returning the current canonical policy snapshot.
   Grant each approved adult `Action.VIEW` on `finance_ledger` for each approved
   operation and the exact resource ID (the household UUID string). Role-only
   grants do not qualify. All three operations require the dashboard grant.
2. Use `mcp_server(broker, envelope_for_request)` with the optional Python SDK
   and a stateless Streamable HTTP manager. The trusted ingress must bind a
   verified per-request identity to a short-lived family dispatcher envelope.
   The broker checks it and the resource grants before and after a read.
   The in-process test endpoint uses a synthetic session map only.
3. For the optional PWA, inject a dedicated [FinancePeer](../../home_mcp_server/finance/peer.py)
   at `create_app(finance_mcp=...)` with a fixed, trusted private HTTPS URL.
   It uses the signed envelope as a bearer credential on this internal hop.
   Keep it out of logs and external clients. The PWA never needs a ledger path
   or provider credentials. Only canonical tool mode supports the tab.
   Dashboard and explanation grants show it. A separate preview grant enables
   the amount field. An expired session discards in-flight results.
4. These are composition points for an isolated prototype. Production ingress,
   distinct ChatGPT account linking, identity mapping, service credentials,
   end-to-end deployment checks and the maximum import age need separate
   validation before a live pilot.

## Reproduce offline

Run the [SDK probe setup](mcp-contract.md#reproduce-the-synthetic-check) with
the timezone database installed. From the repository root run

```powershell
& $py -B -W error -m unittest tests.integrations.finance.test_broker tests.integrations.finance.mcp_probe -v
```

Use the [family app](../../apps/family-pwa/README.md) test environment with
the repo root on the Python path. Run `python -m pytest tests/test_finance.py`
from the backend and the frontend's `test` and `build` scripts. The backend
test reads runtime OpenAPI and compares the three HTTP responses against
the broker for both adults.

For the optional phone test use an isolated Python 3.12 environment with the
backend test dependencies, the same MCP SDK dependencies and Playwright
1.66.1. Build the frontend first. From the repository root run

```powershell
$env:PYTHONPATH = "$PWD/apps/family-pwa/backend;$PWD"
python -B apps/family-pwa/backend/tests/finance_phone.py "C:/Program Files/Google/Chrome/Application/chrome.exe" $env:TEMP
```

The script intercepts every page request locally and connects the built app
through FastAPI, the SDK client, in-process Streamable HTTP and SQLite.
It checks widths of 320, 390 and 430 CSS pixels and saves `repair-preview.png`
and `stale-review.png` in the optional output directory. With the synthetic
workflow grants it also saves `pending-review.png`.

## Household review

Ask each adult independently to read the two synthetic screens. What part of
the $1,200 repair used this paycheck? How much is available now and after a
hypothetical $100 purchase? What does the pending $80 mean when the import
is stale? Record unclear wording without collecting private amounts.

The expected explanation is that $850 came from reserves, so $350 of the
$600 available before the repair was used. That leaves $250. The preview shows
$150 and records nothing. The pending purchase already appears in the
breakdown. Stale data cannot support a current spending amount.

Both adult reviews and live ChatGPT access remain unverified.
