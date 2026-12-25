"""Local owner snapshot readers. No YNAB client, identity gateway or write workflow."""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from html import escape
from zoneinfo import ZoneInfo

from .broker import _response, _safe_numbers, _valid, mcp_server
from .contract import DASHBOARD, DESCRIPTIONS, EXPLAIN, INPUTS, OUTPUTS, PREVIEW


def _money(value):
    if value is None:
        return "Unconfirmed"
    return ("−" if value < 0 else "") + f"${abs(Decimal(value))/1000:,.{3 if value % 10 else 2}f}"


def render(data, raw):
    """Historical, offline HTML. Never put credentials, IDs or a live allowance on disk here."""
    day, why = data[DASHBOARD], data[EXPLAIN]
    b = day["breakdown"]
    when = datetime.fromisoformat(why["last_success"]).astimezone(ZoneInfo("America/New_York"))
    needs = []
    if not raw["period"]["opening_confirmed"]:
        needs.append("Opening balances still need confirmation. No earlier funds were applied.")
    if not raw["period"]["prior_reconciled"]:
        needs.append("Earlier pay periods are still open for review.")
    if day["reasons"] and not needs:
        needs.append("The paycheck calculation needs review.")
    if data["review"]:
        needs.append("Check the transaction lines below before using this paycheck for spending decisions.")

    def row(name, value):
        return f"<tr><td>{escape(name)}</td><td>{_money(value)}</td></tr>"

    def card(name, value):
        return f"<div><span>{escape(name)}</span><strong>{_money(value)}</strong></div>"

    title = "Paycheck under review" if day["reasons"] else "Paycheck snapshot"
    html = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Private paycheck review</title><style>
body{margin:3rem auto;padding:0 5%;max-width:880px;font:16px/1.55 'Segoe UI',sans-serif;color:#143448}
header{border-top:5px solid #087260;padding-top:1rem}h1,h2{line-height:1.2}h1{margin:.6rem 0}
h2{font-size:1.25rem;margin:1.8rem 0 .6rem}small,span{color:#415d6d}header small{letter-spacing:.1em;font-weight:700}
section{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:.6rem}
section div{background:#e9f5f0;border-radius:8px;padding:1rem}strong{display:block;font-size:1.5rem}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}td,th{padding:.55rem;text-align:right;
border-bottom:1px solid #d4e3e6}td:first-child,th:first-child{text-align:left}aside{background:#fff5dc;
padding:.8rem 1rem;border-left:4px solid #bc771c;margin:1rem 0}aside p{margin:.25rem}footer{margin-top:2rem}
@media print{body{font-size:10pt}h2{break-after:avoid}tr{break-inside:avoid}}</style></head><body>"""
    html += f"""<header><small>OWNER ONLY · READ-ONLY YNAB · MANUAL SNAPSHOT</small>
<h1>{title}</h1>Payday {escape(why['payday'])} · Next payday {escape(day['next_payday'])}
<p>Refreshed {when:%b %d, %Y at %I:%M %p %Z}. This report does not update automatically.</p></header>"""
    html += "<section>" + card("Take-home pay", b["net_pay"]) + card("Bills and commitments", b["protected"])
    html += card("Estimates still needed", b["remaining_essentials"]) + "</section>"
    if needs:
        html += "<aside>" + "".join(f"<p>{msg}</p>" for msg in needs) + "</aside>"
    html += f"<h2>What posted</h2><p>{int(data['posted_count'])} classified spending entries.</p><table>"
    html += row("Classified spending after linked refunds", why["posted_total"])
    html += row("Covered by previous balances", why["reserve_used"])
    html += row("Covered by this paycheck’s commitments", why["protected_used"])
    html += row("Spending after coverage", b["uncovered_posted"])
    html += row("Unlinked repayments received", why["repayment_total"])
    html += row("Household contributions received", why["contribution_total"])
    html += "</table><p>Repayments and contributions are separate from payroll. Unclassified lines may be missing from spending.</p>"
    html += "<h2>Everyday spending</h2><table><tr><th>Estimate</th><th>Planned</th><th>Still needed</th></tr>"
    for name, amount in sorted(raw["template"]["essentials"].items()):
        if amount:
            label = escape(name.replace("-", " ").capitalize())
            html += f"<tr><td>{label}</td><td>{_money(amount)}</td><td>{_money(data['estimates'].get(name, 0))}</td></tr>"
    html += "</table><p>Purchases use up their own estimate. Any excess still counts in posted spending.</p>"
    if data["review"]:
        html += "<h2>Lines to check in YNAB</h2><table><tr><th>Date</th><th>Signed amount</th></tr>"
        for posted, amount in data["review"]:
            if amount:
                html += row(posted, amount)
            else:
                html += f"<tr><td>{escape(posted)}</td><td>Review marker</td></tr>"
        html += "</table><p>Check each line before making an adjustment. Some charges already count in spending.</p>"
    html += f"""<footer><small>Scheduled items due from the snapshot date through the day before payday
total {int(data['scheduled'])}. Scheduled items do not create additional charges in this report.
No period was opened or closed. No YNAB data was changed.</small></footer></body></html>"""
    return html


class OwnerReads:
    """Local stdio only. The owner OS account controls the private files and pipe."""

    def __init__(self, load):
        self.load = load

    async def list_tools(self, envelope):
        try:
            self.load()
        except Exception:
            return []
        return [dict(name=name, description=DESCRIPTIONS[name], inputSchema=INPUTS[name],
                     outputSchema=OUTPUTS[name], annotations=dict(readOnlyHint=True, destructiveHint=False,
                                                                idempotentHint=True, openWorldHint=False))
                for name in INPUTS]

    async def call_tool(self, name, arguments, envelope, *, approval=None):
        if type(name) is not str or name not in INPUTS or approval is not None:
            return _response({"error": "access_denied"})
        if not _valid(name, arguments):
            return _response({"error": "invalid_input"})
        try:
            from jsonschema import validate
            data = self.load()
            day = data[DASHBOARD]
            if name != DASHBOARD and arguments["revision"] != day["revision"]:
                return _response({"error": "revision_changed"})
            if name == PREVIEW:
                value = day["remainder"] if not day["reasons"] else None
                after = None if value is None else value - arguments["amount"]
                body = {k: day[k] for k in ("version", "revision", "currency", "reasons")}
                body.update(before=value, after=after,
                            status="review" if after is None else "shortfall" if after < 0 else "available")
            else:
                body = data[name]
            validate(body, OUTPUTS[name])
            if not _safe_numbers(body):
                raise ValueError
            return _response(body)
        except Exception:
            return _response({"error": "unavailable"})


async def serve(load):
    from mcp.server.stdio import stdio_server
    server = mcp_server(OwnerReads(load), lambda context: None)
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())
