"""Optional offline Playwright check. Run directly after building the frontend."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from fastapi.testclient import TestClient
import httpx
from playwright.sync_api import sync_playwright

from home_mcp_server.finance.broker import mcp_server
from home_mcp_server.finance.peer import FinancePeer
from tests.integrations.finance.mcp_probe import ProbeEndpoint, URL
from tests.integrations.finance.workflow_probe import enable, PENDING
from test_finance import Household, NOW, make_app

DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"


def check(browser, width, height, folder, output):
    home = Household(folder)
    home.start()
    enable(home)
    endpoint = ProbeEndpoint(None, server=mcp_server(
        home.broker, lambda ctx: ctx.request.scope["actor"],
        approval_for_request=lambda ctx: ctx.request.headers.get("x-finance-approval")))
    for adult in home.adults:
        token = home.sign(adult)
        endpoint.sessions["Bearer " + token] = token
    peer = FinancePeer(URL, transport=httpx.ASGITransport(app=endpoint))
    with (TestClient(make_app(folder, home, peer)) as client,
          client.portal.wrap_async_context_manager(endpoint.manager.run())):
        page = browser.new_page(viewport={"width": width, "height": height}, service_workers="block")
        page.set_default_timeout(6000)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))

        def offline(route):
            req = route.request
            url = urlsplit(req.url)
            if url.netloc != "home.test":
                return route.abort()
            if url.path.startswith("/api/"):
                headers = {k: v for k, v in req.headers.items() if k in ("content-type", "x-home-pwa-csrf")}
                response = client.request(req.method, url.path + "?" + url.query, headers=headers, content=req.post_data)
                return route.fulfill(status=response.status_code, body=response.content, content_type="application/json")
            path = (DIST / (url.path.lstrip("/") or "index.html")).resolve()
            if not path.is_relative_to(DIST) or not path.is_file():
                return route.abort()
            route.fulfill(path=path)

        page.route("**/*", offline)
        page.goto("https://home.test/")
        page.get_by_role("button", name="Finance", exact=True).click()
        panel = page.locator(".finance")
        panel.get_by_text("$250", exact=True).wait_for()

        def fits():
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert panel.evaluate("""node => [node, ...node.querySelectorAll('*')].every(
              e => e.scrollWidth <= e.clientWidth + 1 || e.clientWidth === 0)""")

        def capture(name):
            if output and width == 390:
                page.set_viewport_size({"width": width, "height": 1350})
                panel.screenshot(path=output / (name + ".png"))
                page.set_viewport_size({"width": width, "height": height})

        fits()
        page.get_by_label("Purchase amount in dollars").fill("100")
        panel.get_by_text("$150", exact=True).wait_for()
        assert home.ledger.revision == 2
        fits()
        capture("repair-preview")
        csrf = {"X-Home-PWA-CSRF": "1"}
        review = client.post("/api/finance/prepare", headers=csrf,
                             json=dict(currency="USD", revision=2, change=PENDING)).raise_for_status().json()
        page.get_by_role("button", name="Plan & history").click()
        panel.get_by_text("Obligations left").wait_for()
        fits()
        panel.get_by_text("My reviews and receipts").click()
        panel.get_by_role("button", name="Review · Pending purchase · #2").click()
        panel.get_by_text("Confirm local change").wait_for()
        assert "Towels" in panel.inner_text() and "$170" in panel.inner_text()
        fits()
        capture("pending-review")
        body = {k: review[k] for k in ("revision", "proposal_id", "review_sha256")}
        receipt = client.post("/api/finance/confirm", headers=csrf, json=body).raise_for_status().json()
        assert receipt["remainder"] == 170000
        page.get_by_role("button", name="Today", exact=True).click()
        panel.get_by_text("$170", exact=True).wait_for()
        assert "1 purchase totaling $80" in panel.inner_text()
        fits()
        home.ledger.mark_stale(now=NOW)
        page.get_by_role("button", name="Refresh").click()
        panel.get_by_text("Data out of date").wait_for()
        assert panel.locator("input").count() == 0 and "$170" not in panel.inner_text()
        fits()
        capture("stale-review")
        client.post("/api/auth/logout", headers={"X-Home-PWA-CSRF": "1"}).raise_for_status()
        page.get_by_role("button", name="Refresh").click()
        panel.wait_for(state="detached")
        assert "$1,200" not in page.locator("body").inner_text()
        assert not errors, errors
        page.close()
        print(f"{width} x {height}: repair, preview, plan, review, pending, stale and logout passed")


if __name__ == "__main__":
    with sync_playwright() as playwright:
        chrome = playwright.chromium.launch(executable_path=sys.argv[1], headless=True)
        for size in [(320, 568), (390, 844), (430, 932)]:
            with TemporaryDirectory() as tmp:
                check(chrome, *size, Path(tmp), Path(sys.argv[2]) if len(sys.argv) > 2 else None)
        chrome.close()
