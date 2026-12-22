"""Inspector: screenshot every dashboard state at 1280 and 375 px and list any request to another host.
Usage: BASE_URL=http://127.0.0.1:PORT python dash_shots.py <stage-2 tests dir> <out dir>"""
import os, sys, json
sys.path.insert(0, sys.argv[1])
from http_helpers import BASE, FEED, SCAN, OPS, T1, call, reset
from playwright.sync_api import sync_playwright
from urllib.parse import urlsplit

OUT = sys.argv[2]; os.makedirs(OUT, exist_ok=True)
foreign = []

def rel(eco, pkg, ver, day=0):
    b = {"package": pkg, "version": ver, "day": day}
    if eco: b["ecosystem"] = eco
    assert call("POST", "/releases", FEED, b)[0] == 201
def adv(aid, eco, pkg, sev=75, day=0):
    b = {"advisory_id": aid, "package": pkg, "ranges": [{"introduced": None, "fixed": None}], "severity": sev, "likelihood": 1, "day": day}
    if eco: b["ecosystem"] = eco
    assert call("POST", "/advisories", FEED, b)[0] == 201
def scan(dep, entries, day):
    pk = [{"ecosystem": e, "package": p, "version": v} if e else {"package": p, "version": v} for e, p, v in entries]
    assert call("POST", f"/deployments/{dep}/scans", SCAN, {"day": day, "packages": pk})[0] == 200
def seed():
    for e, v in [("wren", "1.0.0"), ("crane", "1.0"), ("heron", "1.0"), (None, "1.0.0")]:
        rel(e, "libz", v)
    adv("A1", "heron", "libz", sev=95, day=1); adv("A2", "wren", "libz", sev=50, day=1)
    adv("A3", "crane", "libz", sev=10, day=1); adv("A4", None, "libz", sev=20, day=1)
    scan("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0"), ("heron", "libz", "1.0"), (None, "libz", "1.0.0")], 2)
    scan("d3", [("heron", "libz", "1.0")], 2)
    call("POST", "/advisories/A2/exploited", FEED, {"day": 3})
    call("POST", "/releases", FEED, {"package": "tick", "version": "1.0.0", "day": 10})

def run(p, width, height):
    tag = str(width)
    b = p.chromium.launch(headless=True)
    ctx = b.new_context(viewport={"width": width, "height": height})
    pg = ctx.new_page()
    own = urlsplit(BASE).netloc
    pg.on("request", lambda r: foreign.append(r.url) if urlsplit(r.url).netloc != own and not r.url.startswith("data:") else None)
    pg.set_default_timeout(5000)
    shot = lambda name: pg.screenshot(path=f"{OUT}/{name}-{tag}.png", full_page=True)
    T = lambda n: pg.locator(f'[data-testid="{n}"]')
    def open_(tok):
        pg.goto(BASE + "/dashboard"); T("dashboard-token").fill(tok); T("dashboard-open").click()

    reset(); pg.goto(BASE + "/dashboard"); shot("01-initial")
    # loading: hold /summary
    holder = {}
    def slow(route):
        holder["r"] = route
    pg.route("**/summary", slow)
    seed(); T("dashboard-token").fill(OPS); T("dashboard-open").click(); pg.wait_for_timeout(400); shot("02-loading")
    pg.unroute("**/summary"); pg.wait_for_selector('[data-testid="exposure-d1/A1"]'); shot("05-loaded")
    # filtered
    pg.select_option('[data-testid="exposures-ecosystem"]', "heron"); pg.wait_for_function("() => !document.querySelector('[data-testid=\"exposure-d1/A2\"]')"); shot("06-filtered-heron")
    # filtered with empty result
    reset(); seed()  # same data; filter by an ecosystem with no exposures
    pg.select_option('[data-testid="exposures-ecosystem"]', ""); pg.wait_for_selector('[data-testid="exposure-d1/A2"]')
    # remove: use deployment-less ecosystem by scanning d1 and d3 clean? simply filter on wren->exists. Build empty-eco later
    # refreshed: add exposure then click refresh
    pg.select_option('[data-testid="exposures-ecosystem"]', "")
    rel(None, "extra", "1.0.0", 12); adv("A9", None, "extra", sev=80, day=12); scan("d2", [(None, "extra", "1.0.0")], 12)
    T("dashboard-refresh").click(); pg.wait_for_selector('[data-testid="exposure-d2/A9"]'); shot("07-refreshed")
    # token errors
    open_(T1); pg.wait_for_selector('[data-testid="dashboard-error"]:not([hidden])'); shot("03-error-team-token")
    open_(""); pg.wait_for_selector('[data-testid="dashboard-error"]:not([hidden])'); shot("04-error-empty-token")
    open_("nope"); pg.wait_for_selector('[data-testid="dashboard-error"]:not([hidden])'); shot("04b-error-unknown-token")
    # network failure
    open_(OPS); pg.wait_for_selector('[data-testid="exposure-d1/A1"]')
    pg.route("**/exposures*", lambda r: r.abort()); T("dashboard-refresh").click(); pg.wait_for_selector("#status.bad"); shot("08-network-error"); pg.unroute("**/exposures*")
    # empty fleet
    reset(); open_(OPS); pg.wait_for_selector("#empty:not([hidden])"); shot("09-empty-fleet")
    # filtered, empty result
    seed(); pg.select_option('[data-testid="exposures-ecosystem"]', "heron"); pg.wait_for_timeout(300)
    # (heron has results here) -> instead filter plain scan-less: use crane after clearing via fresh data
    reset(); rel("wren", "q", "1.0.0"); adv("W1", "wren", "q"); scan("d1", [("wren", "q", "1.0.0")], 1)
    open_(OPS); pg.wait_for_selector('[data-testid="exposure-d1/W1"]'); pg.select_option('[data-testid="exposures-ecosystem"]', "crane"); pg.wait_for_selector("#empty:not([hidden])"); shot("10-filtered-empty")
    # full list
    reset(); rel(None, "libz", "1.0.0")
    for i in range(60): adv(f"A{i:03d}", None, "libz", sev=30)
    scan("d1", [(None, "libz", "1.0.0")], 1)
    open_(OPS); pg.wait_for_selector('[data-testid="exposure-d1/A049"]'); shot("11-full-list-50")
    n = pg.locator('[data-testid="exposures"] > *').count(); print(width, "rows", n, "more-note visible", pg.locator("#more").is_visible())
    b.close()

with sync_playwright() as p:
    run(p, 1280, 900); run(p, 375, 800)
print("foreign requests:", foreign)
