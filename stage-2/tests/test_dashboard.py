"""X4 tests: GET /dashboard (stage-2 spec "Dashboard", ledger S16/S17).

Two layers:
 * static tests over the served HTML (always run): no token needed, no foreign hosts, every required
   data-testid and the ecosystem options are in the served page.
 * browser tests (need `playwright` with a chromium; skipped otherwise): the behaviour of the page against the
   real API. Install: pip install playwright && playwright install chromium. Env CHROME_PATH may point at an
   installed Chrome/Edge to use instead.
Run: BASE_URL=http://127.0.0.1:8000 pytest stage-2/tests/test_dashboard.py
"""
import os
import re
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import pytest

from http_helpers import BASE, FEED, OPS, SCAN, T1, T2, call, reset

FIXED_IDS = ["dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error", "summary-day",
             "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk",
             "exposures-ecosystem", "exposures"]


@pytest.fixture(autouse=True)
def fresh():
    reset()
    yield


def fetch(path="/dashboard", headers=None):
    req = urllib.request.Request(BASE + path, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status, r.headers, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")


def bundle():
    """The served page plus every same-origin script/stylesheet it references (D9: they may be separate files)."""
    s, h, body = fetch()
    assert s == 200
    parts = [body]
    own = urlsplit(BASE)
    for ref in re.findall(r"""(?:src|href)\s*=\s*["']([^"'#]+)["']""", body, re.I):
        u = urlsplit(ref)
        if u.scheme and u.netloc != own.netloc:
            continue
        if ref.startswith("data:") or ref.startswith("mailto:"):
            continue
        path = u.path if u.path.startswith("/") else "/dashboard".rsplit("/", 1)[0] + "/" + u.path
        st, _, txt = fetch(path + (("?" + u.query) if u.query else ""))
        assert st == 200, f"linked asset {ref} not served ({st})"
        parts.append(txt)
    return "\n".join(parts)


# ---------------------------------------------------------------- static layer
def test_X4_dashboard_served_without_token_as_html():
    s, h, body = fetch()
    assert s == 200
    assert "text/html" in h.get("Content-Type", "")
    assert "<" in body and len(body) > 500


def test_X4_dashboard_ignores_a_bad_or_foreign_token_header():
    s, _, body = fetch(headers={"Authorization": "Bearer nope"})
    assert s == 200 and "dashboard-token" in body


def test_X4_linked_assets_are_served_without_a_token():
    bundle()


def test_X4_dashboard_page_has_no_data_in_it():
    # the fleet is read through the API with the ops token, not baked into the served page
    call("POST", "/releases", FEED, {"package": "secretpkg", "version": "1.0.0", "day": 0})
    s, _, body = fetch()
    assert "secretpkg" not in body


def test_X4_no_external_hosts_referenced():
    body = bundle()
    own = urlsplit(BASE).hostname
    for url in re.findall(r"https?://[A-Za-z0-9._-]+(?::\d+)?", body):
        host = urlsplit(url).hostname
        assert host in (own, "localhost", "127.0.0.1", "www.w3.org"), f"external reference: {url}"
    for pat in [r"""<script[^>]+src\s*=\s*["']?\s*(?:https?:)?//""", r"""<link[^>]+href\s*=\s*["']?\s*(?:https?:)?//""",
                r"""@import\s+url\(\s*["']?(?:https?:)?//""", r"""url\(\s*["']?https?://""",
                r"""<img[^>]+src\s*=\s*["']?\s*(?:https?:)?//""", r"""<iframe""", r"""fonts\.googleapis""",
                r"""cdn\.""", r"""unpkg\.com""", r"""jsdelivr"""]:
        assert not re.search(pat, body, re.I), pat


def test_X4_every_required_testid_is_in_the_served_page():
    body = bundle()
    for tid in FIXED_IDS:
        assert tid in body, tid
    # per-row ids are built from deployment/advisory ids: their pieces must be in the page source
    for piece in ["exposure-", "-package", "-version", "-due", "-state", "exploited", "overdue", "open"]:
        assert piece in body, piece


def test_X4_ecosystem_select_options_in_page():
    body = bundle()
    for eco in ["plain", "wren", "heron", "crane"]:
        assert eco in body
    assert "<select" in body


def test_X4_dashboard_uses_api_with_bearer_header_not_url():
    body = bundle()
    assert "Authorization" in body and "Bearer" in body
    assert "/summary" in body and "/exposures" in body
    assert "ecosystem" in body


def test_X4_dashboard_does_not_register_other_routes_by_accident():
    assert fetch("/dashboard/")[0] in (200, 404)
    s, _, _ = fetch("/dashboardx")
    assert s == 404


def test_X4_api_still_needs_tokens_next_to_dashboard():
    assert call("GET", "/summary", None)[0] == 401
    assert call("GET", "/exposures", None)[0] == 401
    assert call("GET", "/summary", T1)[0] == 403       # a team token is not an ops token


# ---------------------------------------------------------------- browser layer
@pytest.fixture(scope="module")
def browser():
    pytest.importorskip("playwright.sync_api", reason="playwright not installed")
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        kwargs = {"headless": True}
        exe = os.environ.get("CHROME_PATH")
        if exe:
            kwargs["executable_path"] = exe
        try:
            b = p.chromium.launch(**kwargs)
        except Exception as e:      # no browser binary installed
            pytest.skip(f"no chromium available: {e}")
        yield b
        b.close()


@pytest.fixture()
def page(browser):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    pg = ctx.new_page()
    pg.requests = []
    pg.on("request", lambda r: pg.requests.append(r.url))
    pg.set_default_timeout(4000)
    yield pg
    ctx.close()


def tid(page, name):
    return page.locator(f'[data-testid="{name}"]')


def rel(eco, pkg, ver, day=0):
    b = {"package": pkg, "version": ver, "day": day}
    if eco:
        b["ecosystem"] = eco
    assert call("POST", "/releases", FEED, b)[0] == 201


def adv(aid, eco, pkg, sev=75, day=0, ranges=None):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges or [{"introduced": None, "fixed": None}],
         "severity": sev, "likelihood": 1, "day": day}
    if eco:
        b["ecosystem"] = eco
    assert call("POST", "/advisories", FEED, b)[0] == 201


def scan(dep, entries, day):
    pk = [{"ecosystem": e, "package": p, "version": v} if e else {"package": p, "version": v}
          for e, p, v in entries]
    assert call("POST", f"/deployments/{dep}/scans", SCAN, {"day": day, "packages": pk})[0] == 200


def seed():
    """d1 runs libz in four ecosystems; A-open (open), A-exp (exploited), A-late (overdue)."""
    for e, v in [("wren", "1.0.0"), ("crane", "1.0"), ("heron", "1.0"), (None, "1.0.0")]:
        rel(e, "libz", v)
    adv("A1", "heron", "libz", sev=95, day=1)         # fix_by 8
    adv("A2", "wren", "libz", sev=50, day=1)          # fix_by 91
    adv("A3", "crane", "libz", sev=10, day=1)         # fix_by 181
    adv("A4", None, "libz", sev=20, day=1)
    scan("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0"), ("heron", "libz", "1.0"),
                (None, "libz", "1.0.0")], 2)
    scan("d3", [("heron", "libz", "1.0")], 2)
    call("POST", "/advisories/A2/exploited", FEED, {"day": 3})
    call("POST", "/releases", FEED, {"package": "tick", "version": "1.0.0", "day": 10})   # day 10 > 8: A1 overdue


def open_dash(page, token=OPS, click=True):
    page.goto(BASE + "/dashboard")
    tid(page, "dashboard-token").fill(token)
    if click:
        tid(page, "dashboard-open").click()


def vis(page, name):
    loc = tid(page, name)
    return loc.count() > 0 and loc.first.is_visible()


def test_X4_b_initial_state_hides_fleet(page):
    seed()
    page.goto(BASE + "/dashboard")
    for name in ["summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open",
                 "summary-risk"]:
        assert not vis(page, name), name
    assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
    assert not vis(page, "dashboard-error")
    assert vis(page, "dashboard-token") and vis(page, "dashboard-open")
    assert tid(page, "dashboard-token").first.evaluate("e => e.tagName") == "INPUT"
    assert tid(page, "dashboard-open").first.evaluate("e => e.tagName") in ("BUTTON", "INPUT")


def test_X4_b_ops_token_shows_summary_matching_api(page):
    seed()
    open_dash(page)
    s = call("GET", "/summary", OPS)[1]
    page.wait_for_selector('[data-testid="summary-day"]', state="visible")
    got = {k: tid(page, f"summary-{k}").first.inner_text().strip()
           for k in ["day", "open-exposures", "overdue", "exploited-open", "risk"]}
    assert got == {"day": str(s["day"]), "open-exposures": str(s["open_exposures"]),
                   "overdue": str(s["overdue"]), "exploited-open": str(s["exploited_open"]),
                   "risk": str(s["risk"])}
    assert all(re.fullmatch(r"\d+", v) for v in got.values())
    assert not vis(page, "dashboard-error")


@pytest.mark.parametrize("token", ["nope", T1, FEED, SCAN, ""])
def test_X4_b_wrong_token_shows_error_and_no_fleet(page, token):
    seed()
    open_dash(page, token)
    page.wait_for_selector('[data-testid="dashboard-error"]', state="visible")
    assert tid(page, "dashboard-error").first.inner_text().strip() != ""
    for name in ["summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open",
                 "summary-risk"]:
        assert not vis(page, name), name
    assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
    body = page.inner_text("body")
    assert "libz" not in body


def test_X4_b_error_clears_after_a_good_token_and_returns_on_a_bad_one(page):
    seed()
    open_dash(page, "nope")
    page.wait_for_selector('[data-testid="dashboard-error"]', state="visible")
    tid(page, "dashboard-token").fill(OPS)
    tid(page, "dashboard-open").click()
    page.wait_for_selector('[data-testid="summary-day"]', state="visible")
    assert not vis(page, "dashboard-error")
    tid(page, "dashboard-token").fill("bad-again")
    tid(page, "dashboard-open").click()
    page.wait_for_selector('[data-testid="dashboard-error"]', state="visible")
    assert not vis(page, "summary-day")          # stale fleet data is not left on screen
    assert page.locator('[data-testid^="exposure-"]:visible').count() == 0


def test_X4_b_rows_fields_and_states(page):
    seed()
    open_dash(page)
    page.wait_for_selector('[data-testid="exposure-d1/A1"]', state="visible")
    rows = call("GET", "/exposures", OPS)[1]["exposures"]
    assert len(rows) == 5
    for e in rows:
        base = f'exposure-{e["deployment_id"]}/{e["advisory_id"]}'
        assert vis(page, base)
        assert tid(page, base + "-package").first.inner_text().strip() == f'{e["ecosystem"]} {e["package"]}'
        assert tid(page, base + "-version").first.inner_text().strip() == e["version"]
        assert tid(page, base + "-due").first.inner_text().strip() == str(e["fix_by"])
        want = "exploited" if e["exploited"] else ("overdue" if e["overdue"] else "open")
        assert tid(page, base + "-state").first.inner_text().strip() == want
    states = {e["advisory_id"]: tid(page, f'exposure-d1/{e["advisory_id"]}-state').first.inner_text().strip()
              for e in rows if e["deployment_id"] == "d1"}
    assert states == {"A1": "overdue", "A2": "exploited", "A3": "open", "A4": "open"}


def test_X4_b_exploited_wins_over_overdue(page):
    seed()
    call("POST", "/advisories/A1/exploited", FEED, {"day": 11})
    open_dash(page)
    page.wait_for_selector('[data-testid="exposure-d1/A1-state"]', state="visible")
    assert tid(page, "exposure-d1/A1-state").first.inner_text().strip() == "exploited"


def test_X4_b_rows_are_children_of_exposures_in_api_order(page):
    seed()
    open_dash(page)
    page.wait_for_selector('[data-testid="exposure-d1/A1"]', state="visible")
    ids = page.evaluate("""() => Array.from(document.querySelector('[data-testid="exposures"]').children)
        .map(c => c.getAttribute('data-testid')).filter(Boolean)""")
    want = [f'exposure-{e["deployment_id"]}/{e["advisory_id"]}'
            for e in call("GET", "/exposures", OPS)[1]["exposures"]]
    assert ids == want


def test_X4_b_only_first_50_rows(page):
    rel(None, "libz", "1.0.0")
    for i in range(60):
        adv(f"A{i:03d}", None, "libz", sev=30)
    scan("d1", [(None, "libz", "1.0.0")], 1)
    open_dash(page)
    page.wait_for_selector('[data-testid="exposure-d1/A000"]', state="visible")
    ids = page.evaluate("""() => Array.from(document.querySelector('[data-testid="exposures"]').children)
        .map(c => c.getAttribute('data-testid')).filter(Boolean)""")
    assert ids == [f"exposure-d1/A{i:03d}" for i in range(50)]
    assert page.locator('[data-testid="exposure-d1/A050"]').count() == 0


def test_X4_b_ecosystem_select_options_and_filtering(page):
    seed()
    open_dash(page)
    page.wait_for_selector('[data-testid="exposure-d1/A1"]', state="visible")
    sel = tid(page, "exposures-ecosystem").first
    assert sel.evaluate("e => e.tagName") == "SELECT"
    vals = sel.evaluate("e => Array.from(e.options).map(o => o.value)")
    assert sorted(vals) == sorted(["", "plain", "wren", "heron", "crane"]) and len(vals) == 5
    sel.select_option("heron")
    page.wait_for_function("""() => !document.querySelector('[data-testid="exposure-d1/A2"]')""")
    want = [f'exposure-{e["deployment_id"]}/{e["advisory_id"]}'
            for e in call("GET", "/exposures?ecosystem=heron", OPS)[1]["exposures"]]
    ids = page.evaluate("""() => Array.from(document.querySelector('[data-testid="exposures"]').children)
        .map(c => c.getAttribute('data-testid')).filter(Boolean)""")
    assert ids == want and ids == ["exposure-d1/A1", "exposure-d3/A1"]
    assert tid(page, "exposure-d1/A1-package").first.inner_text().strip() == "heron libz"
    sel.select_option("")
    page.wait_for_selector('[data-testid="exposure-d1/A2"]', state="visible")
    assert page.locator('[data-testid="exposures"]').first.evaluate("e => e.children.length") == 5
    sel.select_option("crane")
    page.wait_for_function("""() => !document.querySelector('[data-testid="exposure-d1/A1"]')""")
    assert page.locator('[data-testid^="exposure-"][data-testid$="-package"]').count() == 1


def test_X4_b_empty_ecosystem_shows_no_rows_and_no_error(page):
    seed()
    open_dash(page)
    page.wait_for_selector('[data-testid="exposure-d1/A1"]', state="visible")
    tid(page, "exposures-ecosystem").first.select_option("plain")
    tid(page, "exposures-ecosystem").first.select_option("plain")
    call("POST", "/_test/reset", body={"teams": [{"team_id": "t1", "token": T1}], "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}],
        "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS})
    tid(page, "dashboard-refresh").click()
    page.wait_for_function("""() => {
        const e = document.querySelector('[data-testid="summary-open-exposures"]');
        return e && e.innerText.trim() === "0" && !document.querySelector('[data-testid="exposure-d1/A4"]');
    }""")
    assert not vis(page, "dashboard-error")
    assert tid(page, "summary-open-exposures").first.inner_text().strip() == "0"


def test_X4_b_refresh_keeps_token_and_filter_and_shows_new_data(page):
    seed()
    open_dash(page)
    page.wait_for_selector('[data-testid="exposure-d1/A1"]', state="visible")
    tid(page, "exposures-ecosystem").first.select_option("heron")
    page.wait_for_function("""() => !document.querySelector('[data-testid="exposure-d1/A2"]')""")
    before = int(tid(page, "summary-open-exposures").first.inner_text())
    adv("A9", "heron", "libz", sev=60, day=11)
    adv("A8", "wren", "libz", sev=60, day=11)
    tid(page, "dashboard-refresh").click()
    page.wait_for_selector('[data-testid="exposure-d1/A9"]', state="visible")
    assert int(tid(page, "summary-open-exposures").first.inner_text()) == before + 3
    assert page.locator('[data-testid="exposure-d1/A8"]').count() == 0        # the filter is kept
    assert tid(page, "exposures-ecosystem").first.input_value() == "heron"
    assert tid(page, "dashboard-token").first.input_value() == OPS
    assert not vis(page, "dashboard-error")
    assert tid(page, "summary-day").first.inner_text().strip() == "11"


def test_X4_b_refresh_after_token_loses_ops_shows_error(page):
    seed()
    open_dash(page)
    page.wait_for_selector('[data-testid="summary-day"]', state="visible")
    assert call("POST", "/tokens", OPS, {"role": "scanner", "token": "scan-2", "day": 12})[0] == 200
    assert call("POST", "/tokens", OPS, {"team_id": "t1", "token": "t1-2", "day": 12})[0] == 200
    tid(page, "dashboard-token").fill("t1-2")
    tid(page, "dashboard-refresh").click()
    page.wait_for_selector('[data-testid="dashboard-error"]', state="visible")
    assert not vis(page, "summary-day")


def test_X4_b_page_only_talks_to_its_own_host(page):
    seed()
    open_dash(page)
    page.wait_for_selector('[data-testid="summary-day"]', state="visible")
    tid(page, "exposures-ecosystem").first.select_option("wren")
    tid(page, "dashboard-refresh").click()
    page.wait_for_timeout(300)
    own = urlsplit(BASE).netloc
    for u in page.requests:
        if u.startswith("data:") or u.startswith("blob:"):
            continue
        assert urlsplit(u).netloc == own, f"request to another host: {u}"


def test_X4_b_summary_numbers_are_plain_decimal_integers_for_large_values(page):
    rel(None, "libz", "1.0.0")
    call("POST", "/deployments/d1/changes", OPS, {"day": 1, "criticality": 5})
    for i in range(30):
        adv(f"B{i:02d}", None, "libz", sev=100, day=1)
    scan("d1", [(None, "libz", "1.0.0")], 2)
    call("POST", "/advisories/B00/exploited", FEED, {"day": 3})
    open_dash(page)
    page.wait_for_selector('[data-testid="summary-risk"]', state="visible")
    for k in ["day", "open-exposures", "overdue", "exploited-open", "risk"]:
        assert re.fullmatch(r"\d+", tid(page, f"summary-{k}").first.inner_text().strip()), k
    assert tid(page, "summary-risk").first.inner_text().strip() == str(call("GET", "/summary", OPS)[1]["risk"])


def test_X4_b_due_is_a_plain_integer_and_version_text_as_scanned(page):
    rel("heron", "libz", "2.0.0")
    adv("A1", "heron", "libz", sev=75, day=1)
    scan("d1", [("heron", "libz", "2.0")], 2)
    open_dash(page)
    page.wait_for_selector('[data-testid="exposure-d1/A1"]', state="visible")
    assert tid(page, "exposure-d1/A1-version").first.inner_text().strip() == "2.0"
    assert tid(page, "exposure-d1/A1-due").first.inner_text().strip() == "32"


def test_X4_b_enter_key_in_token_field_is_not_required_but_open_button_works_twice(page):
    seed()
    open_dash(page)
    page.wait_for_selector('[data-testid="summary-day"]', state="visible")
    tid(page, "dashboard-open").click()
    page.wait_for_selector('[data-testid="exposure-d1/A1"]', state="visible")
    assert page.locator('[data-testid="exposure-d1/A1"]').count() == 1       # no duplicated rows


def test_X4_b_layout_is_usable_on_a_phone_width(page):
    seed()
    page.set_viewport_size({"width": 390, "height": 800})
    open_dash(page)
    page.wait_for_selector('[data-testid="exposure-d1/A1"]', state="visible")
    overflow = page.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")
    assert overflow <= 24
