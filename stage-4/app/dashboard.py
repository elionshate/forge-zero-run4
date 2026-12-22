"""GET /dashboard page: composes the readable files in app/static into one self-contained HTML document.

The markup, style and script live in static/dashboard.html, dashboard.css and dashboard.js; this module
only reads them (once) and substitutes the style and script into the two marked places of the HTML.
"""
import os

_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
_cache = None


def _read(name):
    with open(os.path.join(_DIR, name), encoding="utf-8") as f:
        return f.read()


def page():
    global _cache
    if _cache is None:
        html = _read("dashboard.html")
        _cache = html.replace("/*__DASHBOARD_CSS__*/", _read("dashboard.css")) \
                     .replace("/*__DASHBOARD_JS__*/", _read("dashboard.js"))
    return _cache
