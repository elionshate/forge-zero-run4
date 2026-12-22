"""HTTP entry point: python app/main.py   (env PORT default 8000, DATA_DIR default /data)."""
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qsl

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.service import Service, Refusal, err_body  # noqa: E402
from app import validate as V  # noqa: E402

SVC = None
ID = r"([A-Za-z0-9_.:-]{1,64})"
POSTS = [
    (re.compile(r"^/releases$"), "release"),
    (re.compile(r"^/advisories$"), "advisory"),
    (re.compile(r"^/advisories/" + ID + r"/exploited$"), "exploited"),
    (re.compile(r"^/advisories/" + ID + r"/amendments$"), "amendment"),
    (re.compile(r"^/advisories/" + ID + r"/withdrawal$"), "withdrawal"),
    (re.compile(r"^/acceptances$"), "acceptance"),
    (re.compile(r"^/deployments/" + ID + r"/scans$"), "scan"),
    (re.compile(r"^/deployments/" + ID + r"/changes$"), "change"),
    (re.compile(r"^/tokens$"), "token"),
    (re.compile(r"^/plans$"), "plan"),
    (re.compile(r"^/yanks$"), "yank"),
    (re.compile(r"^/freezes$"), "freeze"),
]
GETS = [
    (re.compile(r"^/deployments/" + ID + r"$"), "deployment"),
    (re.compile(r"^/advisories/" + ID + r"$"), "advisory"),
    (re.compile(r"^/summary$"), "summary"),
    (re.compile(r"^/exposures$"), "exposures"),
]


class BadBody:
    pass


def _no_const(c):
    raise ValueError(c)


def parse_json(raw):
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_no_const)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return BadBody()


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "exposure"

    def log_message(self, *a):
        pass

    def send(self, status, body=None):
        data = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def fail(self, status, code, msg=""):
        self.send(status, err_body(code, msg or code))

    def body_bytes(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            try:
                return self.read_chunked()
            except (ValueError, OSError):
                self.close_connection = True
                return b"\xff"      # not valid JSON -> 422 at the body stage
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        return self.rfile.read(n) if n > 0 else b""

    def read_chunked(self):
        out, total = [], 0
        while True:
            line = self.rfile.readline(65537)
            if not line.endswith(b"\n"):
                raise ValueError("bad chunk header")
            size = int(line.split(b";")[0].strip(), 16)
            if size < 0:
                raise ValueError("bad size")
            if size == 0:
                while True:             # trailers up to the blank line
                    tl = self.rfile.readline(65537)
                    if tl in (b"\r\n", b"\n", b""):
                        return b"".join(out)
            total += size
            if total > 256 * 1024 * 1024:
                raise ValueError("too large")
            chunk = self.rfile.read(size)
            if len(chunk) != size:
                raise ValueError("short chunk")
            out.append(chunk)
            if self.rfile.readline(3) not in (b"\r\n", b"\n"):
                raise ValueError("bad chunk end")

    def do_GET(self):
        self.handle_req("GET")

    def do_POST(self):
        self.handle_req("POST")

    def do_PUT(self):
        self.handle_req("PUT")

    def do_DELETE(self):
        self.handle_req("DELETE")

    def do_PATCH(self):
        self.handle_req("PATCH")

    def handle_req(self, method):
        try:
            raw = self.body_bytes()
            u = urlsplit(self.path)
            path = u.path
            if path == "/health" and method == "GET":
                return self.send(200, {"status": "ok"})
            if path == "/dashboard" and method == "GET":
                return self.dashboard()
            if path.startswith("/dashboard"):
                return self.fail(404, "not_found", "no such route")
            if path.startswith("/_test/"):
                return self.test_endpoint(method, path, raw)
            caller = SVC.caller_of(self.headers.get("Authorization"))
            if caller is None:
                return self.fail(401, "unauthenticated", "missing or unknown token")
            table = POSTS if method == "POST" else GETS if method == "GET" else []
            for rx, name in table:
                m = rx.match(path)
                if m:
                    ids = m.group(1) if m.groups() else None
                    break
            else:
                return self.fail(404, "not_found", "no such route")
            if method == "GET":
                pairs = parse_qsl(u.query, keep_blank_values=True)
                query = dict(pairs)
                query["__dups__"] = {k for k, _ in pairs if sum(1 for k2, _ in pairs if k2 == k) > 1}
                status, body = SVC.read(caller, name, ids, query)
            else:
                body = parse_json(raw)
                status, body = SVC.mutate(name, caller, path, ids, body, self.headers.get("Idempotency-Key"))
            self.send(status, body)
        except Refusal as r:
            self.fail(r.status, r.code, r.message)
        except Exception as e:  # never leave a client hanging
            self.fail(500, "internal_error", repr(e))

    def dashboard(self):
        try:
            from app import dashboard
            data = dashboard.page().encode("utf-8")
        except ImportError:
            return self.fail(404, "not_found", "no dashboard")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def test_endpoint(self, method, path, raw):
        try:
            if path == "/_test/reset" and method == "POST":
                body = parse_json(raw)
                SVC.reset(body)
                return self.send(204)
            if path == "/_test/export" and method == "GET":
                return self.send(200, SVC.export())
            if path == "/_test/import" and method == "POST":
                SVC.import_doc(parse_json(raw))
                return self.send(204)
        except (ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError) as e:
            return self.fail(422, "validation_failed", str(e))
        return self.fail(404, "not_found", "no such route")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


def main():
    global SVC
    SVC = Service(os.environ.get("DATA_DIR", "/data"))
    port = int(os.environ.get("PORT", "8000"))
    Server(("0.0.0.0", port), H).serve_forever()


if __name__ == "__main__":
    main()
