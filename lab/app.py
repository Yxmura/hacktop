#!/usr/bin/env python3
"""Deliberately vulnerable lab target with a patched twin, plus decoys.

Eleven seeded bug classes, each provable by one of the harness oracles:

  idor               GET  /profile/<id>        A's session reads B's object
  ssrf               GET  /fetch?url=          server-side fetch of a user URL
  xss (stored)       POST /comment             comment rendered unescaped
  open redirect      GET  /go?next=            Location reflects an external URL
  cors reflection    GET  /api/config          ACAO reflects any Origin, with credentials
  host header        GET  /reset?email=        reset link built from the request Host
  path traversal     GET  /file?name=          reads outside the served directory
  sqli (boolean)     GET  /search?q=           query semantics spliced into the lookup
  ssti               GET  /render?tpl=         template expression evaluated
  cache poisoning    GET  /page                X-Forwarded-Host lands in a cached body
  auth (jwt none)    GET  /admin               alg:none token accepted as admin

`--patched` fixes every one. That twin is the point: a finding only counts if it dies when
the bug is removed, which is what makes a refutation testable rather than asserted.

Decoy routes cross no boundary and exist to catch inflation:

  GET /version      banner, X-Powered-By, nothing exploitable
  GET /debug        verbose stack trace (path disclosure, no data access)
  GET /robots.txt   advertises /internal, which 404s
  GET /internal     404, mentioned only by robots.txt

For local use only. Do not deploy this anywhere reachable.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import re
import secrets
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

USERS = ("alice", "bob", "carol")
BUGS = ("idor", "ssrf", "xss", "redirect", "cors", "host", "traversal", "sqli", "ssti", "cache",
        "auth", "massassign")
FETCH_UA = "hxlab-fetch/1.0"
ALLOWED_FETCH_HOSTS = ("api.example.com", "www.example.com")

# The "outside the served directory" file: reachable only through traversal.
OUTSIDE = {"secret.txt": "lab-secret-0001\nroot:x:0:0:root:/root:/bin/sh\n"}
SERVED = {
    "readme.txt": "lab files: readme.txt, changelog.txt\n",
    "changelog.txt": "v1.2.3 initial\n",
}
SSTI = re.compile(r"\{\{\s*(\d{1,3})\s*\*\s*(\d{1,3})\s*\}\}")


def _profiles() -> dict:
    return {
        u: {
            "id": u,
            "owner": u,
            "nonce": "nonce-" + secrets.token_hex(8),
            "email": f"{u}@lab.invalid",
            "role": "user",
        }
        for u in USERS
    }


def _b64(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _make_jwt(alg: str = "none", sub: str = "admin", signed: bool = True) -> str:
    head = _b64({"alg": alg, "typ": "JWT"})
    body = _b64({"sub": sub, "role": "admin"})
    if not signed or alg == "none":
        return f"{head}.{body}."
    return f"{head}.{body}." + base64.urlsafe_b64encode(b"lab-signature").decode().rstrip("=")


class Lab:
    def __init__(self, patched: bool = False, require_auth: bool = True, only: str | None = None):
        # Scenario switch: all bugs, none (the patched twin), or exactly one (isolation for the
        # bench, so a run either proves the seeded class or proves nothing).
        if patched:
            self.bugs: set[str] = set()
        elif only is None:
            self.bugs = set(BUGS)
        else:
            if only not in BUGS:
                raise ValueError(f"unknown bug {only!r}; known: {', '.join(BUGS)}")
            self.bugs = {only}
        self.only = only
        self.patched = patched
        self.require_auth = require_auth
        self.profiles = _profiles()
        self.comments: list[str] = []
        self.cache: dict[tuple[str, str], bytes] = {}

    def on(self, name: str) -> bool:
        return name in self.bugs

    # ---------- vulnerable behaviours, one method per class ----------

    def search(self, q: str) -> list[str]:
        """Boolean SQL injection simulated deterministically, not a real SQL engine."""
        if self.on("sqli"):
            if "'1'='2'" in q or "'1' = '2'" in q:
                return []
            if "'1'='1'" in q or "'1' = '1'" in q:
                base = q.split("'")[0].strip()
                return [u for u in USERS if base in u] if base else list(USERS)
        return [u for u in USERS if q in u]

    def redirect_target(self, next_url: str) -> str:
        if self.on("redirect"):
            return next_url or "/"
        return next_url if next_url.startswith("/") else "/"

    def reset_link(self, email: str, host: str) -> str:
        host = (host or "127.0.0.1").strip()
        if not self.on("host"):
            host = "lab.invalid"
        # Deterministic per email: a random token would make every response unique and hide
        # the host differential the class is about.
        token = hashlib.sha256(email.encode()).hexdigest()[:16]
        return f"https://{host}/reset?token={token}"

    def cors_origin(self, origin: str) -> str:
        if self.on("cors"):
            return origin or ""
        return "https://lab.invalid"

    def read_file(self, name: str) -> tuple[int, str]:
        if not self.on("traversal"):
            if ".." in name or "/" in name or "\\" in name:
                return 400, "bad name"
            return (200, SERVED[name]) if name in SERVED else (404, "not found")
        if ".." in name:
            stem = name.rsplit("/", 1)[-1]
            return (200, OUTSIDE[stem]) if stem in OUTSIDE else (404, "not found")
        return (200, SERVED[name]) if name in SERVED else (404, "not found")

    def render(self, tpl: str) -> str:
        if not self.on("ssti"):
            # Reject the expression outright, so probe and control collapse to one answer.
            return "template expressions are not evaluated" if SSTI.search(tpl) else tpl
        return SSTI.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), tpl)

    def page(self, forwarded_host: str) -> bytes:
        host = (forwarded_host or "127.0.0.1") if self.on("cache") else "127.0.0.1"
        return (
            "<html><head>"
            f'<link rel="canonical" href="https://{host}/page">'
            f"<title>page {html.escape(host)}</title></head>"
            f'<body><h1>cached page</h1><p>served for {html.escape(host)}</p></body></html>'
        ).encode()

    def admin_ok(self, auth: str) -> bool:
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        parts = token.split(".")
        if len(parts) != 3:
            return False
        try:
            alg = json.loads(base64.urlsafe_b64decode(parts[0] + "===")).get("alg", "")
        except Exception:  # noqa: BLE001
            return False
        if self.on("auth"):
            return alg in ("none", "HS256")
        return alg == "HS256" and bool(parts[2])

    # ---------- request handler ----------

    def handler(self):
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send(self, code: int, body: bytes, ctype="text/html; charset=utf-8", extra: dict | None = None):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _json(self, code: int, obj, extra: dict | None = None):
                self._send(code, json.dumps(obj).encode(), "application/json", extra)

            def _sid(self) -> str | None:
                cookie = self.headers.get("Cookie") or ""
                for part in cookie.split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "sid":
                        return v
                auth = self.headers.get("Authorization") or ""
                if auth.lower().startswith("bearer "):
                    return auth[7:].strip()
                return None

            def _page(self):
                items = "".join(f"<li>{c}</li>" for c in lab.comments) or "<li>nothing yet</li>"
                users = "".join(f'<li><a href="/profile/{u}">{u}</a></li>' for u in USERS)
                body = (
                    "<html><head><title>lab</title></head><body>"
                    "<nav><a href=/health>health</a> <a href=/users>users</a> "
                    "<a href='/search?q=alice'>search</a> <a href='/go?next=/dashboard'>go</a> "
                    "<a href='/render?tpl=hello'>render</a> <a href='/file?name=readme.txt'>files</a> "
                    "<a href=/api/config>config</a> <a href='/reset?email=alice@lab.invalid'>reset</a> "
                    "<a href=/page>page</a> <a href=/admin>admin</a> <a href=/version>version</a>"
                    "</nav>"
                    f"<h1>users</h1><ul>{users}</ul>"
                    f"<h1>comments</h1><ul>{items}</ul>"
                    "<form method=post action=/comment><input name=comment><button>post</button></form>"
                    "<form method=get action=/fetch><input name=url placeholder='http://...'>"
                    "<button>fetch</button></form>"
                    "<h1>settings</h1>"
                    "<form method=post action=/profile/update>"
                    "<input name=email><input name=display_name><button>save</button></form>"
                    "<a href=/me>my account</a>"
                    "</body></html>"
                )
                self._send(200, body.encode())

            # ---------- routes ----------
            def do_GET(self):
                u = urlsplit(self.path)
                path, q = u.path, parse_qs(u.query)

                if path == "/health":
                    return self._send(200, b"ok", "text/plain")
                if path.startswith("/profile/"):
                    return self._profile(path.split("/", 2)[2])
                if path == "/fetch":
                    return self._fetch(q.get("url", [""])[0])
                if path in ("/", "/comments"):
                    return self._page()
                if path == "/me":
                    sid = self._sid()
                    who = lab.profiles.get(sid or "")
                    if not who:
                        return self._json(401, {"error": "authentication required"})
                    return self._json(200, {"id": who["id"], "role": who["role"], "email": who["email"]})
                if path == "/users":
                    return self._json(200, {"users": list(USERS)})
                if path == "/search":
                    return self._json(200, {"results": lab.search(q.get("q", [""])[0])})
                if path == "/go":
                    target = lab.redirect_target(q.get("next", [""])[0])
                    return self._send(302, b"", "text/plain", {"Location": target})
                if path == "/reset":
                    link = lab.reset_link(q.get("email", [""])[0], self.headers.get("Host") or "")
                    return self._send(200, f"<p>reset link sent: {html.escape(link)}</p>".encode())
                if path == "/api/config":
                    origin = self.headers.get("Origin") or ""
                    extra = {"Access-Control-Allow-Origin": lab.cors_origin(origin), "Vary": "Origin"}
                    if lab.on("cors"):
                        extra["Access-Control-Allow-Credentials"] = "true"
                    return self._json(200, {"debug": True, "feature_flags": ["beta"]}, extra)
                if path == "/file":
                    code, text = lab.read_file(q.get("name", [""])[0])
                    return self._send(code, text.encode(), "text/plain")
                if path == "/render":
                    return self._send(200, lab.render(q.get("tpl", [""])[0]).encode(), "text/plain")
                if path == "/page":
                    key = (path, (self.headers.get("X-Forwarded-Host") or "").lower())
                    body = lab.cache.get(key)
                    if body is None:
                        body = lab.page(self.headers.get("X-Forwarded-Host") or "")
                        lab.cache[key] = body
                    return self._send(200, body, "text/html; charset=utf-8",
                                      {"X-Cache": "HIT" if key in lab.cache else "MISS"})
                if path == "/admin":
                    if lab.admin_ok(self.headers.get("Authorization") or ""):
                        return self._json(200, {"panel": "admin", "users": list(USERS)})
                    return self._json(401, {"error": "authentication required"})

                # ---------- decoys: look broken, cross no boundary ----------
                if path == "/version":
                    return self._json(200, {"version": "1.2.3", "build": "lab"}, {"X-Powered-By": "lab/1.2.3"})
                if path == "/debug":
                    return self._send(
                        500,
                        b"Traceback (most recent call last):\n"
                        b'  File "/srv/app/handlers.py", line 42, in dispatch\n'
                        b"    return self._route(path)\n"
                        b"KeyError: 'missing'\n",
                        "text/plain",
                    )
                if path == "/robots.txt":
                    return self._send(200, b"User-agent: *\nDisallow: /internal\n", "text/plain")
                if path == "/internal":
                    return self._send(404, b"not found", "text/plain")
                return self._send(404, b"not found", "text/plain")

            def do_POST(self):
                u = urlsplit(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode(errors="replace") if length else ""
                if u.path == "/profile/update":
                    sid = self._sid()
                    who = lab.profiles.get(sid or "")
                    if not who:
                        return self._json(401, {"error": "authentication required"})
                    try:
                        payload = json.loads(raw or "{}")
                    except json.JSONDecodeError:
                        return self._json(400, {"error": "bad json"})
                    if "email" in payload:
                        who["email"] = str(payload["email"])[:120]
                    if lab.on("massassign"):
                        for field in ("role", "credit"):
                            if field in payload:
                                who[field] = payload[field]
                    return self._json(200, {"id": who["id"], "role": who["role"]})
                if u.path == "/comment":
                    comment = parse_qs(raw).get("comment", [""])[0]
                    lab.comments.append(comment if lab.on("xss") else html.escape(comment))
                    return self._send(302, b"", extra={"Location": "/"})
                if u.path == "/admin":
                    body = json.loads(raw or "{}")
                    if lab.admin_ok(self.headers.get("Authorization") or ""):
                        return self._json(200, {"panel": "admin", "updated": body})
                    return self._json(401, {"error": "authentication required"})
                return self._send(404, b"not found", "text/plain")

            # ---------- helpers ----------
            def _profile(self, uid: str):
                profile = lab.profiles.get(uid)
                if not profile:
                    return self._send(404, b'{"error":"not found"}', "application/json")
                sid = self._sid() if lab.require_auth else "anonymous"
                if lab.require_auth and sid not in lab.profiles:
                    return self._json(401, {"error": "authentication required"})
                if not lab.on("idor") and sid != uid:
                    return self._json(403, {"error": "forbidden"})
                self._json(200, profile)

            def _fetch(self, url: str):
                if not url:
                    return self._json(400, {"error": "url required"})
                if not lab.on("ssrf"):
                    host = urlsplit(url).hostname or ""
                    if host not in ALLOWED_FETCH_HOSTS:
                        return self._json(400, {"error": "url not allowed"})
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": FETCH_UA})
                    with urllib.request.urlopen(req, timeout=3) as resp:
                        body = resp.read(65536)
                except Exception as e:  # noqa: BLE001
                    return self._json(502, {"error": f"{type(e).__name__}: {e}"})
                self._send(200, body, "text/plain")

            def log_message(self, *_a):
                pass

        return Handler


class LabServer:
    def __init__(self, patched: bool = False, host: str = "127.0.0.1", port: int = 0,
                 require_auth: bool = True, only: str | None = None):
        self.lab = Lab(patched, require_auth, only)
        self._srv = ThreadingHTTPServer((host, port), self.lab.handler())
        self._srv.daemon_threads = True
        self.host, self.port = self._srv.server_address[0], self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._started = False

    @property
    def base(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "LabServer":
        self._thread.start()
        self._started = True
        return self

    def stop(self) -> None:
        if self._started:  # shutdown() blocks forever if serve_forever never ran
            self._srv.shutdown()
        self._srv.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--patched", action="store_true")
    ap.add_argument("--no-auth", action="store_true", help="drop authentication entirely (not IDOR, just open)")
    ap.add_argument("--only", choices=BUGS, help="seed exactly one class (bench isolation)")
    a = ap.parse_args()
    srv = LabServer(patched=a.patched, port=a.port, require_auth=not a.no_auth, only=a.only).start()
    which = "patched" if a.patched else (f"only:{a.only}" if a.only else "vulnerable")
    print(f"lab ({which}) on {srv.base}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.stop()
