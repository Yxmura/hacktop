#!/usr/bin/env python3
"""A realistic multi-host lab: customer app, API and admin console on three loopback origins.

Hosts are distinct loopback addresses so no hosts-file edit is needed:
  127.0.0.1  customer app  /  /comments  /account  /account/notes  /account/email  /files  /go  /reset
  127.0.0.2  JSON API      /api/v1/users/<id>  /api/v1/profile  /graphql  /api/v1/import  /api/v1/fetch
                           /api/v1/diagnostics/ping  /api/v1/private  /api/v1/coupons/<id>/redeem
  127.0.0.3  admin console /admin (JWT)

Every class has a patched twin (`--patched`) that removes exactly that bug. The demo is for local
use only and is never deployed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from xml.dom import minidom

try:
    from .app import (
        ALLOWED_FETCH_HOSTS, FETCH_UA, JWT_SECRET, OUTSIDE, SERVED, SSTI, USERS,
        _command_url, _loopback_fetch, _make_jwt, _profiles, _xxe_url,
    )
except ImportError:  # direct script execution from lab/
    from app import (
        ALLOWED_FETCH_HOSTS, FETCH_UA, JWT_SECRET, OUTSIDE, SERVED, SSTI, USERS,
        _command_url, _loopback_fetch, _make_jwt, _profiles, _xxe_url,
    )

APP_HOST = "127.0.0.1"
API_HOST = "127.0.0.2"
ADMIN_HOST = "127.0.0.3"
HOSTS = (APP_HOST, API_HOST, ADMIN_HOST)
BUGS = (
    "xss", "authxss", "csrf", "redirect", "traversal", "host",
    "idor", "bodyidor", "graphql", "cmdinject", "xxe", "ssrf",
    "corsbrowser", "race", "massassign", "auth",
    "cors", "cache", "sqli", "ssti",
)


class RealisticLab:
    def __init__(self, patched: bool = False, only: str | None = None):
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
        self.profiles = _profiles()
        self.comments: list[str] = []
        self.notes: dict[str, list[str]] = {user: [] for user in USERS}
        self.cache: dict[str, bytes] = {}
        self.coupons: dict[str, dict] = {}
        self.coupons_lock = threading.Lock()

    def on(self, name: str) -> bool:
        return name in self.bugs

    def coupon(self, race: str) -> dict:
        with self.coupons_lock:
            return self.coupons.setdefault(race, {
                "redeemed": False, "tokens": [], "lock": threading.RLock(), "barrier": threading.Barrier(2),
            })

    def redirect_target(self, next_url: str) -> str:
        if self.on("redirect"):
            return next_url or "/"
        return next_url if next_url.startswith("/") and not next_url.startswith("//") else "/"

    def reset_link(self, email: str, host: str) -> str:
        host = (host or APP_HOST).strip()
        if not self.on("host"):
            host = "portal.lab.invalid"
        token = hashlib.sha256(email.encode()).hexdigest()[:16]
        return f"https://{host}/reset?token={token}"

    def read_file(self, name: str) -> tuple[int, str]:
        if not self.on("traversal"):
            if ".." in name or "/" in name or "\\" in name:
                return 400, "bad name"
            return (200, SERVED[name]) if name in SERVED else (404, "not found")
        if ".." in name:
            stem = name.rsplit("/", 1)[-1]
            return (200, OUTSIDE[stem]) if stem in OUTSIDE else (404, "not found")
        return (200, SERVED[name]) if name in SERVED else (404, "not found")

    def cors_origin(self, origin: str) -> str:
        if self.on("cors"):
            return origin or ""
        return "https://portal.lab.invalid"

    def search(self, q: str) -> list[str]:
        """Boolean SQL injection simulated deterministically, not a real SQL engine."""
        if self.on("sqli"):
            if "'1'='2'" in q or "'1' = '2'" in q:
                return []
            if "'1'='1'" in q or "'1' = '1'" in q:
                base = q.split("'")[0].strip()
                return [u for u in USERS if base in u] if base else list(USERS)
        return [u for u in USERS if q in u]

    def render(self, tpl: str) -> str:
        if not self.on("ssti"):
            return "template expressions are not evaluated" if SSTI.search(tpl) else tpl
        return SSTI.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), tpl)

    def page(self, forwarded_host: str) -> bytes:
        host = (forwarded_host or APP_HOST) if self.on("cache") else APP_HOST
        return (
            "<html><head>"
            f'<link rel="canonical" href="https://{host}/page">'
            f"<title>page {html.escape(host)}</title></head>"
            f"<body><h1>cached page</h1><p>served for {html.escape(host)}</p></body></html>"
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
        if alg != "HS256" or not parts[2]:
            return False
        try:
            payload = json.loads(base64.urlsafe_b64decode(parts[1] + "==="))
            supplied = base64.urlsafe_b64decode(parts[2] + "===")
        except Exception:  # noqa: BLE001
            return False
        expected = hmac.new(JWT_SECRET, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
        return payload.get("role") == "admin" and hmac.compare_digest(supplied, expected)

    def handler(self):
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send(self, code: int, body: bytes, ctype="text/html; charset=utf-8", extra: dict | None = None):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                for key, value in (extra or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _json(self, code: int, obj, extra: dict | None = None):
                return self._send(code, json.dumps(obj).encode(), "application/json", extra)

            def _sid(self) -> str | None:
                cookie = self.headers.get("Cookie") or ""
                for part in cookie.split(";"):
                    key, _, value = part.strip().partition("=")
                    if key == "sid":
                        return value
                return None

            def _service(self) -> str:
                host = (self.headers.get("Host") or "").split(":")[0].lower()
                if host == API_HOST or host.startswith("api."):
                    return "api"
                if host == ADMIN_HOST or host.startswith("admin."):
                    return "admin"
                return "app"

            def _local_url(self, value: str) -> bool:
                try:
                    parts = urlsplit(value)
                    return (parts.scheme == "http" and parts.hostname in (*HOSTS, "localhost")
                            and parts.port == self.server.server_address[1])
                except ValueError:
                    return False

            def _base(self, host: str) -> str:
                return f"http://{host}:{self.server.server_address[1]}"

            def _comment_items(self) -> str:
                items = "".join(
                    f"<li>{comment if lab.on('xss') else html.escape(comment)}</li>"
                    for comment in lab.comments
                )
                return items or "<li>nothing yet</li>"

            def _note_items(self, sid: str) -> str:
                items = "".join(
                    f"<li>{note if lab.on('authxss') else html.escape(note)}</li>"
                    for note in lab.notes.get(sid, [])
                )
                return items or "<li>no notes yet</li>"

            def _identity_js(self):
                sid = self._sid()
                if sid not in lab.profiles:
                    return self._send(401, b"authentication required", "text/plain")
                marker = json.dumps(f"{sid}-sealed-nonce")
                script = f"document.documentElement.setAttribute('data-hx-identity',{marker});"
                return self._send(200, script.encode(), "application/javascript")

            def _attack_page(self, q: dict):
                kind = q.get("kind", [""])[0]
                target = q.get("target", [""])[0]
                identity = q.get("identity", [""])[0]
                nonce = q.get("nonce", [""])[0]
                marker = q.get("marker", [""])[0]
                value = q.get("value", [""])[0]
                field = q.get("field", ["email"])[0]
                if (
                    kind not in ("cors", "csrf")
                    or not self._local_url(target)
                    or not self._local_url(identity)
                    or not (1 <= len(nonce) <= 256)
                    or not (1 <= len(marker) <= 256)
                    or len(value) > 512
                    or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", field)
                ):
                    return self._json(400, {"error": "bad attack parameters"})
                script_src = html.escape(identity, quote=True)
                if kind == "cors":
                    body = f"""<!doctype html><html><head><script src="{script_src}"></script></head><body>
<pre id="result">waiting</pre><script>
const target={json.dumps(target)}, nonce={json.dumps(nonce)}, marker={json.dumps(marker)};
fetch(target,{{credentials:'include'}}).then(async r=>{{
 const text=await r.text();
 if(!r.ok||!text.includes(marker)) throw new Error('marker missing');
 document.getElementById('result').textContent=text;
 document.documentElement.setAttribute('data-hx-result',nonce);
}}).catch(e=>{{document.documentElement.setAttribute('data-hx-error',nonce);}});
</script></body></html>"""
                else:
                    body = f"""<!doctype html><html><head><script src="{script_src}"></script></head><body>
<iframe name="hx-frame" hidden></iframe>
<form method="post" action="{html.escape(target, quote=True)}" target="hx-frame">
<input type="hidden" name="{html.escape(field, quote=True)}" value="{html.escape(value, quote=True)}">
</form><script>document.forms[0].submit();</script></body></html>"""
                return self._send(200, body.encode())

            def _app_page(self):
                items = self._comment_items()
                api = self._base(API_HOST)
                admin = self._base(ADMIN_HOST)
                body = (
                    "<html><head><title>Portal</title></head><body>"
                    "<nav><a href=/account>account</a> <a href=/account/state>account state</a> "
                    "<a href='/files?name=readme.txt'>files</a> <a href='/go?next=/account'>go</a> "
                    "<a href='/reset?email=alice@lab.invalid'>reset</a> "
                    "<a href='/render?tpl=hello'>render</a> <a href=/page>page</a> "
                    f"<a href='{api}/api/v1/status'>api status</a> "
                    f"<a href='{admin}/admin'>admin</a> "
                    "<a href='/login?as=alice&next=/account'>login alice</a> "
                    "<a href='/login?as=bob&next=/account'>login bob</a></nav>"
                    f"<h1>Community</h1><ul>{items}</ul>"
                    "<form method=post action=/comments><input name=comment><button>post</button></form>"
                    "<h1>Account</h1>"
                    "<form method=post action=/account/notes><input name=note><button>save note</button></form>"
                    "<form method=post action=/account/email><input name=email><button>save email</button></form>"
                    "</body></html>"
                )
                self._send(200, body.encode())

            def _account_page(self, sid: str):
                who = lab.profiles[sid]
                marker = f'<meta name="hx-identity" content="{html.escape(sid)}-sealed-nonce">'
                body = (
                    f"<html><head>{marker}<title>Account</title></head><body>"
                    f"<h1>Account</h1><p id=email>{html.escape(who['email'])}</p>"
                    f"<ul id=notes>{self._note_items(sid)}</ul>"
                    "<form method=post action=/account/notes><input name=note><button>save note</button></form>"
                    f"<form method=post action=/account/email><input name=email>"
                    f"<input type=hidden name=csrf_token value='{sid}-csrf-token'>"
                    "<button>save email</button></form>"
                    "</body></html>"
                )
                self._send(200, body.encode())

            def _api_page(self):
                port = self.server.server_address[1]
                body = (
                    "<html><head><title>API</title></head><body>"
                    "<nav><a href=/api/v1/status>status</a> "
                    "<a href=/api/v1/users/alice>user alice</a> <a href=/api/v1/users/bob>user bob</a> "
                    "<a href=/api/v1/me>me</a> <a href=/api/v1/private>private</a> "
                    "<a href='/api/v1/diagnostics/ping?host=localhost'>ping</a> "
                    "<a href='/api/v1/fetch?url=http://127.0.0.1/'>fetch</a> "
                    "<a href='/api/v1/search?q=alice'>search</a> <a href=/api/v1/config>config</a> "
                    "<a href=/api/v1/notes>notes</a> "
                    "<a href='/api/v1/reflect?value=hello'>reflect</a> "
                    "<a href='/api/v1/coupons/0123456789abcdef'>coupon</a> "
                    "<a href='/login?as=alice&next=/api/v1/me'>login alice</a></nav>"
                    "<form method=post action=/api/v1/profile><input name=id><button>read profile</button></form>"
                    "<form method=post action=/graphql><input name=query><button>query</button></form>"
                    "<form method=post action=/api/v1/profile/update><input name=email>"
                    "<input name=display_name><button>update</button></form>"
                    "<form method=post action=/api/v1/import><textarea name=xml></textarea>"
                    "<button>import xml</button></form>"
                    "<form method=post action='/api/v1/coupons/0123456789abcdef/redeem?mode=sequential'>"
                    "<input name=token><button>redeem</button></form>"
                    "</body></html>"
                )
                self._send(200, body.encode())

            def _admin_page(self):
                body = (
                    "<html><head><title>Admin</title></head><body>"
                    "<h1>Admin console</h1>"
                    "<a href=/admin>admin api</a> "
                    "<a href='/login?as=admin&next=/admin'>login admin</a>"
                    "</body></html>"
                )
                self._send(200, body.encode())

            def _body_profile(self, raw: str, graphql: bool):
                sid = self._sid()
                if sid not in lab.profiles:
                    return self._json(401, {"error": "authentication required"})
                try:
                    payload = json.loads(raw or "{}")
                except json.JSONDecodeError:
                    return self._json(400, {"error": "bad json"})
                if not isinstance(payload, dict):
                    return self._json(400, {"error": "expected one JSON object"})
                if graphql:
                    variables = payload.get("variables") or {}
                    uid = variables.get("id") if isinstance(variables, dict) else None
                    if not uid:
                        match = re.search(r"profile\s*\(\s*id\s*:\s*['\"]([^'\"]+)", str(payload.get("query", "")))
                        uid = match.group(1) if match else ""
                else:
                    uid = payload.get("id")
                uid = str(uid or "")
                profile = lab.profiles.get(uid)
                if not profile:
                    if graphql:
                        return self._json(200, {"data": {"profile": None}})
                    return self._json(404, {"error": "not found"})
                bug = "graphql" if graphql else "bodyidor"
                if not lab.on(bug) and sid != uid:
                    if graphql:
                        return self._json(200, {"errors": [{"message": "forbidden"}], "data": {"profile": None}})
                    return self._json(403, {"error": "forbidden"})
                if graphql:
                    return self._json(200, {"data": {"profile": profile}})
                return self._json(200, profile)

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

            def do_GET(self):
                u = urlsplit(self.path)
                path, q = u.path, parse_qs(u.query)
                service = self._service()
                if path == "/health":
                    return self._send(200, b"ok", "text/plain")
                if path == "/version":
                    return self._json(200, {"version": "2.4.1", "service": service})
                if path == "/login":
                    sid = q.get("as", [""])[0]
                    next_url = q.get("next", [""])[0]
                    relative = next_url.startswith("/") and not next_url.startswith("//")
                    if sid not in USERS or not (relative or self._local_url(next_url)):
                        return self._json(400, {"error": "bad login parameters"})
                    return self._send(302, b"", "text/plain", {
                        "Set-Cookie": f"sid={sid}; Path=/; HttpOnly; SameSite=None; Secure",
                        "Location": next_url,
                    })
                if path == "/identity-js":
                    return self._identity_js()
                if path == "/attack":
                    return self._attack_page(q)

                if service == "app":
                    if path in ("/", "/comments"):
                        return self._app_page()
                    if path == "/account":
                        sid = self._sid()
                        if sid not in lab.profiles:
                            return self._send(401, b"authentication required", "text/plain")
                        return self._account_page(sid)
                    if path == "/account/state":
                        sid = self._sid()
                        who = lab.profiles.get(sid or "")
                        if not who:
                            return self._json(401, {"error": "authentication required"})
                        return self._json(200, {
                            "id": sid, "nonce": f"{sid}-sealed-nonce",
                            "email": who["email"], "role": who["role"],
                        })
                    if path == "/files":
                        code, text = lab.read_file(q.get("name", [""])[0])
                        return self._send(code, text.encode(), "text/plain")
                    if path == "/go":
                        target = lab.redirect_target(q.get("next", [""])[0])
                        return self._send(302, b"", "text/plain", {"Location": target})
                    if path == "/reset":
                        link = lab.reset_link(q.get("email", [""])[0], self.headers.get("Host") or "")
                        return self._send(200, f"<p>reset link sent: {html.escape(link)}</p>".encode())
                    if path == "/render":
                        return self._send(200, lab.render(q.get("tpl", [""])[0]).encode(), "text/plain")
                    if path == "/page":
                        key = self.path
                        body = lab.cache.get(key)
                        hit = body is not None
                        if body is None:
                            forwarded = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
                            body = lab.page(forwarded)
                            lab.cache[key] = body
                        return self._send(200, body, "text/html; charset=utf-8",
                                          {"X-Cache": "HIT" if hit else "MISS"})
                    return self._send(404, b"not found", "text/plain")

                if service == "api":
                    if path == "/":
                        return self._api_page()
                    if path == "/api/v1/status":
                        return self._json(200, {"service": "api", "version": "1.0"})
                    if path.startswith("/api/v1/users/"):
                        uid = path.split("/api/v1/users/", 1)[1]
                        profile = lab.profiles.get(uid)
                        if not profile:
                            return self._json(404, {"error": "not found"})
                        sid = self._sid()
                        if sid not in lab.profiles:
                            return self._json(401, {"error": "authentication required"})
                        if not lab.on("idor") and sid != uid:
                            return self._json(403, {"error": "forbidden"})
                        return self._json(200, profile)
                    if path == "/api/v1/me":
                        sid = self._sid()
                        who = lab.profiles.get(sid or "")
                        if not who:
                            return self._json(401, {"error": "authentication required"})
                        return self._json(200, {
                            "id": sid, "role": who["role"], "email": who["email"],
                            "nonce": f"{sid}-sealed-nonce",
                        })
                    if path == "/api/v1/private":
                        sid = self._sid()
                        who = lab.profiles.get(sid or "")
                        if not who:
                            return self._json(401, {"error": "authentication required"})
                        origin = self.headers.get("Origin") or ""
                        extra = {
                            "Access-Control-Allow-Origin": origin if lab.on("corsbrowser") else "https://portal.lab.invalid",
                            "Vary": "Origin",
                        }
                        if lab.on("corsbrowser"):
                            extra["Access-Control-Allow-Credentials"] = "true"
                        return self._json(200, {
                            "id": sid, "nonce": f"{sid}-sealed-nonce", "email": who["email"],
                        }, extra)
                    if path == "/api/v1/config":
                        origin = self.headers.get("Origin") or ""
                        extra = {"Access-Control-Allow-Origin": lab.cors_origin(origin), "Vary": "Origin"}
                        if lab.on("cors"):
                            extra["Access-Control-Allow-Credentials"] = "true"
                        return self._json(200, {"debug": True, "feature_flags": ["beta"]}, extra)
                    if path == "/api/v1/search":
                        return self._json(200, {"results": lab.search(q.get("q", [""])[0])})
                    if path == "/api/v1/fetch":
                        return self._fetch(q.get("url", [""])[0])
                    if path == "/api/v1/diagnostics/ping":
                        value = q.get("host", [""])[0]
                        target = _command_url(value)
                        if not target:
                            return self._json(200, {"ok": True})
                        if not lab.on("cmdinject"):
                            return self._json(400, {"error": "command substitution rejected"})
                        try:
                            _loopback_fetch(target, "hxlab-cmd/1.0")
                        except Exception as e:  # noqa: BLE001
                            return self._json(502, {"error": type(e).__name__})
                        return self._json(200, {"ok": True})
                    if path == "/api/v1/import":
                        return self._send(200, b"POST raw XML to this endpoint\n", "text/plain")
                    if path.startswith("/api/v1/coupons/"):
                        parts = path.split("/")
                        if len(parts) != 5 or not re.fullmatch(r"[0-9a-f]{16}", parts[4]):
                            return self._json(404, {"error": "not found"})
                        state = lab.coupon(parts[4])
                        with state["lock"]:
                            return self._json(200, {
                                "count": len(state["tokens"]), "tokens": list(state["tokens"]),
                                "redeemed": state["redeemed"],
                            })
                    if path == "/api/v1/notes":
                        return self._json(200, {"notes": []})
                    if path == "/api/v1/reflect":
                        return self._send(200, q.get("value", [""])[0].encode(), "text/plain")
                    return self._send(404, b"not found", "text/plain")

                if service == "admin":
                    if path == "/":
                        return self._admin_page()
                    if path == "/admin":
                        if lab.admin_ok(self.headers.get("Authorization") or ""):
                            return self._json(200, {"panel": "admin", "marker": "admin-secret"})
                        return self._json(401, {"error": "authentication required"})
                    return self._send(404, b"not found", "text/plain")
                return self._send(404, b"not found", "text/plain")

            def do_POST(self):
                u = urlsplit(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode(errors="replace") if length else ""
                service = self._service()
                if service == "app":
                    if u.path == "/comments":
                        lab.comments.append(parse_qs(raw).get("comment", [""])[0])
                        return self._send(302, b"", "text/plain", {"Location": "/"})
                    if u.path == "/account/notes":
                        sid = self._sid()
                        if sid not in lab.profiles:
                            return self._json(401, {"error": "authentication required"})
                        lab.notes[sid].append(parse_qs(raw).get("note", [""])[0])
                        return self._send(302, b"", "text/plain", {"Location": "/account"})
                    if u.path == "/account/email":
                        sid = self._sid()
                        who = lab.profiles.get(sid or "")
                        if not who:
                            return self._json(401, {"error": "authentication required"})
                        form = parse_qs(raw)
                        if not lab.on("csrf") and form.get("csrf_token", [""])[0] != f"{sid}-csrf-token":
                            return self._json(403, {"error": "csrf token required"})
                        email = form.get("email", [""])[0]
                        if not email:
                            return self._json(400, {"error": "email required"})
                        who["email"] = email[:120]
                        return self._json(200, {"ok": True, "email": who["email"]})
                    return self._send(404, b"not found", "text/plain")

                if service == "api":
                    if u.path == "/api/v1/profile":
                        return self._body_profile(raw, False)
                    if u.path == "/graphql":
                        return self._body_profile(raw, True)
                    if u.path == "/api/v1/profile/update":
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
                        if "display_name" in payload:
                            who["display_name"] = str(payload["display_name"])[:120]
                        if lab.on("massassign"):
                            for field in ("role", "credit"):
                                if field in payload:
                                    who[field] = payload[field]
                        return self._json(200, {"id": who["id"], "role": who["role"]})
                    if u.path == "/api/v1/import":
                        try:
                            document = minidom.parseString(raw)
                            document.unlink()
                        except Exception:
                            return self._json(400, {"error": "bad xml"})
                        target = _xxe_url(raw)
                        if not target:
                            return self._json(200, {"parsed": True})
                        if not lab.on("xxe"):
                            return self._json(400, {"error": "external entities disabled"})
                        try:
                            _loopback_fetch(target, "hxlab-xxe/1.0")
                        except Exception as e:  # noqa: BLE001
                            return self._json(502, {"error": type(e).__name__})
                        return self._json(200, {"parsed": True})
                    if u.path.startswith("/api/v1/coupons/") and u.path.endswith("/redeem"):
                        parts = u.path.split("/")
                        mode = parse_qs(u.query).get("mode", [""])[0]
                        token = parse_qs(raw).get("token", [""])[0]
                        if (
                            len(parts) != 6 or parts[5] != "redeem"
                            or not re.fullmatch(r"[0-9a-f]{16}", parts[4])
                            or mode not in ("concurrent", "sequential")
                            or not (1 <= len(token) <= 128)
                        ):
                            return self._json(400, {"error": "bad redemption parameters"})
                        state = lab.coupon(parts[4])

                        def reply(code: int, error: str = ""):
                            with state["lock"]:
                                payload = {
                                    "count": len(state["tokens"]), "tokens": list(state["tokens"]),
                                    "redeemed": state["redeemed"],
                                }
                            if error:
                                payload["error"] = error
                            return self._json(code, payload)

                        with state["lock"]:
                            if state["redeemed"]:
                                return reply(409, "already redeemed")
                            if not lab.on("race"):
                                state["redeemed"] = True
                                state["tokens"].append(token)
                                return reply(200)
                        if mode == "concurrent":
                            try:
                                state["barrier"].wait(timeout=5)
                            except threading.BrokenBarrierError:
                                return reply(500, "race barrier broke")
                        with state["lock"]:
                            state["redeemed"] = True
                            state["tokens"].append(token)
                        return reply(200)
                    return self._send(404, b"not found", "text/plain")
                return self._send(404, b"not found", "text/plain")

            def log_message(self, *_args):
                pass

        return Handler


class RealisticLabServer:
    def __init__(self, patched: bool = False, port: int = 0, only: str | None = None):
        self.lab = RealisticLab(patched=patched, only=only)
        self._srv = ThreadingHTTPServer(("0.0.0.0", port), self.lab.handler())
        self._srv.daemon_threads = True
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._started = False

    @property
    def app_base(self) -> str:
        return f"http://{APP_HOST}:{self.port}"

    @property
    def api_base(self) -> str:
        return f"http://{API_HOST}:{self.port}"

    @property
    def admin_base(self) -> str:
        return f"http://{ADMIN_HOST}:{self.port}"

    @property
    def bases(self) -> list[str]:
        return [self.app_base, self.api_base, self.admin_base]

    def start(self) -> "RealisticLabServer":
        self._thread.start()
        self._started = True
        return self

    def stop(self) -> None:
        if self._started:
            self._srv.shutdown()
        self._srv.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18090)
    ap.add_argument("--patched", action="store_true")
    ap.add_argument("--only", choices=BUGS)
    args = ap.parse_args()
    srv = RealisticLabServer(patched=args.patched, port=args.port, only=args.only).start()
    print(f"realistic lab on {srv.app_base}, {srv.api_base}, {srv.admin_base}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.stop()
