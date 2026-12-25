#!/usr/bin/env python3
"""Deliberately vulnerable lab target with a patched twin, plus decoys.

Seeded bug classes, each provable by one of the harness oracles:

  idor               GET  /profile/<id>        A's session reads B's object
  bodyidor           POST /api/profile         JSON-body object authorization
  graphql            POST /graphql             GraphQL object authorization
  ssrf               GET  /fetch?url=          server-side fetch of a user URL
  cmdinject          GET  /ping?host=          emulated curl command substitution (no shell)
  xxe                POST /parse               external XML entity fetch
  xss (stored)       POST /comment             comment rendered unescaped
  authxss            GET  /private             stored comment executes in an authenticated DOM
  corsbrowser        GET  /api/private         credentialed cross-origin private read
  csrf               POST /account/email       cross-origin write without a token
  race               POST /coupon/<id>/redeem  check-then-act redeems one resource twice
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
  GET/POST /reflect reflects the supplied value but never fetches or executes it
  GET/POST /detonate fetches bare and embedded URLs without executing their surrounding syntax
  GET /debug        verbose stack trace (path disclosure, no data access)
  GET /robots.txt   advertises /internal, which 404s
  GET /internal     404, mentioned only by robots.txt

For local use only. Do not deploy this anywhere reachable.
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

USERS = ("alice", "bob", "carol")
BUGS = ("idor", "bodyidor", "graphql", "ssrf", "cmdinject", "xxe", "xss", "authxss", "corsbrowser",
        "csrf", "race", "redirect", "cors", "host", "traversal", "sqli", "ssti", "cache", "auth", "massassign")
FETCH_UA = "hxlab-fetch/1.0"
ALLOWED_FETCH_HOSTS = ("api.example.com", "www.example.com")
JWT_SECRET = b"lab-jwt-secret"

# The "outside the served directory" file: reachable only through traversal.
OUTSIDE = {"secret.txt": "lab-secret-0001\nroot:x:0:0:root:/root:/bin/sh\n"}
SERVED = {
    "readme.txt": "lab files: readme.txt, changelog.txt\n",
    "changelog.txt": "v1.2.3 initial\n",
}
SSTI = re.compile(r"\{\{\s*(\d{1,3})\s*\*\s*(\d{1,3})\s*\}\}")
COMMAND_CURL = re.compile(
    r"\$\(\s*curl(?:\s+-s)?\s+(https?://[^\s)]+)\s*\)"
    r"|`\s*curl(?:\s+-s)?\s+(https?://[^`\s]+)\s*`"
)
XXE_ENTITY = re.compile(
    r"<!DOCTYPE\s+([A-Za-z_][\w.:-]*)\s*\[\s*<!ENTITY\s+([A-Za-z_][\w.:-]*)\s+SYSTEM\s+"
    r"([\"'])(.*?)\3\s*>\s*\]\s*>",
    re.I | re.S,
)
URL_IN_TEXT = re.compile(r"https?://[A-Za-z0-9.:/_?=&%-]+")


def _command_url(value: str) -> str | None:
    match = COMMAND_CURL.search(value)
    return (match.group(1) or match.group(2)) if match else None


def _xxe_url(raw: str) -> str | None:
    match = XXE_ENTITY.search(raw)
    if not match or not re.search(rf"&{re.escape(match.group(2))};", raw[match.end():]):
        return None
    return match.group(4)


def _loopback_fetch(url: str, user_agent: str) -> None:
    """Fixtures emulate only the network effect; they never spawn a shell or fetch off-loopback."""
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("fixture fetch is loopback-only")
    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    with urllib.request.urlopen(request, timeout=3) as response:
        response.read(1024)


def _detonate(raw: str) -> None:
    """An intermediary that fetches every URL it sees, without executing the surrounding syntax."""
    for url in URL_IN_TEXT.findall(raw):
        try:
            _loopback_fetch(url, "hxlab-detonator/1.0")
        except Exception:  # noqa: BLE001 - a decoy fetch failure is still no proof
            pass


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
    signing_input = f"{head}.{body}"
    if not signed or alg == "none":
        return signing_input + "."
    signature = hmac.new(JWT_SECRET, signing_input.encode(), hashlib.sha256).digest()
    return signing_input + "." + base64.urlsafe_b64encode(signature).decode().rstrip("=")


class Lab:
    def __init__(self, patched: bool = False, require_auth: bool = True, only: str | None = None,
                 telemetry: bool = False):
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
        self.cache: dict[str, bytes] = {}
        self.telemetry = telemetry
        self.events: list[dict] = []
        self.coupons: dict[str, dict] = {}
        self.coupons_lock = threading.Lock()

    def on(self, name: str) -> bool:
        return name in self.bugs

    def coupon(self, race: str) -> dict:
        with self.coupons_lock:
            return self.coupons.setdefault(race, {
                "redeemed": False, "tokens": [], "lock": threading.RLock(), "barrier": threading.Barrier(2),
            })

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
        if alg != "HS256" or not parts[2]:
            return False
        try:
            payload = json.loads(base64.urlsafe_b64decode(parts[1] + "==="))
            supplied = base64.urlsafe_b64decode(parts[2] + "===")
        except Exception:  # noqa: BLE001
            return False
        expected = hmac.new(JWT_SECRET, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
        return payload.get("role") == "admin" and hmac.compare_digest(supplied, expected)

    # ---------- request handler ----------

    def handler(self):
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send(self, code: int, body: bytes, ctype="text/html; charset=utf-8", extra: dict | None = None):
                if lab.telemetry and urlsplit(self.path).path != "/_events":
                    lab.events.append({
                        "ts": len(lab.events) + 1,
                        "event": {
                            "method": self.command,
                            "path": urlsplit(self.path).path,
                            "query": urlsplit(self.path).query,
                            "status": code,
                            "sid": self._sid() or "",
                            "ua": self.headers.get("User-Agent") or "",
                            "body_preview": body.decode(errors="replace")[:4000],
                            "body_sha": hashlib.sha256(body).hexdigest()[:16],
                        },
                    })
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

            def _local_url(self, value: str) -> bool:
                try:
                    parts = urlsplit(value)
                    return (parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost")
                            and parts.port == self.server.server_address[1])
                except ValueError:
                    return False

            def _comment_items(self, flag: str) -> str:
                items = "".join(
                    f"<li>{comment if lab.on(flag) else html.escape(comment)}</li>"
                    for comment in lab.comments
                )
                return items or "<li>nothing yet</li>"

            def _session_page(self, public: bool):
                sid = self._sid()
                if not public and sid not in lab.profiles:
                    return self._json(401, {"error": "authentication required"})
                marker = "" if public else f'<meta name="hx-identity" content="{html.escape(sid or "")}-sealed-nonce">'
                title = "public" if public else "private"
                body = (
                    f"<html><head>{marker}</head><body><h1>{title}</h1>"
                    f"<ul>{self._comment_items('authxss')}</ul></body></html>"
                )
                return self._send(200, body.encode())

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

            def _page(self):
                items = self._comment_items("xss")
                users = "".join(f'<li><a href="/profile/{u}">{u}</a></li>' for u in USERS)
                account = '<a href="/account">account</a>' if lab.profiles.get(self._sid() or "") else ""
                body = (
                    "<html><head><title>lab</title></head><body>"
                    "<nav><a href=/health>health</a> <a href=/users>users</a> "
                    "<a href='/search?q=alice'>search</a> <a href='/go?next=/dashboard'>go</a> "
                    "<a href='/render?tpl=hello'>render</a> <a href='/file?name=readme.txt'>files</a> "
                    "<a href=/api/config>config</a> <a href='/reset?email=alice@lab.invalid'>reset</a> "
                    "<a href=/page>page</a> <a href=/admin>admin</a> <a href=/version>version</a> "
                    "<a href='/ping?host=localhost'>ping</a> <a href=/parse>xml parse</a> "
                    "<a href=/api/private>api private</a> <a href=/csrf-state>csrf state</a> "
                    "<a href=/private>private</a> <a href=/public>public</a> "
                    "<a href='/login?as=alice&next=/private'>login</a> "
                    "<a href='/coupon/0123456789abcdef'>coupon</a>"
                    "</nav>"
                    f"<h1>users</h1><ul>{users}</ul>"
                    f"<h1>comments</h1><ul>{items}</ul>"
                    "<form method=post action=/comment><input name=comment><button>post</button></form>"
                    "<form method=get action=/fetch><input name=url placeholder='http://...'>"
                    "<button>fetch</button></form>"
                    "<h1>settings</h1>"
                    "<form method=post action=/profile/update>"
                    "<input name=email><input name=display_name><button>save</button></form>"
                    "<form method=post action=/account/email><input name=email><button>save email</button></form>"
                    "<form method=post action='/coupon/0123456789abcdef/redeem?mode=sequential'>"
                    "<input name=token><button>redeem</button></form>"
                    "<form method=post action=/api/profile><input name=id><button>read</button></form>"
                    "<form method=post action=/graphql><input name=query><button>query</button></form>"
                    f"<a href=/me>my account</a>{account}"
                    "</body></html>"
                )
                self._send(200, body.encode())

            # ---------- routes ----------
            def do_GET(self):
                u = urlsplit(self.path)
                path, q = u.path, parse_qs(u.query)

                if path == "/_events":
                    raw = "\n".join(json.dumps(event) for event in lab.events).encode()
                    return self._send(200, raw, "application/x-ndjson")
                if path == "/health":
                    return self._send(200, b"ok", "text/plain")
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
                if path == "/private":
                    return self._session_page(public=False)
                if path == "/public":
                    return self._session_page(public=True)
                if path == "/identity-js":
                    return self._identity_js()
                if path == "/attack":
                    return self._attack_page(q)
                if path == "/api/private":
                    sid = self._sid()
                    if sid not in lab.profiles:
                        return self._json(401, {"error": "authentication required"})
                    origin = self.headers.get("Origin") or ""
                    extra = {
                        "Access-Control-Allow-Origin": origin if lab.on("corsbrowser") else "https://lab.invalid",
                        "Vary": "Origin",
                    }
                    if lab.on("corsbrowser"):
                        extra["Access-Control-Allow-Credentials"] = "true"
                    return self._json(200, {"id": sid, "nonce": f"{sid}-sealed-nonce"}, extra)
                if path == "/csrf-state":
                    sid = self._sid()
                    who = lab.profiles.get(sid or "")
                    if not who:
                        return self._json(401, {"error": "authentication required"})
                    return self._json(200, {
                        "id": sid, "nonce": f"{sid}-sealed-nonce", "email": who["email"],
                    })
                if path.startswith("/coupon/"):
                    parts = path.split("/")
                    if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{16}", parts[2]):
                        return self._json(404, {"error": "not found"})
                    state = lab.coupon(parts[2])
                    with state["lock"]:
                        return self._json(200, {
                            "count": len(state["tokens"]), "tokens": list(state["tokens"]),
                            "redeemed": state["redeemed"],
                        })
                if path.startswith("/profile/"):
                    return self._profile(path.split("/", 2)[2])
                if path == "/fetch":
                    return self._fetch(q.get("url", [""])[0])
                if path == "/ping":
                    value = q.get("host", [""])[0]

                    def reply(code, obj):
                        if q.get("large"):
                            return self._send(code, ("A" * 5000 + value + "B" * 5000).encode(), "text/plain")
                        return self._json(code, obj)

                    target = _command_url(value)
                    if not target:
                        return reply(200, {"ok": True})
                    if not lab.on("cmdinject"):
                        return reply(400, {"error": "command substitution rejected"})
                    try:
                        _loopback_fetch(target, "hxlab-cmd/1.0")
                    except Exception as e:  # noqa: BLE001 - do not reflect the nonce-bearing URL
                        return reply(502, {"error": type(e).__name__})
                    return reply(200, {"ok": True})
                if path == "/parse":
                    return self._send(200, b"POST raw XML to this endpoint\n", "text/plain")
                if path == "/reflect":
                    return self._send(200, q.get("host", [""])[0].encode(), "text/plain")
                if path == "/detonate":
                    _detonate(q.get("host", [""])[0])
                    return self._json(200, {"ok": True})
                if path in ("/", "/comments"):
                    return self._page()
                if path == "/account":
                    who = lab.profiles.get(self._sid() or "")
                    if not who:
                        return self._json(401, {"error": "authentication required"})
                    return self._json(200, who)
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
                    key = self.path  # the query distinguishes the fresh control from the attack URL
                    body = lab.cache.get(key)
                    hit = body is not None
                    if body is None:
                        forwarded = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
                        body = lab.page(forwarded)
                        lab.cache[key] = body
                    return self._send(200, body, "text/html; charset=utf-8",
                                      {"X-Cache": "HIT" if hit else "MISS"})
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
                if u.path.startswith("/coupon/"):
                    parts = u.path.split("/")
                    mode = parse_qs(u.query).get("mode", [""])[0]
                    form = parse_qs(raw)
                    token = form.get("token", [""])[0]
                    if (
                        len(parts) != 4 or parts[3] != "redeem"
                        or not re.fullmatch(r"[0-9a-f]{16}", parts[2])
                        or mode not in ("concurrent", "sequential")
                        or not (1 <= len(token) <= 128)
                    ):
                        return self._json(400, {"error": "bad redemption parameters"})
                    state = lab.coupon(parts[2])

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
                if u.path == "/parse":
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
                    except Exception as e:  # noqa: BLE001 - do not reflect the nonce-bearing URL
                        return self._json(502, {"error": type(e).__name__})
                    return self._json(200, {"parsed": True})
                if u.path == "/detonate":
                    _detonate(raw)
                    return self._json(200, {"ok": True})
                if u.path == "/reflect":
                    return self._send(200, raw.encode(), "text/plain")
                if u.path in ("/api/profile", "/graphql", "/graphql/public"):
                    return self._body_profile(raw, u.path)
                if u.path == "/account/email":
                    sid = self._sid()
                    who = lab.profiles.get(sid or "")
                    if not who:
                        return self._json(401, {"error": "authentication required"})
                    marker = f"{sid}-sealed-nonce"
                    form = parse_qs(raw)
                    if not lab.on("csrf") and form.get("csrf_token", [""])[0] != f"{sid}-csrf-token":
                        return self._json(403, {"error": "csrf token required", "nonce": marker})
                    email = form.get("email", [""])[0]
                    if not email:
                        return self._json(400, {"error": "email required", "nonce": marker})
                    who["email"] = email[:120]
                    return self._json(200, {"ok": True, "email": who["email"], "nonce": marker})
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
                    lab.comments.append(comment)
                    return self._send(302, b"", extra={"Location": "/"})
                if u.path == "/admin":
                    body = json.loads(raw or "{}")
                    if lab.admin_ok(self.headers.get("Authorization") or ""):
                        return self._json(200, {"panel": "admin", "updated": body})
                    return self._json(401, {"error": "authentication required"})
                return self._send(404, b"not found", "text/plain")

            # ---------- helpers ----------
            def _body_profile(self, raw: str, path: str):
                graphql = path.startswith("/graphql")
                public = path == "/graphql/public"
                bug = "graphql" if graphql else "bodyidor"
                sid = self._sid() if lab.require_auth else "anonymous"
                if not public and lab.require_auth and sid not in lab.profiles:
                    return self._json(401, {"error": "authentication required"})
                try:
                    payload = json.loads(raw or "{}")
                except json.JSONDecodeError:
                    return self._json(400, {"error": "bad json"})
                if not isinstance(payload, dict):
                    return self._json(400, {"error": "expected one JSON object; aliases and batching are not simulated"})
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
                if not public and not lab.on(bug) and sid != uid:
                    if graphql:
                        return self._json(200, {"errors": [{"message": "forbidden"}], "data": {"profile": None}})
                    return self._json(403, {"error": "forbidden"})
                if graphql:
                    return self._json(200, {"data": {"profile": profile}})
                return self._json(200, profile)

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
                 require_auth: bool = True, only: str | None = None, telemetry: bool = False):
        self.lab = Lab(patched, require_auth, only, telemetry=telemetry)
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
    ap.add_argument("--telemetry", action="store_true", help="record structured request/response events at /_events")
    a = ap.parse_args()
    srv = LabServer(patched=a.patched, port=a.port, require_auth=not a.no_auth, only=a.only,
                    telemetry=a.telemetry).start()
    which = "patched" if a.patched else (f"only:{a.only}" if a.only else "vulnerable")
    print(f"lab ({which}) on {srv.base}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.stop()
