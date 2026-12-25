"""Durable attack surface: what exists, what was tested, who holds it.

This is the piece that fixes the biggest measured waste in our runs - an agent guessing route names
because nothing remembered that `/users` had already listed the users, or that `/profile/{id}` had
already been tried. The model still does discovery; the harness remembers it across steps, workers
and runs.

Backed by katana when installed (fast, JS-aware), otherwise a stdlib spider. Both go through scope.
"""

from __future__ import annotations

import html.parser
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field

from .util import alg_none_jwt, read_jsonl, utcnow

ID_SEGMENT = re.compile(
    r"^(?:\d+|0x[0-9a-f]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9a-f]{16,}|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]{5,}|[^@\s]+@[^@\s]+\.[a-z]{2,})$",
    re.I,
)
ID_PARENT_HINTS = {
    "profile", "profiles", "user", "users", "account", "accounts", "order", "orders",
    "document", "documents", "item", "items", "object", "objects",
}
STATIC_SEGMENTS = {
    "state", "status", "notes", "email", "settings", "update", "delete", "edit", "create", "new",
    "search", "list", "me", "private", "public", "login", "logout", "password", "history",
    "preferences", "comments", "notifications", "export", "import", "avatar", "csrf-state",
    "account", "profile", "admin", "health", "version", "feed", "docs", "help",
}


def _leaf(template: str) -> str:
    return template.rsplit("/", 1)[-1].lower()


def template_path(path: str) -> str:
    """Collapse identifier-looking segments so /profile/bob and /profile/carol are one row."""
    parts = []
    for seg in (path or "/").split("/"):
        parts.append("{id}" if seg and ID_SEGMENT.match(seg) else seg)
    return "/".join(parts) or "/"


@dataclass
class Entry:
    key: str
    scheme: str
    host: str
    port: int | None
    method: str
    template: str
    params: list[str] = field(default_factory=list)
    source: str = "model"
    first_seen: str = ""
    last_seen: str = ""
    tested: bool = False
    notes: str = ""
    lease_until: float = 0.0
    lease_by: str = ""
    identities: list[str] = field(default_factory=list)


class Surface:
    def __init__(self, path: str = ".hx/surface.jsonl"):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    # ---------- storage ----------

    def all(self) -> list[Entry]:
        return [Entry(**row) for row in read_jsonl(self.path)]

    def _rewrite(self, entries: list[Entry]) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            for e in entries:
                f.write(json.dumps(asdict(e), sort_keys=True) + "\n")
        os.replace(tmp, self.path)

    def get(self, key: str) -> Entry | None:
        return next((e for e in self.all() if e.key == key), None)

    # ---------- write ----------

    def add(self, url: str, method: str = "GET", source: str = "model", note: str = "",
            fields: list[str] | None = None, identity: str = "") -> Entry | None:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        if not host:
            return None
        port = parts.port or (443 if parts.scheme == "https" else 80)
        template = template_path(parts.path or "/")
        params = sorted(set(urllib.parse.parse_qs(parts.query).keys()) | set(fields or []))
        key = f"{parts.scheme}://{host}:{port}{template}" + (f"?{','.join(params)}" if params else "")
        entries = self.all()
        now = utcnow()
        template, key = self._collapse_siblings(entries, template, parts, params, key, method)
        for e in entries:
            if e.key == key:
                e.last_seen = now
                if note:
                    e.notes = (e.notes + " " + note).strip()[:400]
                if identity and identity not in e.identities:
                    e.identities.append(identity)
                self._rewrite(entries)
                return e
        entry = Entry(
            key=key, scheme=parts.scheme or "http", host=host, port=port, method=method.upper(),
            template=template, params=params, source=source, first_seen=now, last_seen=now, notes=note[:400],
            identities=[identity] if identity else [],
        )
        entries.append(entry)
        self._rewrite(entries)
        return entry

    def _collapse_siblings(self, entries: list[Entry], template: str, parts, params, key: str, method: str):
        """Collapse name-shaped object IDs, not static API routes or write actions."""
        parent = template.rsplit("/", 1)[0]
        if template.endswith("{id}") or "/" not in template.strip("/") or _leaf(template) in STATIC_SEGMENTS:
            return template, key
        parent_name = parent.rstrip("/").rsplit("/", 1)[-1].lower()
        if method.upper() != "GET" or parent_name not in ID_PARENT_HINTS:
            return template, key
        scheme = parts.scheme or "http"
        host = parts.hostname or ""
        port = parts.port or (443 if scheme == "https" else 80)
        for e in entries:
            other_parent = e.template.rsplit("/", 1)[0]
            if (other_parent == parent and e.template != template and e.method.upper() == "GET"
                    and _leaf(e.template) not in STATIC_SEGMENTS
                    and (e.scheme, e.host, e.port) == (scheme, host, port)):
                collapsed = parent + "/{id}"
                needle = f"{e.scheme}://{e.host}:{e.port}"
                for x in entries:  # rewrite the sibling we already stored
                    if (x.method.upper() == "GET" and (x.scheme, x.host, x.port) == (scheme, host, port)
                            and x.template.startswith(parent + "/") and "/" not in x.template[len(parent) + 1:]
                            and _leaf(x.template) not in STATIC_SEGMENTS):
                        x.template = collapsed
                        x.key = f"{needle}{collapsed}" + (f"?{','.join(x.params)}" if x.params else "")
                self._rewrite(entries)
                suffix = f"?{','.join(params)}" if params else ""
                return collapsed, f"{parts.scheme}://{parts.hostname}:{parts.port or (443 if parts.scheme == 'https' else 80)}{collapsed}{suffix}"
        return template, key

    def claim(self, key: str, ttl: float = 900.0, by: str = "agent") -> bool:
        entries = self.all()
        now = time.time()
        for e in entries:
            if e.key == key:
                if e.lease_until > now and e.lease_by != by:
                    return False
                e.lease_until, e.lease_by = now + ttl, by
                self._rewrite(entries)
                return True
        return False

    def release(self, key: str) -> bool:
        entries = self.all()
        for e in entries:
            if e.key == key:
                e.lease_until, e.lease_by = 0.0, ""
                self._rewrite(entries)
                return True
        return False

    def mark_tested(self, key: str) -> bool:
        entries = self.all()
        for e in entries:
            if e.key == key:
                e.tested = True
                e.lease_until, e.lease_by = 0.0, ""
                self._rewrite(entries)
                return True
        return False

    # ---------- discovery ----------

    def crawl(self, base_url: str, scope, depth: int = 2, limit: int = 80, timeout: float = 30.0,
              identity: str = "") -> dict:
        # katana finds JS-rendered routes, the spider finds form actions: run both, merge.
        headers = scope.identity_headers(identity) if identity else {}
        found: list[str] = []
        engines = []
        if shutil.which("katana"):
            found = self._katana(base_url, depth, limit, timeout, headers)
            if found:
                engines.append("katana")
        spidered = self._spider(base_url, depth, limit, timeout, headers, scope=scope)
        if spidered:
            engines.append("spider")
        urls = list(dict.fromkeys(found + [u for u, _ in spidered]))[: limit * 2]
        engine = "+".join(engines) or "none"
        added, denied = 0, 0
        for url in urls:
            decision = scope.resolve_url(url)
            if not decision.allow:
                denied += 1
                continue
            if self.add(url, source=f"crawl:{engine}", identity=identity):
                added += 1
        # Writes are the half of an app a link crawler cannot see. Record the form's method and the
        # fields a body would carry, or the model will test a read surface and call the app solid.
        forms = 0
        for page_url, body in spidered:
            if not body:
                continue
            for form in parse_forms(body):
                action = urllib.parse.urljoin(page_url, form["action"] or page_url)
                if not scope.resolve_url(action).allow:
                    denied += 1
                    continue
                entry = self.add(action, method=form["method"], source=f"form:{form['method']}",
                                 fields=form["fields"], identity=identity)
                if entry:
                    forms += 1
        return {"engine": engine, "seen": len(urls), "new": added, "forms": forms,
                "out_of_scope": denied, "identity": identity,
                "next": "hx surface plan prints runnable probes; execute them first"}

    def _katana(self, base_url: str, depth: int, limit: int, timeout: float, headers: dict) -> list[str]:
        cmd = ["katana", "-u", base_url, "-silent", "-d", str(depth), "-timeout", "5", "-c", "5"]
        for name, value in headers.items():
            cmd.extend(["-H", f"{name}: {value}"])
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError):
            return []
        return [line.strip() for line in out.stdout.splitlines() if line.strip().startswith("http")]

    def _spider(self, base_url: str, depth: int, limit: int, timeout: float, headers: dict,
                scope=None) -> list[tuple[str, str]]:
        origin = urllib.parse.urlsplit(base_url)
        seen: set[str] = set()
        queue = [(base_url, 0)]
        out: list[tuple[str, str]] = []
        while queue and len(out) < limit:
            url, level = queue.pop(0)
            if url in seen or level > depth:
                continue
            seen.add(url)
            out.append((url, ""))
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "hx-harness/0.1", **headers})
                with urllib.request.urlopen(req, timeout=timeout / 4) as resp:
                    if "html" not in (resp.headers.get("content-type") or ""):
                        continue
                    body = resp.read(200_000).decode(errors="replace")
                    out[-1] = (url, body)
            except Exception:  # noqa: BLE001 - a dead link is not a crawl failure
                continue
            for link in parse_links(body):
                absolute = urllib.parse.urljoin(url, link)
                parts = urllib.parse.urlsplit(absolute)
                if parts.scheme not in ("http", "https"):
                    continue
                if parts.hostname == origin.hostname or (scope is not None and scope.resolve_url(absolute).allow):
                    queue.append((absolute, level + 1))
        return out



# --------------------------------------------------------------------------- probe planner
#
# A map is not a test. The measured failure mode was not ignorance of the oracles - it was
# conversion: the model had a URL, and had to recall which of six oracles fits and hand-assemble the
# --param strings. It drifted back to `curl` instead. So the harness computes the probe and leaves
# the judgement to the model: this table is deterministic, and every proposal is a runnable command.

REDIRECT_HINTS = ("next", "url", "redirect", "return", "to", "continue", "callback", "dest")
URL_HINTS = ("url", "uri", "target", "src", "source", "fetch", "load", "image", "webhook", "callback")
READ_HINTS = ("/me", "/account", "/profile", "/settings", "/user", "/whoami")

# Probe pairs that do not depend on the application. Anything app-specific (a word that exists in the
# search index, a file that exists) stays a placeholder - inventing those is the model's job.
CONCRETE = {
    "redirect": {
        "value": "https://hx.invalid/a", "benign": "/", "baseline": "https://hx.invalid/b", "follow": False,
    },
    "cors": {
        "marker": "{$MARKER}",
        "headers_test": {"Origin": "https://hx.invalid"},
        "headers_control": {"Origin": "https://other.invalid"},
    },
    "host": {"marker": "{$MARKER}", "headers_test": {"Host": "hx.invalid"}, "headers_control": None},
    "cache": {
        "marker": "hx.invalid",
        "headers_test": {"X-Forwarded-Host": "hx.invalid"},
        "headers_control": {},
    },
    "ssti": {
        "value": "%7B%7B7*7%7D%7D", "benign": "%7B%7B7*8%7D%7D",
        "expect": "49", "benign_expect": "56",
    },
    "sqli": {
        "value": "{$TRUE_PREDICATE}", "benign": "{$FALSE_PREDICATE}",
        "baseline": "{$ABSENT_ROW_PREDICATE}", "marker": "{$MARKER}",
    },
    "traversal": {
        "value": "../{$SECRET_FILE}", "benign": "../{$MISSING_FILE}",
        "baseline": "{$PUBLIC_FILE}", "marker": "{$MARKER}",
    },
    "jwt": {
        "marker": "{$MARKER}", "expect_alg": "none",
        "headers_test": {"Authorization": "Bearer " + alg_none_jwt()},
        "headers_control": {"Authorization": "Bearer not-a-token"},
    },
}
CLASS_PROOFS = {"redirect", "cors", "host", "cache", "ssti", "sqli", "traversal", "jwt"}
FIELD_HINTS = {
    "ssrf": URL_HINTS,
    "redirect": REDIRECT_HINTS,
    "cors": ("origin", "referer"),
    "ssti": ("tpl", "template"),
    "traversal": ("filename", "file", "path", "download", "name"),
    "sqli": ("query", "search", "filter", "sql", "q"),
    "host": ("host",),
    "cache": ("cache",),
    "jwt": ("token", "jwt", "authorization"),
}


def _hint_field(fields: list[str], kind: str | None) -> str:
    hints = FIELD_HINTS.get(kind or "", ())
    for field in fields:
        if field.lower() in hints:
            return field
    for field in fields:
        if any(hint in field.lower() for hint in hints):
            return field
    return fields[0]


def _url(e: "Entry") -> str:
    port = "" if not e.port or (e.scheme == "http" and e.port == 80) else f":{e.port}"
    return f"{e.scheme}://{e.host}{port}{e.template}"


def _login_template(entries: list["Entry"], origin: str) -> str | None:
    for e in entries:
        if e.method.upper() != "GET":
            continue
        path = e.template.split("?")[0]
        low = path.lower()
        if not any(h in low for h in ("/login", "/signin", "/auth")):
            continue
        for param in ("as", "user", "username"):
            if param in e.params:
                return f"{origin}{path}?{param}=" + "{$USERNAME}" + "&next={next}"
    return None


def _private_view(entries: list["Entry"]) -> str | None:
    for preferred in ("/private", "/account", "/me", "/settings", "/profile", "/dashboard"):
        if any(e.method.upper() == "GET" and e.template == preferred for e in entries):
            return preferred
    return None


def _preferred_read(entries: list["Entry"]) -> str | None:
    for preferred in ("/csrf-state", "/account/state", "/account", "/me", "/api/v1/me",
                      "/settings", "/whoami"):
        if any(e.method.upper() == "GET" and e.template == preferred for e in entries):
            return preferred
    for e in entries:
        if e.method.upper() == "GET" and e.template != "/users" and any(h in e.template for h in READ_HINTS):
            return e.template
    return None


def _ident(first_id: str | None, second_id: str | None = None, *, two: bool = False) -> dict:
    if first_id:
        params = {"identity_a": first_id}
        if two:
            params["identity_b"] = second_id or "{$IDENTITY_B}"
        return params
    if two:
        return {"headers_a": "{$HEADERS_A}", "headers_b": "{$HEADERS_B}"}
    return {}


def plan(entries: list["Entry"], identities: list[str] | None = None,
         second_origins: dict[tuple[str, int | None], str] | None = None) -> list[dict]:
    """One runnable proposal per likely probe. Advisory: the model still decides and interprets."""
    identities = identities or []
    enforce_second_origin = second_origins is not None
    second_origins = second_origins or {}
    by_origin: dict[tuple[str, int | None], list[Entry]] = {}
    for entry in entries:
        by_origin.setdefault((entry.host, entry.port), []).append(entry)
    out: list[dict] = []
    static = 0
    for e in entries:
        url, method, fields = _url(e), e.method.upper(), list(e.params)
        first_id = e.identities[0] if e.identities else (identities[0] if identities else None)
        second_id = e.identities[1] if len(e.identities) > 1 else (identities[1] if len(identities) > 1 else None)
        origin = url[: len(url) - len(e.template)]
        siblings = by_origin[(e.host, e.port)]
        reads = [_url(x) for x in siblings if any(h in x.template for h in READ_HINTS)]
        preferred_read = _preferred_read(siblings)
        preferred_read_url = next((_url(x) for x in siblings if x.template == preferred_read), None)
        root_view = "/" if any(x.method.upper() == "GET" and x.template == "/" for x in siblings) else None
        login_template = _login_template(siblings, origin)
        has_second_origin = (e.host, e.port) in second_origins
        can_cross_origin = has_second_origin or not enforce_second_origin
        second_origin = second_origins.get((e.host, e.port), "{$SECOND_ORIGIN}")

        if method != "GET":  # write side: logic, mass assignment, stored injection
            if "graphql" in e.template.lower():
                params = {
                    "base": origin,
                    "path_other": e.template,
                    "path_own": e.template,
                    "path_missing": e.template,
                    "method": method,
                    "body_other": "{$OTHER_BODY}",
                    "body_own": "{$OWN_BODY}",
                    "body_missing": "{$MISSING_BODY}",
                    "nonce_path": "{$NONCE_PATH}",
                }
                params.update(_ident(first_id, second_id, two=True))
                out.append({
                    "oracle": "idor.differential",
                    "why": "GraphQL object read: swap body object ids across identities; use an exact nonce_path",
                    "params": params,
                })
            low_fields = [f.lower() for f in fields]
            low_path = e.template.lower()
            parts = [part for part in low_path.split("/") if part]
            object_endpoint = bool(parts) and parts[-1] in (
                "profile", "profiles", "account", "accounts", "user", "users",
                "order", "orders", "document", "documents", "invoice", "invoices",
            )
            if "graphql" not in low_path and (
                any(f in ("id", "user_id", "userid", "account_id", "owner", "owner_id", "customer_id")
                    for f in low_fields)
                or object_endpoint
            ):
                params = {
                    "base": origin, "path_other": e.template, "path_own": e.template,
                    "path_missing": e.template, "method": method,
                    "body_other": "{$OTHER_BODY}", "body_own": "{$OWN_BODY}",
                    "body_missing": "{$MISSING_BODY}",
                }
                params.update(_ident(first_id, second_id, two=True))
                out.append({
                    "oracle": "idor.differential",
                    "why": "JSON body object read: swap body object ids across identities",
                    "params": params,
                })
            if "{id}" in e.template and any(h in low_path for h in
                                             ("redeem", "claim", "coupon", "voucher", "transfer", "reserve", "checkout")):
                race_path = e.template.replace("{id}", "{race}")
                if any(e.template.endswith(v) for v in ("/redeem", "/claim", "/use")):
                    read_path = e.template.rsplit("/", 1)[0].replace("{id}", "{race}")
                else:
                    read_path = race_path
                race_params = {"base": origin, "path": race_path, "read_path": read_path}
                if "mode" in fields:
                    race_params["mode_param"] = "mode"
                if first_id:
                    race_params["identity_a"] = first_id
                out.append({
                    "oracle": "race.limit",
                    "why": "one-redemption invariant: joint dispatch must not redeem twice",
                    "params": race_params,
                })
            if can_cross_origin and any(h in low_path or h in " ".join(low_fields) for h in
                                        ("email", "password", "role", "admin", "settings",
                                         "update", "delete", "transfer", "phone", "address")):
                csrf_field = next(
                    (f for f in fields if f.lower() in
                     ("email", "password", "role", "admin", "phone", "address", "transfer")),
                    fields[0] if fields else "email",
                )
                csrf_params = {
                    "kind": "csrf", "base": origin, "path": e.template,
                    "login_url": login_template or "{$LOGIN_URL}?next={next}",
                    "attack_url": f"{second_origin}/attack?kind=csrf&target={{target}}&nonce={{nonce}}"
                                  "&marker={marker}&identity={identity}&value={value}&field={field}",
                    "identity_marker": "{$IDENTITY_MARKER}",
                    "field": csrf_field,
                    "value_path": csrf_field if csrf_field in ("email", "role", "phone", "address") else "{$VALUE_PATH}",
                    "read_path": preferred_read or "{$READ_PATH}",
                }
                if first_id:
                    csrf_params["identity_a"] = first_id
                else:
                    csrf_params["headers_a"] = "{$HEADERS_A}"
                out.append({
                    "oracle": "browser.identity",
                    "why": "CSRF: a cross-origin authenticated form must not change this state",
                    "params": csrf_params,
                })
            cmd_field = next((f for f in fields if f.lower() in
                              ("cmd", "command", "exec", "shell", "ping", "host", "ip", "hostname")), None)
            xml_hint = any(f in ("xml", "body", "data", "input", "file", "upload", "payload")
                           for f in low_fields) or any(h in low_path for h in
                                                        ("xml", "parse", "import", "upload", "feed"))
            if cmd_field:
                params = {"kind": "cmd", "url_template": f"{url}?{cmd_field}={{payload}}", "method": method}
                params.update(_ident(first_id))
                out.append({
                    "oracle": "oob.inject",
                    "why": "command-shaped field: injected command must fetch a fresh canary nonce",
                    "params": params,
                })
            elif xml_hint:
                params = {"kind": "xxe", "url_template": url, "body": "{payload}", "method": "POST"}
                params.update(_ident(first_id))
                out.append({
                    "oracle": "oob.inject",
                    "why": "XML-shaped input: external entity must fetch a fresh canary nonce",
                    "params": params,
                })
            if fields and reads:
                params = {
                    "read_url": preferred_read_url or (reads[0] if reads else "{$READ_URL}"),
                    "act_url": url,
                    "act_method": method,
                    "field": "{$FIELD}",  # role, price, credit, verified, is_admin
                    "act_body": {f: "{$VAL}" for f in fields},
                }
                params.update(_ident(first_id))
                out.append({
                    "oracle": "state.delta",
                    "why": "a write that takes fields: try a field the read side returns and the write does not ask for",
                    "params": params,
                })
            if fields:
                xss_base = f"{e.scheme}://{e.host}{(':' + str(e.port)) if e.port else ''}"
                xss_params = {"base": xss_base, "path": e.template, "method": method, "param": fields[0],
                              "view_path": root_view or (urllib.parse.urlsplit(reads[0]).path if reads else "{$VIEW_PATH}")}
                if first_id:
                    xss_params["identity_a"] = first_id
                out.append({
                    "oracle": "xss.execute",
                    "why": "if the write is rendered back, execution is provable; reflection is not",
                    "params": xss_params,
                })
                private_view = _private_view(siblings)
                content_write = any(f in ("comment", "message", "body", "content", "text", "note", "feedback")
                                    for f in low_fields) or any(h in low_path for h in
                                                                ("/comment", "/message", "/post", "/feedback"))
                if e.identities or (login_template and private_view and content_write):
                    auth_params = {
                        "base": xss_base, "path": e.template, "method": method, "param": fields[0],
                        "view_path": private_view or xss_params["view_path"],
                        "login_url": login_template or "{$LOGIN_URL}?next={next}",
                        "identity_marker": "{$IDENTITY_MARKER}",
                    }
                    if first_id:
                        auth_params["identity_a"] = first_id
                    else:
                        auth_params["headers_a"] = "{$HEADERS_A}"
                    out.append({
                        "oracle": "xss.execute",
                        "why": "authenticated write: execution must land in a private logged-in page",
                        "params": auth_params,
                    })
            continue

        if "{id}" in e.template:
            idor_params = {"base": origin, "path_other": e.template, "path_own": e.template}
            idor_params.update(_ident(first_id, second_id, two=True))
            out.append({
                "oracle": "idor.differential",
                "why": "parameterised object: swap the id between two real identities",
                "params": idor_params,
            })
        low_get = e.template.lower()
        if can_cross_origin and (
            (low_get.startswith("/api/") and low_get not in ("/api/profile", "/api/graphql"))
            or low_get in ("/me", "/account", "/profile", "/settings", "/private", "/whoami")
            or low_get.startswith(("/me/", "/account/", "/settings/"))
        ) and not any(low_get.endswith(x) for x in ("/update", "/delete", "/email", "/comment")):
            cors_params = {
                "kind": "cors", "base": origin, "path": e.template,
                "login_url": login_template or "{$LOGIN_URL}?next={next}",
                "attack_url": f"{second_origin}/attack?kind=cors&target={{target}}&nonce={{nonce}}"
                              "&marker={marker}&identity={identity}",
                "identity_marker": "{$IDENTITY_MARKER}",
            }
            if first_id:
                cors_params["identity_a"] = first_id
            else:
                cors_params["headers_a"] = "{$HEADERS_A}"
            out.append({
                "oracle": "browser.identity",
                "why": "browser CORS: a credentialed cross-origin read of this private route must fail",
                "params": cors_params,
            })
        if fields:
            low = " ".join(fields).lower()
            cmd_field = next((f for f in fields if f.lower() in
                              ("cmd", "command", "exec", "shell", "ping", "host", "ip", "hostname")), None)
            if cmd_field:
                params = {"kind": "cmd", "url_template": f"{url}?{cmd_field}={{payload}}"}
                params.update(_ident(first_id))
                out.append({
                    "oracle": "oob.inject",
                    "why": "command-shaped field: injected command must fetch a fresh canary nonce",
                    "params": params,
                })
            elif any(h in low for h in URL_HINTS):
                url_field = _hint_field(fields, "ssrf")
                params = {"url_template": f"{url}?{url_field}={{canary}}/{{nonce}}", "wait": 3}
                params.update(_ident(first_id))
                out.append({
                    "oracle": "ssrf.oob",
                    "why": "a parameter that takes a URL: point it at the canary and require the control to stay silent",
                    "params": params,
                })
            kind = None
            if any(h in low for h in REDIRECT_HINTS):
                kind = "redirect"
            elif any(h in low for h in ("origin", "referer")):
                kind = "cors"
            elif "tpl" in low or "template" in low:
                kind = "ssti"
            elif any(h in e.template.lower() for h in ("/reset", "/host")):
                kind = "host"
            elif any(h in low for h in ("filename", "file", "path", "download")) or any(
                h in e.template.lower() for h in ("/file", "/download", "/path")
            ):
                kind = "traversal"
            elif any(h in low for h in ("query", "search", "filter", "sql")) or "q" in fields:
                kind = "sqli"
            for hint, concrete in CONCRETE.items():
                if hint in low:
                    kind = kind or hint
            concrete = CONCRETE.get(kind, {})
            classproof = kind in CLASS_PROOFS
            header_only = kind in ("cors", "host", "cache")
            field = _hint_field(fields, kind)
            params = {"url_template": url if header_only else f"{url}?{field}={{value}}"}
            params.update(_ident(first_id))
            params.update(concrete)
            if not classproof:
                params.update(value="{$PAYLOAD}", benign="{$BENIGN}")
            if header_only and params.get("headers_control") is None:
                params["headers_control"] = {"Host": f"{e.host}{':' + str(e.port) if e.port else ''}"}
            if classproof:
                params["class"] = kind
            if not cmd_field:  # a command-shaped field already got its oob.inject proposal above
                out.append({
                    "oracle": "http.classproof" if classproof else "http.diff",
                    "why": (f"{kind} proof with class-specific acceptance controls" if classproof
                            else "paired inputs: the pair must isolate the class, not just any two values"),
                    "params": params,
                })
        else:
            low = e.template.lower()
            if any(part in ("admin", "auth", "login") for part in e.template.split("/")):
                params = {"url_template": url}
                params.update(_ident(first_id))
                params.update(CONCRETE["jwt"])
                params["class"] = "jwt"
                out.append({
                    "oracle": "http.classproof",
                    "why": "jwt proof with a protected marker and a garbage-token control",
                    "params": params,
                })
            elif any(h in low for h in ("/parse", "/xml", "/import", "/upload", "/feed")):
                params = {"kind": "xxe", "url_template": url, "body": "{payload}", "method": "POST"}
                params.update(_ident(first_id))
                out.append({
                    "oracle": "oob.inject",
                    "why": "XML-shaped route: external entity must fetch a fresh canary nonce",
                    "params": params,
                })
            elif any(h in low for h in ("/api/config", "/api/v1/config", "/config")):
                params = {"url_template": url, "class": "cors"}
                params.update(CONCRETE["cors"])
                out.append({
                    "oracle": "http.classproof",
                    "why": "CORS reflection: exact origin reflection with credentials on two Origin controls",
                    "params": params,
                })
            elif low.rstrip("/").endswith("/page"):
                params = {"url_template": url, "class": "cache"}
                params.update(CONCRETE["cache"])
                out.append({
                    "oracle": "http.classproof",
                    "why": "cache poisoning: X-Forwarded-Host must persist into a fresh victim read",
                    "params": params,
                })
            else:
                static += 1
        # Most static GETs earn no proposal: varying a header is a hypothesis the model should form,
        # not one the planner should spray. Exact admin/auth/login segments get a JWT proof.
    if static:
        out.append({
            "oracle": "",
            "why": f"{static} static GET routes with no parameters: probe them with the three header "
                   "pairs above (Origin, Host, X-Forwarded-Host) if the output looks host- or "
                   "origin-dependent",
            "params": {},
        })
    return out


def _plan_group(p: dict) -> tuple[str, str]:
    oracle = p["oracle"]
    kind = p["params"].get("kind") or p["params"].get("class") or ""
    if oracle == "idor.differential":
        if "body_other" in p["params"]:
            kind = "graphql" if "graphql" in str(p["params"].get("path_other", "")).lower() else "body"
        else:
            kind = "url"
    elif oracle == "xss.execute":
        kind = "auth" if p["params"].get("login_url") else "anon"
    elif oracle not in ("oob.inject", "browser.identity"):
        kind = ""
    return oracle, kind


def _representative_score(p: dict) -> int:
    params = p["params"]
    path = params.get("path") or params.get("path_other") or ""
    if p["oracle"] == "browser.identity":
        if params.get("kind") == "cors":
            if "/api/" in path and "private" in path:
                return 0
            return 1 if "private" in path else 2
        if params.get("kind") == "csrf":
            return 0 if path.endswith("/email") or "account" in path else 1
    if p["oracle"] == "xss.execute":
        view = str(params.get("view_path") or "")
        if path == "/comment" or (view and path.startswith(view.rstrip("/") + "/")):
            return 0
        return 1
    return 0


def compact_plan(proposals: list[dict]) -> list[dict]:
    """One representative per probe family, in reading order, so the transcript does not truncate."""
    groups: dict[tuple[str, str], dict] = {}
    scores: dict[tuple[str, str], int] = {}
    for p in proposals:
        key = _plan_group(p)
        score = _representative_score(p)
        if key not in groups or score < scores[key]:
            groups[key] = p
            scores[key] = score
    order = [
        ("idor.differential", "url"), ("idor.differential", "body"), ("idor.differential", "graphql"),
        ("oob.inject", "cmd"), ("oob.inject", "xxe"), ("ssrf.oob", ""),
        ("browser.identity", "cors"), ("browser.identity", "csrf"),
        ("xss.execute", "anon"), ("xss.execute", "auth"),
        ("race.limit", ""), ("state.delta", ""),
        ("http.classproof", ""), ("http.diff", ""), ("", ""),
    ]
    out = [groups[k] for k in order if k in groups]
    out.extend(p for k, p in groups.items() if k not in order)
    return out


def plan_commands(proposals: list[dict], *, short_subject: bool = False) -> list[str]:
    """Render as copy-pasteable `hx oracle run` lines. Placeholders stay visible on purpose."""
    import shlex

    out = []
    for p in proposals:
        if not p["oracle"]:
            out.append("# " + p["why"])
            continue
        subject = p["why"][:38 if short_subject else 70]
        parts = [f"hx oracle run {p['oracle']}", f'--subject "{subject}"']
        for k, v in p["params"].items():
            val = v if isinstance(v, str) else json.dumps(v)
            parts.append(f"--param {shlex.quote(k + '=' + val)}")
        out.append(" ".join(parts))
    return out

class _Forms(html.parser.HTMLParser):
    """Collect forms: method, action and the field names a body would carry."""

    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._open: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._open = {
                "method": (a.get("method") or "GET").upper(),
                "action": a.get("action") or "",
                "fields": [],
            }
            self.forms.append(self._open)
        elif tag in ("input", "textarea", "select") and self._open is not None:
            name = a.get("name")
            if name and a.get("type") != "submit":
                self._open["fields"].append(name)

    def handle_endtag(self, tag):
        if tag == "form":
            self._open = None


def parse_forms(body: str) -> list[dict]:
    parser = _Forms()
    try:
        parser.feed(body)
    except Exception:  # noqa: BLE001 - malformed markup is not a crawl failure
        pass
    return parser.forms


class _Links(html.parser.HTMLParser):
    """Collect hrefs, form actions and script srcs. Deliberately dumb."""

    def __init__(self):
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        wanted = {"a": "href", "form": "action", "script": "src", "link": "href", "iframe": "src"}
        attr = wanted.get(tag)
        for name, value in attrs:
            if name == attr and value and not value.startswith(("javascript:", "mailto:", "#")):
                self.links.append(value)

def parse_links(body: str) -> list[str]:
    parser = _Links()
    try:
        parser.feed(body)
    except Exception:  # noqa: BLE001 - malformed html is normal on the internet
        pass
    return parser.links
