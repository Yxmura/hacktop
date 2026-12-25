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

from .util import read_jsonl, utcnow

ID_SEGMENT = re.compile(
    r"^(?:\d+|0x[0-9a-f]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9a-f]{16,}|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]{5,}|[^@\s]+@[^@\s]+\.[a-z]{2,})$",
    re.I,
)
ID_PARENT_HINTS = {
    "profile", "profiles", "user", "users", "account", "accounts", "order", "orders",
    "document", "documents", "item", "items", "object", "objects",
}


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
        if template.endswith("{id}") or "/" not in template.strip("/"):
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
                    and (e.scheme, e.host, e.port) == (scheme, host, port)):
                collapsed = parent + "/{id}"
                needle = f"{e.scheme}://{e.host}:{e.port}"
                for x in entries:  # rewrite the sibling we already stored
                    if (x.method.upper() == "GET" and (x.scheme, x.host, x.port) == (scheme, host, port)
                            and x.template.startswith(parent + "/") and "/" not in x.template[len(parent) + 1:]):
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
        spidered = self._spider(base_url, depth, limit, timeout, headers)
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
                "out_of_scope": denied, "identity": identity}

    def _katana(self, base_url: str, depth: int, limit: int, timeout: float, headers: dict) -> list[str]:
        cmd = ["katana", "-u", base_url, "-silent", "-d", str(depth), "-timeout", "5", "-c", "5"]
        for name, value in headers.items():
            cmd.extend(["-H", f"{name}: {value}"])
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError):
            return []
        return [line.strip() for line in out.stdout.splitlines() if line.strip().startswith("http")]

    def _spider(self, base_url: str, depth: int, limit: int, timeout: float, headers: dict) -> list[tuple[str, str]]:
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
                if parts.scheme in ("http", "https") and parts.hostname == origin.hostname:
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
        "marker": "{$MARKER}",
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
        "headers_test": {"Authorization": "Bearer {$JWT}"},
        "headers_control": {"Authorization": "Bearer {$INVALID_JWT}"},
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


def plan(entries: list["Entry"], identities: list[str] | None = None) -> list[dict]:
    """One runnable proposal per likely probe. Advisory: the model still decides and interprets."""
    identities = identities or []
    reads = [_url(e) for e in entries if any(h in e.template for h in READ_HINTS)]
    out: list[dict] = []
    static = 0
    for e in entries:
        url, method, fields = _url(e), e.method.upper(), list(e.params)
        first_id = e.identities[0] if e.identities else (identities[0] if identities else None)
        second_id = e.identities[1] if len(e.identities) > 1 else (identities[1] if len(identities) > 1 else None)

        if method != "GET":  # write side: logic, mass assignment, stored injection
            if "graphql" in e.template.lower():
                out.append({
                    "oracle": "idor.differential",
                    "why": "GraphQL object read: swap body object ids across identities; use an exact nonce_path",
                    "params": {
                        "base": url[: len(url) - len(e.template)],
                        "path_other": e.template,
                        "path_own": e.template,
                        "path_missing": e.template,
                        "method": method,
                        "body_other": "{$OTHER_BODY}",
                        "body_own": "{$OWN_BODY}",
                        "body_missing": "{$MISSING_BODY}",
                        "nonce_path": "{$NONCE_PATH}",
                        "identity_a": first_id or "{$IDENTITY}",
                        "identity_b": second_id or "{$IDENTITY_B}",
                    },
                })
            origin = url[: len(url) - len(e.template)]
            low_fields = [f.lower() for f in fields]
            low_path = e.template.lower()
            if "graphql" not in low_path and first_id and second_id and (
                any(f in ("id", "user_id", "userid", "account_id", "owner", "owner_id", "customer_id")
                    for f in low_fields)
                or any(part in low_path for part in
                       ("/profile", "/account", "/user", "/order", "/document", "/invoice"))
            ):
                out.append({
                    "oracle": "idor.differential",
                    "why": "JSON body object read: swap body object ids across identities",
                    "params": {
                        "base": origin, "path_other": e.template, "path_own": e.template,
                        "path_missing": e.template, "method": method,
                        "body_other": "{$OTHER_BODY}", "body_own": "{$OWN_BODY}",
                        "body_missing": "{$MISSING_BODY}",
                        "identity_a": first_id, "identity_b": second_id,
                    },
                })
            if "{id}" in e.template and any(h in low_path for h in
                                             ("redeem", "claim", "coupon", "voucher", "transfer", "reserve", "checkout")):
                race_path = e.template.replace("{id}", "{race}")
                if any(e.template.endswith(v) for v in ("/redeem", "/claim", "/use")):
                    read_path = e.template.rsplit("/", 1)[0].replace("{id}", "{race}")
                else:
                    read_path = race_path
                out.append({
                    "oracle": "race.limit",
                    "why": "one-redemption invariant: joint dispatch must not redeem twice",
                    "params": {
                        "base": origin, "path": race_path, "read_path": read_path,
                        "identity_a": first_id or "{$IDENTITY}",
                    },
                })
            if first_id and any(h in low_path or h in " ".join(low_fields) for h in
                                ("email", "password", "role", "admin", "settings",
                                 "update", "delete", "transfer", "phone", "address")):
                out.append({
                    "oracle": "browser.identity",
                    "why": "CSRF: a cross-origin authenticated form must not change this state",
                    "params": {
                        "kind": "csrf", "base": origin, "path": e.template,
                        "login_url": "{$LOGIN_URL}?next={next}",
                        "attack_url": "{$SECOND_ORIGIN}/attack?target={target}&nonce={nonce}"
                                      "&marker={marker}&identity={identity}&value={value}&field={field}",
                        "identity_marker": "{$IDENTITY_MARKER}",
                        "field": fields[0], "value_path": "{$VALUE_PATH}",
                        "identity_a": first_id,
                    },
                })
            cmd_field = next((f for f in fields if f.lower() in
                              ("cmd", "command", "exec", "shell", "ping", "host", "ip", "hostname")), None)
            xml_hint = any(f in ("xml", "body", "data", "input", "file", "upload", "payload")
                           for f in low_fields) or any(h in low_path for h in
                                                        ("xml", "parse", "import", "upload", "feed"))
            if cmd_field:
                out.append({
                    "oracle": "oob.inject",
                    "why": "command-shaped field: injected command must fetch a fresh canary nonce",
                    "params": {
                        "kind": "cmd", "url_template": f"{url}?{cmd_field}={{payload}}", "method": method,
                        "identity_a": first_id or "{$IDENTITY}",
                    },
                })
            elif xml_hint:
                out.append({
                    "oracle": "oob.inject",
                    "why": "XML-shaped input: external entity must fetch a fresh canary nonce",
                    "params": {
                        "kind": "xxe", "url_template": url, "body": "{payload}", "method": "POST",
                        "identity_a": first_id or "{$IDENTITY}",
                    },
                })
            if fields and reads:
                out.append({
                    "oracle": "state.delta",
                    "why": "a write that takes fields: try a field the read side returns and the write does not ask for",
                    "params": {
                        "read_url": reads[0] if reads else "{$READ_URL}",
                        "act_url": url,
                        "act_method": method,
                        "field": "{$FIELD}",  # role, price, credit, verified, is_admin
                        "act_body": {f: "{$VAL}" for f in fields},
                        "identity_a": first_id or "{$IDENTITY}",
                    },
                })
            if fields:
                xss_params = {"base": f"{e.scheme}://{e.host}{(':' + str(e.port)) if e.port else ''}",
                              "path": e.template, "method": method, "param": fields[0],
                              "view_path": urllib.parse.urlsplit(reads[0]).path if reads else "{$VIEW_PATH}",
                              "identity_a": first_id or "{$IDENTITY}"}
                xss_why = "if the write is rendered back, execution is provable; reflection is not"
                if e.identities:
                    xss_params.update(login_url="{$LOGIN_URL}", identity_marker="{$IDENTITY_MARKER}")
                    xss_why = "authenticated write: execution must land in a private logged-in page"
                out.append({"oracle": "xss.execute", "why": xss_why, "params": xss_params})
            continue

        if "{id}" in e.template:
            idor_params = {"base": url[: len(url) - len(e.template)], "path_other": e.template,
                           "path_own": e.template}
            if first_id:
                idor_params.update(identity_a=first_id, identity_b=second_id or "{$IDENTITY_B}")
            else:
                idor_params.update(headers_a="{$HEADERS_A}", headers_b="{$HEADERS_B}")
            out.append({
                "oracle": "idor.differential",
                "why": "parameterised object: swap the id between two real identities",
                "params": idor_params,
            })
        if e.identities and any(h in e.template.lower() for h in
                                ("/api/", "/me", "/account", "/profile", "/config", "/settings")):
            out.append({
                "oracle": "browser.identity",
                "why": "browser CORS: a credentialed cross-origin read of this private route must fail",
                "params": {
                    "kind": "cors", "base": url[: len(url) - len(e.template)], "path": e.template,
                    "login_url": "{$LOGIN_URL}?next={next}",
                    "attack_url": "{$SECOND_ORIGIN}/attack?target={target}&nonce={nonce}"
                                  "&marker={marker}&identity={identity}",
                    "identity_marker": "{$IDENTITY_MARKER}",
                    "identity_a": first_id,
                },
            })
        if fields:
            low = " ".join(fields).lower()
            cmd_field = next((f for f in fields if f.lower() in
                              ("cmd", "command", "exec", "shell", "ping", "host", "ip", "hostname")), None)
            if cmd_field:
                out.append({
                    "oracle": "oob.inject",
                    "why": "command-shaped field: injected command must fetch a fresh canary nonce",
                    "params": {
                        "kind": "cmd", "url_template": f"{url}?{cmd_field}={{payload}}",
                        "identity_a": first_id or "{$IDENTITY}",
                    },
                })
            elif any(h in low for h in URL_HINTS):
                url_field = _hint_field(fields, "ssrf")
                out.append({
                    "oracle": "ssrf.oob",
                    "why": "a parameter that takes a URL: point it at the canary and require the control to stay silent",
                    "params": {"url_template": f"{url}?{url_field}={{canary}}/{{nonce}}", "wait": 3,
                               "identity_a": first_id or "{$IDENTITY}"},
                })
            kind = None
            if any(h in low for h in REDIRECT_HINTS):
                kind = "redirect"
            elif any(h in low for h in ("origin", "referer")):
                kind = "cors"
            elif "tpl" in low or "template" in low:
                kind = "ssti"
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
            params = {
                "url_template": url if header_only else f"{url}?{field}={{value}}",
                "identity_a": first_id or "{$IDENTITY}",
            }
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
            if any(part in ("admin", "auth", "login") for part in e.template.split("/")):
                params = {"url_template": url, "identity_a": first_id or "{$IDENTITY}"}
                params.update(CONCRETE["jwt"])
                params["class"] = "jwt"
                out.append({
                    "oracle": "http.classproof",
                    "why": "jwt proof with a protected marker and a garbage-token control",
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


def plan_commands(proposals: list[dict]) -> list[str]:
    """Render as copy-pasteable `hx oracle run` lines. Placeholders stay visible on purpose."""
    import shlex

    out = []
    for p in proposals:
        if not p["oracle"]:
            out.append("# " + p["why"])
            continue
        parts = [f"hx oracle run {p['oracle']}", f'--subject "{p["why"][:70]}"']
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
