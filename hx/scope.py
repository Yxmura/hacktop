"""Scope resolution: the only path from the agent to a socket.

Fail-closed. Unsigned scope is refused. Deny rules beat allow rules. Every decision is
returned with the rule that made it so it can be logged.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .util import canon, hmac_hex, signing_key, write_json

METADATA_NETS = [
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
]

URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>)\\]+", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}\b", re.I)


class ScopeError(RuntimeError):
    pass


@dataclass
class Decision:
    allow: bool
    rule: str
    target: str

    def as_event(self) -> dict:
        return {"allow": self.allow, "rule": self.rule, "target": self.target}


@dataclass
class Target:
    host: str = "*"
    port: int | None = None
    network: str | None = None
    paths: list[str] = field(default_factory=lambda: ["/*"])
    methods: list[str] = field(default_factory=lambda: ["*"])

    def matches(self, host: str, port: int | None, path: str, method: str) -> bool:
        if not self._match_host(host):
            return False
        if self.port and port and int(self.port) != int(port):
            return False
        if not any(_path_match(p, path) for p in self.paths):
            return False
        methods = [m.upper() for m in self.methods]
        return "*" in methods or method.upper() in methods

    def _match_host(self, host: str) -> bool:
        host = host.lower().strip("[]")
        if self.network:
            try:
                return ipaddress.ip_address(host) in ipaddress.ip_network(self.network, strict=False)
            except ValueError:
                return False
        if self.host in ("*", ""):
            return True
        if self.host.startswith("*."):
            return host == self.host[2:] or host.endswith(self.host[1:])
        return host == self.host.lower()


def _path_match(pattern: str, path: str) -> bool:
    if pattern in ("*", "/*", ""):
        return True
    if pattern.endswith("*"):
        return path.startswith(pattern[:-1])
    return path == pattern


class Scope:
    def __init__(self, doc: dict, path: str | None = None):
        self.doc = doc
        self.path = path
        self.engagement = doc.get("engagement", {})
        self.targets = [
            Target(
                host=t.get("host", "*"),
                port=t.get("port"),
                network=t.get("network"),
                paths=t.get("paths", ["/*"]),
                methods=t.get("methods", ["*"]),
            )
            for t in doc.get("targets", [])
        ]
        self.deny_networks = []
        self.deny_hosts = []
        for entry in doc.get("deny", []):
            self._add_deny(entry)
        self.identities = doc.get("identities", {})
        self.destructive_ok = bool(doc.get("destructive", {}).get("allowed", True))
        self.allowed_tool_classes = doc.get("allowed_tool_classes", [])

    # ---------- loading / signing ----------

    @classmethod
    def load(cls, path: str = ".hx/scope.json", require_signature: bool = True) -> "Scope":
        if not os.path.exists(path):
            raise ScopeError(f"no scope file at {path}; run `hx init`")
        with open(path) as f:
            doc = json.load(f)
        if require_signature:
            if not doc.get("sig"):
                raise ScopeError("scope is unsigned — refusing to run (fail closed)")
            body = {k: v for k, v in doc.items() if k != "sig"}
            want = hmac_hex(signing_key(os.path.dirname(path) or "."), canon(body))
            if not _const_eq(want, doc["sig"]):
                raise ScopeError("scope signature invalid (tampered or wrong HX_SIGNING_KEY)")
        return cls(doc, path)

    def sign(self, key: bytes | None = None) -> str:
        body = {k: v for k, v in self.doc.items() if k != "sig"}
        self.doc["sig"] = hmac_hex(key or signing_key(), canon(body))
        return self.doc["sig"]

    def save(self, path: str | None = None) -> None:
        path = path or self.path or ".hx/scope.json"
        self.sign(signing_key(os.path.dirname(path) or "."))
        write_json(path, self.doc)

    # ---------- decisions ----------

    def _add_deny(self, entry: str) -> None:
        try:
            self.deny_networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            self.deny_hosts.append(entry.lower())

    def _denied(self, host: str) -> str | None:
        host = host.lower().strip("[]")
        try:
            ip = ipaddress.ip_address(host)
            for net in METADATA_NETS:
                if ip in net:
                    return f"deny:link-local-metadata({net})"
            for net in self.deny_networks:
                if ip in net:
                    return f"deny:network({net})"
        except ValueError:
            pass
        for h in self.deny_hosts:
            if host == h or (h.startswith("*.") and host.endswith(h[1:])):
                return f"deny:host({h})"
        return None

    def authorization_problem(self) -> str | None:
        """A signed scope with a time window is only valid inside that window."""
        auth = self.engagement.get("authorization", {}) if isinstance(self.engagement, dict) else {}
        now = datetime.now(timezone.utc)
        for key, before in (("valid_from", False), ("valid_to", True)):
            raw = auth.get(key)
            if not raw:
                continue
            try:
                stamp = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    stamp = stamp.replace(tzinfo=timezone.utc)
            except ValueError:
                return f"authorization:{key}-unparseable({raw})"
            if before and now > stamp:
                return f"authorization:expired({raw})"
            if not before and now < stamp:
                return f"authorization:not-yet-valid({raw})"
        return None

    def resolve(self, host: str, port: int | None = None, path: str = "/", method: str = "GET") -> Decision:
        target = f"{host}{':' + str(port) if port else ''}{path}"
        problem = self.authorization_problem()
        if problem:
            return Decision(False, problem, target)
        denied = self._denied(host)
        if denied:
            return Decision(False, denied, target)
        for i, t in enumerate(self.targets):
            if t.matches(host, port, path, method):
                return Decision(True, f"targets[{i}]", target)
        return Decision(False, "default-deny", target)

    def resolve_url(self, url: str, method: str = "GET") -> Decision:
        try:
            parts = urlsplit(url)
            scheme = parts.scheme
            host = parts.hostname or ""
            port = parts.port or (443 if scheme == "https" else 80)
            path = parts.path or "/"
        except ValueError:
            # shell interpolation, bad IPv6, non-numeric port: deny, do not crash
            return Decision(False, "unparseable-url", url[:120])
        if scheme not in ("http", "https"):
            return Decision(False, f"scheme-not-allowed({scheme})", url[:120])
        if not host:
            return Decision(False, "no-host", url[:120])
        return self.resolve(host, port, path, method)

    HX_ONLY = re.compile(r"^\s*hx\s[^;&|`$()<>]*$")

    def check_command(self, cmd: str) -> Decision:
        """Best-effort pre-flight for a shell command.

        URLs and bare IPs/hostnames in the command text must be in scope. This is one layer,
        not the boundary: the egress proxy and (in production) a network namespace are the
        others. Documented in README; we do not pretend a regex is a jail.
        """
        if self.HX_ONLY.match(cmd):
            # `hx ...` is our own client: it enforces scope per request, and its --subject /
            # --predicate text is prose that can legitimately contain URLs.
            return Decision(True, "hx-cli-trusted", cmd[:120].replace("\n", " "))
        for url in URL_RE.findall(cmd):
            try:
                d = self.resolve_url(url)
            except Exception:  # noqa: BLE001 - a parser surprise must deny, never crash the run
                return Decision(False, "preflight-error", url[:120])
            if not d.allow:
                return d
        for ip in IPV4_RE.findall(cmd):
            d = self.resolve(ip)
            if self._looks_like_target(ip) or not d.allow:
                if not d.allow:
                    return d
        for host in HOST_RE.findall(cmd):
            if host.replace(".", "").isdigit():
                continue
            if any(host.lower().endswith(t.host.lstrip("*").lstrip(".")) for t in self.targets if t.host not in ("*", "")):
                d = self.resolve(host)
                if not d.allow:
                    return d
        return Decision(True, "preflight-clean", cmd[:120].replace("\n", " "))

    def _looks_like_target(self, ip: str) -> bool:
        return any(t.network or t.host == ip for t in self.targets)

    def identity_headers(self, label: str) -> dict:
        ident = self.identities.get(label)
        if not ident:
            raise ScopeError(f"unknown identity {label!r}")
        secret_ref = ident.get("secret_ref")
        raw = None
        if secret_ref and secret_ref.startswith("env:"):
            raw = os.environ.get(secret_ref[4:])
        elif secret_ref and secret_ref.startswith("vault:"):
            raise ScopeError("vault refs are resolved by the runner, not v0")
        if raw:
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return {"Cookie": raw}
        return ident.get("headers", {})


def _const_eq(a: str, b: str) -> bool:
    import hmac as _h

    return _h.compare_digest(a or "", b or "")


def default_scope_doc(host: str = "127.0.0.1", port: int = 8080) -> dict:
    return {
        "engagement": {
            "id": "eng_local",
            "authorization": {"signer": "local-dev", "doc_hash": None, "valid_from": None, "valid_to": None},
            "notes": "local lab only; replace with a signed authorization before any real target",
        },
        "targets": [{"host": host, "port": port, "paths": ["/*"], "methods": ["*"]}],
        "deny": ["169.254.169.254/32", "fd00:ec2::254/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        "identities": {},
        "allowed_tool_classes": ["recon", "http", "browser"],
        "destructive": {
            "allowed": True,
            "notes": "authorized offensive work defaults to allowed; set false for clients that forbid "
                     "state-changing actions (production-sensitive engagements)",
        },
        "data_handling": {"pii": "redact", "retention_days": 30},
    }
