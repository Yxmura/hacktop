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


def _host_match(pattern: str, host: str) -> bool:
    host = host.lower().strip("[]")
    pattern = pattern.lower().strip("[]")
    if pattern in ("*", ""):
        return True
    if pattern.startswith("*."):
        return host == pattern[2:] or host.endswith(pattern[1:])
    return host == pattern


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
        self.deny_rules = []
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

    def _add_deny(self, entry) -> None:
        if isinstance(entry, dict):
            host = str(entry.get("host") or "").lower().strip()
            network = entry.get("network")
            if network:
                try:
                    network = ipaddress.ip_network(str(network), strict=False)
                except ValueError:
                    host = host or str(network).lower()
                    network = None
            port = entry.get("port")
            try:
                port = int(port) if port not in (None, "") else None
            except (TypeError, ValueError):
                port = None
            paths = entry.get("paths") or ["/*"]
            if isinstance(paths, str):
                paths = [paths]
            methods = entry.get("methods") or ["*"]
            if isinstance(methods, str):
                methods = [methods]
            self.deny_rules.append({
                "host": host or None,
                "network": network,
                "port": port,
                "paths": [str(p) for p in paths],
                "methods": [str(m).upper() for m in methods],
            })
            return
        entry = str(entry)
        try:
            self.deny_networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            self.deny_hosts.append(entry.lower())

    def _denied(self, host: str, port: int | None = None, path: str = "/", method: str = "GET") -> str | None:
        host = host.lower().strip("[]")
        ip = None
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
            if _host_match(h, host):
                return f"deny:host({h})"
        for rule in self.deny_rules:
            if rule["network"] is not None:
                if ip is None or ip not in rule["network"]:
                    continue
            elif rule["host"]:
                if not _host_match(rule["host"], host):
                    continue
            if rule["port"] is not None and port is not None and int(rule["port"]) != int(port):
                continue
            if not any(_path_match(p, path) for p in rule["paths"]):
                continue
            methods = [m.upper() for m in rule["methods"]]
            if "*" not in methods and method.upper() not in methods:
                continue
            label = str(rule["network"]) if rule["network"] is not None else rule["host"]
            return f"deny:rule({label})"
        return None

    def covers(self, host: str, port: int | None = None) -> bool:
        """True when an allow target covers this host/port, regardless of path or deny rules."""
        host = (host or "").lower().strip("[]")
        for target in self.targets:
            if not target._match_host(host):
                continue
            if target.port and port and int(target.port) != int(port):
                continue
            return True
        return False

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
        denied = self._denied(host, port, path, method)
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


def _proposal_port(value, label: str) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ScopeError(f"{label}: port must be an integer") from None
    if not 1 <= port <= 65535:
        raise ScopeError(f"{label}: port out of range")
    return port


def _proposal_paths(value, label: str) -> list[str]:
    paths = value if value is not None else ["/*"]
    if not isinstance(paths, list) or not paths or len(paths) > 20:
        raise ScopeError(f"{label}: paths must be a non-empty list of at most 20 patterns")
    out = []
    for path in paths:
        if not isinstance(path, str) or not path or (not path.startswith("/") and path != "*"):
            raise ScopeError(f"{label}: bad path pattern {path!r}")
        out.append(path)
    return out


def _proposal_methods(value, label: str) -> list[str]:
    methods = value if value is not None else ["*"]
    if not isinstance(methods, list) or not methods or len(methods) > 20:
        raise ScopeError(f"{label}: methods must be a non-empty list of at most 20 values")
    out = []
    for method in methods:
        if not isinstance(method, str) or not re.fullmatch(r"\*|[A-Za-z]+", method):
            raise ScopeError(f"{label}: bad method {method!r}")
        out.append(method.upper())
    return out


def scope_from_proposal(proposal: dict, prompt_targets: list[tuple[str, int]], prompt_text: str) -> dict:
    """Validate a model-drafted scope against hosts the user explicitly named, then build the signed doc.

    The model may narrow paths/methods or add deny exceptions freely, and may use a subdomain wildcard
    only when the request names the base domain, the wildcard itself, or two of its subdomains. It can
    never invent an unrelated host or remove the harness's mandatory deny networks.
    """
    if not isinstance(proposal, dict):
        raise ScopeError("scope proposal must be a JSON object")
    raw_targets = proposal.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ScopeError("scope proposal needs at least one target")
    if len(raw_targets) > 16:
        raise ScopeError("scope proposal has too many targets")
    prompt_targets = [(str(host).lower(), int(port)) for host, port in prompt_targets]
    prompt_hosts = {host for host, _ in prompt_targets}
    prompt_lower = (prompt_text or "").lower()
    targets: list[dict] = []
    for raw in raw_targets:
        if not isinstance(raw, dict):
            raise ScopeError("each target must be a JSON object")
        host = str(raw.get("host") or "").strip().lower()
        if not host or host == "*" or any(ch in host for ch in " /\\"):
            raise ScopeError(f"bad target host {host!r}")
        if host.startswith("*."):
            suffix = host[2:]
            if not suffix or "*" in suffix:
                raise ScopeError(f"bad wildcard host {host!r}")
            subs = {h for h in prompt_hosts if h.endswith("." + suffix)}
            allowed = (f"*.{suffix}" in prompt_lower) or (suffix in prompt_hosts) or len(subs) >= 2
            if not allowed:
                raise ScopeError(f"wildcard {host!r} is not authorized by the request")
        elif "*" in host or host not in prompt_hosts:
            raise ScopeError(f"target {host!r} is not named in the request")
        port_value = raw.get("port")
        if port_value is None:
            matches = [
                p for h, p in prompt_targets
                if h == host or (host.startswith("*.") and (h == host[2:] or h.endswith(host[1:])))
            ]
            if len(set(matches)) != 1:
                raise ScopeError(f"target {host!r} needs an explicit port")
            port_value = matches[0]
        port = _proposal_port(port_value, f"target {host}")
        paths = _proposal_paths(raw.get("paths"), f"target {host}")
        methods = _proposal_methods(raw.get("methods"), f"target {host}")
        existing = next((t for t in targets if t["host"] == host and t["port"] == port), None)
        if existing:
            existing["paths"] = list(dict.fromkeys(existing["paths"] + paths))
            existing["methods"] = list(dict.fromkeys(existing["methods"] + methods))
        else:
            targets.append({"host": host, "port": port, "paths": paths, "methods": methods})

    doc = default_scope_doc(targets[0]["host"], targets[0]["port"])
    doc["targets"] = targets
    raw_deny = proposal.get("deny") or []
    if not isinstance(raw_deny, list) or len(raw_deny) > 32:
        raise ScopeError("scope deny must be a list of at most 32 rules")
    for entry in raw_deny:
        if isinstance(entry, str):
            text = entry.strip()
            if not text or text == "*" or any(ch in text for ch in " /\\"):
                raise ScopeError(f"bad deny entry {entry!r}")
            if text not in doc["deny"]:
                doc["deny"].append(text)
            continue
        if not isinstance(entry, dict):
            raise ScopeError("deny rules must be strings or objects")
        host = str(entry.get("host") or "").strip().lower()
        network = entry.get("network")
        if not host and not network:
            raise ScopeError("deny rule needs host or network")
        if host and any(ch in host for ch in " /\\"):
            raise ScopeError(f"bad deny host {host!r}")
        if network:
            try:
                ipaddress.ip_network(str(network), strict=False)
            except ValueError:
                raise ScopeError(f"bad deny network {network!r}") from None
        rule: dict = {}
        if host:
            rule["host"] = host
        else:
            rule["network"] = str(network)
        if entry.get("port") is not None:
            rule["port"] = _proposal_port(entry.get("port"), "deny rule")
        rule["paths"] = _proposal_paths(entry.get("paths"), "deny rule")
        rule["methods"] = _proposal_methods(entry.get("methods"), "deny rule")
        doc["deny"].append(rule)
    return doc
