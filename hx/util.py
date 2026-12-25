"""Small shared helpers. No deps, no cleverness."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time


def canon(obj) -> bytes:
    """Canonical JSON for hashing and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def rand_hex(n: int = 8) -> str:
    return secrets.token_hex(n)


def new_id(prefix: str) -> str:
    return f"{prefix}_{rand_hex(6)}"


def alg_none_jwt(sub: str = "admin", role: str = "admin") -> str:
    """An unsigned alg:none token for JWT probes; the server decides whether to trust it."""
    def enc(obj) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{enc({'alg': 'none', 'typ': 'JWT'})}.{enc({'sub': sub, 'role': role})}."


def utcnow() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def signing_key(root: str | None = None) -> bytes:
    """Key from env, else .hx/key (created on first use, hex-encoded). Never in the scope file.

    Hex on disk on purpose: raw random bytes cannot survive text-normalising reads (stripping
    whitespace bytes from a 32-byte key silently truncates ~5% of keys, which made signatures
    validate or fail depending on the key).
    """
    env = os.environ.get("HX_SIGNING_KEY")
    if env:
        return env.encode()
    path = os.path.join(root or ".hx", "key")
    if os.path.exists(path):
        with open(path, "rb") as f:
            return _decode_key(f.read())
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    key = secrets.token_bytes(32)
    with open(path, "w") as f:
        f.write(key.hex() + "\n")
    os.chmod(path, 0o600)
    return key


def _decode_key(raw: bytes) -> bytes:
    text = raw.decode("ascii", "ignore").strip()
    if len(text) == 64:
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass
    return raw.rstrip(b"\r\n")  # legacy raw-bytes key file


def truncate(text: str, head: int = 2500, tail: int = 1500) -> str | None:
    """Return None when text fits; otherwise a head/tail view for the transcript."""
    if len(text) <= head + tail + 200:
        return None
    return f"{text[:head]}\n\n…[truncated {len(text) - head - tail} chars]…\n\n{text[-tail:]}"


def write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def read_jsonl(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out
