"""Hash-chained evidence log + content-addressed artifacts.

Every action lands here before its result reaches the model. The chain is what makes a
finding reviewable, replayable and (for regulated buyers) auditable.
"""

from __future__ import annotations

import json
import os
import shutil

from .util import canon, hmac_hex, new_id, read_jsonl, sha256, signing_key, utcnow


class Evidence:
    def __init__(self, root: str = ".hx", run_id: str | None = None, key: bytes | None = None):
        self.root = root
        self.run_id = run_id or new_id("run")
        self.dir = os.path.join(root, "runs", self.run_id)
        self.art_dir = os.path.join(self.dir, "artifacts")
        os.makedirs(self.art_dir, exist_ok=True)
        self.log_path = os.path.join(self.dir, "events.jsonl")
        self.key = key or signing_key(root)
        self._seq = 0
        self._prev = "0" * 64
        if os.path.exists(self.log_path):
            events = read_jsonl(self.log_path)
            if events:
                self._seq = events[-1]["seq"]
                self._prev = events[-1]["hash"]

    # ---------- artifacts ----------

    def artifact(self, data: bytes | str, kind: str = "blob") -> str:
        raw = data.encode() if isinstance(data, str) else data
        digest = sha256(raw)
        aid = f"art_{digest[:16]}"
        path = os.path.join(self.art_dir, aid)
        if not os.path.exists(path):
            with open(path, "wb") as f:
                f.write(raw)
        meta = os.path.join(self.art_dir, aid + ".json")
        if not os.path.exists(meta):
            with open(meta, "w") as f:
                json.dump({"kind": kind, "sha256": digest, "bytes": len(raw), "ts": utcnow()}, f)
        return aid

    def artifact_text(self, aid: str) -> str:
        with open(os.path.join(self.art_dir, aid), "rb") as f:
            return f.read().decode(errors="replace")

    # ---------- events ----------

    def emit(self, type_: str, **fields) -> dict:
        """Append one entry, continuing whatever tail is on disk.

        The loop and the `hx` subprocesses it spawns write to the same file, so the tail is
        re-read under an exclusive lock before every append. Two writers, one chain.
        """
        with self._locked() as f:
            self._adopt_tail(f)
            self._seq += 1
            entry = {"run": self.run_id, "seq": self._seq, "ts": utcnow(), "type": type_, **fields}
            entry["prev_hash"] = self._prev
            digest = sha256(self._prev.encode() + canon(entry))
            entry["hash"] = digest
            entry["sig"] = hmac_hex(self.key, digest.encode())
            f.seek(0, os.SEEK_END)
            f.write((json.dumps(entry, sort_keys=True) + "\n").encode())
            f.flush()
            self._prev = digest
        return entry

    def _locked(self):
        class _Lock:
            def __init__(self, path):
                self.f = open(path, "a+b") if os.path.exists(path) else open(path, "w+b")

            def __enter__(self):
                try:
                    import fcntl

                    fcntl.flock(self.f, fcntl.LOCK_EX)
                except (ImportError, OSError):
                    pass
                return self.f

            def __exit__(self, *_):
                try:
                    import fcntl

                    fcntl.flock(self.f, fcntl.LOCK_UN)
                except (ImportError, OSError):
                    pass
                self.f.close()

        return _Lock(self.log_path)

    def _adopt_tail(self, f) -> None:
        f.seek(0, os.SEEK_END)
        end = f.tell()
        if end == 0:
            self._seq, self._prev = 0, "0" * 64
            return
        start = max(0, end - 262144)
        f.seek(start)
        chunk = f.read()
        lines = [line for line in chunk.split(b"\n") if line.strip()]
        if not lines:
            return
        try:
            last = json.loads(lines[-1])
        except json.JSONDecodeError:
            return
        self._seq, self._prev = last.get("seq", self._seq), last.get("hash", self._prev)

    def events(self) -> list[dict]:
        return read_jsonl(self.log_path)

    def verify_chain(self) -> tuple[bool, str]:
        return verify_chain(self.log_path, self.key)


def verify_chain(path: str, key: bytes | None = None) -> tuple[bool, str]:
    if key is None:  # <root>/runs/<run>/events.jsonl -> <root>/key
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(path))))
        key = signing_key(root)
    prev = "0" * 64
    for i, e in enumerate(read_jsonl(path)):
        body = {k: v for k, v in e.items() if k not in ("hash", "sig")}
        if body.get("prev_hash") != prev:
            return False, f"seq {e.get('seq')}: prev_hash mismatch at entry {i}"
        digest = sha256(prev.encode() + canon(body))
        if digest != e.get("hash"):
            return False, f"seq {e.get('seq')}: hash mismatch (entry altered)"
        if not hmac_hex(key, digest.encode()) == e.get("sig"):
            return False, f"seq {e.get('seq')}: bad signature (wrong key or edited)"
        prev = digest
    return True, "ok"


def list_runs(root: str = ".hx") -> list[dict]:
    base = os.path.join(root, "runs")
    if not os.path.isdir(base):
        return []
    out = []
    for run in sorted(os.listdir(base), reverse=True):
        log = os.path.join(base, run, "events.jsonl")
        if not os.path.exists(log):
            continue
        events = read_jsonl(log)
        ok, _ = verify_chain(log)
        out.append(
            {
                "run": run,
                "events": len(events),
                "started": events[0]["ts"] if events else None,
                "ok": ok,
                "end": next((e for e in reversed(events) if e["type"] == "run.end"), None),
            }
        )
    return out


def run_dir(root: str, run_id: str) -> str:
    return os.path.join(root, "runs", run_id)


def export_bundle(root: str, run_id: str, dest: str) -> str:
    """Self-contained bundle: chain + artifacts + a verifier script."""
    src = run_dir(root, run_id)
    if not os.path.isdir(src):
        raise FileNotFoundError(src)
    if os.path.exists(dest):
        shutil.rmtree(dest)
    shutil.copytree(src, dest)
    with open(os.path.join(dest, "README.txt"), "w") as f:
        f.write(
            "Hacktop evidence bundle\n\n"
            f"run: {run_id}\n"
            "events.jsonl is hash-chained; each entry signs the previous hash.\n"
            "artifacts/ is content-addressed (filename = sha256 prefix).\n\n"
            "Verify with:  hx log verify --run %s\n"
            "Replay with:  hx replay %s\n" % (run_id, run_id)
        )
    return dest
