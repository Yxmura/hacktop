"""Claims ledger. A claim can only reach `proven` through an accepted verdict."""

from __future__ import annotations

import os

from .util import new_id, read_jsonl, utcnow

STATES = ("hypothesis", "observed", "proven", "refuted", "unprovable")
PROVABLE_GRADES = ("A", "B")


class LedgerError(RuntimeError):
    pass


class Ledger:
    def __init__(self, path: str = ".hx/ledger.jsonl"):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def all(self) -> list[dict]:
        return read_jsonl(self.path)

    def get(self, claim_id: str) -> dict | None:
        return next((c for c in self.all() if c["id"] == claim_id), None)

    def _rewrite(self, claims: list[dict]) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            for c in claims:
                f.write(__import__("json").dumps(c, sort_keys=True) + "\n")
        os.replace(tmp, self.path)

    def assert_claim(
        self,
        subject: str,
        predicate: str,
        *,
        status: str = "hypothesis",
        by: str = "agent",
        run: str | None = None,
        note: str = "",
    ) -> dict:
        if status not in STATES:
            raise LedgerError(f"bad status {status}")
        claim = {
            "id": new_id("clm"),
            "subject": subject,
            "predicate": predicate,
            "status": status,
            "by": by,
            "run": run,
            "note": note,
            "verdicts": [],
            "created": utcnow(),
            "updated": utcnow(),
        }
        with open(self.path, "a") as f:
            f.write(__import__("json").dumps(claim, sort_keys=True) + "\n")
        return claim

    @staticmethod
    def _corroborated(claim: dict, verdict: dict) -> bool:
        """A second independent oracle, already accepted, on the same finding."""
        key = verdict.get("finding_key")
        return any(
            v.get("status") == "proven"
            and v.get("grade") in PROVABLE_GRADES
            and v.get("oracle") != verdict.get("oracle")
            and (not key or v.get("finding_key") == key)
            for v in claim["verdicts"][:-1]
        )

    def attach(self, claim_id: str, verdict: dict) -> dict:
        """Attach a verdict. This is the only way a claim advances.

        Grade A is proof on its own. Grade B is a *signal* - a stable differential response, which
        is also what two different files or two different query words produce - so it only banks a
        finding when a second, different oracle corroborates the same key. Without that rule the
        model can prove "the answer depends on my input" on any endpoint and call it a vulnerability.
        """
        claims = self.all()
        claim = next((c for c in claims if c["id"] == claim_id), None)
        if not claim:
            raise LedgerError(f"no claim {claim_id}")
        claim["verdicts"].append(verdict)
        if verdict.get("status") == "proven" and verdict.get("grade") in PROVABLE_GRADES:
            if verdict["grade"] == "A" or self._corroborated(claim, verdict):
                claim["status"] = "proven"
            else:
                claim["status"] = "observed"  # signal accepted, beyond it nothing is claimed
        elif verdict.get("status") == "refuted":
            claim["status"] = "refuted"
        elif verdict.get("status") == "unprovable":
            claim["status"] = "unprovable"
        elif claim["status"] == "hypothesis":
            claim["status"] = "observed"
        claim["updated"] = utcnow()
        self._rewrite(claims)
        return claim

    def summary(self) -> dict:
        out = {s: 0 for s in STATES}
        for c in self.all():
            out[c["status"]] = out.get(c["status"], 0) + 1
        return out
