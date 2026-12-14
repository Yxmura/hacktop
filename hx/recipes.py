"""Probe pairs, on demand. Kept out of the system prompt on purpose: always-on prose is what
makes a harness expensive and a model rigid. `hx recipe` prints this, `hx surface plan` inlines
the one line that matters for the entry in front of you."""

RECIPES = """Probe recipes - the same request twice, differing only in the attack. A lead that never
becomes a paired probe never becomes a verdict; this is the step most hunters skip.

  http.diff (grade B), stable difference between {value} and benign across repeats:
    sql injection (boolean)  q=<word>' AND '1'='1     vs  q=<word>' AND '1'='2      rows vs none
    path traversal           name=../secret.txt       vs  name=../missing.txt       hit vs 404
    ssti                     tpl={{7*7}}              vs  tpl={{7*8}}              49 vs 56, or literal
    open redirect            next=https://evil/x     vs  next=https://evil/y       compare Location,
                             (pass follow=false: chasing the Location destroys the evidence)
    cors reflection          headers_test Origin: https://evil     vs  headers_control Origin: <self>
    host header              headers_test Host: evil.invalid       vs  headers_control Host: <real host>
    cache poisoning          headers_test X-Forwarded-Host: evil   (control sends no such header)
    jwt alg:none             headers_test Authorization: Bearer <alg:none token>  vs  Bearer junk

  idor.differential (grade A): two real identities; the victim's sealed nonce must come back to the
    attacker, the missing id must 404, and the anonymous request must not see the object either.

  ssrf.oob (grade B): {canary}/{nonce} in the parameter, and the same endpoint WITHOUT it passed as
    control_url so the silence is attributable. A hit carrying our own User-Agent is inconclusive.

  xss.execute (grade A): post the {nonce} payload, then read the page in a browser. Reflection is
    not execution. A payload without {nonce} raises an error - that is not a refutation.

  Enumerate the WRITES as carefully as the reads. `hx surface writes` lists every non-GET endpoint
    the crawl found, with the fields its form carries; `hx surface ls` shows the reads. Logic,
    mass-assignment and privilege bugs live on the write side. The mechanical test (OWASP API3):
    take a field the app RETURNS to you - `role`, `price`, `credit`, `verified` - and add it to a
    write that does not ask for it. `state.delta` then decides whether it was accepted.

  state.delta (grade A): for bugs nobody wrote a page for - mass assignment, privilege escalation,
    price or quantity tampering, approval bypass. Point read_url at state you can re-read (`/me`),
    act_url at the write, and name the smuggled `field`. The oracle sends the same write WITHOUT
    that field as the control arm; if both arms move the field, the verdict is inconclusive, not
    proven, because the change is not attributable to what you smuggled."""


def render(only: str = "") -> str:
    if not only:
        return RECIPES
    needle = only.lower()
    lines = RECIPES.splitlines()
    keep = [ln for ln in lines if needle in ln.lower()]
    return "\n".join(keep) if keep else f"no recipe mentions {only!r}\n\n" + RECIPES
