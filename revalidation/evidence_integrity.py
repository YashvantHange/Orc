#!/usr/bin/env python3
"""revalidation/evidence_integrity.py — three errors that must never reach a client deliverable.

Each of these happened in a real engagement and each was found by reading, not by a check. Reading
does not scale and does not run twice, so each is now a predicate over the evidence on disk.

1. THE PROXY'S OWN PAGE RECORDED AS THE TARGET'S ANSWER.
   `vuln-0002-cleartext.json` recorded two responses as `status: 200` from the bank over cleartext
   HTTP with `alteonp: false`. The bytes are `<title>Burp Suite</title>` and
   "Failed to connect to ...:80". That reading supported the exact OPPOSITE of the truth about the
   finding it was gathered for. A per-target fingerprint cannot catch it: the operator derives that
   file from the target's classes, and the proxy's error page is never one of them.

2. A FINGERPRINT THAT SAYS "NEVER CAPTURED" WHILE THE CAPTURES SIT NEXT TO IT.
   `response-classes.yml` carried `APPLICATION: status_of_this_class: NOT_YET_CAPTURED,
   example.file: null` while 18 application-class responses were already in the evidence directory.
   Everything downstream read the file and concluded - correctly from its input, and wrongly about
   the target - that nothing could ever be PROVEN_LIVE. A stale status is not evidence.

3. A REQUEST OUTSIDE THE ENGAGEMENT'S OWN DECLARED PATH.
   A failed-authentication POST went to `/appctxgw/AuthenticationController` on an engagement whose
   record says the context path is `/appctx` and which is scoped to that one context. The scope FILE
   permitted it, because the path list had been widened while a question was open. The scope guard
   is not the engagement's boundary - the engagement record is, and nothing was comparing them.

The split stays the same as everywhere else here: these report what is in the files. Whether a
stray request was authorized, or whether a proxy answer invalidates a particular claim, is the
operator's call - but neither can now be invisible.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from burp.history import _proxy_answer  # noqa: E402  (one definition of "the proxy answered")

# The first line of an evidence capture is the request line: "GET https://host/path?..." .
_REQ_LINE = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<url>\S+)")


def evidence_dir(slug: str) -> Path:
    return ROOT / "work" / slug / "revalidation" / "evidence"


def _captures(slug: str) -> list:
    d = evidence_dir(slug)
    return sorted(d.glob("*.txt")) if d.is_dir() else []


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# ------------------------------------------------------------------ 1. proxy answers ---
def proxy_answers(slug: str) -> dict:
    """Evidence captures that are the proxy talking, and the records that cite them."""
    bad = {}
    for p in _captures(slug):
        text = _read(p)
        why = _proxy_answer(text)
        if why:
            bad[p.name] = why

    # A capture being wrong is bad; a RESULT RECORD citing it as the target's answer is what
    # reaches the deliverable. Find the JSON records that name one of these files.
    citing = {}
    d = evidence_dir(slug)
    if d.is_dir() and bad:
        for j in sorted(d.glob("*.json")):
            blob = _read(j)
            hits = [name for name in bad if name in blob]
            if hits:
                citing[j.name] = hits
    return {"captures": bad, "cited_by": citing}


# ------------------------------------------------------------- 2. stale fingerprint ---
def _load_fingerprint(slug: str) -> dict:
    p = ROOT / "work" / slug / "revalidation" / "response-classes.yml"
    if not p.is_file():
        return {}
    try:
        import yaml
        return yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}


def _matches_class(text: str, sig: dict) -> bool:
    """Same conservative rule as the classifier: every evaluable element must match."""
    head, _, _ = text.partition("\r\n\r\n")
    if not head:
        head = text[:4000]
    need = 0
    hit = 0
    for s in (sig.get("body_contains") or []):
        need += 1
        hit += 1 if str(s) in text else 0
    for h in (sig.get("headers_present") or []):
        need += 1
        hit += 1 if re.search(rf"(?im)^{re.escape(str(h))}\s*:", head) else 0
    for h in (sig.get("headers_absent") or []):
        need += 1
        hit += 0 if re.search(rf"(?im)^{re.escape(str(h))}\s*:", head) else 1
    eq = dict(sig.get("header_equals") or {})
    if "header_isfatal" in sig and "isFatal" not in eq:
        eq["isFatal"] = sig["header_isfatal"]
    for name, want in eq.items():
        need += 1
        if str(want) == "absent":
            hit += 0 if re.search(rf"(?im)^{re.escape(str(name))}\s*:", head) else 1
        else:
            hit += 1 if re.search(
                rf"(?im)^{re.escape(str(name))}\s*:\s*{re.escape(str(want))}", head) else 0
    return need > 0 and hit == need


def stale_fingerprint(slug: str) -> dict:
    """Classes the fingerprint calls uncaptured for which captures exist on disk."""
    spec = _load_fingerprint(slug)
    classes = (spec.get("classes") or {}) if isinstance(spec, dict) else {}
    out = {"present": bool(classes), "stale": {}, "checked_captures": 0}
    if not classes:
        return out

    uncaptured = {}
    for name, c in classes.items():
        if not isinstance(c, dict):
            continue
        never = (str(c.get("status_of_this_class", "")).upper() == "NOT_YET_CAPTURED"
                 or not (c.get("example") or {}).get("file"))
        if never:
            uncaptured[name] = c.get("signatures") or {}
    if not uncaptured:
        return out

    caps = _captures(slug)
    out["checked_captures"] = len(caps)
    for p in caps:
        text = _read(p)
        if _proxy_answer(text):
            continue                      # the proxy's page proves nothing about the target
        for name, sig in uncaptured.items():
            if _matches_class(text, sig):
                out["stale"].setdefault(name, []).append(p.name)
    return out


# ----------------------------------------------------------- 3. out-of-engagement ---
def _declared_paths(slug: str) -> list:
    """Context paths the ENGAGEMENT RECORD declares - not the scope file's widened list."""
    p = ROOT / "programs" / f"{slug}-engagement.md"
    if not p.is_file():
        return []
    text = _read(p)
    m = re.search(r"^\|\s*Context path\s*\|(?P<cell>.*)$", text, re.M)
    if not m:
        return []
    # Backticked values in that cell are the declared paths. Anything described as a DIFFERENT
    # engagement is deliberately not collected as permitted.
    cell = m.group("cell")
    cell = re.split(r"\*\*", cell)[0]          # stop at the first bolded caveat
    return [v for v in re.findall(r"`([^`]+)`", cell) if v.startswith("/")]


def _within(path: str, declared: str) -> bool:
    """Is `path` inside the declared context, by SEGMENT rather than by prefix?

    `path.startswith("/appctx")` is true of `/appctxgw`, which is a different application on the
    same host - and the stray request this whole check was written from went to exactly such a
    sibling. A prefix test here would have had to be lucky to catch it: it only did because the
    two differ at the sixth character. Compare segments, and luck stops being involved.
    """
    d = declared.rstrip("/")
    if not d or d == "/":
        return True
    p = path.split(";")[0]                 # a matrix parameter is not a deeper segment
    return p == d or p == d + "/" or p.startswith(d + "/")


def out_of_engagement(slug: str) -> dict:
    """Requests in the evidence whose path is outside what the engagement record declares."""
    declared = _declared_paths(slug)
    out = {"declared": declared, "stray": {}, "checked": 0}
    if not declared:
        out["note"] = ("the engagement record declares no context path, so nothing can be compared "
                       "against it")
        return out
    for p in _captures(slug):
        first = _read(p).lstrip().splitlines()[:1]
        if not first:
            continue
        m = _REQ_LINE.match(first[0])
        if not m:
            continue
        out["checked"] += 1
        url = m.group("url")
        path = re.sub(r"^[a-z]+://[^/]+", "", url, flags=re.I) or "/"
        path = path.split("?")[0]
        if path == "/" or any(_within(path, d) for d in declared):
            continue
        out["stray"].setdefault(path.split(";")[0], []).append(
            {"file": p.name, "method": m.group("method")})
    return out


def report(slug: str) -> dict:
    return {"slug": slug, "proxy_answers": proxy_answers(slug),
            "stale_fingerprint": stale_fingerprint(slug),
            "out_of_engagement": out_of_engagement(slug)}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python -m revalidation.evidence_integrity <slug>", file=sys.stderr)
        raise SystemExit(2)
    print(json.dumps(report(sys.argv[1]), indent=2))
