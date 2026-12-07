#!/usr/bin/env python3
"""revalidation/fp_scan.py — surface the report's assertions that NOTHING in the evidence supports.

A client's report is full of concrete, checkable nouns: a cookie called `AlteonP`, a header
`X-Frame-Options`, a parameter `AuthenticationFG.LOGIN_FLAG`, a literal string in a response. Each
one either appears somewhere in what was captured, or it does not.

An assertion naming a token that appears in NO capture is the strongest false-positive lead there
is, and finding them was pure manual reading: on the live engagement a report asserted a cookie
absent from 19 of 19 observations, and a `CVM_`-prefixed session id that no capture contains. Both
were found by a person looking. People do not look twice.

WHAT THIS IS AND IS NOT. It is `record and compare`: it extracts the tokens the report commits to
and reports which have no support in the evidence. It is NOT a verdict. "Not found in the captures
we have" is not "false" - the view may never have been reached, the capture may be truncated, the
token may be spelled differently in a photograph. Deciding is `claim-validator`'s job, and the
rules are unchanged: `FALSE` needs PROVEN_LIVE plus an anchor plus a claim that is testable
black-box, and failing to corroborate is not refuting.

It is also deliberately target-agnostic. Nothing here knows what a bank is. The tokens come out of
whatever report was transcribed, and the corpus is whatever was captured for that engagement, so
the same code works on the next client's report about a different host.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Token shapes a report commits to. Each is something that is either in a capture or is not.
_PATTERNS = (
    ("backticked", re.compile(r"`([^`\n]{2,64})`")),
    ("quoted", re.compile(r"[\"“]([A-Za-z0-9][\w .:/=+-]{2,64})[\"”]")),
    ("header", re.compile(r"\b((?:X|Sec|Content|Strict|Access)-[A-Za-z0-9-]{2,40})\b")),
    ("cookie_or_param", re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*\.[A-Z][A-Z0-9_]{2,})\b")),
    # `(?:[A-Z][a-z0-9]+|[A-Z]{1,3})` so a trailing capital run counts: `AlteonP` is a
    # cookie name the report commits to, and the stricter shape missed it entirely.
    ("identifier", re.compile(r"\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+|[A-Z]{1,3}){1,6})\b")),
    ("screaming", re.compile(r"\b([A-Z][A-Z0-9_]{3,40})\b")),
)

# Words that look like tokens and are really English, or are ours rather than the target's.
_NOT_A_TOKEN = re.compile(
    r"^(HTTP|HTTPS|GET|POST|PUT|HEAD|OPTIONS|DELETE|PATCH|TRUE|FALSE|NULL|NONE|YES|NO|AND|OR|NOT|"
    r"THE|FOR|WITH|FROM|THIS|THAT|WHEN|THEN|ALSO|ONLY|STEP|NOTE|HTML|JSON|XML|URL|URI|API|CVSS|"
    r"CWE|CVE|OWASP|TLS|SSL|SHA|MD5|UTF|ASCII|PDF|PNG|JPG|BURP|REPEATER|INTRUDER|PROOF|SETUP|"
    r"IMPACT|SEVERITY|HIGH|MEDIUM|LOW|CRITICAL|INFO|PASS|FAIL|OK)$", re.I)

MIN_LEN = 4

# Components whose assertions are about the TARGET: a token here either appears in a capture or the
# claim has nothing behind it.
OBSERVATIONAL = ("title", "description", "scope", "impact", "poc_step", "poc_photo")

# `remediation` is excluded deliberately, and it is the difference between a scanner people use and
# one they learn to ignore. A remediation says what the client SHOULD do, so of course
# `Content-Security-Policy-Report-Only` is absent from captures of a site that does not implement
# it - that absence IS the finding, not an error in it.
#
# In `poc_photo`, a Burp tab label is the submitter's own artefact, not a claim about the target:
# naming a Repeater tab `CookieFlags-1` is nothing a capture could confirm or refute.
_BURP_TAB = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-\d{1,3}$")


def _tokens(said: str) -> dict:
    out = {}
    for kind, rx in _PATTERNS:
        for m in rx.finditer(said or ""):
            tok = m.group(1).strip().strip(".,;:")
            if len(tok) < MIN_LEN or _NOT_A_TOKEN.match(tok):
                continue
            # A whole sentence in quotes is not a token.
            if tok.count(" ") > 3:
                continue
            out.setdefault(tok, kind)
    return out


def _corpus(slug: str) -> tuple:
    """Two corpora, and conflating them is a real defect rather than a tidiness point.

    `.txt`/`.xml`/`.har` are the TARGET's bytes. `.json` files in the evidence directory are OUR
    OWN result records - and they routinely name a token in order to record its ABSENCE. On the
    live engagement `AlteonP` appeared in five files, every one of them one of our own records
    saying `alteonp: false`, and in zero Set-Cookie headers. Searching one blob made the report's
    claim look supported by the very files that refute it.

    Same shape as the proxy-answer bug: our own artefact read as the target's answer.
    """
    d = ROOT / "work" / slug / "revalidation" / "evidence"
    files, blob, ours = [], [], []
    if d.is_dir():
        for p in sorted(d.iterdir()):
            suf = p.suffix.lower()
            if suf not in (".txt", ".json", ".xml", ".har"):
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if suf == ".json":
                ours.append(text)
            else:
                blob.append(text)
                files.append(p.name)
    dossier = ROOT / "work" / slug / "revalidation" / "dossier.md"
    dossier_text = ""
    if dossier.is_file():
        dossier_text = dossier.read_text(encoding="utf-8", errors="replace")
    return files, "\n".join(blob), dossier_text, "\n".join(ours)


def scan(slug: str) -> dict:
    cp = ROOT / "work" / slug / "revalidation" / "claims.json"
    if not cp.is_file():
        return {"present": False}
    claims = json.loads(cp.read_text(encoding="utf-8")).get("claims") or []
    files, corpus, dossier, our_records = _corpus(slug)
    low = corpus.lower()
    dlow = dossier.lower()
    olow = our_records.lower()

    rows, unsupported, skipped = [], [], {}
    tokens_checked = 0
    for c in claims:
        comp = str(c.get("component") or "")
        if comp not in OBSERVATIONAL:
            skipped[comp] = skipped.get(comp, 0) + 1
            continue
        toks = _tokens(str(c.get("said") or ""))
        if comp == "poc_photo":
            toks = {k: v for k, v in toks.items() if not _BURP_TAB.match(k)}
        if not toks:
            continue
        tokens_checked += len(toks)
        missing = []
        for tok, kind in toks.items():
            tl = tok.lower()
            if tl in low:
                continue                      # the target's own bytes carry it
            missing.append({"token": tok, "kind": kind,
                            "in_submitters_transcription": tl in dlow,
                            "only_in_our_own_records": tl in olow})
        if missing:
            row = {"claim_id": c.get("claim_id"), "component": c.get("component"),
                   "finding_id": c.get("finding_id"),
                   "said": str(c.get("said") or "")[:140],
                   "tokens_absent_from_evidence": missing}
            rows.append(row)
            unsupported.append(c.get("claim_id"))
    return {"present": True, "evidence_files": len(files), "claims_scanned": len(claims),
            "components_not_scanned": skipped, "tokens_checked": tokens_checked,
            "claims_with_unsupported_tokens": rows,
            "fp_candidates": unsupported,
            "rule": ("absent from the captures we HAVE is not FALSE - the view may never have "
                     "been reached and a photograph may spell it differently. These are leads for "
                     "claim-validator, and `FALSE` still needs PROVEN_LIVE plus an anchor plus a "
                     "claim that is testable black-box.")}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python -m revalidation.fp_scan <slug> [--json]", file=sys.stderr)
        raise SystemExit(2)
    r = scan(sys.argv[1])
    if not r.get("present"):
        print("no claims.json", file=sys.stderr)
        raise SystemExit(1)
    if "--json" in sys.argv:
        print(json.dumps(r, indent=2))
        raise SystemExit(0)
    print(f"scanned {r['claims_scanned']} assertions against {r['evidence_files']} target capture(s)")
    if r.get("components_not_scanned"):
        print(f"not scanned (assertions not about the target): {r['components_not_scanned']}")
    print(f"{len(r['fp_candidates'])} assertion(s) name tokens absent from every capture\n")
    for row in r["claims_with_unsupported_tokens"]:
        def _tag(m):
            if m.get("only_in_our_own_records"):
                return "  [only in OUR result records - never in a target response]"
            if m.get("in_submitters_transcription"):
                return "  [in the submitter transcription only]"
            return ""
        toks = ", ".join(f"{m['token']}{_tag(m)}" for m in row["tokens_absent_from_evidence"])
        print(f"  {row['claim_id']}  {str(row['component']):12} {toks}")
        print(f"      said: {row['said'][:112]}")
