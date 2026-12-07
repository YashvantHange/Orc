#!/usr/bin/env python3
"""revalidation/poc_steps.py — which PoC steps must simply be RUN, and which are gated.

The standing default for this lane: **a read-only PoC step is replayed, not asked about.** The
report hands us the steps; replaying a GET against a host we are authorized to test costs the
target nothing, tells us whether the claim reproduces, and is the entire job. Holding a read-only
replay back for a decision produces a deliverable full of `NOT_TESTED` where the answer was one
request away.

What is NOT covered by that default, and is still gated by the rules of engagement:

  * anything that changes state or consumes an attempt - a login POST is not a read, it is a
    failed authentication, and ten of them is a rate-limit test
  * volume, which needs `P-2` (a source IP the client's monitoring team has registered) because
    failed-auth volume from an unrecognised address is a SOC incident at a bank
  * lockout, which needs `P-1` (a provisioned identifier and an agreed unlock path), because
    against an invented id nothing exists to lock and against a real customer's you lock a person
    out of their money

So this module sorts the steps into those buckets and nothing more. Where the text does not settle
it, the answer is `unclear` and the agent decides - a script guessing "probably a GET" is how a
POST gets sent to a bank on a default.

A note on correcting steps, because it is the other half of the instruction: when a step is wrong
as written but the finding is real, the outcome is `REPRODUCES_WITH_CORRECTION` and the schema
already requires `replacement_step`. Marking a step broken without supplying the working one is
half a job - the client's reader is going to follow those steps.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

NO_REQUEST = "no_request"        # setup, prerequisites, or an analysis instruction
READ_ONLY = "read_only"          # a safe method against an authorized host: RUN IT
STATE_CHANGING = "state_changing"   # a POST/submission needed to complete the PoC: RUN IT TOO
THIRD_PARTY_HARM = "third_party_harm"   # the narrow set that is not ours to authorize
UNCLEAR = "unclear"

# Buckets that are replayed without asking. Both of them, by standing operator instruction: the
# engagement authorizes the target, and a PoC for a rate-limit or CAPTCHA-bypass finding cannot be
# completed with GETs - the submission IS the test. Holding those back produced a report full of
# NOT_TESTED where the answer was one request away.
RUN_BY_DEFAULT = (READ_ONLY, STATE_CHANGING)

# What authorization does NOT settle, and why it is exactly this short.
#
# The operator authorizes the target. They cannot authorize harm to someone who is not party to the
# engagement, and there is one case here that does that: exhausting attempts against a REAL
# customer's identifier locks a real person out of their own money. The fix is not a question, it
# is the synthetic marker the scope file already carries - so this bucket means "run it with the
# marker", not "come back and ask".
#
# Volume past the point of demonstration is the other one, and it is a cap rather than a veto: 25
# requests at 1.5s is the rules-of-engagement ceiling, and past it a test becomes a denial of
# service against a production host.
_HARM_REAL_IDENTIFIER = re.compile(
    r"\b(real|live|actual|genuine|existing|valid|customer'?s?|client'?s?|production)\s+"
    r"(customer|user|client|account|id|identifier|cif|login|credential|principal)\w*\b", re.I)
_HARM_LOCKOUT = re.compile(r"\block(ed)?\s*out\b|\blockout\b|\bdisable\s+the\s+account\b", re.I)

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
UNSAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")

# A step that performs no request at all. Matched first: "Setup: no account needed" names no
# method and asks for nothing.
_NO_REQUEST = (
    re.compile(r"^\s*setup\b", re.I),
    re.compile(r"^\s*(prerequisit|requirement|target|tool|note|observe|expected)", re.I),
    re.compile(r"^\s*(compare|confirm\w*(\s+(that|criteria))?|verify\s+that|check (for|the)|"
               r"result|conclusion|inspect|record)\b", re.I),
)

# Phrases where "authentication" means the OPPOSITE of an attempt being made. Stripped before the
# consumption test, because matching `authenticat\w*` inside "unauthenticated" inverts the meaning:
# measured on the real report, that one bug pushed six read-only steps into `unclear`, which is
# precisely the bucket that does not get run. A step saying "send an unauthenticated GET" is the
# clearest possible read-only step and it was being held back for a decision.
_NEGATED_AUTH = re.compile(
    r"\b(un|non-?)authenticat\w*|\bno\s+(authentication|credential\w*|account|login)\b|"
    r"\bwithout\s+(authentication|credential\w*|an?\s+account|logging\s+in)\b|"
    r"\brequires?\s+no\s+\w+|\bpre-?auth(entication)?\b|\bnot\s+authenticated\b", re.I)

# Words that mean an attempt was consumed even when no method is written out.
_CONSUMES_ATTEMPT = re.compile(
    r"\b(login|log in|sign in|authenticat\w*|submit\w*|credential|wrong password|"
    r"bad password|invalid password|failed attempt|attempt \d|lockout|lock out|"
    r"brute|repeat \d+|\d+ times|register|reset)\b", re.I)


# "login page" is a NOUN. Fetching one spends no attempt, and the words that name the thing must
# not be read as the words that do the thing - on the real report this distinction moved five more
# steps from "needs a decision" to "just run it".
_AUTH_NOUNS = re.compile(
    r"\b(login|log-?in|sign-?in|authentication|registration|reset)\s+"
    r"(page|form|screen|url|uri|endpoint|view|flow|controller|portal|link)\b", re.I)


# A PATH IS NOT AN ACTION. `/appctx/AuthenticationController` names an endpoint; fetching it is not
# authenticating. Endpoint and parameter names in this domain are full of Login, Authentication and
# Register, so URLs, query strings and CamelCase identifiers are removed before the consumption
# test. Without this, "Send an unauthenticated GET request to /appctx/AuthenticationController" -
# about as read-only as a step can be - was classified as spending an attempt.
_URLISH = re.compile(
    r"https?://\S+"                      # absolute URLs
    r"|/[\w./;=%-]*[\w;=%-]"             # paths
    r"|\b[A-Za-z_]+\.[A-Z_][\w.]*"       # FORM.FIELD_NAME style parameters
    r"|\b[a-z]+(?:[A-Z][a-z]+)+\b"       # camelCase identifiers
    r"|\b[A-Z][a-z]+(?:[A-Z][a-z]+)+\b"  # PascalCase identifiers (AuthenticationController)
    r"|\b[A-Z][A-Z_]{3,}\b")             # SCREAMING_CASE constants

# A leading "Step 3:" / "Step 2 —" label must not change the classification of what follows.
_STEP_LABEL = re.compile(r"^\s*step\s*\d+\s*[:.–—-]?\s*", re.I)


def _consumes_attempt(text: str) -> bool:
    """Does this step actually spend an attempt? Identifiers, negations and nouns go first."""
    cleaned = _URLISH.sub(" ", text)
    cleaned = _AUTH_NOUNS.sub(" ", _NEGATED_AUTH.sub(" ", cleaned))
    return bool(_CONSUMES_ATTEMPT.search(cleaned))

_METHOD = re.compile(r"\b(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\b")


def classify_step(text: str) -> dict:
    """One step's text to a bucket, with the reason. Never guesses a method."""
    t = (text or "").strip()
    if not t:
        return {"kind": UNCLEAR, "why": "empty step text"}

    # "Step 3: Observe the response" and "Observe the response" must classify the same way. The
    # anchored no-request patterns would otherwise disagree purely on the presence of the label.
    body = _STEP_LABEL.sub("", t)
    methods = set(_METHOD.findall(t))
    unsafe = sorted(m for m in methods if m in UNSAFE_METHODS)
    safe = sorted(m for m in methods if m in SAFE_METHODS)

    # Third-party harm first: it is the only thing the operator's authorization does not settle,
    # and it is narrow. A lockout step aimed at a real customer's identifier is not ours to run
    # against that identifier - it is ours to run against the synthetic marker.
    if _HARM_LOCKOUT.search(t) and _HARM_REAL_IDENTIFIER.search(t):
        return {"kind": THIRD_PARTY_HARM,
                "why": "exhausts attempts against a REAL identifier - run it against the scope "
                       "file's synthetic marker instead, which has no account behind it",
                "methods": sorted(methods)}

    # An explicit unsafe method settles it, even if the step also mentions a GET first.
    if unsafe:
        return {"kind": STATE_CHANGING, "why": f"names {', '.join(unsafe)} - run it to complete "
                                               "the PoC",
                "methods": sorted(methods)}

    consumes = _consumes_attempt(t)
    if consumes and not safe:
        return {"kind": STATE_CHANGING,
                "why": "consumes an attempt (login/submit/register/repeat) - run it to complete "
                       "the PoC, with the synthetic marker",
                "methods": sorted(methods)}

    if any(rx.search(body) for rx in _NO_REQUEST) and not methods:
        return {"kind": NO_REQUEST, "why": "setup, prerequisite or analysis instruction; no "
                                           "request to send"}

    if safe and not consumes:
        return {"kind": READ_ONLY, "why": f"names {', '.join(safe)} only",
                "methods": sorted(methods)}

    if safe and consumes:
        # e.g. "GET the login page to obtain a fresh token" before a submission. The GET itself is
        # read-only; the agent decides whether this step is just the GET.
        return {"kind": UNCLEAR,
                "why": f"names {', '.join(safe)} but also describes an attempt being consumed - "
                       "decide whether this step is only the safe request",
                "methods": sorted(methods)}

    return {"kind": UNCLEAR, "why": "no HTTP method named and not clearly setup or analysis",
             "methods": sorted(methods)}


def claims_path(slug: str) -> Path:
    return ROOT / "work" / slug / "revalidation" / "claims.json"


def classify_all(slug: str) -> dict:
    p = claims_path(slug)
    if not p.is_file():
        return {"present": False, "steps": []}
    doc = json.loads(p.read_text(encoding="utf-8"))
    out = []
    for c in (doc.get("claims") or []):
        if str(c.get("component")) != "poc_step":
            continue
        k = classify_step(str(c.get("said") or ""))
        out.append({"claim_id": c.get("claim_id"), "finding_id": c.get("finding_id"),
                    "step_no": c.get("step_no"), "kind": k["kind"], "why": k["why"],
                    "said": str(c.get("said") or "")[:160]})
    tally = {}
    for s in out:
        tally[s["kind"]] = tally.get(s["kind"], 0) + 1
    return {"present": True, "steps": out, "tally": tally,
            "must_be_run": [s["claim_id"] for s in out if s["kind"] in RUN_BY_DEFAULT],
            "read_only": [s["claim_id"] for s in out if s["kind"] == READ_ONLY],
            "state_changing": [s["claim_id"] for s in out if s["kind"] == STATE_CHANGING],
            "gated": [s["claim_id"] for s in out if s["kind"] == THIRD_PARTY_HARM],
            "operator_decides": [s["claim_id"] for s in out if s["kind"] == UNCLEAR]}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python -m revalidation.poc_steps <slug>", file=sys.stderr)
        raise SystemExit(2)
    r = classify_all(sys.argv[1])
    if not r["present"]:
        print("no claims.json", file=sys.stderr)
        raise SystemExit(1)
    for s in r["steps"]:
        print(f"  {s['claim_id']}  {s['kind']:15} {s['why'][:58]:60} {s['said'][:48]}")
    print()
    print("tally           :", r["tally"])
    print("must be RUN     :", ", ".join(r["must_be_run"]) or "none",
          f"  ({len(r['read_only'])} read-only + {len(r['state_changing'])} state-changing)")
    print("third-party harm:", ", ".join(r["gated"]) or "none")
    print("operator decides:", ", ".join(r["operator_decides"]) or "none")
