#!/usr/bin/env python3
"""revalidation/intake.py — a target in, the live-work requirement out.

Hand this a host and it produces three things:

  programs/<slug>-engagement.md              the authorization record, from the template
  work/<slug>/scope.yml                      the machine-readable scope the request path enforces
  work/<slug>/revalidation/live-requirements.md   what can actually be tested live, and what cannot

The third is the point. "Is this authorized" and "can this be tested" are different questions, and
the second one is the one that gets answered too late. A validation engagement arrives with the
authorization already settled by the client, and then stalls on things nobody wrote down: no
provisioned test identifier, a source IP the bank's monitoring team has never seen, no captured
application response so nothing can be PROVEN_LIVE, no OAST so a whole class cannot be confirmed
at all. Every one of those is knowable on day one.

So the requirement sheet is DERIVED: it reads the detected Burp environment, the prerequisites as
the operator supplied them, and the response-class fingerprint if one exists. It is not a checklist
template with blanks.

ON AUTHORIZATION, and this is the one rule here that does not bend: this module RECORDS an
attestation, it never composes one. `--attest` is required, must be supplied by the human, and is
written verbatim with its provenance. The lane's standing rule is that `authorized_by` is "a
human's attestation - never generate it", and a tool that defaults or infers that field is exactly
the mechanism by which an agent would generate one. A missing attestation is a refusal, not a
blank to fill in later.
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from burp import edition as BE, mcp_client as BM           # noqa: E402

TEMPLATE = ROOT / "programs" / "CLIENT-engagement.template.md"

# Text that is not an attestation. Refusing these is the difference between recording what a human
# said and manufacturing consent out of a placeholder.
_PLACEHOLDERS = re.compile(
    r"^\s*(|n/?a|none|tbd|todo|yes|ok|authori[sz]ed|all|full|fine|it'?s fine|"
    r"<.*>|\*.*\*|xxx+|\.\.\.|-+)\s*$", re.I)

MIN_ATTEST_CHARS = 40


class IntakeRefused(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


# Git Bash / MSYS rewrites a bare `/retail` argument into `C:/Program Files/Git/retail` before the
# process ever sees it. This is not hypothetical and not mine to prevent at the call site: the
# repo's own scope.py carries a warning about the same conversion. Caught in testing when a
# generated requirement sheet was titled `demo.example.testC:/Program Files/Git/retail`.
#
# A scope path is the thing the request guard enforces, so a mangled one is not cosmetic - it would
# have been written into scope.yml as the in-scope path regex. Refuse it rather than guess which
# part was meant.
_MSYS_MANGLED = re.compile(r"^[A-Za-z]:[\\/]|[\\/](Git|usr|mingw\d*)[\\/]", re.I)


def _clean_context_path(p: str) -> str:
    p = (p or "").strip()
    if not p:
        return ""
    if _MSYS_MANGLED.search(p):
        # The two escapes named here are the two that were MEASURED to work. An earlier version of
        # this message also offered `--context-path=/retail` and quoting the value - both of which
        # are converted exactly the same way, so the advice would have sent the operator in a
        # circle. Checked, not assumed:
        #     bare /appctx      -> 'C:/Program Files/Git/appctx'
        #     "/appctx"         -> 'C:/Program Files/Git/appctx'
        #     --x=/appctx       -> '--x=C:/Program Files/Git/appctx'
        #     //appctx          -> '/appctx'
        #     MSYS_NO_PATHCONV=1 -> '/appctx'
        raise IntakeRefused(
            f"--context-path {p!r} looks like a shell-mangled path. Git Bash/MSYS rewrites a bare "
            "'/retail' into 'C:/Program Files/Git/retail' before this process sees it, and a scope "
            "path is what the request guard enforces - so this is not cosmetic. Two forms work: "
            "pass it doubled as '//retail', or prefix the command with MSYS_NO_PATHCONV=1. "
            "Quoting it and the '--context-path=/retail' form are BOTH converted too.")
    # The doubled form is the recommended escape, so accept it rather than making the caller
    # remember to undouble it.
    if p.startswith("//"):
        p = p[1:]
    if not p.startswith("/"):
        p = "/" + p
    return p.rstrip("/") or "/"


def check_attestation(text: str, attestor: str) -> None:
    t = (text or "").strip()
    if not t:
        raise IntakeRefused(
            "no --attest text. Authorization is a human's attestation and this tool records it "
            "rather than composing it: pass the words the person who authorized this work "
            "actually used. There is no default.")
    if _PLACEHOLDERS.match(t) or len(t) < MIN_ATTEST_CHARS:
        raise IntakeRefused(
            f"--attest {t!r} is a placeholder, not an attestation. It needs to say WHO authorized "
            "WHAT, on which host and context path, and under which document or instruction - "
            "because the deliverable has to cite something. "
            f"(Minimum {MIN_ATTEST_CHARS} characters; this was {len(t)}.)")
    if not (attestor or "").strip():
        raise IntakeRefused(
            "no --attestor. The record has to name the person whose attestation this is; "
            "'the operator' is not a name and an agent is not a person.")


# ------------------------------------------------------------------ live requirement ---
def engagement_facts(slug: str, host: str, context_path: str, p1: str, p2: str,
                    url: str = BM.DEFAULT_URL) -> dict:
    """MEASURED FACTS ONLY. No taxonomy, no prose, no verdict about what is testable.

    This function used to be called `live_requirements` and it emitted a nine-row table of PoC
    classes with a written note for each, plus a blocker list with its own explanatory prose. The
    state column was genuinely derived from probes - and the ROWS were a hardcoded taxonomy, and
    the notes were hardcoded prose written with one banking login portal in mind. Pointed at a
    GraphQL API, a mobile backend or an admin console it would have emitted an authoritative-looking
    sheet that was generic boilerplate wearing the word "derived".

    That is reasoning in Python, and it is the wrong place for it. Which classes matter depends on
    what the report under review actually claims; what blocks them depends on this target; the
    wording has to be about this engagement. A fixed table cannot do any of that, and its
    confidence does not degrade when it is wrong.

    So the split is now: this returns what was MEASURED, and `engagement-scout` reads it alongside
    the report's own claims and writes the requirement sheet for this target, in its own words.
    """
    env = BE.resolve(url)
    mcp = env["mcp"]
    tools = sorted(mcp.get("tools") or [])

    try:
        import importlib.util
        has_browser = importlib.util.find_spec("playwright") is not None
    except Exception:
        has_browser = False

    # The fingerprint decides whether anything can be PROVEN_LIVE at all. Report the state; do not
    # draw the conclusion here - the scout does that, and has to say so in the sheet.
    fp = ROOT / "work" / slug / "revalidation" / "response-classes.yml"
    fp_present = fp.is_file()
    app_classes, app_captured_classes, fp_error = [], [], ""
    if fp_present:
        try:
            import yaml
            spec = yaml.safe_load(fp.read_text(encoding="utf-8")) or {}
            for n, c in (spec.get("classes") or {}).items():
                if not isinstance(c, dict) or not c.get("counts_as_application_response"):
                    continue
                app_classes.append(n)
                if (str(c.get("status_of_this_class", "")).upper() != "NOT_YET_CAPTURED"
                        and (c.get("example") or {}).get("file")):
                    app_captured_classes.append(n)
        except Exception as e:
            fp_error = f"{type(e).__name__}: {e}"

    # What the report under review actually claims, so the scout reasons about THESE classes rather
    # than a fixed list. Counts only - the claims file is the scout's to read.
    claims_path = ROOT / "work" / slug / "revalidation" / "claims.json"
    claims = {"present": claims_path.is_file()}
    if claims["present"]:
        try:
            doc = json.loads(claims_path.read_text(encoding="utf-8"))
            rows = doc.get("claims") or []
            from collections import Counter
            claims.update(
                total=len(rows),
                by_component=dict(Counter(str(c.get("component")) for c in rows)),
                findings=sorted({str(c.get("finding_id")) for c in rows if c.get("finding_id")}),
                asserts_absence=sum(1 for c in rows if c.get("asserts_absence")),
                is_inference=sum(1 for c in rows if c.get("is_inference")),
                not_testable_black_box=sum(1 for c in rows
                                           if c.get("testable_black_box") is False),
                partial_legibility=sum(1 for c in rows
                                       if str(c.get("legibility")) == "partial"),
            )
        except Exception as e:
            claims["error"] = f"{type(e).__name__}: {e}"

    return {
        "schema": "revalidation/engagement-facts v1",
        "note": "Measured facts. Not a plan, not a verdict on testability - engagement-scout "
                "turns this into the live-work requirement for this target.",
        "slug": slug, "generated_at": _now(), "host": host, "context_path": context_path,
        "burp": {
            "state": mcp["state"], "operator_message": mcp.get("operator", ""),
            "edition": env["edition"], "edition_basis": env["edition_basis"],
            "version": env["version"], "tools_registered": tools,
            "tool_count": len(tools),
            # Named rather than interpreted: the scout decides what their absence means.
            "pro_only_tools_present": mcp.get("pro_tools_present") or [],
        },
        "installed": {"playwright": has_browser,
                      "burp_jar": bool((env.get("install") or {}).get("jar")),
                      "java": bool((env.get("install") or {}).get("java"))},
        "fingerprint": {
            "present": fp_present, "parse_error": fp_error,
            "application_classes_declared": app_classes,
            "application_classes_with_captured_example": app_captured_classes,
        },
        "prerequisites_as_recorded": {"P-1": p1 or "", "P-2": p2 or ""},
        "claims_under_review": claims,
        "scope_file": str((ROOT / "work" / slug / "scope.yml").relative_to(ROOT))
        if (ROOT / "work" / slug / "scope.yml").is_file() else "",
    }


# Kept under the old name so nothing that imported it breaks, and so the rename is visible rather
# than silent. It is NOT the old behaviour: it returns facts, and there is no requirement table.
live_requirements = engagement_facts


def facts_brief(facts: dict) -> str:
    """A short, plain readout of the facts. Deliberately NOT a requirement sheet.

    It states what was measured and then says who decides what it means. If this ever starts
    containing a per-class testability table again, the reasoning has leaked back into the script.
    """
    b, fp = facts["burp"], facts["fingerprint"]
    c = facts["claims_under_review"]
    L = [f"engagement facts — {facts['host']}{facts['context_path']}  ({facts['generated_at']})",
         "",
         f"  burp          : {b['state']}, edition {b['edition']} "
         f"({b['edition_basis'][:60]}), {b['tool_count']} tool(s)",
         f"  pro-only tools: {', '.join(b['pro_only_tools_present']) or 'none registered'}",
         f"  installed     : playwright={facts['installed']['playwright']} "
         f"java={facts['installed']['java']} burp_jar={facts['installed']['burp_jar']}",
         f"  fingerprint   : {'present' if fp['present'] else 'ABSENT'}"
         + (f", application classes declared {fp['application_classes_declared']}, "
            f"with a captured example {fp['application_classes_with_captured_example']}"
            if fp["present"] else ""),
         f"  P-1 / P-2     : {facts['prerequisites_as_recorded']['P-1'] or 'not recorded'}"
         f"  /  {facts['prerequisites_as_recorded']['P-2'] or 'not recorded'}"]
    if c.get("present"):
        L.append(f"  claims        : {c.get('total')} across {len(c.get('findings') or [])} "
                 f"finding id(s); {c.get('not_testable_black_box')} not testable black-box, "
                 f"{c.get('asserts_absence')} assert an absence")
    else:
        L.append("  claims        : no claims.json yet — intake has not run")
    L += ["",
          "  These are measurements. What can actually be established live, what is only bounded,",
          "  and what cannot be completed here at all is engagement-scout's call on THIS target —",
          "  a fixed table in a script cannot know which classes the report even claims.", ""]
    return "\n".join(L)


def context_regex(context_path: str) -> str:
    """The in_scope.paths regex for a context path, anchored at a SEGMENT boundary.

    `^/appctx` is not the context `/appctx`. It also matches `/appctxgw` and `/appctx-admin`,
    which on a banking host are different applications and - as one engagement record said in
    so many words - a DIFFERENT engagement. A prefix match in an authorization file silently
    widens the authorization, which is the one thing this file exists to pin down.

    So the match ends where the segment ends: the path itself, a `/` below it, or a `;` matrix
    parameter. `scope.py` matches against `urlsplit(url).path`, which never carries `?` or `#`,
    so those need no alternative here.
    """
    cp = (context_path or "").rstrip("/")
    if not cp or cp == "/":
        return "^/"
    return f"^{re.escape(cp)}(?:/|;|$)"


def scope_yaml(slug: str, host: str, context_path: str, attest: str, attestor: str,
               client: str, days: int, marker: str) -> str:
    start = datetime.now(timezone.utc).replace(microsecond=0)
    end = start + timedelta(days=days)
    # SINGLE-quoted in the YAML below: re.escape can emit a backslash (a context path with a
    # dot gives `^/app\.do...`), and YAML treats `\.` in a DOUBLE-quoted scalar as an unknown
    # escape and refuses to load the file. In a single-quoted scalar a backslash is literal;
    # only a quote needs doubling.
    path_rx = context_regex(context_path).replace("'", "''")
    return f"""# Authorization record — {client} revalidation.
# Companion to programs/{slug}-engagement.md. Read that first.
#
# Kind is `url`: a client revalidation is black-box on both sides. Never promote it to `grey` -
# the submitter had no source, so a finding resting on source is one the client cannot act on
# against the original report.

schema: 1

program:
  name: {client} (client revalidation)
  platform: private
  url: ""
  policy_url: ""
  policy_sha256: ""
  researcher: {attestor}
  # RECORDED VERBATIM from the person named below. Never generated, never inferred, never
  # defaulted - `hunt engagement` refuses to run without it.
  authorized_by: {json.dumps(f'{attestor} attestation {_today()}: {attest}')}

in_scope:
  schemes: [https]
  hosts:
    - {host}
  ports: [443]
  paths:
    - '{path_rx}'
  allow_private: false

out_of_scope:
  hosts: []
  paths:
    # Nothing that moves money, even read-shaped, on an unauthenticated banking portal.
    - "(?i)/(payment|transfer|beneficiary|remit)"
  params:
    - "*token*"
    - "*password*"
    - "*otp*"

methods:
  allow: [GET, HEAD, OPTIONS, POST]
  deny: [PUT, PATCH, DELETE, TRACE, CONNECT]

limits:
  # 1.5 s spacing, strictly sequential. Production target, not a lab.
  rps: 0.67
  burst: 1
  concurrency: 1
  max_requests: 300
  timeout_s: 60
  max_redirects: 3

safety:
  destructive_paths:
    - '(?i)/(delete|purge|drop|deactivate|disable|cancel|refund|terminate)'
  respect_robots: false
  user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
  # Synthetic identifier. No account exists behind it, so nothing can lock and no customer is
  # affected. Refuse to run if this is missing.
  marker: "{marker}"
  dry_run: false

# Burp in the request path: one request lands in HTTP history AND gets a transcript id.
# verify must point at Burp's exported CA. `false` is refused in this mode - disabling TLS
# verification against a production host means anything on the path can rewrite traffic while the
# transcript records the rewritten version as if the target had sent it.
proxy:
  http: http://127.0.0.1:8080
  https: http://127.0.0.1:8080
  verify: {ROOT.as_posix()}/work/{slug}/burp-ca.pem

test_window:
  start: {start.strftime('%Y-%m-%dT%H:%M:%SZ')}
  end: {end.strftime('%Y-%m-%dT%H:%M:%SZ')}
"""


def engagement_md(slug: str, host: str, context_path: str, attest: str, attestor: str,
                  client: str, reference: str, p1: str, p2: str, days: int) -> str:
    base = TEMPLATE.read_text(encoding="utf-8") if TEMPLATE.is_file() else ""
    end = (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")
    head = f"""# Engagement — {client} (revalidation)

**This is a VALIDATION engagement, not a hunt.** We are judging a report somebody else wrote,
against an authorized client target. The hunting gates do not apply and would refuse correct work
here: no novelty requirement, no CVSS floor, no duplicate check, no programme eligibility. Target
kind is `url` and is never promoted.

## Authorization

| | |
|---|---|
| Client | {client} |
| Authorized by | {attestor} |
| Authorization reference | {reference or '**NOT RECORDED** — nothing in the deliverable can cite one until it is'} |
| Date authorized | {_today()} |
| Test window | {_today()} to {end} |
| Our source IP | captured per run from the target's own echo — a reassignment mid-engagement silently invalidates a one-off record |

### The attestation, verbatim

> {attest}

Recorded by `hunt engagement` on {_today()}, as supplied by {attestor}. **Not generated.** If this
is not what was said, correct it here and re-run; nothing downstream may paraphrase it.

## Target

| | |
|---|---|
| Host(s) | {host} |
| Product / platform | *to be fingerprinted from outside, not assumed* |
| Context path | {context_path or '*not yet established*'} |

## The client's own stated scope — verbatim

*Paste it here, exactly as the client wrote it. If it is thin — a single endpoint, "Exclusions:
None specified", "Testing Instructions: N/A" — that is a gap to raise with the engagement owner,
not something to quietly work around.*

## Prerequisites

| Id | What | Status |
|---|---|---|
| P-1 | Provisioned test ID **and an agreed unlock path** | {p1 or '**NOT AVAILABLE**'} |
| P-2 | Source IP registered with the client's monitoring team | {p2 or '**NOT CONFIRMED**'} |

See `work/{slug}/revalidation/live-requirements.md` for what these block, derived rather than
guessed.

## Rules of engagement

- 25 requests maximum per test, 1.5 s spacing, strictly sequential; abort after 3 consecutive
  blocks; preflight abort if the application is unreachable. Past the point of demonstration this
  stops being a test and becomes a denial of service.
- Synthetic identifier only, with no account behind it. Refuse to run if the marker is missing.
- Never test lockout without P-1.
- No customer data in the deliverable. Redact in the evidence bundle, not only in the prose.

## Escalation

| | |
|---|---|
| Security contact | **NOT RECORDED** |
| Out-of-hours contact | **NOT RECORDED** |
| If we appear to have hit a live incident | Stop, preserve what we have, report immediately |

## Deliverable

| | |
|---|---|
| Output format | the client's format screenshot → confirmed spec at `templates/formats/{slug}.yml` |
| Spec confirmed by | *operator, date — confirmed once before the first render* |
| Delivery folder | |
"""
    if base:
        head += ("\n<!-- Scaffolded from programs/CLIENT-engagement.template.md. Every field above "
                 "is either recorded or explicitly marked NOT RECORDED; none is inferred. -->\n")
    return head


def create(slug: str, host: str, attest: str, attestor: str, client: str = "",
           context_path: str = "", reference: str = "", p1: str = "", p2: str = "",
           days: int = 14, marker: str = "ZZTESTNOTREAL.ZZ999999",
           url: str = BM.DEFAULT_URL, force: bool = False) -> dict:
    check_attestation(attest, attestor)

    host = (host or "").strip()
    if "//" in host:
        parts = urlsplit(host if "://" in host else f"https://{host}")
        host, context_path = parts.netloc, context_path or parts.path
    if not host or "/" in host:
        raise IntakeRefused(f"--host {host!r} is not a bare hostname")
    client = client or host
    context_path = _clean_context_path(context_path)

    eng = ROOT / "programs" / f"{slug}-engagement.md"
    scope = ROOT / "work" / slug / "scope.yml"
    for p in (eng, scope):
        if p.exists() and not force:
            raise IntakeRefused(f"{p.relative_to(ROOT)} already exists. Refusing to overwrite an "
                                "authorization record; pass --force if that is really intended.")

    scope.parent.mkdir(parents=True, exist_ok=True)
    (scope.parent / "revalidation").mkdir(parents=True, exist_ok=True)
    eng.write_text(engagement_md(slug, host, context_path, attest, attestor, client,
                                 reference, p1, p2, days), encoding="utf-8")
    scope.write_text(scope_yaml(slug, host, context_path, attest, attestor, client, days, marker),
                     encoding="utf-8")

    facts = engagement_facts(slug, host, context_path, p1, p2, url)
    factp = scope.parent / "revalidation" / "engagement-facts.json"
    factp.write_text(json.dumps(facts, indent=2), encoding="utf-8")

    # No live-requirements.md is written here, deliberately. That document is a judgement about
    # THIS target and belongs to engagement-scout, which reads these facts and the report's own
    # claims. A script writing it produced a fixed nine-row table that looked derived and was not.
    return {"engagement": eng, "scope": scope, "facts_file": factp, "facts": facts}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="open a validation engagement on an authorized target")
    ap.add_argument("slug")
    ap.add_argument("--host", required=True)
    ap.add_argument("--attest", required=True,
                    help="the authorizing person's own words, verbatim. Never composed here.")
    ap.add_argument("--attestor", required=True, help="who said it")
    ap.add_argument("--client", default="")
    ap.add_argument("--context-path", default="", dest="context_path")
    ap.add_argument("--reference", default="")
    ap.add_argument("--p1", default="")
    ap.add_argument("--p2", default="")
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    try:
        out = create(a.slug, a.host, a.attest, a.attestor, a.client, a.context_path,
                     a.reference, a.p1, a.p2, a.days, force=a.force)
    except IntakeRefused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        raise SystemExit(2)
    print(facts_brief(out["facts"]))
    for k in ("engagement", "scope", "facts_file"):
        print(f"wrote {out[k].relative_to(ROOT)}")
    print("\nnext: task engagement-scout with the facts file; it writes "
          f"work/{a.slug}/revalidation/live-requirements.md")
