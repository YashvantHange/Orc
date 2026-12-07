#!/usr/bin/env python3
"""revalidation/gate.py — the mechanical layer under a client revalidation.

The hunt lane has `reports/gate.py`: eight checks, two cold audits and a receipt bound to the
report's sha256, enforced by hooks. A client revalidation has had none of it, deliberately - the
deliverable lives outside `reports/` because it is not a disclosure, so the delivery-gate hooks
never fire for it and `hunt validate-report` is never run. The result was a lane whose two-pass
verification was real doctrine and zero mechanism.

This is the mechanism. It mirrors `reports/gate.py` on purpose rather than inventing a second
idiom: `(name, fn)` check tuples, a receipt that hashes artefacts FROM DISK rather than from
context, and a verifier that recomputes every hash because a receipt is a claim and the files are
the fact.

WHAT IT DOES NOT DO, and this is the boundary that keeps it useful: it never grades a verdict. It
checks that a verdict is complete, anchored, internally consistent, double-passed and arithmetically
sound. Whether the verdict is RIGHT is a judgement, and "agents judge, scripts only record and
compare."

HOW IT IS ENFORCED, stated honestly: by agents running it, not by a hook. `.claude/settings.json`
is in `permissions.deny` so only the user can register one, and they have chosen not to. That makes
this layer strong against incompleteness, inconsistency, unfrozen evidence, a missing second pass
and bad arithmetic - and weak against a session that never runs it. The same is true today of
`tools/check_submission_fields.py`, whose docstring claims a Stop hook that does not call it.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "revalidation"))
sys.path.insert(0, str(ROOT / "reports"))

try:
    from . import consensus as CS, schema as S
except ImportError:                                    # running as a script
    import consensus as CS                             # type: ignore
    import schema as S                                 # type: ignore

GATE_VERSION = "revalidation-gate/1"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(p: Path) -> str:
    return CS.sha256_file(p)


# ------------------------------------------------------------------------- paths ---
def work_dir(slug: str) -> Path:
    return ROOT / "work" / slug / "revalidation"


def receipt_path(slug: str) -> Path:
    return ROOT / "state" / "revalidation" / slug / "gate.json"


def missed_path(slug: str) -> Path:
    return work_dir(slug) / "missed-findings.json"


def trace_path(slug: str) -> Path:
    return ROOT / "state" / "revalidation" / slug / "trace.json"


def artifacts_path(slug: str) -> Path:
    return work_dir(slug) / "artifacts.json"


def _json(p: Path):
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return "MALFORMED"


def _yaml(p: Path):
    if not p.is_file():
        return None
    try:
        import yaml
        return yaml.safe_load(p.read_text(encoding="utf-8"))
    except Exception:
        return "MALFORMED"


# ------------------------------------------------------------------------ context ---
def build_context(slug: str, deliverable: str = "") -> dict:
    cdoc, claims = CS.load_claims(slug)
    ctx = {
        "slug": slug,
        "claims_doc": cdoc,
        "claims": claims,
        "claims_path": CS.claims_path(slug),
        "consensus": CS.compare(slug),
        "response_classes": _yaml(work_dir(slug) / "response-classes.yml"),
        "burp_items": _json(work_dir(slug) / "burp-items.json"),
        "artifacts": _json(artifacts_path(slug)),
        "missed": _json(missed_path(slug)),
        "trace": _json(trace_path(slug)),
        "deliverable": Path(deliverable) if deliverable else None,
        "problems": [],
    }
    return ctx


# ------------------------------------------------------------------------- checks ---
# Each returns (ok, message), where ok is True, False, or None.
#
#   True   the check examined something and it held
#   False  BLOCK
#   None   the check had nothing to examine
#
# That third state is not tidiness. A check that prints PASS when its input does not exist is the
# recorded "passes vacuously" failure: run against an engagement with zero verdict files, an
# earlier version of this gate printed "every verdict file is well-formed" and "the two passes
# agree on every conclusion" - both literally true of an empty set, and both exactly the sentence
# an agent would quote as evidence that consensus had been reached. A vacuous PASS is worse than a
# BLOCK because it reads like assurance.
#
# Warnings go in ctx["problems"] with a WARN tag and never flip the verdict - a gate that blocks on
# advice trains people to bypass it.
def check_claims(ctx) -> tuple[bool, str]:
    if not ctx["claims_path"].is_file():
        return False, f"no claims.json at {ctx['claims_path'].relative_to(ROOT)} - run intake first"
    if ctx["claims_doc"] in (None, "MALFORMED"):
        return False, "claims.json is not valid JSON"
    if not ctx["claims"]:
        return False, "claims.json carries no assertions"
    return True, f"{len(ctx['claims'])} assertions"


def check_coverage(ctx) -> tuple[bool, str]:
    """Every assertion owes two independent passes. One pass is never tallied as verdicted."""
    c = ctx["consensus"]
    t = c["tally"]
    nop, one = t.get(CS.NO_PASS, 0), t.get(CS.ONE_PASS, 0)
    done = t.get(CS.AGREE, 0) + t.get(CS.CONFLICT, 0)
    by_comp: dict[str, int] = {}
    for r in c["rows"]:
        if r["state"] in (CS.NO_PASS, CS.ONE_PASS):
            by_comp[r["component"]] = by_comp.get(r["component"], 0) + 1
    if nop or one:
        worst = ", ".join(f"{k}={v}" for k, v in sorted(by_comp.items(), key=lambda kv: -kv[1]))
        return False, (f"{nop} assertion(s) have NO verdict and {one} have only ONE pass "
                       f"({done}/{c['claims_total']} have both). Missing by component: {worst}. "
                       "An assertion with one pass is never tallied as verdicted.")
    return True, f"{done}/{c['claims_total']} assertions have two independent passes"


def check_wellformed(ctx) -> tuple[bool, str]:
    judged = [r for r in ctx["consensus"]["rows"]
              if r["state"] not in (CS.NO_PASS, CS.ONE_PASS)]
    if not judged:
        return None, "no verdict file has both passes, so no verdict form was examined"
    bad = [r for r in ctx["consensus"]["rows"] if r["state"] == CS.MALFORMED]
    if bad:
        first = bad[0]
        return False, (f"{len(bad)} verdict file(s) are not well-formed, e.g. {first['claim_id']}: "
                       f"{json.dumps(first.get('problems'))[:400]}")
    return True, f"{len(judged)} verdict pair(s) are well-formed and axis-consistent"


def check_freeze(ctx) -> tuple[bool, str]:
    pairs = [r for r in ctx["consensus"]["rows"]
             if r["state"] not in (CS.NO_PASS, CS.ONE_PASS)]
    if not pairs:
        return None, "no pass pairs exist, so no frozen bytes were compared"
    void = [r for r in ctx["consensus"]["rows"] if r["state"] == CS.VOID]
    if void:
        return False, (f"{len(void)} claim(s) were judged against different bytes by the two "
                       f"passes, or claims.json moved since: {', '.join(r['claim_id'] for r in void[:6])}"
                       ". The comparison is void - that is not a disagreement, it is a re-run.")
    return True, f"both passes judged the same frozen bytes on all {len(pairs)} pair(s)"


def check_agreement_quality(ctx) -> tuple[bool, str]:
    """Agreements whose shape a script cannot vouch for. A WARNING, never a block.

    It is not a block because the two passes DID reach the same conclusion, and blocking would
    make the gate arbitrate something it cannot read. It is not silence either, because "two
    independent passes agreed" is the sentence the deliverable rests on.
    """
    flagged = [r for r in ctx["consensus"]["rows"] if r.get("needs_agent_review")]
    if not flagged:
        pairs = [r for r in ctx["consensus"]["rows"] if r["state"] == CS.AGREE]
        if not pairs:
            return None, "no agreements to inspect"
        return True, f"none of {len(pairs)} agreement(s) look structurally suspect"
    for r in flagged:
        ctx["problems"].append(
            f"WARN {r['claim_id']} ({r['component']}) agrees but needs an agent to read it: "
            + "; ".join(r["needs_agent_review"]))
    return True, (f"{len(flagged)} agreement(s) flagged for agent review - a script cannot tell "
                  "whether two explanations are the same argument")


def check_consensus(ctx) -> tuple[bool, str]:
    pairs = [r for r in ctx["consensus"]["rows"]
             if r["state"] in (CS.AGREE, CS.CONFLICT)]
    if not pairs:
        return None, "no claim has two passes, so no conclusion was compared"
    conf = ctx["consensus"]["conflicts"]
    if conf:
        return False, (f"{len(conf)} CONFLICT(s) open: {', '.join(conf[:8])}"
                       f"{'...' if len(conf) > 8 else ''}. A disagreement is never averaged away; "
                       "it goes to the operator with both positions before anything is written.")
    return True, f"the two passes agree on all {len(pairs)} compared conclusion(s)"


def check_components(ctx) -> tuple[bool, str]:
    """Per finding: all eight components owe a verdict, except poc_photo where none was supplied."""
    owed = {c for c in S.COMPONENTS if c != "poc_photo"}
    seen: dict[str, set] = {}
    photos: dict[str, bool] = {}
    for c in ctx["claims"]:
        fid = str(c.get("finding_id") or "")
        comp = str(c.get("component") or "")
        seen.setdefault(fid, set()).add(comp)
        if comp == "poc_photo":
            photos[fid] = True
    # Some intake records are report-level material - a scope statement, a remediation tracker, an
    # annexure - rather than findings, and those do not owe eight components. Which ids those are
    # is NOT guessable, and this check used to guess: it carried the literal list
    # ("REPORT-SCOPE", "REMEDIATION-TRACKER", "ANNEXURE"), which are one client's spreadsheet tab
    # names. On the next engagement those names change, and the failure is silent in both
    # directions - a real finding named like a tracker would be exempted from every component
    # check, and a differently-named scope row would block the gate forever. This is the same shape
    # as the recorded case where conventional English parameter names meant 52 of 54 probes touched
    # nothing real while a verdict was still printed for each.
    #
    # So the declaration belongs to intake, which is the agent that actually read the report.
    declared = ctx["claims_doc"].get("non_finding_ids")
    if declared is None:
        return False, (
            "claims.json does not declare `non_finding_ids`. Some rows in a client report are "
            "report-level material (a scope statement, a remediation tracker, an annexure) and do "
            "not owe eight component verdicts - but which ids those are is the intake agent's "
            "call, not something this check may infer from their names. Add "
            "`\"non_finding_ids\": [...]` to claims.json (an empty list is a valid answer meaning "
            "every id is a finding).")
    non_finding = {str(x).strip().upper() for x in declared}

    gaps = []
    for fid, comps in sorted(seen.items()):
        if str(fid).strip().upper() in non_finding:
            continue
        missing = sorted(owed - comps)
        if missing:
            gaps.append(f"{fid}: {', '.join(missing)}")
    if gaps:
        return False, ("findings whose intake decomposed no assertion for a component "
                       "(poc_step is owed even when the report has no steps - the absence is "
                       "itself the defect): " + "; ".join(gaps[:6]))
    # Note precisely what this proves: that the REPORT was decomposed into an assertion per
    # component. Whether each of those assertions then got a verdict is Two-pass coverage's job.
    return True, (f"{len(seen) - len(non_finding & {str(f).upper() for f in seen})} finding(s) "
                  f"have an assertion for every owed component; {len(non_finding)} id(s) declared "
                  "non-findings (verdict coverage is checked separately)")


def check_liveness(ctx) -> tuple[bool, str]:
    """No PROVEN_LIVE while no application-class response has ever been captured.

    This is not a hypothetical. The live engagement's fingerprint declares an APPLICATION class with
    `status_of_this_class: NOT_YET_CAPTURED` and no example file, because thirteen request variants
    all returned the same generic error page and both candidate entry paths are edge-denied. Until
    one real application response exists, nothing on that target can be PROVEN_LIVE - and an agent
    is exactly who would not notice.
    """
    rc = ctx["response_classes"]
    if rc in (None, "MALFORMED"):
        return False, ("no usable response-classes.yml - capture the edge-deny control FIRST. "
                       "Without it a block cannot be told from an answer and every count is unsafe.")
    classes = (rc.get("classes") or {}) if isinstance(rc, dict) else {}
    if not classes:
        return False, "response-classes.yml declares no classes"

    app = {n: c for n, c in classes.items()
           if isinstance(c, dict) and c.get("counts_as_application_response")}
    if not app:
        return False, ("the fingerprint declares no class that counts as an application response, "
                       "so nothing can be counted")
    captured = {n for n, c in app.items()
                if str(c.get("status_of_this_class", "")).upper() != "NOT_YET_CAPTURED"
                and (c.get("example") or {}).get("file")}
    live_claims = [r["claim_id"] for r in ctx["consensus"]["rows"]
                   if r["state"] == CS.AGREE and r.get("basis") == "PROVEN_LIVE"]
    if not captured and live_claims:
        return False, (f"{len(live_claims)} claim(s) carry PROVEN_LIVE but no response has ever "
                       f"been classified {'/'.join(sorted(app))} on this target - the fingerprint "
                       f"records no captured example. Claims: {', '.join(live_claims[:6])}. "
                       "Establish the real entry point first; a PoC cannot complete until then.")
    if not captured:
        ctx["problems"].append(
            "WARN no application-class response has ever been captured on this target "
            f"({'/'.join(sorted(app))} has no example). PROVEN_LIVE is unavailable until it does.")
        return True, "no PROVEN_LIVE claimed, which is correct while no application response exists"
    return True, f"application class(es) captured: {', '.join(sorted(captured))}"


def check_counting(ctx) -> tuple[bool, str]:
    """A count rests only on responses that reached the application."""
    bi = ctx["burp_items"]
    if bi in (None, "MALFORMED"):
        return None, ("no burp-items.json - no ingested responses were classified, so counting "
                      "was not machine-checked")
    cls = bi.get("classification") or {}
    if cls.get("unclassified"):
        ctx["problems"].append(
            f"WARN {cls['unclassified']} ingested response(s) are UNCLASSIFIED. Read them by hand; "
            "never count them.")
    if cls.get("unevaluated_signature_keys"):
        ctx["problems"].append(
            f"WARN the classifier cannot evaluate {cls['unevaluated_signature_keys']}, so those "
            "class matches are weaker than the fingerprint specifies")
    items = bi.get("items") or []
    unanchored = [i for i in items if not i.get("anchorable")]
    if unanchored:
        ctx["problems"].append(
            f"WARN {len(unanchored)}/{len(items)} Burp items are not joined to a transcript id and "
            "may not be cited as PROVEN_LIVE")
    return True, (f"{cls.get('application_responses', 0)}/{len(items)} ingested responses reached "
                  "the application")


def check_severity_math(ctx) -> tuple[bool, str]:
    """A severity disagreement carries a vector that parses AND a score that recomputes."""
    import cvss
    sd = CS.state_dir(ctx["slug"])
    bad = []
    checked = 0
    for r in ctx["consensus"]["rows"]:
        if r["component"] != "severity" or r["state"] != CS.AGREE:
            continue
        if r.get("outcome") not in ("TOO_LOW", "TOO_HIGH"):
            continue
        for which in ("a", "b"):
            rec = _json(sd / S.verdict_filename(r["claim_id"], which))
            if not isinstance(rec, dict):
                continue
            vec = str(rec.get("our_cvss") or "").strip()
            claimed = rec.get("our_cvss_score")
            if not vec:
                bad.append(f"{r['claim_id']}.{which}: no vector")
                continue
            try:
                score, _sev, _canon = cvss.score_vector(vec)
            except ValueError as e:
                bad.append(f"{r['claim_id']}.{which}: vector does not parse ({e})")
                continue
            checked += 1
            if claimed is not None and abs(float(claimed) - score) > 0.001:
                bad.append(f"{r['claim_id']}.{which}: states {claimed} but {vec} computes to {score}")
    if bad:
        return False, "severity arithmetic is wrong: " + "; ".join(bad[:6])
    if not checked:
        return None, "no agreed severity disagreement carries a vector, so no arithmetic was checked"
    return True, f"{checked} re-derived CVSS vector(s) parse and recompute"


def check_missed_findings(ctx) -> tuple[bool, str]:
    """False negatives are half the job, and until now had no mechanism at all.

    Three things, each closing a way "we found nothing more" can mean "nobody looked":
      * every supplied artefact has an outcome - substantiates a claim, produced a candidate, or
        was read and yielded nothing
      * the pass declares which classes it searched for, and names a blocker for each omission
      * nothing tagged CANDIDATE is presented as a finding
    """
    m = ctx["missed"]
    if m in (None, "MALFORMED"):
        return False, (f"no usable {missed_path(ctx['slug']).relative_to(ROOT)}. On the precedent "
                       "engagement the missed findings were the most valuable output, one of them "
                       "re-deriving higher than anything in the report under review. "
                       "'We found no additional findings' is not shippable without a declared "
                       "search scope and artefact accounting.")
    scope = m.get("search_scope") or {}
    looked = [str(x) for x in (scope.get("looked_for") or [])]
    if not looked:
        return False, "missed-findings.json declares no search_scope.looked_for"
    omissions = scope.get("not_looked_for") or []
    # `str(None)` is "None", which is truthy - an earlier spelling of this line let every omission
    # with a missing blocker through, which is exactly the gap the check exists to close. Caught by
    # tests/test_revalidation_gate.py, not by reading it.
    def _blocker_of(o) -> str:
        return str((o.get("blocker") or "") if isinstance(o, dict) else "").strip()

    unblocked = [o for o in omissions if not _blocker_of(o)]
    if unblocked:
        return False, (f"{len(unblocked)} declared omission(s) name no blocker: "
                       f"{json.dumps(unblocked[:3])}. An omission without a blocker is not a "
                       "scope statement, it is a gap.")

    arts = ctx["artifacts"]
    accounted = {str(k) for k in (m.get("artifact_outcomes") or {})}
    if arts in (None, "MALFORMED"):
        declared = int(ctx["claims_doc"].get("artifact_count") or 0)
        known = {str(a) for c in ctx["claims"] for a in (c.get("artifacts") or [])}
        expected = known or {f"S-{i:02d}" for i in range(1, declared + 1)}
    else:
        expected = {str(a.get("id")) for a in (arts.get("artifacts") or []) if a.get("id")}
    missing = sorted(expected - accounted)
    if missing:
        return False, (f"{len(missing)} supplied artefact(s) have no recorded outcome: "
                       f"{', '.join(missing[:10])}. An unaccounted artefact is a page nobody mined.")

    promoted = [i.get("id") for i in (m.get("items") or [])
                if str(i.get("tag", "")).upper() == "CANDIDATE" and i.get("in_findings")]
    if promoted:
        return False, (f"CANDIDATE item(s) presented as findings: {promoted}. A primitive is not a "
                       "finding; a candidate belongs in '# What we missed'.")
    return True, (f"{len(expected)} artefact(s) accounted for; {len(looked)} class(es) searched; "
                  f"{len(m.get('items') or [])} missed-findings item(s)")


def check_trace(ctx) -> tuple[bool, str]:
    """Every statement in the deliverable traces to a claim with a consensus verdict."""
    if ctx["deliverable"] is None:
        return None, "no --deliverable given, so no statement was traced"
    d = ctx["deliverable"]
    if not d.is_file():
        return False, f"deliverable {d} does not exist"
    tr = ctx["trace"]
    if tr in (None, "MALFORMED"):
        return False, (f"no usable {trace_path(ctx['slug']).relative_to(ROOT)}. The renderer must "
                       "emit a sidecar mapping each section and verdict-table row to the claim_id "
                       "it came from - otherwise an untraceable sentence is invisible.")
    if tr.get("deliverable_sha256") and tr["deliverable_sha256"] != sha256_file(d):
        return False, ("the trace was built for different bytes than the deliverable now has - "
                       "re-render, or the mapping describes a document that no longer exists")
    agreed = {r["claim_id"] for r in ctx["consensus"]["rows"] if r["state"] == CS.AGREE}
    mapped = tr.get("sections") or []
    unmapped = [s.get("heading") for s in mapped if not (s.get("claim_ids") or s.get("gap"))]
    if unmapped:
        return False, (f"{len(unmapped)} deliverable section(s) map to no claim and are not marked "
                       f"as a gap: {unmapped[:6]}")
    bad = sorted({cid for s in mapped for cid in (s.get("claim_ids") or [])} - agreed)
    if bad:
        return False, (f"{len(bad)} claim(s) are cited in the deliverable without an AGREE "
                       f"consensus verdict: {', '.join(bad[:8])}")
    orphans = sorted(agreed - {cid for s in mapped for cid in (s.get("claim_ids") or [])})
    if orphans:
        ctx["problems"].append(
            f"WARN {len(orphans)} verdicted claim(s) appear nowhere in the deliverable: "
            f"{', '.join(orphans[:8])}")
    if not mapped:
        return None, "the trace sidecar maps no sections"
    return True, f"{len(mapped)} section(s) all trace to AGREE verdicts"


def check_proxy_answers(ctx) -> tuple[bool, str]:
    """The proxy's own page must never be recorded as the target's answer. BLOCK."""
    from revalidation import evidence_integrity as EI
    r = EI.proxy_answers(ctx["slug"])
    caps, cited = r["captures"], r["cited_by"]
    if not caps:
        return None, "no evidence captures contain a proxy's own page"
    lines = ", ".join(f"{k} ({v})" for k, v in list(caps.items())[:4])
    msg = (f"{len(caps)} evidence capture(s) are the PROXY's own page, not the target's: {lines}. "
           "A 200 carrying Burp's error page is not the host answering.")
    if cited:
        # Generic on purpose. An earlier version of this message named this engagement's own
        # finding ("the bank answered over cleartext with no AlteonP cookie") inside a check that
        # runs on every engagement - prose about one target emitted as though it were a general
        # fact. Say what the defect IS; the files named above say which claim it hit.
        msg += (f" WORSE: {len(cited)} result record(s) cite them as the target's answer — "
                f"{', '.join(cited)}. Any claim resting on those is void: the record states what "
                "the host replied, and the bytes are the proxy saying it could not reach the "
                "host. Those are opposite readings, and the wrong one is the one in the record.")
    return False, msg


def check_fingerprint_is_current(ctx) -> tuple[bool, str]:
    """A fingerprint that says 'never captured' while the captures sit next to it. BLOCK.

    Everything downstream reads that file. When it is stale, every verdict derived from it is
    correct about its input and wrong about the target - which is the worst shape a defect can
    have, because nothing looks broken.
    """
    from revalidation import evidence_integrity as EI
    r = EI.stale_fingerprint(ctx["slug"])
    if not r["present"]:
        return None, "no fingerprint to compare against the evidence"
    if not r["stale"]:
        return True, (f"the fingerprint agrees with all {r['checked_captures']} capture(s) on "
                      "which classes have been seen")
    parts = []
    for name, files in r["stale"].items():
        parts.append(f"{name}: {len(files)} capture(s) match it, e.g. {', '.join(files[:3])}")
    return False, ("the fingerprint is STALE — it records these classes as never captured while "
                   "matching captures are already on disk: " + "; ".join(parts) +
                   ". Update response-classes.yml with a captured example and its anchor. Until "
                   "then every PROVEN_LIVE refusal derived from it is about the file, not the "
                   "target.")


def check_within_engagement(ctx) -> tuple[bool, str]:
    """A request outside the path the ENGAGEMENT RECORD declares. BLOCK.

    The scope file is not the engagement's boundary. Its path list gets widened while a question is
    open - legitimately - and nothing was comparing the result against what the client actually
    authorized. On this engagement that gap let a failed-authentication POST reach a context the
    record calls a different deployment.
    """
    from revalidation import evidence_integrity as EI
    r = EI.out_of_engagement(ctx["slug"])
    if not r["declared"]:
        return None, r.get("note", "the engagement record declares no context path")
    if not r["stray"]:
        return True, (f"all {r['checked']} recorded request(s) are within "
                      f"{', '.join(r['declared'])}")
    bits = []
    for path, hits in r["stray"].items():
        methods = sorted({h["method"] for h in hits})
        bits.append(f"{path} ({len(hits)} request(s), {'/'.join(methods)})")
    worst = [p for p, hits in r["stray"].items() if any(h["method"] != "GET" for h in hits)]
    msg = (f"{sum(len(v) for v in r['stray'].values())} recorded request(s) are OUTSIDE the "
           f"engagement's declared context path {', '.join(r['declared'])}: " + "; ".join(bits))
    if worst:
        msg += (f". State-changing methods were used on {', '.join(worst)} — that is not a stray "
                "read, and it needs the engagement owner's ruling before anything is issued.")
    return False, msg


def check_poc_steps_were_replayed(ctx) -> tuple[bool, str]:
    """A PoC step is REPLAYED, not asked about. BLOCK if one was held back for a decision.

    The lane's default, by standing operator instruction: the report hands us the steps and the
    engagement authorizes the target, so the steps get run - **including the submissions**. A
    rate-limit finding or a CAPTCHA bypass cannot be proven with GETs; the POST is the test. The
    earlier version of this check exempted state-changing steps and the result was a report full
    of NOT_TESTED where the answer was one request away.

    What authorization does not settle is short and is not a question either: exhausting attempts
    against a REAL customer identifier locks a person who is not party to the engagement out of
    their own money. That is `third_party_harm`, and the answer is the scope file's synthetic
    marker, which has no account behind it. Volume stays capped by the rules of engagement because
    past the point of demonstration a test is a denial of service.

    The classifier still refuses to guess an unwritten method: `unclear` is the agent's to settle.
    """
    from revalidation import poc_steps as PS
    r = PS.classify_all(ctx["slug"])
    if not r.get("present"):
        return None, "no claims.json, so no PoC steps to classify"
    if not r["steps"]:
        return None, "the report decomposes into no poc_step assertions"

    must_run = set(r["must_be_run"])
    if not must_run:
        return None, (f"{len(r['steps'])} PoC step(s), none replayable by default ({r['tally']})")

    sd = CS.state_dir(ctx["slug"])
    held, no_verdict = [], []
    ASKING = re.compile(r"approv|permission|authoriz|confirm|ask|await|sign.?off|go.?ahead|"
                        r"operator|user", re.I)
    for s in r["steps"]:
        if s["kind"] not in PS.RUN_BY_DEFAULT:
            continue
        rec = None
        for which in ("a", "b"):
            rec = _json(sd / S.verdict_filename(s["claim_id"], which))
            if isinstance(rec, dict):
                break
        if not isinstance(rec, dict):
            no_verdict.append(s["claim_id"])
            continue
        if str(rec.get("outcome")) == "CANNOT_REPLAY":
            blocker = str(rec.get("blocker") or "")
            if not blocker or ASKING.search(blocker):
                held.append(f"{s['claim_id']} ({blocker or 'no blocker named'})")

    if held:
        return False, (
            f"{len(held)} replayable PoC step(s) were marked CANNOT_REPLAY for a reason that is "
            f"about asking rather than a missing prerequisite: {'; '.join(held[:5])}. Completing "
            "the PoC against the authorized target is the DEFAULT - including the submissions, "
            "because a rate-limit or CAPTCHA-bypass finding cannot be proven with GETs. If "
            "something genuinely blocks a step, name that thing (an unknown entry point, an "
            "unreachable host, a view never reached), not a pending decision.")
    if no_verdict:
        # Coverage reports this too; naming it here says WHICH ones are outstanding work.
        ctx["problems"].append(
            f"WARN {len(no_verdict)} replayable step(s) have no verdict yet: "
            f"{', '.join(no_verdict[:6])}")
    harm = r.get("gated") or []
    if harm:
        ctx["problems"].append(
            f"WARN {len(harm)} step(s) exhaust attempts against a REAL identifier "
            f"({', '.join(harm[:4])}). Run them against the scope file's synthetic marker, which "
            "has no account behind it - the operator authorizes the target, not harm to a "
            "customer who is not party to the engagement.")
    return True, (f"{len(must_run)} step(s) to replay by default "
                  f"({len(r['read_only'])} read-only + {len(r['state_changing'])} state-changing), "
                  f"{len(harm)} needing the synthetic marker, "
                  f"{len(r['operator_decides'])} for the operator to classify")


def check_unsupported_assertions(ctx) -> tuple[bool, str]:
    """A claim whose own tokens appear in NO capture may not be verdicted CORRECT. BLOCK.

    A client report commits to concrete nouns - a cookie name, a header, a parameter, a literal in
    a response. Each either appears in what was captured or it does not, and one that appears
    nowhere is the strongest false-positive lead there is.

    On the live engagement the scanner found an entire finding this way: its title, its description
    and both its PoC steps assert a load-balancer cookie that is in zero target responses and
    appears only in our own result records documenting its ABSENCE. That was found by a person
    reading nineteen captures. People do not read nineteen captures twice.

    This is NOT a block on the claim existing - a token absent from the captures we have is not
    FALSE, because the view may never have been reached and a photographed report may spell it
    differently. It is a block on calling such a claim CORRECT, which is a different and much
    narrower thing: whatever else is true, a verdict of CORRECT needs the thing to be observable
    somewhere in the evidence.
    """
    from revalidation import fp_scan as FP
    r = FP.scan(ctx["slug"])
    if not r.get("present"):
        return None, "no claims.json to scan"
    rows = r["claims_with_unsupported_tokens"]
    # Two ways this check can have nothing to say, and reporting either as PASS is the
    # vacuous-pass failure: with no captures NOTHING is supported, and with no extractable tokens
    # nothing was compared. The first spelling of this returned "every token appears somewhere in
    # the 0 target capture(s)", which is assurance drawn from an empty corpus.
    if not r["evidence_files"]:
        return None, ("no target captures to compare the report's assertions against - with no "
                      "evidence nothing is supported, which is not the same as nothing being wrong")
    if not r.get("tokens_checked"):
        return None, (f"{r['claims_scanned']} assertion(s) yielded no checkable token (no cookie, "
                      "header, parameter or literal), so nothing was compared")
    if not rows:
        return True, (f"all {r['tokens_checked']} token(s) asserted across {r['claims_scanned']} "
                      f"assertion(s) appear in the {r['evidence_files']} target capture(s)")

    flagged = {row["claim_id"]: row for row in rows}
    bad = []
    for cr in ctx["consensus"]["rows"]:
        if cr["state"] != CS.AGREE or cr.get("verdict") != "CORRECT":
            continue
        row = flagged.get(cr["claim_id"])
        if not row:
            continue
        toks = ", ".join(m["token"] for m in row["tokens_absent_from_evidence"])
        ours = any(m.get("only_in_our_own_records")
                   for m in row["tokens_absent_from_evidence"])
        bad.append(f"{cr['claim_id']} ({toks}"
                   + ("; present ONLY in our own result records" if ours else "") + ")")
    if bad:
        return False, (f"{len(bad)} claim(s) are verdicted CORRECT while naming tokens that appear "
                       f"in no target capture: {'; '.join(bad[:5])}. Either the evidence for it is "
                       "not in this engagement, or the claim is a false positive - but it cannot "
                       "be CORRECT on what is here.")
    ctx["problems"].append(
        f"WARN {len(rows)} assertion(s) name tokens absent from every target capture - "
        f"false-positive leads for claim-validator: {', '.join(list(flagged)[:8])}")
    return True, (f"{len(rows)} assertion(s) carry unsupported tokens; none is verdicted CORRECT "
                  "yet, so nothing is blocked")


def check_burp_was_in_the_path(ctx) -> tuple[bool, str]:
    """Burp is MANDATORY in this lane. BLOCK if the evidence could not have gone through it.

    Not a preference. A transcript id is our own record that we sent something; a Burp history item
    is the operator's independent, re-openable record of the same exchange - the thing that can be
    dropped back into Repeater months later when the client disputes a finding. Only one of those
    survives an argument.

    Two ways this fails and both are silent: a scope file with no `proxy` block, so nothing ever
    reached Burp; and ingested items that never joined to a transcript, so there is a Burp record
    and our own record and no established relationship between them.
    """
    scope = ROOT / "work" / ctx["slug"] / "scope.yml"
    if not scope.is_file():
        return False, f"no scope file at work/{ctx['slug']}/scope.yml - nothing is wired"
    try:
        import yaml
        sc = yaml.safe_load(scope.read_text(encoding="utf-8")) or {}
    except Exception as e:
        return False, f"scope.yml does not parse: {type(e).__name__}: {e}"

    prox = (sc.get("proxy") or {}) if isinstance(sc, dict) else {}
    server = prox.get("https") or prox.get("http") or ""
    if not server:
        return False, ("the scope file has no `proxy` block, so no request this engagement sends "
                       "can land in Burp. Burp is mandatory here: point proxy.http/https at the "
                       "listener and proxy.verify at the exported CA.")
    if prox.get("verify") in (False, "false", "False"):
        return False, ("proxy.verify is false - refused. Against a production host that means "
                       "anything on the path can rewrite traffic while the transcript records the "
                       "rewritten version as if the target had sent it.")
    ca = str(prox.get("verify") or "")
    if ca and not Path(ca).is_file():
        return False, (f"proxy.verify points at {ca}, which does not exist. Export Burp's CA "
                       "(Proxy -> Proxy settings -> Import / export CA certificate).")

    bi = ctx["burp_items"]
    if bi in (None, "MALFORMED"):
        return False, (f"no work/{ctx['slug']}/revalidation/burp-items.json - Burp's own record of "
                       "the exchanges has never been ingested. Run `hunt burp history "
                       f"{ctx['slug']}` (live) or with --export after Save items. Our transcript "
                       "alone is our word for what happened.")
    jn = bi.get("join") or {}
    anchored = int(jn.get("strong", 0)) + int(jn.get("weak", 0))
    total = int(bi.get("count", 0))
    if total and not anchored:
        return False, (f"all {total} ingested Burp item(s) are unjoined - there is a Burp record "
                       "and a transcript and no established relationship between them, so no "
                       "claim can cite both. Enable the correlation header "
                       "(ScopedSession(correlate=True)) or re-ingest.")
    if jn.get("unjoined"):
        ctx["problems"].append(
            f"WARN {jn['unjoined']} Burp item(s) are unjoined and may not be cited as PROVEN_LIVE")
    return True, (f"Burp is in the path: proxy {server}, CA pinned, {total} item(s) ingested, "
                  f"{anchored} joined to a transcript id ({jn.get('strong', 0)} strong)")


def check_photos_were_compared_against_our_own(ctx) -> tuple[bool, str]:
    """Every supplied PoC photo needs our own capture of the same view. BLOCK.

    A photo is a picture of a claim. It looks like evidence, it is the easiest place for a false
    positive to survive, and "it appears to show X" is not a check. Roughly one in five of these
    claims turns out wrong, so a photo is corroborated or contradicted against OUR OWN view of the
    same thing - a Burp-window capture (C-nn) or a rendered-page capture (W-nn) - or the honest
    outcome is UNVERIFIABLE_FROM_PHOTO.
    """
    photos = [c for c in ctx["claims"] if str(c.get("component")) == "poc_photo"]
    if not photos:
        return None, "the report supplied no PoC photos"
    sd = CS.state_dir(ctx["slug"])
    bare, judged = [], 0
    for c in photos:
        cid = c.get("claim_id")
        for which in ("a", "b"):
            rec = _json(sd / S.verdict_filename(cid, which))
            if not isinstance(rec, dict):
                continue
            if str(rec.get("outcome")) not in ("CORROBORATED", "CONTRADICTED"):
                continue
            judged += 1
            anchors = [str(x) for x in (rec.get("anchors") or [])]
            if not any(S.OUR_CAPTURE_RE.match(a) for a in anchors) \
                    and not str(rec.get("our_capture") or "").strip():
                bare.append(f"{cid}.{which}")
    if bare:
        return False, (f"{len(bare)} photo verdict(s) corroborate or contradict a supplied photo "
                       f"without our own capture of the same view: {', '.join(bare[:6])}. "
                       "Capture it (`hunt burp capture` for a Burp pane, `capture_page` for a "
                       "rendered view) and cite it, or the honest outcome is "
                       "UNVERIFIABLE_FROM_PHOTO.")
    if not judged:
        # "every judged one cites our own capture" is true of an empty set, and reads as assurance
        # that the photos were checked. They have not been. Same vacuous-PASS shape as before.
        return None, (f"{len(photos)} supplied photo(s), none yet corroborated or contradicted - "
                      "nothing was compared, so nothing was checked")
    return True, (f"{judged} photo verdict(s) across {len(photos)} supplied photo(s), each citing "
                  "our own capture of the same view")


def check_verdict_spread_is_plausible(ctx) -> tuple[bool, str]:
    """An all-CORRECT outcome is a warning about the review, not a clean bill for the report.

    Around one in five claims in these reports is a false positive. A validation that upholds
    everything has either found an unusually good report or has not been adversarial - and the
    second is far more common. This never blocks: it is a prompt to look again, because a gate
    cannot tell a good report from a credulous reading.
    """
    rows = [r for r in ctx["consensus"]["rows"] if r["state"] == CS.AGREE]
    if len(rows) < 10:
        return None, f"only {len(rows)} agreed verdict(s) - too few for the spread to mean anything"
    counts = {}
    for r in rows:
        counts[r.get("verdict", "?")] = counts.get(r.get("verdict", "?"), 0) + 1
    upheld = counts.get("CORRECT", 0) + counts.get("INCOMPLETE", 0)
    frac = upheld / len(rows)
    if frac >= 0.95:
        ctx["problems"].append(
            f"WARN {upheld}/{len(rows)} verdicts uphold the report ({frac:.0%}). Roughly one in "
            "five of these claims is usually a false positive, so a near-perfect result is more "
            "often a credulous review than a good report. Re-read the fp_scan leads and the "
            "absence claims before issuing.")
    return True, f"verdict spread: {counts}"


CHECKS = [
    ("Claims file", check_claims),
    ("Burp in the path", check_burp_was_in_the_path),
    ("Photos vs our own", check_photos_were_compared_against_our_own),
    ("Verdict spread", check_verdict_spread_is_plausible),
    ("Unsupported assertions", check_unsupported_assertions),
    ("PoC steps replayed", check_poc_steps_were_replayed),
    ("Proxy answers", check_proxy_answers),
    ("Fingerprint currency", check_fingerprint_is_current),
    ("Within engagement", check_within_engagement),
    ("Two-pass coverage", check_coverage),
    ("Verdict form", check_wellformed),
    ("Frozen evidence", check_freeze),
    ("Consensus", check_consensus),
    ("Agreement quality", check_agreement_quality),
    ("Component completeness", check_components),
    ("Liveness", check_liveness),
    ("Response counting", check_counting),
    ("Severity arithmetic", check_severity_math),
    ("Missed findings", check_missed_findings),
    ("Deliverable trace", check_trace),
]


def checks_for(stage: str) -> list:
    """`verdicts` stops before the deliverable exists; `deliver` is the full set.

    Mirrors reports/gate.py's checks_for(kind): the proof differs by stage, the rigour does not.
    """
    if stage == "verdicts":
        return [c for c in CHECKS if c[0] not in ("Missed findings", "Deliverable trace")]
    if stage == "evidence":
        # Just the three integrity checks, so they can be run the moment captures exist rather
        # than only at delivery. Each of them caught a real defect by being read, once.
        return [c for c in CHECKS
                if c[0] in ("Claims file", "Proxy answers", "Fingerprint currency",
                            "Within engagement", "Unsupported assertions",
                            "Burp in the path")]
    return CHECKS


# -------------------------------------------------------------------------- run ---
def run(slug: str, deliverable: str = "", stage: str = "deliver") -> tuple[bool, dict]:
    ctx = build_context(slug, deliverable)
    results, blockers = {}, []
    for name, fn in checks_for(stage):
        try:
            ok, msg = fn(ctx)
        except Exception as e:                         # a crashing check is a BLOCK, never a pass
            ok, msg = False, f"the check itself failed: {type(e).__name__}: {e}"
        state = "na" if ok is None else ("pass" if ok else "block")
        results[name] = {"state": state, "detail": msg}
        if state == "block":
            blockers.append(f"{name}: {msg}")
    passed = not blockers
    examined = sum(1 for r in results.values() if r["state"] == "pass")
    skipped = [n for n, r in results.items() if r["state"] == "na"]
    report = {
        "gate_version": GATE_VERSION,
        "slug": slug,
        "stage": stage,
        "checked_at": _now(),
        "verdict": "PASS" if passed else "BLOCK",
        "checks": results,
        "checks_examined": examined,
        "checks_not_applicable": skipped,
        "blockers": blockers,
        "warnings": ctx["problems"],
        "coverage": ctx["consensus"]["tally"],
        "claims_total": ctx["consensus"]["claims_total"],
        "enforcement": ("agent-run CLI, not a hook: strong against incompleteness, inconsistency, "
                        "unfrozen evidence, a missing second pass and bad arithmetic; weak against "
                        "a session that never runs it"),
        "limit": ("a gate cannot tell whether a verdict is RIGHT, only whether it is complete, "
                  "anchored, consistent and double-passed. Two passes wrong in the same way stay a "
                  "procedural risk."),
    }
    return passed, report


def write_receipt(slug: str, report: dict, deliverable: str = "") -> Path:
    """Bound to the bytes on disk, hashed from disk. A receipt is a claim; the files are the fact."""
    d = Path(deliverable) if deliverable else None
    rec = dict(report)
    rec["issued_at"] = _now()
    rec["claims_sha256"] = sha256_file(CS.claims_path(slug))
    rec["consensus_sha256"] = sha256_file(CS.consensus_path(slug))
    rec["missed_sha256"] = sha256_file(missed_path(slug))
    rec["deliverable_path"] = str(d) if d else ""
    rec["deliverable_sha256"] = sha256_file(d) if d else ""
    p = receipt_path(slug)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return p


def verify_receipt(slug: str) -> tuple[bool, str]:
    """Does a PASS receipt still describe the files as they are right now?"""
    p = receipt_path(slug)
    if not p.is_file():
        return False, f"no gate receipt for {slug} - run `hunt revalidate-gate {slug}`"
    try:
        r = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False, f"{p.name} is not valid JSON"
    if r.get("verdict") != "PASS":
        return False, f"the receipt records {r.get('verdict')}, not PASS"
    for label, path, key in (
            ("claims.json", CS.claims_path(slug), "claims_sha256"),
            ("consensus.json", CS.consensus_path(slug), "consensus_sha256"),
            ("missed-findings.json", missed_path(slug), "missed_sha256")):
        want, now = r.get(key, ""), sha256_file(path)
        if want and want != now:
            return False, (f"{label} changed since the receipt was issued "
                           f"({want[:12]} -> {now[:12] or 'missing'}) - the receipt is void")
    dp = r.get("deliverable_path") or ""
    if dp:
        now = sha256_file(Path(dp))
        if r.get("deliverable_sha256") and r["deliverable_sha256"] != now:
            return False, ("the deliverable changed after the gate passed "
                           f"({r['deliverable_sha256'][:12]} -> {now[:12] or 'missing'}). "
                           "Re-run the gate; the audits now describe bytes that no longer exist.")
    return True, f"receipt valid, issued {r.get('issued_at')}"


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="the revalidation gate")
    ap.add_argument("slug")
    ap.add_argument("--deliverable", default="")
    ap.add_argument("--stage", choices=("evidence", "verdicts", "deliver"), default="deliver")
    ap.add_argument("--receipt", action="store_true", help="write a receipt on PASS")
    a = ap.parse_args()
    ok, rep = run(a.slug, a.deliverable, a.stage)
    _tag = {"pass": "PASS ", "block": "BLOCK", "na": " --  "}
    for name, r in rep["checks"].items():
        print(f"  [{_tag[r['state']]}] {name}: {r['detail']}")
    for w in rep["warnings"]:
        print(f"  {w}")
    print(f"\n{rep['verdict']}  ({rep['claims_total']} assertions; coverage {rep['coverage']})")
    print(f"checks: {rep['checks_examined']} examined something, "
          f"{len(rep['checks_not_applicable'])} had nothing to examine, "
          f"{len(rep['blockers'])} blocked")
    if rep["checks_not_applicable"]:
        # Printed every time, because "it passed" and "it never ran" must never read the same.
        print(f"NOT CHECKED: {', '.join(rep['checks_not_applicable'])}")
    if ok and a.receipt:
        print(f"receipt: {write_receipt(a.slug, rep, a.deliverable)}")
    raise SystemExit(0 if ok else 1)
