#!/usr/bin/env python3
"""revalidation/schema.py — the verdict file shape, and the axis rules as predicates.

The doctrine for all of this lives in `.claude/skills/revalidation/SKILL.md`. This module is the
machine-checkable half of it, and nothing more: it validates the FORM of a verdict and the
consistency of its axes. It never decides whether a verdict is right.

That boundary is deliberate and is the house rule: "agents judge, scripts only record and compare."
A script that grades prose produces confident nonsense. So a gate here can say "this CORRECT has no
anchor" but never "this CORRECT is wrong".

One agent writes one verdict file. Two agents, writing independently, produce the pair that
consensus.py compares.
"""
from __future__ import annotations

import re

# ----------------------------------------------------------------------- the axes ---
# Axis 1 - the claim. SKILL.md:101-109
VERDICTS = ("CORRECT", "INCOMPLETE", "WRONG", "FALSE", "NEEDS_INFO", "NOT_TESTED", "MISLEADING")

# Axis 2 - the basis. SKILL.md:113
BASES = ("PROVEN_LIVE", "PROVEN_FROM_ARTIFACT", "INFERRED_BLACK_BOX", "UNVERIFIED", "NOT_TESTED")
PROVING_BASES = ("PROVEN_LIVE", "PROVEN_FROM_ARTIFACT")

# Axis 3 - our own position. SKILL.md:130-135
POSITIONS = ("", "WITHDRAWN")

# The eight components. SKILL.md:45-55
COMPONENTS = ("title", "description", "scope", "severity", "poc_step", "poc_photo",
              "impact", "remediation")

# Per-component outcome vocabularies. SKILL.md:139-159
POC_STEP_OUTCOMES = ("REPRODUCES", "REPRODUCES_WITH_CORRECTION", "STEPS_DO_NOT_SHOW_IT",
                     "CANNOT_REPLAY")
POC_PHOTO_OUTCOMES = ("CORROBORATED", "CONTRADICTED", "UNVERIFIABLE_FROM_PHOTO")
REMEDIATION_OUTCOMES = ("CORRECT", "INCOMPLETE", "MISDIRECTED", "INFEASIBLE", "ABSENT")
SEVERITY_OUTCOMES = ("AGREE", "TOO_LOW", "TOO_HIGH", "NO_CALL")

OUTCOME_VOCAB = {
    "poc_step": POC_STEP_OUTCOMES,
    "poc_photo": POC_PHOTO_OUTCOMES,
    "remediation": REMEDIATION_OUTCOMES,
    "severity": SEVERITY_OUTCOMES,
}

# What the consensus compares. NOT the prose: "Agreement is required on the conclusion - verdict,
# basis, and the relevant per-component outcome - not on the prose. Differing wording is expected
# and fine." (SKILL.md:177-178)
CONCLUSION_FIELDS = ("verdict", "basis", "outcome")

TRANSCRIPT_RE = re.compile(r"^T\d{3,}$")
ARTIFACT_RE = re.compile(r"^S-\d{2,}$")
# Our own evidence, as opposed to the submitter's. `burp:<id>` is a Burp HTTP-history item;
# C-nn is a Burp-window capture; W-nn is a rendered-page capture.
BURP_RE = re.compile(r"^burp:\S+$")
OUR_CAPTURE_RE = re.compile(r"^[CW]-\d{2,}$")
CVSS31_RE = re.compile(
    r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$")

REQUIRED_FIELDS = ("claim_id", "component", "verdict", "basis", "said", "why", "pass",
                   "agent", "frozen")


def verdict_filename(claim_id: str, which: str) -> str:
    return f"{claim_id}.{which}.json"


def _anchors(rec: dict) -> list:
    a = rec.get("anchors") or []
    return [str(x).strip() for x in a if str(x).strip()]


def validate_verdict(rec: dict, *, claim: dict | None = None) -> list[str]:
    """Form and axis consistency. Returns a list of problems; empty means well-formed.

    `claim` is the matching record from claims.json when available: it carries the flags
    (`is_inference`, `testable_black_box`, `asserts_absence`) that several rules turn on. Without
    it those rules are skipped rather than guessed - a rule that silently stops applying when its
    input is missing is worse than one that says it did not run.
    """
    p: list[str] = []

    for f in REQUIRED_FIELDS:
        if f not in rec or rec[f] in (None, ""):
            p.append(f"missing required field {f!r}")
    if p:
        return p

    comp = rec["component"]
    verdict = rec["verdict"]
    basis = rec["basis"]

    if comp not in COMPONENTS:
        p.append(f"component {comp!r} is not one of the eight")
    if verdict not in VERDICTS:
        p.append(f"verdict {verdict!r} is not in axis 1")
    if basis not in BASES:
        p.append(f"basis {basis!r} is not in axis 2")
    if rec.get("position", "") not in POSITIONS:
        p.append(f"position {rec.get('position')!r} is not in axis 3")
    if rec["pass"] not in ("a", "b"):
        p.append(f"pass must be 'a' or 'b', not {rec['pass']!r}")
    if p:
        return p

    anchors = _anchors(rec)

    # ---- the binding rules. SKILL.md:120-128. Each one is a recorded near-miss. ----
    if verdict == "CORRECT" and basis not in PROVING_BASES:
        p.append(f"CORRECT requires a proving basis ({' or '.join(PROVING_BASES)}), not {basis} - "
                 "an inference or an untested claim cannot carry it")

    if verdict == "FALSE":
        if basis != "PROVEN_LIVE":
            p.append(f"FALSE requires PROVEN_LIVE, not {basis} - failing to corroborate is not "
                     "refuting")
        if not anchors:
            p.append("FALSE requires an anchor")
        if claim is not None and claim.get("testable_black_box") is False:
            p.append("FALSE on a claim flagged testable_black_box:false - black-box cannot refute "
                     "an implementation claim, so this is NEEDS_INFO")

    if verdict == "NEEDS_INFO" and basis in PROVING_BASES:
        p.append(f"NEEDS_INFO cannot sit on {basis} - if it is proven it is not undetermined")

    if verdict == "NOT_TESTED":
        blocker = str(rec.get("blocker") or "").strip()
        if not blocker:
            p.append("NOT_TESTED requires a named blocker")
        elif re.search(r"\bno time\b|\btime\b$", blocker, re.I):
            p.append(f"NOT_TESTED blocker {blocker!r} is not a missing prerequisite")

    if claim is not None and claim.get("is_inference") and basis != "INFERRED_BLACK_BOX":
        p.append(f"the claim is flagged is_inference, so the basis must be INFERRED_BLACK_BOX, "
                 f"not {basis} - every root-cause or mechanism statement is an inference")

    if basis == "PROVEN_LIVE":
        if not any(TRANSCRIPT_RE.match(a) for a in anchors):
            p.append("PROVEN_LIVE requires a transcript T##### id - unanchored means nobody can "
                     "re-walk it")
        # BURP IS MANDATORY for a live claim in this lane. A transcript id proves WE sent
        # something; a Burp item is the operator's own independent record of it, re-openable in
        # Repeater months later when the client disputes a finding. One of those is our word.
        if not any(BURP_RE.match(a) for a in anchors):
            p.append("PROVEN_LIVE requires a named Burp item as well (anchor 'burp:<id>'): Burp "
                     "is mandatory in this lane, so a live claim carries both our transcript id "
                     "and the operator's own re-openable record of the same exchange")
    if basis == "PROVEN_FROM_ARTIFACT" and not any(ARTIFACT_RE.match(a) for a in anchors):
        p.append("PROVEN_FROM_ARTIFACT requires an artefact reference (S-nn)")

    # ---- per-component rules ----
    outcome = rec.get("outcome", "")
    vocab = OUTCOME_VOCAB.get(comp)
    if vocab:
        if not outcome:
            p.append(f"component {comp} requires an outcome from {vocab}")
        elif outcome not in vocab:
            p.append(f"outcome {outcome!r} is not valid for {comp}; expected one of {vocab}")

    if comp == "poc_step" and outcome == "REPRODUCES" and basis != "PROVEN_LIVE":
        p.append("REPRODUCES requires PROVEN_LIVE - a step that was not run did not reproduce")
    if comp == "poc_step" and outcome == "REPRODUCES_WITH_CORRECTION" \
            and not str(rec.get("replacement_step") or "").strip():
        p.append("REPRODUCES_WITH_CORRECTION must supply the replacement step")

    # A SUPPLIED PHOTO IS JUDGED AGAINST OUR OWN VIEW OF THE SAME THING, never against itself.
    # Around one in five of these claims turns out to be a false positive, and a photo is the
    # easiest place for one to survive: it is a picture of a claim, it looks like evidence, and
    # "it appears to show X" is not a check. So corroborating or contradicting one requires our
    # own capture of the same view.
    if comp == "poc_photo" and outcome in ("CORROBORATED", "CONTRADICTED"):
        ours = [a for a in anchors if OUR_CAPTURE_RE.match(a)]
        if not ours and not str(rec.get("our_capture") or "").strip():
            p.append(f"a {outcome} verdict on a supplied photo requires OUR OWN capture of the "
                     "same view to compare against (anchor C-nn or W-nn, or `our_capture`) - "
                     "judging a photo against itself is how a false positive survives. If the "
                     "view cannot be reached, the outcome is UNVERIFIABLE_FROM_PHOTO.")

    if comp == "remediation":
        if basis == "PROVEN_LIVE":
            p.append("a remediation verdict is never live-verified - we cannot see or change the "
                     "configuration we are recommending a change to")
        if outcome == "INFEASIBLE" and not str(rec.get("bound") or "").strip():
            p.append("INFEASIBLE must carry its reason and its bound "
                     "('as written, on the platform observable from outside')")
        if outcome in ("INFEASIBLE", "MISDIRECTED"):
            cites = rec.get("vendor_docs") or []
            if not cites:
                p.append(f"remediation {outcome} must cite the vendor documentation it rests on "
                         "(url + fetched date) rather than memory")

    if comp == "severity" and outcome in ("TOO_LOW", "TOO_HIGH"):
        vec = str(rec.get("our_cvss") or "").strip()
        if not vec:
            p.append(f"severity {outcome} must carry our own re-derived CVSS 3.1 vector")
        elif not CVSS31_RE.match(vec):
            p.append(f"our_cvss {vec!r} is not a well-formed CVSS 3.1 base vector")

    if comp == "description" and verdict == "MISLEADING" \
            and not str(rec.get("would_believe") or "").strip():
        p.append("a MISLEADING verdict must state what a client would wrongly conclude from the "
                 "wording as written (`would_believe`)")

    if claim is not None and claim.get("asserts_absence") and verdict in ("CORRECT", "INCOMPLETE"):
        views = rec.get("views_tested") or []
        if not views:
            p.append("upholding an absence claim requires naming the views it was tested across - "
                     "'absent' means 'not observed on the views tested', never 'not present'")

    # ---- the freeze ----
    frozen = rec.get("frozen") or {}
    if not isinstance(frozen, dict) or not frozen.get("claims_sha256"):
        p.append("frozen.claims_sha256 is required - a verdict that does not name what it rests "
                 "on cannot be checked")

    if str(rec.get("why") or "").strip() == "":
        p.append("a verdict with no `why` is an opinion")

    return p
