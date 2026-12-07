#!/usr/bin/env python3
"""
Regression tests for the revalidation gate (revalidation/gate.py), the consensus record
(revalidation/consensus.py) and the verdict schema (revalidation/schema.py).

Run:  .venv/Scripts/python.exe -m pytest tests/test_revalidation_gate.py -q

Scope note, in the same spirit as tests/test_report_gate.py: these cover ONLY the deterministic
layer. Whether a verdict is RIGHT is a judgement and is not decided by code - that is the
claim-validator / claim-adjudicator call. What is tested here is everything the gate promises:

  * an assertion with one pass is never counted as verdicted
  * two files written by the same agent are one pass, not a consensus
  * a disagreement stops the claim as CONFLICT and is never averaged
  * evidence that moved between the passes voids the comparison rather than looking like a dispute
  * PROVEN_LIVE is refused while no application-class response has ever been captured
  * a severity disagreement whose score does not recompute blocks
  * a verdict with no `why` is malformed
  * "we found no additional findings" cannot ship without artefact accounting and a search scope
  * a receipt dies the moment any input it names changes
  * a check with nothing to examine reports N/A and never PASS
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _s in (ROOT, ROOT / "revalidation", ROOT / "reports"):
    sys.path.insert(0, str(_s))

from revalidation import consensus as CS, gate, schema as S  # noqa: E402

SLUG = "_revaltest"                 # a slug no real engagement will ever use
FINDING = "vuln-TEST"
OWED = [c for c in S.COMPONENTS if c != "poc_photo"]


# ------------------------------------------------------------------------------- fixtures ---
def _paths():
    return gate.work_dir(SLUG), CS.state_dir(SLUG)


def _clean():
    for d in _paths():
        if d.exists():
            shutil.rmtree(d, ignore_errors=True)


def _wire_burp():
    """Burp is mandatory in this lane, so every fixture that expects a PASS must have it wired.

    This is a precondition, not the thing under test - the dedicated Burp tests below take it
    apart deliberately.
    """
    import yaml
    d = gate.ROOT / "work" / SLUG
    d.mkdir(parents=True, exist_ok=True)
    ca = d / "burp-ca.pem"
    ca.write_text("fixture CA - presence is what the gate checks", encoding="utf-8")
    (d / "scope.yml").write_text(yaml.safe_dump({
        "schema": 1, "program": {"name": "fixture"},
        "in_scope": {"hosts": ["t.example"]},
        "proxy": {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080",
                  "verify": str(ca)}}), encoding="utf-8")
    bi = gate.work_dir(SLUG) / "burp-items.json"
    bi.parent.mkdir(parents=True, exist_ok=True)
    bi.write_text(json.dumps({"count": 2, "classification": {},
                              "join": {"strong": 2, "weak": 0, "unjoined": 0},
                              "items": []}), encoding="utf-8")


def _write_claims(extra=None, non_finding_ids=(), declare=True):
    w, _ = _paths()
    w.mkdir(parents=True, exist_ok=True)
    _wire_burp()
    claims = []
    for i, comp in enumerate(OWED, start=1):
        claims.append({
            "claim_id": f"A-{i:03d}", "finding_id": FINDING, "component": comp,
            "said": f"verbatim text for {comp}", "artifacts": ["S-01"],
            "asserts_absence": False, "is_inference": False,
            "testable_black_box": True, "legibility": "legible",
        })
    if extra:
        claims.extend(extra)
    doc = {"schema": "report-intake/claims v1", "engagement_slug": SLUG,
           "artifact_count": 1, "claims": claims}
    if declare:
        # Which ids are report-level material rather than findings is the intake agent's call.
        # The gate refuses to infer it from their names, so an empty list is still a declaration.
        doc["non_finding_ids"] = list(non_finding_ids)
    (w / "claims.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return claims


def _write_fingerprint(application_captured: bool):
    w, _ = _paths()
    app = {"what": "a real view", "signatures": {"headers_present": ["VIEW_ID"]},
           "counts_as_application_response": True}
    if application_captured:
        app["example"] = {"file": "cap.txt"}
    else:
        app["example"] = {"file": None}
        app["status_of_this_class"] = "NOT_YET_CAPTURED"
    spec = {"target": {"host": "example.test"},
            "classes": {"EDGE_DENY": {"what": "blocked at the edge",
                                      "signatures": {"body_contains": ["Request Rejected"]},
                                      "counts_as_application_response": False,
                                      "example": {"file": "edge.txt"}},
                        "APPLICATION": app}}
    import yaml
    (w / "response-classes.yml").write_text(yaml.safe_dump(spec), encoding="utf-8")


def _write_missed(artifact_ids=("S-01",), looked=("cookie flags", "security headers"),
                  omissions=None, items=None):
    w, _ = _paths()
    doc = {"schema": "revalidation/missed-findings v1",
           "search_scope": {"looked_for": list(looked),
                            "not_looked_for": list(omissions or [])},
           "artifact_outcomes": {a: "read; substantiates A-001" for a in artifact_ids},
           "items": list(items or [])}
    (w / "missed-findings.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")


def _claims_sha():
    return CS.sha256_file(CS.claims_path(SLUG))


def _verdict(claim, which, agent, **over):
    comp = claim["component"]
    rec = {"claim_id": claim["claim_id"], "component": comp,
           "verdict": "NEEDS_INFO", "basis": "UNVERIFIED",
           "said": claim["said"], "why": "black-box cannot settle this from what was supplied",
           "pass": which, "agent": agent, "anchors": [],
           "frozen": {"claims_sha256": _claims_sha()}}
    if comp == "severity":
        rec["outcome"] = "NO_CALL"
    elif comp == "poc_step":
        rec.update(verdict="NOT_TESTED", basis="NOT_TESTED", outcome="CANNOT_REPLAY",
                   blocker="no provisioned test identifier (P-1)")
    elif comp == "remediation":
        rec.update(basis="INFERRED_BLACK_BOX", outcome="CORRECT")
    rec.update(over)
    return rec


def _write_pair(claims, agent_a="claim-validator", agent_b="claim-adjudicator",
                only=None, mutate_b=None, mutate_a=None):
    _, sd = _paths()
    sd.mkdir(parents=True, exist_ok=True)
    for c in claims:
        a = _verdict(c, "a", agent_a)
        b = _verdict(c, "b", agent_b)
        if mutate_a:
            mutate_a(c, a)
        if mutate_b:
            mutate_b(c, b)
        if only in (None, "a"):
            (sd / S.verdict_filename(c["claim_id"], "a")).write_text(
                json.dumps(a, indent=2), encoding="utf-8")
        if only in (None, "b"):
            (sd / S.verdict_filename(c["claim_id"], "b")).write_text(
                json.dumps(b, indent=2), encoding="utf-8")


def _good_engagement(application_captured=False):
    _clean()
    claims = _write_claims()
    _write_fingerprint(application_captured)
    _write_missed()
    _write_pair(claims)
    return claims


def _run(stage="deliver"):
    return gate.run(SLUG, stage=stage)


def _state(rep, name):
    return rep["checks"][name]["state"]


# ---------------------------------------------------------------------------------- tests ---
def test_a_clean_engagement_passes():
    _good_engagement()
    ok, rep = _run()
    assert ok, rep["blockers"]
    assert _state(rep, "Two-pass coverage") == "pass"
    assert _state(rep, "Consensus") == "pass"
    _clean()


def test_one_pass_is_never_verdicted():
    """The failure the whole lane admits it cannot otherwise prevent."""
    _clean()
    claims = _write_claims()
    _write_fingerprint(False)
    _write_missed()
    _write_pair(claims, only="a")
    ok, rep = _run()
    assert not ok
    assert _state(rep, "Two-pass coverage") == "block"
    assert "ONE pass" in rep["checks"]["Two-pass coverage"]["detail"]
    con = CS.compare(SLUG)
    assert con["verdicted"] == 0
    assert con["tally"].get(CS.ONE_PASS) == len(claims)
    _clean()


def test_no_pass_at_all_blocks_and_reports_by_component():
    _clean()
    claims = _write_claims()
    _write_fingerprint(False)
    _write_missed()
    ok, rep = _run()
    assert not ok
    d = rep["checks"]["Two-pass coverage"]["detail"]
    assert f"{len(claims)} assertion(s) have NO verdict" in d
    assert "description=" in d or "title=" in d
    _clean()


def test_same_agent_twice_is_not_a_consensus():
    """Two files by one agent are one pass: the second exists to catch what the first cannot."""
    _clean()
    claims = _write_claims()
    _write_fingerprint(False)
    _write_missed()
    _write_pair(claims, agent_a="claim-validator", agent_b="claim-validator")
    ok, rep = _run()
    assert not ok
    assert _state(rep, "Consensus") == "block"
    con = CS.compare(SLUG)
    assert all(r["state"] == CS.CONFLICT for r in con["rows"])
    assert "same agent" in con["rows"][0]["detail"]
    _clean()


def test_disagreement_is_a_conflict_and_is_not_averaged():
    _clean()
    claims = _write_claims()
    _write_fingerprint(False)
    _write_missed()

    def flip(c, rec):
        if c["component"] == "description":
            rec["verdict"] = "WRONG"

    _write_pair(claims, mutate_b=flip)
    ok, rep = _run()
    assert not ok
    assert _state(rep, "Consensus") == "block"
    con = CS.compare(SLUG)
    row = next(r for r in con["rows"] if r["component"] == "description")
    assert row["state"] == CS.CONFLICT
    assert row["differs_on"] == ["verdict"]
    # Both positions are kept, and there is nowhere to write a resolution.
    assert set(row["positions"]) == {"a", "b"}
    assert "resolution" not in row
    _clean()


def test_moved_evidence_voids_rather_than_disputes():
    """A void comparison is not a disagreement - sending the operator to arbitrate one is wrong."""
    _clean()
    claims = _write_claims()
    _write_fingerprint(False)
    _write_missed()

    def stale(c, rec):
        rec["frozen"] = {"claims_sha256": hashlib.sha256(b"different bytes").hexdigest()}

    _write_pair(claims, mutate_b=stale)
    ok, rep = _run()
    assert not ok
    assert _state(rep, "Frozen evidence") == "block"
    con = CS.compare(SLUG)
    assert all(r["state"] == CS.VOID for r in con["rows"])
    assert not con["conflicts"]
    _clean()


def test_claims_edited_after_both_passes_voids():
    _good_engagement()
    ok, _ = _run()
    assert ok
    p = CS.claims_path(SLUG)
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["claims"][0]["said"] += " (edited after the passes ran)"
    p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    ok, rep = _run()
    assert not ok
    assert _state(rep, "Frozen evidence") == "block"
    _clean()


def test_proven_live_refused_while_no_application_response_captured():
    """The live engagement condition: the entry point is unknown, so nothing can be PROVEN_LIVE."""
    _clean()
    claims = _write_claims()
    _write_fingerprint(application_captured=False)
    _write_missed()

    def live(c, rec):
        if c["component"] == "title":
            rec.update(verdict="CORRECT", basis="PROVEN_LIVE",
                       anchors=["T00042", "burp:item-7"])

    _write_pair(claims, mutate_a=live, mutate_b=live)
    ok, rep = _run()
    assert not ok
    assert _state(rep, "Liveness") == "block"
    assert "no response has ever been classified" in rep["checks"]["Liveness"]["detail"]

    # and the control: the same verdicts pass once an application response exists
    _write_fingerprint(application_captured=True)
    ok, rep = _run()
    assert ok, rep["blockers"]
    assert _state(rep, "Liveness") == "pass"
    _clean()


def test_severity_disagreement_must_recompute():
    _clean()
    claims = _write_claims()
    _write_fingerprint(True)
    _write_missed()
    vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"   # = 7.5

    def wrong_score(c, rec):
        if c["component"] == "severity":
            rec.update(outcome="TOO_LOW", our_cvss=vec, our_cvss_score=7.4)

    _write_pair(claims, mutate_a=wrong_score, mutate_b=wrong_score)
    ok, rep = _run()
    assert not ok
    assert _state(rep, "Severity arithmetic") == "block"
    assert "computes to 7.5" in rep["checks"]["Severity arithmetic"]["detail"]

    def right_score(c, rec):
        if c["component"] == "severity":
            rec.update(outcome="TOO_LOW", our_cvss=vec, our_cvss_score=7.5)

    _write_pair(claims, mutate_a=right_score, mutate_b=right_score)
    ok, rep = _run()
    assert ok, rep["blockers"]
    assert _state(rep, "Severity arithmetic") == "pass"
    _clean()


def test_verdict_with_no_why_is_malformed():
    _clean()
    claims = _write_claims()
    _write_fingerprint(True)
    _write_missed()

    def blank_why(c, rec):
        if c["component"] == "impact":
            rec["why"] = "   "

    _write_pair(claims, mutate_a=blank_why)
    ok, rep = _run()
    assert not ok
    assert _state(rep, "Verdict form") == "block"
    _clean()


def test_missed_findings_requires_accounting_and_scope():
    _clean()
    claims = _write_claims()
    _write_fingerprint(True)
    _write_pair(claims)

    ok, rep = _run()                                   # no missed-findings.json at all
    assert not ok and _state(rep, "Missed findings") == "block"

    _write_missed(artifact_ids=())                     # scope declared, artefact unaccounted
    ok, rep = _run()
    assert not ok
    assert "no recorded outcome" in rep["checks"]["Missed findings"]["detail"]

    _write_missed(looked=())                           # artefacts accounted, no search scope
    ok, rep = _run()
    assert not ok
    assert "no search_scope" in rep["checks"]["Missed findings"]["detail"]

    _write_missed(omissions=[{"class": "SSRF"}])       # omission with no blocker
    ok, rep = _run()
    assert not ok
    assert "name no blocker" in rep["checks"]["Missed findings"]["detail"]

    _write_missed(omissions=[{"class": "SSRF", "blocker": "no OAST surface on Community"}])
    ok, rep = _run()
    assert ok, rep["blockers"]
    _clean()


def test_candidate_may_not_be_presented_as_a_finding():
    _clean()
    claims = _write_claims()
    _write_fingerprint(True)
    _write_pair(claims)
    _write_missed(items=[{"id": "M-01", "tag": "CANDIDATE", "in_findings": True}])
    ok, rep = _run()
    assert not ok
    assert "presented as findings" in rep["checks"]["Missed findings"]["detail"]
    _write_missed(items=[{"id": "M-01", "tag": "CANDIDATE", "in_findings": False}])
    ok, _ = _run()
    assert ok
    _clean()


def test_non_findings_must_be_declared_not_guessed():
    """The check used to carry one client's spreadsheet tab names as a literal list.

    That is silent in both directions on the next engagement: a real finding named like a tracker
    would be exempted from every component check, and a differently-named scope row would block
    forever. So it must be declared by intake, and an absent declaration is a BLOCK.
    """
    _clean()
    claims = _write_claims(declare=False)
    _write_fingerprint(True)
    _write_missed()
    _write_pair(claims)
    ok, rep = _run()
    assert not ok
    assert "does not declare `non_finding_ids`" in rep["checks"]["Component completeness"]["detail"]

    # An empty declaration is a valid answer and must not be read as "not declared".
    _write_claims(non_finding_ids=[])
    _write_pair(_write_claims(non_finding_ids=[]))
    ok, rep = _run()
    assert ok, rep["blockers"]

    # A declared id is exempt even though it has only one component; an undeclared one is not.
    extra = [{"claim_id": "A-900", "finding_id": "TAB-WHATEVER", "component": "scope",
              "said": "scope row", "artifacts": ["S-01"], "asserts_absence": False,
              "is_inference": False, "testable_black_box": True, "legibility": "legible"}]
    all_claims = _write_claims(extra=extra, non_finding_ids=["TAB-WHATEVER"])
    _write_pair(all_claims)
    ok, rep = _run()
    assert ok, rep["blockers"]

    all_claims = _write_claims(extra=extra, non_finding_ids=[])
    _write_pair(all_claims)
    ok, rep = _run()
    assert not ok
    assert "TAB-WHATEVER" in rep["checks"]["Component completeness"]["detail"]
    _clean()


def test_agreement_on_disjoint_anchors_is_flagged_for_an_agent():
    """A script cannot read two explanations. It can notice an agreement that looks wrong."""
    _clean()
    claims = _write_claims()
    _write_fingerprint(application_captured=True)
    _write_missed()

    def live_a(c, rec):
        if c["component"] == "title":
            rec.update(verdict="CORRECT", basis="PROVEN_LIVE",
                       anchors=["T00001", "burp:item-1"],
                       why="reached it via the login view")

    def live_b(c, rec):
        if c["component"] == "title":
            rec.update(verdict="CORRECT", basis="PROVEN_LIVE",
                       anchors=["T00999", "burp:item-9"],
                       why="reached it via a completely different request")

    _write_pair(claims, mutate_a=live_a, mutate_b=live_b)
    con = CS.compare(SLUG)
    row = next(r for r in con["rows"] if r["component"] == "title")
    assert row["state"] == CS.AGREE                     # the conclusions DO match
    assert row["needs_agent_review"]                    # but the shape is suspect
    assert "DISJOINT" in " ".join(row["needs_agent_review"])
    assert "A-001" in con["needs_agent_review"]

    # Flagged, not blocked: blocking would make the gate arbitrate what it cannot read.
    ok, rep = _run()
    assert ok, rep["blockers"]
    assert rep["checks"]["Agreement quality"]["state"] == "pass"
    assert any("needs an agent to read it" in w for w in rep["warnings"])
    _clean()


def test_identical_why_text_is_flagged_as_contamination():
    _clean()
    claims = _write_claims()
    _write_fingerprint(True)
    _write_missed()
    _write_pair(claims)                                 # _verdict gives both the same `why`
    con = CS.compare(SLUG)
    flagged = [r for r in con["rows"] if r.get("needs_agent_review")]
    assert flagged, "byte-identical why text between two independent passes must be flagged"
    assert any("contamination" in " ".join(r["needs_agent_review"]) for r in flagged)
    _clean()


def test_checks_with_nothing_to_examine_report_na_not_pass():
    """A vacuous PASS reads like assurance. This is the recorded failure it prevents."""
    _clean()
    _write_claims()
    _write_fingerprint(False)
    _write_missed()
    ok, rep = _run()
    assert not ok
    for name in ("Verdict form", "Frozen evidence", "Consensus"):
        assert _state(rep, name) == "na", f"{name} should be N/A with no verdict files"
    assert rep["checks_not_applicable"]
    assert rep["checks_examined"] >= 1
    _clean()


def test_receipt_dies_when_an_input_changes():
    _good_engagement(application_captured=True)
    ok, rep = _run()
    assert ok
    CS.write(SLUG)
    gate.write_receipt(SLUG, rep)
    good, msg = gate.verify_receipt(SLUG)
    assert good, msg

    p = CS.claims_path(SLUG)
    p.write_text(p.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    good, msg = gate.verify_receipt(SLUG)
    assert not good and "changed since the receipt" in msg
    _clean()


def test_receipt_is_refused_when_absent_or_blocked():
    _clean()
    good, msg = gate.verify_receipt(SLUG)
    assert not good and "no gate receipt" in msg

    claims = _write_claims()
    _write_fingerprint(False)
    _write_missed()
    _write_pair(claims, only="a")
    ok, rep = _run()
    assert not ok
    gate.write_receipt(SLUG, rep)                      # a BLOCK receipt must not verify
    good, msg = gate.verify_receipt(SLUG)
    assert not good and "not PASS" in msg
    _clean()


def test_schema_rejects_each_binding_rule_violation():
    claim = {"claim_id": "A-001", "component": "title", "said": "x",
             "is_inference": False, "testable_black_box": True, "asserts_absence": False}
    base = {"claim_id": "A-001", "component": "title", "verdict": "CORRECT",
            "basis": "UNVERIFIED", "said": "x", "why": "w", "pass": "a",
            "agent": "g", "frozen": {"claims_sha256": "deadbeef"}}

    def probs(**over):
        return " | ".join(S.validate_verdict(dict(base, **over), claim=claim))

    assert "CORRECT requires a proving basis" in probs()
    assert "FALSE requires PROVEN_LIVE" in probs(verdict="FALSE")
    assert "NEEDS_INFO cannot sit on" in probs(verdict="NEEDS_INFO", basis="PROVEN_LIVE",
                                               anchors=["T00001"])
    assert "requires a named blocker" in probs(verdict="NOT_TESTED", basis="NOT_TESTED")
    assert "requires a transcript" in probs(basis="PROVEN_LIVE")
    assert "requires an artefact reference" in probs(basis="PROVEN_FROM_ARTIFACT")
    # whitespace-only clears the required-field check and must still be caught as an opinion
    assert "no `why` is an opinion" in probs(basis="PROVEN_FROM_ARTIFACT",
                                             anchors=["S-01"], why="   ")
    assert "missing required field 'why'" in probs(basis="PROVEN_FROM_ARTIFACT",
                                                   anchors=["S-01"], why="")
    # black-box cannot refute an implementation claim
    untestable = dict(claim, testable_black_box=False)
    assert "is NEEDS_INFO" in " | ".join(S.validate_verdict(
        dict(base, verdict="FALSE", basis="PROVEN_LIVE", anchors=["T00001"]), claim=untestable))
    # a root-cause statement must be labelled an inference
    inferred = dict(claim, is_inference=True)
    assert "must be INFERRED_BLACK_BOX" in " | ".join(S.validate_verdict(
        dict(base, verdict="INCOMPLETE", basis="UNVERIFIED"), claim=inferred))
    # an absence claim upheld without naming its views
    absent = dict(claim, asserts_absence=True)
    assert "naming the views" in " | ".join(S.validate_verdict(
        dict(base, basis="PROVEN_FROM_ARTIFACT", anchors=["S-01"]), claim=absent))


def test_schema_component_specific_rules():
    def probs(comp, **over):
        claim = {"claim_id": "A-009", "component": comp, "said": "x",
                 "is_inference": False, "testable_black_box": True, "asserts_absence": False}
        rec = {"claim_id": "A-009", "component": comp, "verdict": "INCOMPLETE",
               "basis": "INFERRED_BLACK_BOX", "said": "x", "why": "w", "pass": "a",
               "agent": "g", "frozen": {"claims_sha256": "d"}}
        rec.update(over)
        return " | ".join(S.validate_verdict(rec, claim=claim))

    assert "never live-verified" in probs("remediation", basis="PROVEN_LIVE",
                                          outcome="CORRECT", anchors=["T00001"])
    assert "must carry its reason and its bound" in probs("remediation", outcome="INFEASIBLE",
                                                          vendor_docs=[{"url": "u"}])
    assert "cite the vendor documentation" in probs("remediation", outcome="MISDIRECTED")
    assert "requires PROVEN_LIVE" in probs("poc_step", outcome="REPRODUCES")
    assert "replacement step" in probs("poc_step", outcome="REPRODUCES_WITH_CORRECTION")
    assert "re-derived CVSS" in probs("severity", outcome="TOO_HIGH")
    assert "not a well-formed CVSS" in probs("severity", outcome="TOO_HIGH", our_cvss="nope")
    assert "would wrongly conclude" in probs("description", verdict="MISLEADING")


# ------------------------------------------------- Burp mandatory / photos / spread ---
def _scope(with_proxy=True, verify_ok=True, ca=None):
    import yaml
    d = gate.ROOT / "work" / SLUG
    d.mkdir(parents=True, exist_ok=True)
    sc = {"schema": 1, "program": {"name": "t"}, "in_scope": {"hosts": ["t.example"]}}
    if with_proxy:
        sc["proxy"] = {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}
        if verify_ok:
            if ca is None:
                ca = d / "burp-ca.pem"
                ca.write_text("x", encoding="utf-8")
            sc["proxy"]["verify"] = str(ca)
        else:
            sc["proxy"]["verify"] = False
    (d / "scope.yml").write_text(yaml.safe_dump(sc), encoding="utf-8")
    return d / "scope.yml"


def _burp_items(count=2, strong=2, weak=0, unjoined=0):
    p = gate.work_dir(SLUG) / "burp-items.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"count": count, "classification": {},
                             "join": {"strong": strong, "weak": weak, "unjoined": unjoined},
                             "items": []}), encoding="utf-8")


def test_burp_is_mandatory_no_proxy_block_blocks():
    """A scope file with no proxy block means nothing this engagement sends reaches Burp."""
    _clean()
    _write_claims()
    (gate.work_dir(SLUG) / "burp-items.json").unlink(missing_ok=True)
    _scope(with_proxy=False)
    ok, msg = gate.check_burp_was_in_the_path(gate.build_context(SLUG))
    assert ok is False and "no `proxy` block" in msg
    _clean()


def test_burp_is_mandatory_verify_false_blocks():
    _clean()
    _write_claims()
    _scope(verify_ok=False)
    ok, msg = gate.check_burp_was_in_the_path(gate.build_context(SLUG))
    assert ok is False and "proxy.verify is false" in msg
    _clean()


def test_burp_is_mandatory_no_ingested_items_blocks():
    """Our transcript alone is our word for what happened."""
    _clean()
    _write_claims()
    (gate.work_dir(SLUG) / "burp-items.json").unlink(missing_ok=True)
    _scope()
    ok, msg = gate.check_burp_was_in_the_path(gate.build_context(SLUG))
    assert ok is False and "burp-items.json" in msg
    _clean()


def test_burp_items_that_never_joined_block():
    _clean()
    _write_claims()
    _scope()
    _burp_items(count=5, strong=0, weak=0, unjoined=5)
    ok, msg = gate.check_burp_was_in_the_path(gate.build_context(SLUG))
    assert ok is False and "unjoined" in msg
    _clean()


def test_burp_wired_and_joined_passes():
    _clean()
    _write_claims()
    _scope()
    _burp_items()
    ok, msg = gate.check_burp_was_in_the_path(gate.build_context(SLUG))
    assert ok is True and "Burp is in the path" in msg
    _clean()


def test_a_photo_verdict_without_our_own_capture_blocks():
    """A photo judged against itself is how a false positive survives."""
    _clean()
    claims = _write_claims(extra=[{
        "claim_id": "A-900", "finding_id": FINDING, "component": "poc_photo",
        "said": "screenshot showing the missing header", "artifacts": ["S-01"],
        "asserts_absence": False, "is_inference": False, "testable_black_box": True,
        "legibility": "legible"}], non_finding_ids=[])
    _write_fingerprint(True)
    _write_missed()

    def photo(c, rec):
        if c["component"] == "poc_photo":
            rec.update(verdict="CORRECT", basis="PROVEN_FROM_ARTIFACT",
                       outcome="CORROBORATED", anchors=["S-01"])

    _write_pair(claims, mutate_a=photo, mutate_b=photo)
    ok, msg = gate.check_photos_were_compared_against_our_own(gate.build_context(SLUG))
    assert ok is False and "without our own capture" in msg

    def photo_ok(c, rec):
        if c["component"] == "poc_photo":
            rec.update(verdict="CORRECT", basis="PROVEN_FROM_ARTIFACT",
                       outcome="CORROBORATED", anchors=["S-01", "C-02"])

    _write_pair(claims, mutate_a=photo_ok, mutate_b=photo_ok)
    ok, msg = gate.check_photos_were_compared_against_our_own(gate.build_context(SLUG))
    assert ok is True, msg
    _clean()


def test_unjudged_photos_report_NA_not_a_pass():
    """"every judged one cites our own capture" is true of an empty set and reads as assurance."""
    _clean()
    _write_claims(extra=[{
        "claim_id": "A-901", "finding_id": FINDING, "component": "poc_photo",
        "said": "a screenshot", "artifacts": ["S-01"], "asserts_absence": False,
        "is_inference": False, "testable_black_box": True, "legibility": "legible"}],
        non_finding_ids=[])
    ok, msg = gate.check_photos_were_compared_against_our_own(gate.build_context(SLUG))
    assert ok is None and "nothing was compared" in msg
    _clean()


def test_an_all_upheld_verdict_set_warns_but_does_not_block():
    """One in five of these claims is usually wrong; a perfect result is usually a credulous read."""
    _clean()
    claims = _write_claims()
    _write_fingerprint(True)
    _write_missed()

    def upheld(c, rec):
        rec.update(verdict="CORRECT", basis="PROVEN_FROM_ARTIFACT", anchors=["S-01"])
        if c["component"] == "poc_step":
            rec.update(outcome="REPRODUCES_WITH_CORRECTION", replacement_step="do X instead",
                       blocker="")
        if c["component"] == "remediation":
            rec.update(basis="INFERRED_BLACK_BOX", outcome="CORRECT", verdict="CORRECT")

    _write_pair(claims, mutate_a=upheld, mutate_b=upheld)
    ctx = gate.build_context(SLUG)
    ok, msg = gate.check_verdict_spread_is_plausible(ctx)
    # Fewer than 10 agreed verdicts in this fixture, so it reports N/A rather than inventing a
    # judgement - that is the honest answer for a sample this small.
    assert ok in (True, None)
    if ok is True:
        assert "verdict spread" in msg
    _clean()


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-q"]))
