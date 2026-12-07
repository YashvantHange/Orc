#!/usr/bin/env python3
"""
Regression tests for revalidation/fp_scan.py — finding the report's false positives mechanically.

Run:  .venv/Scripts/python.exe -m pytest tests/test_fp_scan.py -q

A client report commits to concrete nouns: a cookie name, a header, a parameter, a literal string.
Each either appears in what was captured or it does not, and one that appears nowhere is the
strongest false-positive lead available. On the live engagement an entire finding was built on a
load-balancer cookie present in zero target responses - found by a person reading nineteen
captures, which is not a thing that happens twice.

Three precision rules are pinned here, because without them the scanner produces more noise than
signal and gets ignored:

  * OUR OWN result records are not the target's bytes. A `.json` in the evidence directory routinely
    names a token in order to record its ABSENCE, so searching one combined blob made the report's
    claim look supported by the very files that refute it.
  * `remediation` says what the client SHOULD do. A token absent from a site that does not
    implement it is the finding, not an error in it.
  * a Burp tab label in a photo description is the submitter's artefact, not a claim about the
    target.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from revalidation import fp_scan as FP  # noqa: E402

from conftest import NO_ENGAGEMENT, engagement_path, live_engagement_slug  # noqa: E402

SLUG = "_fptest"


@pytest.fixture
def eng(tmp_path, monkeypatch):
    monkeypatch.setattr(FP, "ROOT", tmp_path)
    rev = tmp_path / "work" / SLUG / "revalidation"
    (rev / "evidence").mkdir(parents=True)

    def build(claims, captures=(), our_records=(), dossier=""):
        (rev / "claims.json").write_text(json.dumps({"claims": claims}), encoding="utf-8")
        for i, body in enumerate(captures, 1):
            (rev / "evidence" / f"cap{i}.txt").write_text(body, encoding="utf-8")
        for i, body in enumerate(our_records, 1):
            (rev / "evidence" / f"rec{i}.json").write_text(body, encoding="utf-8")
        if dossier:
            (rev / "dossier.md").write_text(dossier, encoding="utf-8")
        return rev
    return build


def _claim(cid, comp, said):
    return {"claim_id": cid, "component": comp, "finding_id": "v1", "said": said}


# ------------------------------------------------------------------- the core signal ---
def test_a_token_present_in_a_capture_is_not_flagged(eng):
    eng([_claim("A-1", "description", "The cookie `AlteonP` is set without Secure")],
        captures=["HTTP/1.1 200 OK\r\nSet-Cookie: AlteonP=abc; path=/\r\n\r\nbody"])
    r = FP.scan(SLUG)
    assert r["fp_candidates"] == []


def test_a_token_in_no_capture_is_flagged(eng):
    eng([_claim("A-1", "description", "The cookie `AlteonP` is set without Secure")],
        captures=["HTTP/1.1 200 OK\r\nSet-Cookie: JSESSIONID=x\r\n\r\nbody"])
    r = FP.scan(SLUG)
    assert r["fp_candidates"] == ["A-1"]
    toks = [m["token"] for m in r["claims_with_unsupported_tokens"][0]
            ["tokens_absent_from_evidence"]]
    assert "AlteonP" in toks


def test_our_own_result_records_do_not_count_as_target_evidence(eng):
    """The defect this split exists for: five files named the token, all of them ours."""
    eng([_claim("A-1", "description", "The cookie `AlteonP` is set without Secure")],
        captures=["HTTP/1.1 200 OK\r\nSet-Cookie: JSESSIONID=x\r\n\r\nbody"],
        our_records=['{"alteonp": false, "note": "AlteonP absent from all 19 observations"}'])
    r = FP.scan(SLUG)
    assert r["fp_candidates"] == ["A-1"], "our own note must not make the claim look supported"
    m = r["claims_with_unsupported_tokens"][0]["tokens_absent_from_evidence"][0]
    assert m["only_in_our_own_records"] is True


def test_a_token_only_in_the_submitters_transcription_is_marked_as_such(eng):
    eng([_claim("A-1", "description", "A `CVM_` prefixed JSESSIONID is issued")],
        captures=["HTTP/1.1 200 OK\r\n\r\nnothing relevant"],
        dossier="the submitter's report mentions CVM_ in a table")
    m = FP.scan(SLUG)["claims_with_unsupported_tokens"][0]["tokens_absent_from_evidence"][0]
    assert m["in_submitters_transcription"] is True
    assert m["only_in_our_own_records"] is False


# ------------------------------------------------------------------------- precision ---
def test_remediation_is_not_scanned(eng):
    """A recommendation naming a header the site lacks is the finding, not an error."""
    eng([_claim("A-1", "remediation",
                "Implement `Content-Security-Policy-Report-Only` first")],
        captures=["HTTP/1.1 200 OK\r\n\r\nbody"])
    r = FP.scan(SLUG)
    assert r["fp_candidates"] == []
    assert r["components_not_scanned"].get("remediation") == 1


def test_severity_is_not_scanned(eng):
    eng([_claim("A-1", "severity", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")],
        captures=["HTTP/1.1 200 OK\r\n\r\nbody"])
    assert FP.scan(SLUG)["components_not_scanned"].get("severity") == 1


def test_a_burp_tab_label_in_a_photo_description_is_not_a_target_claim(eng):
    eng([_claim("A-1", "poc_photo", "Burp Repeater screenshot (tab CookieFlags-1)")],
        captures=["HTTP/1.1 200 OK\r\n\r\nbody"])
    r = FP.scan(SLUG)
    toks = [m["token"] for row in r["claims_with_unsupported_tokens"]
            for m in row["tokens_absent_from_evidence"]]
    assert "CookieFlags-1" not in toks


@pytest.mark.parametrize("word", ["HTTP", "POST", "TRUE", "CVSS", "OWASP", "Burp", "Repeater"])
def test_english_and_our_own_vocabulary_are_not_tokens(word, eng):
    eng([_claim("A-1", "description", f"The {word} response was observed")],
        captures=["HTTP/1.1 200 OK\r\n\r\nbody"])
    toks = [m["token"] for row in FP.scan(SLUG)["claims_with_unsupported_tokens"]
            for m in row["tokens_absent_from_evidence"]]
    assert word not in toks


def test_a_long_quoted_sentence_is_not_a_token(eng):
    eng([_claim("A-1", "description",
                'The body said "this is a long sentence that is not an identifier at all"')],
        captures=["HTTP/1.1 200 OK\r\n\r\nbody"])
    assert FP.scan(SLUG)["fp_candidates"] == []


# -------------------------------------------------------------------------- tokenizer ---
@pytest.mark.parametrize("said,expected", [
    ("the `AlteonP` cookie", "AlteonP"),                       # trailing capital run
    ("header `X-Frame-Options` absent", "X-Frame-Options"),
    ("param AuthenticationFG.LOGIN_FLAG=1", "AuthenticationFG.LOGIN_FLAG"),
    ("a `CVM_` prefix", "CVM_"),
    ("the AccountRegistrationFG form", "AccountRegistrationFG"),
])
def test_the_token_shapes_a_report_commits_to(said, expected):
    assert expected in FP._tokens(said), f"{said!r} -> {FP._tokens(said)}"


def test_word_boundaries_are_intact():
    """A literal control character once replaced \\b here and the regex matched nothing at all.

    Written through a non-raw heredoc, `\\b` became a backspace byte in the source, so the
    identifier pattern silently stopped matching ordinary prose - and the scanner reported a clean
    run on a report full of unsupported tokens.
    """
    src = (ROOT / "revalidation" / "fp_scan.py").read_text(encoding="utf-8")
    assert not any(c in src for c in "\x07\x08\x0b\x0c"), \
        "a literal control byte is in the source where a regex escape was meant"
    assert FP._tokens("fresh AlteonP and bbb* cookies") == {"AlteonP": "identifier"}


def test_a_missing_claims_file_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(FP, "ROOT", tmp_path)
    assert FP.scan("_nope") == {"present": False}


# ------------------------------------------------------------------- the real report ---
@pytest.mark.skipif(engagement_path("revalidation", "claims.json") is None,
                    reason=NO_ENGAGEMENT)
def test_the_real_report_yields_the_known_lead():
    r = FP.scan(live_engagement_slug())
    assert r["present"]
    flagged = {row["claim_id"]: row for row in r["claims_with_unsupported_tokens"]}
    assert flagged, "this report has known unsupported assertions"
    alteon = [cid for cid, row in flagged.items()
              if any(m["token"] == "AlteonP" for m in row["tokens_absent_from_evidence"])]
    assert len(alteon) >= 3, (
        "the AlteonP finding's title, description and PoC steps all assert a cookie that is in no "
        f"target capture; got {alteon}")
    assert r["components_not_scanned"].get("remediation")


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
