#!/usr/bin/env python3
"""
Regression tests for the three errors that must never reach a client deliverable.

Run:  .venv/Scripts/python.exe -m pytest tests/test_evidence_integrity.py -q

Each was found by a human reading files, once. Reading does not run twice, so each is now a gate
check, and each check is tested from both sides - fires on the defect, silent on a clean
engagement. A check only ever seen to fire is as untrustworthy as one only ever seen to pass.

  1. the proxy's own page recorded as the target's answer
  2. a fingerprint that says "never captured" while the captures sit next to it
  3. a request outside the path the ENGAGEMENT RECORD declares (not the scope file's widened list)
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
for _s in (ROOT, ROOT / "revalidation"):
    sys.path.insert(0, str(_s))

from revalidation import evidence_integrity as EI, gate as RG  # noqa: E402

from conftest import NO_ENGAGEMENT, engagement_path, live_engagement_slug  # noqa: E402

SLUG = "_eitest"

BURP_PAGE = ("GET http://t.example/\n\n"
             "======================================================================\n"
             "RESPONSE HTTP 200\r\nConnection: close\r\nContent-Type: text/html\r\n\r\n"
             "<html><head><title>Burp Suite</title></head><body>"
             "<p>Failed to connect to t.example:80</p></body></html>")

APP_PAGE = ("GET https://t.example/appctx/AuthenticationController\n\n"
            "======================================================================\n"
            "RESPONSE HTTP 200\r\nX-Trace-Id: a\r\nVIEW_ID: Login\r\n\r\n"
            "<html>AuthenticationFG USER_PRINCIPAL</html>")

STRAY_POST = ("POST https://t.example/corpOTHER/AuthenticationController\n\n"
              "======================================================================\n"
              "RESPONSE HTTP 200\r\nX-Trace-Id: a\r\nVIEW_ID: Login\r\n\r\n"
              "<html>AuthenticationFG USER_PRINCIPAL</html>")

FINGERPRINT_UNCAPTURED = {"classes": {"APPLICATION": {
    "signatures": {"headers_present": ["VIEW_ID"], "body_contains": ["AuthenticationFG"]},
    "counts_as_application_response": True,
    "status_of_this_class": "NOT_YET_CAPTURED",
    "example": {"file": None}}}}

FINGERPRINT_CAPTURED = {"classes": {"APPLICATION": {
    "signatures": {"headers_present": ["VIEW_ID"], "body_contains": ["AuthenticationFG"]},
    "counts_as_application_response": True,
    "example": {"file": "app.txt"}}}}


@pytest.fixture
def eng(tmp_path, monkeypatch):
    """A synthetic engagement under tmp_path, with monkeypatched ROOTs."""
    monkeypatch.setattr(EI, "ROOT", tmp_path)
    monkeypatch.setattr(RG, "ROOT", tmp_path)
    rev = tmp_path / "work" / SLUG / "revalidation"
    (rev / "evidence").mkdir(parents=True)
    (tmp_path / "programs").mkdir(parents=True, exist_ok=True)

    def build(captures=(), fingerprint=None, context_path="`/appctx` (the engagement)"):
        for name, body in captures:
            (rev / "evidence" / name).write_text(body, encoding="utf-8")
        if fingerprint is not None:
            (rev / "response-classes.yml").write_text(yaml.safe_dump(fingerprint),
                                                      encoding="utf-8")
        (tmp_path / "programs" / f"{SLUG}-engagement.md").write_text(
            "# Engagement\n\n## Target\n\n| | |\n|---|---|\n"
            f"| Context path | {context_path} |\n", encoding="utf-8")
        return rev

    yield build
    shutil.rmtree(tmp_path / "work", ignore_errors=True)


# ----------------------------------------------------------------- 1. proxy answers ---
def test_a_proxy_page_in_the_evidence_is_found(eng):
    eng(captures=[("p1.txt", BURP_PAGE), ("ok.txt", APP_PAGE)])
    r = EI.proxy_answers(SLUG)
    assert set(r["captures"]) == {"p1.txt"}
    assert "Burp Suite error page" in r["captures"]["p1.txt"]


def test_a_record_citing_a_proxy_page_is_named(eng):
    """The capture being wrong is bad; the RESULT RECORD citing it is what ships."""
    rev = eng(captures=[("p1.txt", BURP_PAGE)])
    (rev / "evidence" / "vuln-x.json").write_text(
        '{"http-landing": {"status": 200, "alteonp": false, "file": "p1.txt"}}', encoding="utf-8")
    r = EI.proxy_answers(SLUG)
    assert r["cited_by"] == {"vuln-x.json": ["p1.txt"]}


def test_a_clean_engagement_has_no_proxy_answers(eng):
    eng(captures=[("ok.txt", APP_PAGE)])
    assert EI.proxy_answers(SLUG) == {"captures": {}, "cited_by": {}}


def test_the_gate_blocks_on_a_proxy_answer_and_is_quiet_without_one(eng):
    eng(captures=[("p1.txt", BURP_PAGE)], fingerprint=FINGERPRINT_CAPTURED)
    ctx = RG.build_context(SLUG)
    ok, msg = RG.check_proxy_answers(ctx)
    assert ok is False and "PROXY's own page" in msg

    shutil.rmtree(EI.evidence_dir(SLUG))
    EI.evidence_dir(SLUG).mkdir(parents=True)
    (EI.evidence_dir(SLUG) / "ok.txt").write_text(APP_PAGE, encoding="utf-8")
    ok, msg = RG.check_proxy_answers(RG.build_context(SLUG))
    assert ok is None, "with no proxy pages the check has nothing to examine, not a pass"


# ------------------------------------------------------------ 2. stale fingerprint ---
def test_a_fingerprint_claiming_never_captured_is_caught(eng):
    eng(captures=[("app1.txt", APP_PAGE)], fingerprint=FINGERPRINT_UNCAPTURED)
    r = EI.stale_fingerprint(SLUG)
    assert r["stale"] == {"APPLICATION": ["app1.txt"]}
    ok, msg = RG.check_fingerprint_is_current(RG.build_context(SLUG))
    assert ok is False
    assert "STALE" in msg and "about the file, not the target" in msg


def test_a_fingerprint_with_its_example_recorded_is_current(eng):
    eng(captures=[("app1.txt", APP_PAGE)], fingerprint=FINGERPRINT_CAPTURED)
    assert EI.stale_fingerprint(SLUG)["stale"] == {}
    ok, _msg = RG.check_fingerprint_is_current(RG.build_context(SLUG))
    assert ok is True


def test_a_proxy_page_never_counts_as_evidence_that_a_class_was_captured(eng):
    """Otherwise the two defects would cancel: the proxy page would 'refresh' the fingerprint."""
    page = BURP_PAGE.replace("</body>", "VIEW_ID AuthenticationFG</body>")
    eng(captures=[("p1.txt", page)], fingerprint=FINGERPRINT_UNCAPTURED)
    assert EI.stale_fingerprint(SLUG)["stale"] == {}


def test_a_partial_signature_match_does_not_count_as_a_capture(eng):
    """Same conservative rule as the classifier: every evaluable element, or it is not the class."""
    partial = APP_PAGE.replace("AuthenticationFG USER_PRINCIPAL", "nothing here")
    eng(captures=[("part.txt", partial)], fingerprint=FINGERPRINT_UNCAPTURED)
    assert EI.stale_fingerprint(SLUG)["stale"] == {}


# ----------------------------------------------------------- 3. out of engagement ---
def test_a_request_outside_the_declared_context_path_is_caught(eng):
    eng(captures=[("ok.txt", APP_PAGE), ("stray.txt", STRAY_POST)],
        fingerprint=FINGERPRINT_CAPTURED)
    r = EI.out_of_engagement(SLUG)
    assert r["declared"] == ["/appctx"]
    assert "/corpOTHER/AuthenticationController" in r["stray"]
    ok, msg = RG.check_within_engagement(RG.build_context(SLUG))
    assert ok is False
    assert "OUTSIDE the engagement's declared context path" in msg
    # A POST is called out separately: it is not a stray read.
    assert "State-changing methods" in msg


def test_a_stray_GET_is_still_blocked_but_not_called_state_changing(eng):
    stray_get = STRAY_POST.replace("POST ", "GET ", 1)
    eng(captures=[("stray.txt", stray_get)], fingerprint=FINGERPRINT_CAPTURED)
    ok, msg = RG.check_within_engagement(RG.build_context(SLUG))
    assert ok is False
    assert "State-changing methods" not in msg


def test_requests_within_the_declared_path_pass(eng):
    eng(captures=[("ok.txt", APP_PAGE)], fingerprint=FINGERPRINT_CAPTURED)
    ok, msg = RG.check_within_engagement(RG.build_context(SLUG))
    assert ok is True and "within /appctx" in msg


def test_a_sibling_of_the_declared_context_is_a_stray_not_a_prefix_match(eng):
    """`/appctxgw` starts with `/appctx` and is a different application.

    The stray this check was written from was exactly this shape. A prefix test caught it only
    because the two strings diverge at the sixth character; one named `/appctx-admin` would have
    sailed through. The comparison is by segment now, and this is the test that says so.
    """
    sibling = STRAY_POST.replace("/corpOTHER/AuthenticationController",
                                 "/appctxgw/AuthenticationController")
    eng(captures=[("ok.txt", APP_PAGE), ("sib.txt", sibling)], fingerprint=FINGERPRINT_CAPTURED)
    r = EI.out_of_engagement(SLUG)
    assert r["declared"] == ["/appctx"]
    assert "/appctxgw/AuthenticationController" in r["stray"],         "a sibling of the declared context must not be read as inside it"
    ok, msg = RG.check_within_engagement(RG.build_context(SLUG))
    assert ok is False and "OUTSIDE the engagement's declared context path" in msg


def test_a_matrix_parameter_on_the_context_is_not_a_stray(eng):
    """`/appctx;jsessionid=...` is the context with a session id, not a path below it."""
    jsess = APP_PAGE.replace("/appctx/AuthenticationController", "/appctx;jsessionid=9A1")
    eng(captures=[("j.txt", jsess)], fingerprint=FINGERPRINT_CAPTURED)
    assert EI.out_of_engagement(SLUG)["stray"] == {}


def test_the_host_root_is_not_treated_as_a_stray_path(eng):
    root = APP_PAGE.replace("https://t.example/appctx/AuthenticationController",
                            "https://t.example/")
    eng(captures=[("root.txt", root)], fingerprint=FINGERPRINT_CAPTURED)
    assert EI.out_of_engagement(SLUG)["stray"] == {}


def test_a_different_engagement_named_in_the_cell_is_not_read_as_permitted(eng):
    """The record says /otherctx is a DIFFERENT engagement; a backtick there must not permit it."""
    eng(captures=[], fingerprint=FINGERPRINT_CAPTURED,
        context_path="`/appctx` (this engagement). "
                     "**`/otherctx` is a DIFFERENT engagement, out of scope**")
    assert EI.out_of_engagement(SLUG)["declared"] == ["/appctx"]


def test_no_declared_context_path_is_NA_rather_than_a_pass(eng):
    eng(captures=[("stray.txt", STRAY_POST)], fingerprint=FINGERPRINT_CAPTURED,
        context_path="*not yet established*")
    ok, msg = RG.check_within_engagement(RG.build_context(SLUG))
    assert ok is None, "nothing to compare against is not the same as compliant"
    assert "declares no context path" in msg


# ------------------------------------------------------------------- the real data ---
@pytest.mark.skipif(engagement_path("revalidation", "evidence") is None, reason=NO_ENGAGEMENT)
def test_all_three_fire_on_the_real_engagement():
    """The defects these checks were written from are still on disk; they must still be caught.

    If this ever starts passing it is because the engagement was cleaned up - which is the point -
    and the assertion should then be inverted deliberately rather than deleted.
    """
    r = EI.report(live_engagement_slug())
    assert len(r["proxy_answers"]["captures"]) >= 2
    assert "vuln-0002-cleartext.json" in r["proxy_answers"]["cited_by"]
    assert "APPLICATION" in r["stale_fingerprint"]["stale"]

    # Asserted by SHAPE, not by the client's own paths: the engagement is embargoed and its
    # context strings do not belong in this repo. The shape is the finding anyway - a request
    # to a SIBLING of the declared context, which is what a prefix comparison cannot see.
    oe = r["out_of_engagement"]
    (declared,) = oe["declared"]
    siblings = [path for path in oe["stray"]
                if path.startswith(declared.rstrip("/")) and not EI._within(path, declared)]
    assert siblings, ("a request to a sibling of the declared context {!r} is in this evidence "
                      "and must be reported; got {}").format(declared, sorted(oe["stray"]))
    methods = {h["method"] for hits in oe["stray"].values() for h in hits}
    assert "POST" in methods, "the failed-auth POST to a non-engagement context must be visible"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
