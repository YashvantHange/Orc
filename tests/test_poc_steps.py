#!/usr/bin/env python3
"""
Regression tests for revalidation/poc_steps.py — which PoC steps get replayed by default.

Run:  .venv/Scripts/python.exe -m pytest tests/test_poc_steps.py -q

The standing default: a read-only step against an authorized host is RUN, not asked about. The
whole value of the classifier is that it is wrong in the safe direction - it would rather send a
step to the operator than send a POST to a bank on a default - and these tests pin both edges.

Two bugs are pinned here because both were found by running it on a real report and both pushed
read-only steps into the bucket that does NOT get run, which is the failure that costs an
engagement:

  * `authenticat\\w*` matched inside "unauthenticated", inverting the meaning. Six steps saying
    "send an unauthenticated GET" - the clearest read-only steps possible - were held for a
    decision.
  * "login page" is a noun. Fetching one spends no attempt, but `login` matched and five more
    steps were held.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from revalidation import poc_steps as P  # noqa: E402

from conftest import NO_ENGAGEMENT, engagement_path, live_engagement_slug  # noqa: E402


# --------------------------------------------------------- the dangerous direction ---
@pytest.mark.parametrize("text", [
    "Send a POST to the login page with a wrong password",
    "POST a corporate login (AuthenticationFG form) with an invalid password",
    "Submit the login form 10 times with an invalid password",
    "Repeat 25 times and observe no lockout",
    "Then send two POST requests to /appctx/AuthenticationController",
    "Register a new corporate user with CIF_ID set to a known value",
    "Trigger a password reset for the target identifier",
    "DELETE /api/v1/beneficiary/42",
])
def test_anything_that_spends_an_attempt_is_gated(text):
    """The direction that must never be wrong: a real attempt must not be called read-only."""
    r = P.classify_step(text)
    assert r["kind"] == P.STATE_CHANGING, f"{text!r} -> {r}"


def test_an_unsafe_method_wins_even_when_a_get_is_mentioned_first():
    r = P.classify_step("First GET / for cookies, then POST the login form")
    assert r["kind"] == P.STATE_CHANGING
    assert "POST" in r["why"]


# ------------------------------------------------------------------- read-only side ---
@pytest.mark.parametrize("text", [
    "First, perform a GET to / to obtain fresh AlteonP and bbb* cookies",
    "Step 1: GET the corporate registration page (call mode 53)",
    "Send an unauthenticated GET request to /appctx/AuthenticationController",
    "Unauthenticated. Send a GET request to the corporate login page",
    "The PoC requires no authentication: GET the login URL and read the headers",
    "HEAD the landing page and inspect the Set-Cookie header",
    "OPTIONS /appctx/ and record the allowed methods",
])
def test_a_safe_request_is_read_only_and_therefore_run_by_default(text):
    r = P.classify_step(text)
    assert r["kind"] == P.READ_ONLY, f"{text!r} -> {r}"


def test_negated_authentication_wording_does_not_make_a_step_look_like_an_attempt():
    """`authenticat\\w*` inside "unauthenticated" inverted the meaning and held six real steps."""
    for text in ("Send an unauthenticated GET to /x",
                 "non-authenticated GET of /x",
                 "GET /x without authentication",
                 "GET /x; requires no credentials",
                 "pre-auth GET of /x"):
        assert P.classify_step(text)["kind"] == P.READ_ONLY, text


def test_an_auth_noun_is_not_an_auth_action():
    """"login page" is a thing you fetch, not a login you perform."""
    for noun in ("login page", "login form", "sign-in screen", "registration page",
                 "authentication endpoint", "login URL"):
        r = P.classify_step(f"GET the {noun} and read the response headers")
        assert r["kind"] == P.READ_ONLY, f"{noun} -> {r}"


# ----------------------------------------------------------------- the other buckets ---
@pytest.mark.parametrize("text", [
    "Setup: no account or credentials needed; any browser or HTTP client.",
    "Prerequisites: none",
    "Compare the response lengths or check for the differing banner",
    "Confirm that the header is absent",
    "Expected result: the page renders without the banner",
])
def test_setup_and_analysis_steps_send_nothing(text):
    assert P.classify_step(text)["kind"] == P.NO_REQUEST


def test_a_step_with_no_method_is_unclear_rather_than_guessed():
    """A script guessing "probably a GET" is how a POST reaches a bank on a default."""
    r = P.classify_step("The response differs between the two identifiers")
    assert r["kind"] == P.UNCLEAR
    assert "no HTTP method named" in r["why"]


def test_an_endpoint_name_is_not_an_action():
    """`/appctx/AuthenticationController` names a thing; fetching it is not authenticating.

    Endpoint and parameter names in this domain are full of Login/Authentication/Register, and
    before this the clearest read-only step in the report was classified as spending an attempt.
    """
    for url in ("/appctx/AuthenticationController",
                "https://h/appctx/AccountRegistrationFG",
                "AuthenticationFG.LOGIN_FLAG=1"):
        r = P.classify_step(f"Send an unauthenticated GET to {url}")
        assert r["kind"] == P.READ_ONLY, f"{url} -> {r}"


def test_a_leading_step_label_does_not_change_the_classification():
    """"Step 3: Observe ..." and "Observe ..." must agree; only the label differs."""
    for prefix in ("", "Step 3: ", "Step 2 - ", "step 10. "):
        r = P.classify_step(prefix + "Observe the response and compare the lengths")
        assert r["kind"] == P.NO_REQUEST, f"{prefix!r} -> {r}"


def test_a_safe_method_alongside_an_attempt_goes_to_the_operator():
    r = P.classify_step("Step 2: Baseline GET of the login page, then log in with bad credentials")
    assert r["kind"] == P.UNCLEAR
    assert "decide whether this step is only the safe request" in r["why"]


def test_empty_text_is_unclear_not_no_request():
    assert P.classify_step("")["kind"] == P.UNCLEAR
    assert P.classify_step("   ")["kind"] == P.UNCLEAR


# ------------------------------------------------------------------------ the whole ---
def test_classify_all_sorts_a_claims_file(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "ROOT", tmp_path)
    rev = tmp_path / "work" / "_pstest" / "revalidation"
    rev.mkdir(parents=True)
    claims = [
        {"claim_id": "A-1", "component": "poc_step", "step_no": 1,
         "said": "Send an unauthenticated GET to /x"},
        {"claim_id": "A-2", "component": "poc_step", "step_no": 2,
         "said": "POST the login form with a wrong password"},
        {"claim_id": "A-3", "component": "poc_step", "step_no": 3,
         "said": "Setup: no account needed"},
        {"claim_id": "A-4", "component": "poc_step", "step_no": 4,
         "said": "The response differs between the two identifiers"},
        {"claim_id": "A-5", "component": "title", "said": "not a step"},
    ]
    (rev / "claims.json").write_text(json.dumps({"claims": claims}), encoding="utf-8")
    r = P.classify_all("_pstest")
    assert r["present"] and len(r["steps"]) == 4, "the non-step component must be ignored"
    assert r["must_be_run"] == ["A-1", "A-2"], "both read-only and state-changing run"
    assert r["read_only"] == ["A-1"] and r["state_changing"] == ["A-2"]
    assert r["gated"] == [], "nothing here exhausts a real identifier"
    assert r["operator_decides"] == ["A-4"]
    assert r["tally"] == {P.READ_ONLY: 1, P.STATE_CHANGING: 1, P.NO_REQUEST: 1, P.UNCLEAR: 1}


def test_a_missing_claims_file_is_reported_not_crashed(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "ROOT", tmp_path)
    assert P.classify_all("_nope") == {"present": False, "steps": []}


# -------------------------------------------------------------------- the real report ---
@pytest.mark.skipif(engagement_path("revalidation", "claims.json") is None,
                    reason=NO_ENGAGEMENT)
def test_the_real_report_sorts_sensibly():
    """A sanity band, not exact numbers - the report is data and may be re-transcribed.

    What must hold: some steps are replayable by default (otherwise the default is dead letter),
    the login POSTs are state-changing, and nothing read-only names an unsafe method.
    """
    r = P.classify_all(live_engagement_slug())
    assert r["present"]
    assert len(r["must_be_run"]) >= 10, "most of this report's steps are replayable"
    assert len(r["state_changing"]) >= 5, "the login POSTs are part of the PoC"
    assert len(r["read_only"]) >= 3
    for s in r["steps"]:
        if s["kind"] == P.READ_ONLY:
            assert not any(m in s["said"].upper() for m in ("POST ", "PUT ", "DELETE ")), \
                f"{s['claim_id']} is read-only but names an unsafe method: {s['said'][:70]}"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
