#!/usr/bin/env python3
"""
A context path is a segment, not a prefix.

Run:  .venv/Scripts/python.exe -m pytest tests/test_scope_boundary.py -q

Two places compared a request's path against the engagement's context path with a prefix test,
and a prefix test is wider than the thing it is supposed to pin down:

  * `revalidation/intake.py` wrote `^/appctx` into the scope file's `in_scope.paths`, which
    AUTHORIZES `/appctxgw` and `/appctx-admin` - on a banking host, different applications, and
    in one engagement record's own words a DIFFERENT engagement;
  * `revalidation/evidence_integrity.py` used `path.startswith(declared)`, so the same sibling
    would not have been reported as a stray request.

The second one is the uncomfortable part: the stray request that check was written from DID go
to a sibling of the declared context, and was caught only because the two happen to differ at
the sixth character. These tests remove the luck. Each is asserted from both sides - the context
and everything under it is permitted, every sibling is refused - because a boundary check only
ever seen to refuse is as untrustworthy as one only ever seen to permit.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
for _s in (ROOT, ROOT / "revalidation", ROOT / "dynamic"):
    sys.path.insert(0, str(_s))

from revalidation import evidence_integrity as EI, intake as IN  # noqa: E402

CTX = "/appctx"

INSIDE = [
    "/appctx",                      # the context itself
    "/appctx/",
    "/appctx/AuthenticationController",
    "/appctx/a/b/c",
    "/appctx;jsessionid=9A1",       # a matrix parameter is not a deeper segment
]

OUTSIDE = [
    "/",
    "/appctxgw/AuthenticationController",   # the real stray, as a sibling
    "/appctxgw",
    "/appctx-admin/",
    "/appctx2",
    "/appctxx",
    "/otherctx/AuthenticationController",   # the explicitly-different engagement
    "/somethingelse",
]


# ------------------------------------------------- the regex the scope file is written with ---
@pytest.mark.parametrize("path", INSIDE)
def test_the_context_and_everything_under_it_is_in_scope(path):
    assert re.search(IN.context_regex(CTX), path), f"{path} must be in scope"


@pytest.mark.parametrize("path", OUTSIDE)
def test_a_sibling_of_the_context_is_not_in_scope(path):
    assert not re.search(IN.context_regex(CTX), path), f"{path} must NOT be in scope"


def test_a_trailing_slash_in_the_record_does_not_change_the_boundary():
    assert IN.context_regex("/appctx/") == IN.context_regex("/appctx")


@pytest.mark.parametrize("empty", ["", "/", None])
def test_no_declared_context_falls_back_to_the_whole_host(empty):
    rx = IN.context_regex(empty)
    assert rx == "^/" and re.search(rx, "/anything")


# --------------------------------------------- the same regex, as the scope file carries it ---
def test_a_context_path_with_a_dot_still_loads_as_yaml():
    """`re.escape` emits `\\.`, which YAML refuses inside a DOUBLE-quoted scalar.

    The scope file is the authorization record. A file that cannot be parsed is not a stricter
    scope, it is no scope at all - `Scope.load` fails closed, and the engagement cannot run.
    """
    text = IN.scope_yaml(slug="_t", host="t.example", context_path="/app.do", attest="ok",
                         attestor="operator", client="Client", days=7, marker="m")
    doc = yaml.safe_load(text)                      # must not raise
    (pat,) = doc["in_scope"]["paths"]
    assert re.search(pat, "/app.do/Login")
    assert not re.search(pat, "/appXdo/Login"), "the dot must still be a literal dot"
    assert not re.search(pat, "/app.docs"), "and the boundary must still hold"


def test_the_written_scope_file_refuses_the_sibling_through_the_real_guard():
    """End to end: the emitted file, loaded by the scope guard, denies the sibling path."""
    import scope as S

    text = IN.scope_yaml(slug="_t", host="t.example", context_path=CTX, attest="ok",
                         attestor="operator", client="Client", days=7, marker="m")
    p = ROOT / "work" / "_scopeboundary" / "scope.yml"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    try:
        sc = S.Scope.load(p)
        assert sc.explain("GET", f"https://t.example{CTX}/AuthenticationController")["allowed"]
        bad = sc.explain("GET", "https://t.example/appctxgw/AuthenticationController")
        assert not bad["allowed"]
        assert bad["rule"] == "in_scope.paths", bad
    finally:
        p.unlink(missing_ok=True)
        try:
            p.parent.rmdir()
        except OSError:
            pass


# ---------------------------------------------- the evidence check's containment predicate ---
@pytest.mark.parametrize("path", INSIDE)
def test_within_accepts_the_context_and_below(path):
    assert EI._within(path, CTX) is True


@pytest.mark.parametrize("path", [p for p in OUTSIDE if p != "/"])
def test_within_refuses_every_sibling(path):
    assert EI._within(path, CTX) is False


def test_within_treats_no_declared_path_as_unbounded():
    assert EI._within("/anything", "/") is True
    assert EI._within("/anything", "") is True


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
