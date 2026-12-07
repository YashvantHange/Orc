#!/usr/bin/env python3
"""Shared test fixtures, and the one thing a public repo cannot hardcode: a client's name.

Four tests assert against a REAL engagement's artefacts on disk - the defects the revalidation
checks were written from. Those assertions are the only proof the checks still fire on the data
that produced them, so they must not go quiet.

A client engagement is embargoed material (see .gitignore): its slug, its host and its context
path never enter this repo. So the slug is named outside it, in this order:

  1. REVAL_ENGAGEMENT_SLUG in the environment - an explicit choice always wins;
  2. work/.reval-test-slug, one line, gitignored - the persistent local answer;
  3. otherwise the single directory under work/ that holds revalidation/claims.json.

Step 3 insists on exactly one on purpose. These tests assert engagement-SPECIFIC content (a named
capture file, a named cookie), so auto-picking from several would not pass wrongly - it would fail
wrongly, which is worse than skipping. With no answer the guards skip and say so.
"""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: Why a real-data test skipped, so a skip is never silent about which case it hit.
NO_ENGAGEMENT = ("no local revalidation engagement named (set REVAL_ENGAGEMENT_SLUG or write the "
                 "slug to work/.reval-test-slug)")


def live_engagement_slug() -> str | None:
    """The slug of the local engagement under test, or None. Never raises: it gates skipifs."""
    env = (os.environ.get("REVAL_ENGAGEMENT_SLUG") or "").strip()
    if env:
        return env if (ROOT / "work" / env).is_dir() else None
    work = ROOT / "work"
    if not work.is_dir():
        return None
    pointer = work / ".reval-test-slug"
    if pointer.is_file():
        named = pointer.read_text(encoding="utf-8").strip().splitlines()
        slug = named[0].strip() if named else ""
        if slug and (work / slug).is_dir():
            return slug
        return None
    found = [d.name for d in sorted(work.iterdir())
             if d.is_dir() and (d / "revalidation" / "claims.json").is_file()]
    return found[0] if len(found) == 1 else None


def engagement_path(*parts: str) -> Path | None:
    """`work/<slug>/<parts...>` for the local engagement, if it exists. None otherwise."""
    slug = live_engagement_slug()
    if not slug:
        return None
    p = ROOT.joinpath("work", slug, *parts)
    return p if p.exists() else None
