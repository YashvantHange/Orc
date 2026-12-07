#!/usr/bin/env python3
"""
Every agent must be reachable from the orchestrator.

An agent file that nothing dispatches is dead weight that reads as capability: the roster shows it,
`hunt agents` lists it, and it never runs. Four were found this way - target-aimer, dynamic-prover,
chain-analyzer and report-corrector - all present, all documented, none dispatched.

That is the same defect shape as a matrix row in neither TARGETING nor MANUAL_ROWS, and as the CLEAR
fallthrough: a thing that looks covered and cannot fire. It was found by chance, so it gets a test.
"""
from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
AGENTS = ROOT / ".claude" / "agents"
ORCHESTRATOR = AGENTS / "sec-orchestrator.md"


def agent_names() -> list:
    return sorted(f.stem for f in AGENTS.glob("*.md") if f.stem != "sec-orchestrator")


def test_there_are_agents_to_check():
    assert len(agent_names()) > 10, "agent discovery is broken; the rest of this file proves nothing"


@pytest.mark.parametrize("name", agent_names())
def test_every_agent_is_dispatched_by_the_orchestrator(name):
    text = ORCHESTRATOR.read_text(encoding="utf-8")
    assert name in text, (
        f"{name} exists but sec-orchestrator never names it, so it is never tasked. Either wire it "
        f"into the dispatch flow at the point it belongs, or delete it - an agent nothing dispatches "
        f"reads as capability the pipeline does not have.")


def test_the_orchestrator_is_not_dispatching_agents_that_do_not_exist():
    """The inverse: a dispatch line naming a deleted agent fails at run time, not review time."""
    text = ORCHESTRATOR.read_text(encoding="utf-8")
    known = set(agent_names()) | {"sec-orchestrator"}
    import re
    # Negative lookarounds for [-\w] rather than \b: a hyphen IS a word boundary, so a plain \b
    # match picked "crypto-hunter" out of "authn-crypto-hunter" and reported six phantom agents.
    referenced = set(re.findall(
        r"(?<![-\w])([a-z]+(?:-[a-z]+)*-(?:hunter|aimer|prover|analyzer|writer|auditor|"
        r"editor|corrector))(?![-\w])", text))
    missing = referenced - known
    assert not missing, f"sec-orchestrator dispatches agents that do not exist: {sorted(missing)}"


REVALIDATION_ORCH = AGENTS / "revalidation-orchestrator.md"
COMMANDS = ROOT / ".claude" / "commands"


def _handoff_block() -> str:
    """The paragraph in sec-orchestrator that hands the revalidation lane AWAY.

    Being named there is a mention, not a dispatch - it literally says "this is the wrong
    orchestrator. Hand it back".
    """
    import re
    text = ORCHESTRATOR.read_text(encoding="utf-8")
    m = re.search(r"### A fourth kind exists and it is NOT yours.*?(?=\n## |\n### |\Z)", text, re.S)
    return m.group(0) if m else ""


def _dispatchers() -> dict:
    out = {"sec-orchestrator": ORCHESTRATOR.read_text(encoding="utf-8")}
    if REVALIDATION_ORCH.is_file():
        out["revalidation-orchestrator"] = REVALIDATION_ORCH.read_text(encoding="utf-8")
    for c in COMMANDS.glob("*.md"):
        out[f"command:{c.stem}"] = c.read_text(encoding="utf-8")
    return out


@pytest.mark.parametrize("name", agent_names())
def test_every_agent_has_a_REAL_dispatcher(name):
    """The stronger form of the test above, and the reason it was needed.

    `test_every_agent_is_dispatched_by_the_orchestrator` asserts the agent's name appears in
    sec-orchestrator.md. Measured: SEVEN agents satisfied that only by being named in the
    "A fourth kind exists and it is NOT yours" hand-off paragraph - burp-operator,
    claim-validator, claim-adjudicator, report-intake, format-transcriber, engagement-scout and
    revalidation-orchestrator itself. Their real dispatcher is revalidation-orchestrator.md, which
    the old test never opened. So for the whole revalidation lane the check passed on a sentence
    that says "do not use these", and if that orchestrator stopped dispatching claim-validator
    tomorrow nothing would fail.

    That is the vacuous-pass shape this repo keeps paying for: a check whose input does not
    establish what its name claims. So: an agent needs a mention in some dispatcher that is NOT
    purely the hand-off block.
    """
    if name == "revalidation-orchestrator":
        # Dispatched by its own slash command rather than by an orchestrator.
        assert any(name in t for k, t in _dispatchers().items() if k.startswith("command:")), \
            f"{name} is dispatched by no command"
        return
    handoff = _handoff_block()
    real = []
    for who, text in _dispatchers().items():
        if name not in text:
            continue
        if who == "sec-orchestrator" and handoff and text.count(name) == handoff.count(name):
            continue          # named ONLY where the lane is handed away
        real.append(who)
    assert real, (
        f"{name} has no real dispatcher. It is named in sec-orchestrator.md only inside the "
        f"'NOT yours' hand-off paragraph, which is a mention and not a dispatch, and no other "
        f"orchestrator or command names it. Wire it where it belongs, or delete it.")


def test_the_handoff_paragraph_still_exists():
    """If the hand-off block is renamed, the test above silently weakens to the old one."""
    assert _handoff_block(), (
        "the 'A fourth kind exists and it is NOT yours' block was not found in "
        "sec-orchestrator.md. test_every_agent_has_a_REAL_dispatcher subtracts that block to tell "
        "a mention from a dispatch; without it the check quietly reverts to the weaker one.")


def test_new_agents_appear_on_the_run_board():
    """The board is how the user sees the fleet; an agent absent from it runs invisibly."""
    board = (ROOT / ".claude" / "skills" / "run-board" / "SKILL.md").read_text(encoding="utf-8")
    for name in ("target-aimer", "dynamic-prover", "chain-analyzer"):
        assert name in board, f"{name} is dispatched but never shown on the run board"
