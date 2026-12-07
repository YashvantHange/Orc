#!/usr/bin/env python3
"""revalidation/consensus.py — make agreement DATA instead of something a session remembers.

Before this, the lane's two-pass verification had no durable record. The orchestrator compared pass
A and pass B in-session and the only trace left behind was the pair of per-claim files; whether
anyone actually compared them, and what the comparison said, survived only as prose. All three of
the lane's own documents say so plainly - "Nothing stops a session from writing a verdict with one
pass."

So this writes `state/revalidation/<ENG>/consensus.json`, in which:

  * a claim with one pass is visibly a claim with one pass, and is never counted as verdicted
  * agreement is on the CONCLUSION - verdict, basis, and the relevant per-component outcome - and
    never on the prose, because differing wording between two independent passes is expected
  * a disagreement is a CONFLICT that carries BOTH positions verbatim. There is no resolution
    field for an agent to fill in: "A disagreement is never averaged away." It stops that claim and
    goes to the operator.
  * the frozen hashes from both passes are compared with each other, because if the evidence moved
    between the passes the comparison is void - which is a different thing from a disagreement.

This module compares. It does not adjudicate, and it cannot resolve a CONFLICT.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "revalidation"))

try:
    from . import schema as S
except ImportError:                                    # running as a script
    import schema as S                                 # type: ignore

AGREE = "AGREE"
CONFLICT = "CONFLICT"
ONE_PASS = "ONE_PASS"
NO_PASS = "NO_PASS"
VOID = "VOID_EVIDENCE_MOVED"
MALFORMED = "MALFORMED"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(p: Path) -> str:
    if not p.is_file():
        return ""
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def state_dir(slug: str) -> Path:
    return ROOT / "state" / "revalidation" / slug


def claims_path(slug: str) -> Path:
    return ROOT / "work" / slug / "revalidation" / "claims.json"


def consensus_path(slug: str) -> Path:
    return state_dir(slug) / "consensus.json"


def load_claims(slug: str) -> tuple[dict, list]:
    p = claims_path(slug)
    if not p.is_file():
        return {}, []
    doc = json.loads(p.read_text(encoding="utf-8"))
    return doc, (doc.get("claims") or [])


def _load(p: Path) -> tuple[dict | None, str]:
    if not p.is_file():
        return None, "missing"
    try:
        return json.loads(p.read_text(encoding="utf-8")), ""
    except json.JSONDecodeError as e:
        return None, f"not valid JSON: {e}"


def conclusion(rec: dict) -> dict:
    """The part that must match. Prose is excluded on purpose."""
    return {k: rec.get(k, "") for k in S.CONCLUSION_FIELDS}


def compare(slug: str) -> dict:
    """Build the consensus record. Never raises on bad input: it reports it."""
    cdoc, claims = load_claims(slug)
    sd = state_dir(slug)
    claims_sha = sha256_file(claims_path(slug))

    rows: list[dict] = []
    for c in claims:
        cid = str(c.get("claim_id") or "")
        if not cid:
            continue
        a, aerr = _load(sd / S.verdict_filename(cid, "a"))
        b, berr = _load(sd / S.verdict_filename(cid, "b"))

        row = {"claim_id": cid, "component": c.get("component", ""),
               "finding_id": c.get("finding_id", ""),
               "passes_present": [w for w, r in (("a", a), ("b", b)) if r is not None],
               "state": "", "detail": ""}

        if a is None and b is None:
            row["state"] = NO_PASS
            row["detail"] = f"no verdict file for {cid} (a: {aerr}, b: {berr})"
            rows.append(row)
            continue
        if a is None or b is None:
            row["state"] = ONE_PASS
            row["detail"] = (f"only pass {'b' if a is None else 'a'} exists "
                             f"(other: {aerr or berr}). An assertion with one pass is never "
                             "tallied as verdicted.")
            rows.append(row)
            continue

        # Form first. A malformed verdict is not a position in a disagreement.
        aprob = S.validate_verdict(a, claim=c)
        bprob = S.validate_verdict(b, claim=c)
        if aprob or bprob:
            row["state"] = MALFORMED
            row["detail"] = "a verdict file is not well-formed, so no comparison was attempted"
            row["problems"] = {"a": aprob, "b": bprob}
            rows.append(row)
            continue

        # Two files written by the same agent are not two passes. This is the check that stops a
        # manufactured consensus, and it is the cheapest one here.
        aag, bag = str(a.get("agent", "")), str(b.get("agent", ""))
        if aag and bag and aag == bag:
            row["state"] = CONFLICT
            row["detail"] = (f"both passes name the same agent ({aag}). Two files by one agent are "
                             "one pass: the second pass exists to catch the reasoning error the "
                             "first would not catch alone.")
            row["positions"] = {"a": conclusion(a), "b": conclusion(b)}
            rows.append(row)
            continue

        # Did the evidence move between the passes? That voids the comparison, and it is NOT a
        # disagreement - reporting it as one would send the operator to arbitrate a phantom.
        af, bf = (a.get("frozen") or {}), (b.get("frozen") or {})
        moved = {k: [af.get(k), bf.get(k)] for k in set(af) | set(bf)
                 if af.get(k) != bf.get(k)}
        if moved:
            row["state"] = VOID
            row["detail"] = ("the two passes name different evidence hashes, so they did not "
                             "judge the same bytes and the comparison is void")
            row["moved"] = moved
            rows.append(row)
            continue
        if claims_sha and af.get("claims_sha256") and af["claims_sha256"] != claims_sha:
            row["state"] = VOID
            row["detail"] = ("claims.json has changed since both passes ran "
                             f"(frozen {af['claims_sha256'][:12]}, now {claims_sha[:12]})")
            rows.append(row)
            continue

        ca, cb = conclusion(a), conclusion(b)
        if ca == cb:
            row["state"] = AGREE
            row["conclusion"] = ca
            row["basis"] = ca.get("basis", "")
            row["verdict"] = ca.get("verdict", "")
            row["outcome"] = ca.get("outcome", "")
            aa = set(a.get("anchors") or [])
            ab = set(b.get("anchors") or [])
            row["anchors"] = sorted(aa | ab)
            row["agents"] = [aag, bag]

            # Matching three enum fields is not the same thing as two people agreeing, and this is
            # the limit of what a script can establish. `conclusion()` compares verdict, basis and
            # outcome because the doctrine says agreement is on the conclusion and not the prose -
            # but that doctrine assumes a reader. With a gate resting on it, exact dict equality
            # will stamp AGREE on two passes whose `why` contradict each other outright, and the
            # deliverable then carries "two independent passes agreed" with nothing behind it.
            #
            # A script cannot read two explanations and tell whether they are the same argument.
            # So it does not try: it flags the agreements whose SHAPE is suspicious and hands them
            # to an agent. Judgement stays where judgement belongs.
            review = []
            if ca.get("basis") in ("PROVEN_LIVE", "PROVEN_FROM_ARTIFACT"):
                if not aa or not ab:
                    review.append("a proving basis where one pass cited no anchor at all - one of "
                                  "them did not open the evidence")
                elif not (aa & ab):
                    review.append("a proving basis reached from entirely DISJOINT anchors "
                                  f"(A {sorted(aa)} vs B {sorted(ab)}) - the same conclusion from "
                                  "different evidence may be two correct readings or two "
                                  "coincidences")
            wa = str(a.get("why") or "").strip()
            wb = str(b.get("why") or "").strip()
            if wa and wb and wa == wb:
                review.append("both passes gave byte-identical `why` text, which two independent "
                              "readings do not produce - check for contamination")
            if review:
                row["needs_agent_review"] = review
                row["why_texts"] = {"a": wa, "b": wb}
        else:
            row["state"] = CONFLICT
            row["detail"] = ("the two passes reached different conclusions. NOT averaged, NOT "
                             "resolved by the more confident pass: this claim stops and goes to "
                             "the operator with both positions and their evidence.")
            row["positions"] = {
                "a": dict(ca, agent=aag, why=a.get("why", ""), anchors=a.get("anchors") or []),
                "b": dict(cb, agent=bag, why=b.get("why", ""), anchors=b.get("anchors") or []),
            }
            row["differs_on"] = sorted(k for k in S.CONCLUSION_FIELDS if ca.get(k) != cb.get(k))
        rows.append(row)

    tally: dict[str, int] = {}
    for r in rows:
        tally[r["state"]] = tally.get(r["state"], 0) + 1

    return {
        "schema": "revalidation/consensus v1",
        "slug": slug,
        "built_at": _now(),
        "claims_file": str(claims_path(slug).relative_to(ROOT)) if claims_path(slug).is_file() else "",
        "claims_sha256": claims_sha,
        "claims_total": len(claims),
        "tally": tally,
        "verdicted": tally.get(AGREE, 0),
        "conflicts": [r["claim_id"] for r in rows if r["state"] == CONFLICT],
        # Agreements a script cannot vouch for. Not a CONFLICT - the conclusions DO match - but the
        # agreement's shape says an agent has to look before the deliverable rests on it.
        "needs_agent_review": [r["claim_id"] for r in rows if r.get("needs_agent_review")],
        "rows": rows,
        "rules": [
            "agreement is on the conclusion (verdict, basis, outcome), never on the prose",
            "a claim with one pass is never tallied as verdicted",
            "a CONFLICT is not averaged and has no resolution field - it goes to the operator",
            "two files by the same agent are one pass",
            "different frozen hashes void the comparison; that is not a disagreement",
            "a matching conclusion is not proof two readings agree: a script cannot compare two "
            "explanations, so suspicious agreements are flagged for an agent, not blessed",
        ],
    }


def write(slug: str) -> tuple[Path, dict]:
    doc = compare(slug)
    p = consensus_path(slug)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return p, doc


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python -m revalidation.consensus <slug>", file=sys.stderr)
        raise SystemExit(2)
    pth, d = write(sys.argv[1])
    print(json.dumps({k: v for k, v in d.items() if k != "rows"}, indent=2))
    print(f"wrote {pth}")
