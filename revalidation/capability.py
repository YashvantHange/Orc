#!/usr/bin/env python3
"""revalidation/capability.py — "are our agents capable of this?", answered by measurement.

The question was asked directly, and the honest answer differs per agent and per machine, so it is
not a sentence to assert - it is a document to generate. This writes
`work/<slug>/revalidation/agent-capability.md` from what is actually present: the Burp environment
as detected, the Python packages that each ingest path needs, the files the engagement has produced
so far, and the gate's own verdict.

The test that this file is worth anything: **generate it with Burp closed and again with Burp
running, and the two must differ.** A capability document that reads the same whether or not the
tool exists is measuring nothing.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from burp import edition as BE, mcp_client as BM           # noqa: E402

try:
    from . import consensus as CS, gate as RG
except ImportError:                                        # running as a script
    sys.path.insert(0, str(ROOT / "revalidation"))
    import consensus as CS                                 # type: ignore
    import gate as RG                                      # type: ignore

# Each row: agent, the capability it needs, and a probe that returns (ok, detail).
# A probe never guesses: it imports the module, looks for the binary, or reads the file.
def _mod(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def _probe_pdf_text():
    ok = _mod("PyPDF2") or _mod("pypdf")
    return ok, "PyPDF2/pypdf present" if ok else "no PDF text extractor installed"


def _probe_pdf_render():
    ok = _mod("fitz") or _mod("pymupdf")
    return ok, ("PyMuPDF present" if ok else
                "PyMuPDF absent - a scanned PDF cannot be rasterised, so OCR has no input. "
                "Fall back to reading the PDF pages visually.")


def _probe_ocr():
    ok = _mod("pytesseract") and bool(shutil.which("tesseract"))
    if ok:
        return True, "pytesseract + tesseract binary present"
    why = []
    if not _mod("pytesseract"):
        why.append("pytesseract not installed")
    if not shutil.which("tesseract"):
        why.append("tesseract binary not on PATH")
    return False, ("; ".join(why) +
                   " - an image-only PDF cannot be transcribed mechanically; OCR output would "
                   "never be authoritative for `said` anyway")


def _probe_xlsx():
    ok = _mod("openpyxl")
    return ok, ("openpyxl present" if ok else
                "openpyxl absent - a spreadsheet report must still be photographed, which is the "
                "route that produced a transcription error last time")


def _probe_capture():
    ok = _mod("win32gui") and _mod("PIL")
    return ok, ("pywin32 + Pillow present" if ok else "pywin32/Pillow missing - no screenshots")


def _probe_hardened_xml():
    ok = _mod("defusedxml")
    return ok, ("defusedxml present" if ok else
                "defusedxml absent - a Burp export is untrusted input and parsing is REFUSED "
                "rather than falling back to the stdlib parser")


def _probe_cvss():
    try:
        sys.path.insert(0, str(ROOT / "reports"))
        import cvss
        return abs(cvss.score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")[0] - 7.5) < 1e-6, \
            "reports/cvss.py scores a known vector correctly"
    except Exception as e:
        return False, f"cvss unusable: {type(e).__name__}: {e}"


ROWS = [
    ("burp-operator", "detect the installed edition and tool list", None),
    ("burp-operator", "send a request through Burp and read it back", None),
    ("burp-operator", "parse a Burp export safely", _probe_hardened_xml),
    ("burp-operator", "capture a corroborating screenshot", _probe_capture),
    ("report-intake", "ingest a native-text PDF", _probe_pdf_text),
    ("report-intake", "ingest a scanned/image-only PDF", _probe_pdf_render),
    ("report-intake", "OCR an image-only page", _probe_ocr),
    ("report-intake", "ingest a spreadsheet workbook", _probe_xlsx),
    ("claim-validator", "re-derive a CVSS 3.1 vector", _probe_cvss),
    ("claim-adjudicator", "account for every supplied artefact", None),
    ("revalidation-orchestrator", "check the consensus mechanically", None),
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


class NoSuchEngagement(RuntimeError):
    pass


def build(slug: str, url: str = BM.DEFAULT_URL) -> tuple[Path, dict]:
    # Refuse an engagement that does not exist rather than creating one. Writing a capability
    # document into work/<typo>/ reports a measurement about nothing and leaves a directory that
    # looks like an engagement.
    if not (ROOT / "work" / slug).is_dir():
        raise NoSuchEngagement(
            f"no engagement at work/{slug} - open one with `hunt engagement {slug} --host ...` "
            "first. Not creating it: a capability document for a slug that does not exist is a "
            "measurement about nothing.")
    env = BE.resolve(url)
    mcp = env["mcp"]
    ready = mcp["state"] == BM.BurpState.READY
    tools = set(mcp.get("tools") or [])
    w = RG.work_dir(slug)

    # Engagement-state probes, so the document is about THIS engagement and not the machine alone.
    has_fp = (w / "response-classes.yml").is_file()
    has_claims = CS.claims_path(slug).is_file()
    has_missed = RG.missed_path(slug).is_file()
    gate_ok, gate_rep = (False, {})
    if has_claims:
        gate_ok, gate_rep = RG.run(slug, stage="verdicts")

    rows = []
    for agent, cap, probe in ROWS:
        if probe is not None:
            ok, detail = probe()
        elif cap.startswith("detect the installed"):
            ok, detail = ready, (f"edition {env['edition']} via {env['edition_basis'][:48]}"
                                 if ready else mcp["operator"])
        elif cap.startswith("send a request"):
            ok = ready and "send_http1_request" in tools
            detail = ("send_http1_request registered" if ok else
                      "Burp MCP unreachable - no send, no history, no Repeater" if not ready
                      else "send_http1_request is not registered")
        elif cap.startswith("account for every"):
            ok = has_missed
            detail = ("missed-findings.json present" if ok else
                      "missed-findings.json absent - the false-negative half of the job has no "
                      "record, and the gate blocks delivery without it")
        else:
            ok = has_claims
            detail = (f"claims.json present; gate says "
                      f"{gate_rep.get('verdict', '?')}" if has_claims else "no claims.json yet")
        rows.append({"agent": agent, "capability": cap, "ok": bool(ok), "detail": detail})

    doc = {"slug": slug, "generated_at": _now(), "burp": {
        "state": mcp["state"], "edition": env["edition"], "version": env["version"],
        "tools": len(tools)}, "rows": rows,
        "blocked": env["blocked_capabilities"],
        "engagement": {"fingerprint": has_fp, "claims": has_claims,
                       "missed_findings": has_missed,
                       "gate": gate_rep.get("verdict", "not run"),
                       "coverage": gate_rep.get("coverage", {})}}

    lines = [
        f"# Agent capability — {slug}",
        "",
        f"Generated {doc['generated_at']} by `revalidation/capability.py`. **Measured, not "
        "asserted**: every row below is a probe that imported the module, looked for the binary or "
        "read the file. Regenerate it per engagement — a capability document that reads the same "
        "whether or not the tool is installed is measuring nothing.",
        "",
        f"Burp: **{mcp['state']}**, edition **{env['edition']}** "
        f"{('v' + env['version']) if env['version'] else ''}, {len(tools)} MCP tool(s) registered.",
        "",
        "| Agent | Capability | | Detail |",
        "|---|---|---|---|",
    ]
    for r in rows:
        lines.append(f"| `{r['agent']}` | {r['capability']} | "
                     f"{'yes' if r['ok'] else '**NO**'} | {r['detail']} |")
    lines += ["", "## Blocked, with what would unblock it", ""]
    if doc["blocked"]:
        for b in doc["blocked"]:
            lines.append(f"- **{b['capability']}** — {b['why']}")
            lines.append(f"  - unblocked by: {b['unblocked_by']}")
            if b.get("claim_rule"):
                lines.append(f"  - claim rule: {b['claim_rule']}")
    else:
        lines.append("- nothing recorded as blocked")
    lines += [
        "",
        "## This engagement",
        "",
        "- response-class fingerprint: " + (
            "present" if has_fp else
            "**absent** — capture the edge-deny control first; nothing may be counted until it "
            "exists"),
        "- claims.json: " + ("present" if has_claims else "**absent** — run intake"),
        "- missed-findings.json: " + (
            "present" if has_missed else
            "**absent** — the false-negative half of the job has no record"),
        f"- gate (`--stage verdicts`): **{gate_rep.get('verdict', 'not run')}**"
        + (f", coverage {gate_rep.get('coverage')}" if gate_rep else ""),
        "",
        "## Two structural facts, so they are not rediscovered",
        "",
        "- **A subagent cannot spawn subagents.** The orchestrator drives the passes and the "
        "report lane from the main session.",
        "- **Subagents die.** A killed pass is labelled `NOT_TESTED`, never a verdict: an "
        "unadjudicated claim is not a clean one.",
    ]
    p = w / "agent-capability.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p, doc


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python -m revalidation.capability <slug>", file=sys.stderr)
        raise SystemExit(2)
    pth, d = build(sys.argv[1])
    nos = [r for r in d["rows"] if not r["ok"]]
    print(f"{len(d['rows']) - len(nos)}/{len(d['rows'])} capabilities present; "
          f"{len(nos)} missing")
    for r in nos:
        print(f"  NO  {r['agent']}: {r['capability']} — {r['detail'][:90]}")
    print(f"wrote {pth}")
