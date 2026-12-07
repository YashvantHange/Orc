#!/usr/bin/env python3
"""burp/edition.py — write down what Burp is actually installed and running, per engagement.

This module exists because of a specific failure: three agent/skill files and one memory file all
asserted that Burp here "cannot be driven from an agent loop", derived that from "Community has no
REST API", and were still asserting it after the MCP extension made it false. A hard-coded
capability table rots silently. A file derived from the installation does not.

So nothing downstream says "Community cannot do X". It reads
work/<slug>/revalidation/burp-environment.yml, which records what was observed, by which signal,
and - the part that matters - says INDETERMINATE when the signals disagree instead of picking one.

Signal strength, strongest first:

  1. the MCP tool list        the running build registered `get_scanner_issues` and the two
                              Collaborator tools, or it did not. This is behaviour, not a label.
  2. the install directory    a jar and a version from the filesystem/registry
  3. the user-config filename UserConfigCommunity.json existing means a Community build has run
                              here at some point. It does NOT mean the current install is Community
                              - a machine can have had both.

Signal 3 is deliberately recorded as weak. Reading it as authoritative is how you end up asserting
an edition for a product that was upgraded last week.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from . import mcp_client as _mcp
except ImportError:                                    # running as a script
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from burp import mcp_client as _mcp

ROOT = Path(__file__).resolve().parent.parent

COMMUNITY = "community"
PROFESSIONAL = "professional"
INDETERMINATE = "indeterminate"
UNKNOWN = "unknown"

# What each edition can actually do, keyed to the capability the pipeline asks about. Derived from
# the MCP tool list where possible rather than asserted; this map is only the fallback for the
# questions the tool list cannot answer (project files, Intruder speed), and every entry names why.
CAPABILITY_NOTES = {
    "mcp_send": "send_http1_request / send_http2_request - ungated, both editions",
    "mcp_history": "get_proxy_http_history - ungated, both editions",
    "mcp_repeater": "create_repeater_tab - ungated, and NOT approval-gated: it creates a tab "
                    "without a human click, unlike send",
    "mcp_intruder": "send_to_intruder is ungated, but Intruder itself is demo-throttled on "
                    "Community - the tool existing is not the capability existing",
    "scanner": "get_scanner_issues - Professional only; there is no scan output on Community and "
               "none may be implied",
    "collaborator": "generate_collaborator_payload / get_collaborator_interactions - Professional "
                    "only. No OAST on Community, so a blind/out-of-band class cannot be CONFIRMED, "
                    "only suspected. That needs our own callback host or a Professional licence.",
    "project_files": "Professional only. On Community nothing survives a restart, so evidence must "
                     "leave Burp immediately or be lost.",
    "screenshots": "neither edition: the MCP server exposes no screenshot tool and Montoya has no "
                   "UI-capture API. See tools/burp_capture.py.",
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ local install ---
def _registry_install() -> dict:
    """Windows uninstall registry. Note our own install records no edition word in DisplayName."""
    if platform.system() != "Windows":
        return {}
    try:
        import winreg
    except ImportError:
        return {}
    roots = ((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
             (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
    for hive, path in roots:
        try:
            key = winreg.OpenKey(hive, path)
        except OSError:
            continue
        with key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                try:
                    sub = winreg.EnumKey(key, i)
                    with winreg.OpenKey(key, sub) as k:
                        name = winreg.QueryValueEx(k, "DisplayName")[0]
                        if "burp" not in str(name).lower():
                            continue
                        out = {"display_name": name, "signal": "windows uninstall registry"}
                        for field, val in (("version", "DisplayVersion"),
                                           ("install_location", "InstallLocation")):
                            try:
                                out[field] = winreg.QueryValueEx(k, val)[0]
                            except OSError:
                                pass
                        return out
                except OSError:
                    continue
    return {}


def _user_config_signal() -> dict:
    """Weak signal. Presence of a Community user-config means a Community build ran here once."""
    base = Path(os.path.expanduser("~")) / "AppData" / "Roaming" / "BurpSuite"
    if not base.is_dir():
        base = Path(os.path.expanduser("~")) / ".BurpSuite"
    if not base.is_dir():
        return {}
    files = {p.name for p in base.iterdir() if p.is_file()}
    out = {"config_dir": str(base), "signal": "user-config filenames (WEAK)",
           "community_config_present": "UserConfigCommunity.json" in files,
           "generic_config_present": "UserConfig.json" in files}
    out["implies"] = COMMUNITY if out["community_config_present"] else UNKNOWN
    out["caveat"] = ("a config filename records what has run on this machine, not what is "
                     "installed now; an upgrade between editions leaves both")
    return out


def local_install() -> dict:
    reg = _registry_install()
    loc = reg.get("install_location") or ""
    jar = ""
    if loc:
        cand = Path(loc) / "burpsuite.jar"
        if cand.is_file():
            jar = str(cand)
    out = {"registry": reg, "jar": jar,
           "jar_bytes": (Path(jar).stat().st_size if jar else 0),
           "java": shutil.which("java") or "",
           "user_config": _user_config_signal()}
    # An install directory with a jar and a bundled jre is what makes a Montoya extension
    # buildable offline, which is the screenshot Path B in the plan. Record it, do not assume it.
    if loc:
        out["bundled_jre"] = (Path(loc) / "jre" / "bin").is_dir()
        out["bundled_browser"] = (Path(loc) / "burpbrowser").is_dir()
    return out


# ---------------------------------------------------------------------- resolve ---
def resolve(url: str = _mcp.DEFAULT_URL) -> dict:
    """Every signal, then a verdict that is allowed to be INDETERMINATE."""
    probe = _mcp.probe(url)
    inst = local_install()

    signals = []
    if probe["state"] == _mcp.BurpState.READY:
        signals.append({"name": "mcp_tool_list", "strength": "strong",
                        "implies": probe["edition_implied"],
                        "detail": f"{len(probe['tools'])} tools registered; "
                                  f"Professional-only present: "
                                  f"{probe['pro_tools_present'] or 'none'}"})
    uc = inst.get("user_config") or {}
    if uc.get("implies") and uc["implies"] != UNKNOWN:
        signals.append({"name": "user_config_filename", "strength": "weak",
                        "implies": uc["implies"], "detail": uc.get("caveat", "")})

    strong = [s["implies"] for s in signals
              if s["strength"] == "strong" and s["implies"] in (COMMUNITY, PROFESSIONAL)]
    weak = [s["implies"] for s in signals
            if s["strength"] == "weak" and s["implies"] in (COMMUNITY, PROFESSIONAL)]

    if strong:
        edition = strong[0] if len(set(strong)) == 1 else INDETERMINATE
        basis = "mcp_tool_list"
    elif weak:
        # No running Burp. A weak signal alone is reported as weak, never promoted.
        edition = weak[0] if len(set(weak)) == 1 else INDETERMINATE
        basis = "user_config_filename (WEAK - Burp was not running, so behaviour was not observed)"
    else:
        edition, basis = UNKNOWN, "no signal"

    if strong and weak and set(strong) != set(weak):
        basis += (f"; NOTE the weak signal says {weak[0]} and the running build says {strong[0]} "
                  "- the running build wins, and the disagreement is worth a look (upgrade?)")

    caps = dict(CAPABILITY_NOTES)
    return {
        "schema": "burp/environment v1",
        "observed_at": _now(),
        "host": platform.node(),
        "mcp": probe,
        "install": inst,
        "signals": signals,
        "edition": edition,
        "edition_basis": basis,
        "version": (inst.get("registry") or {}).get("version", ""),
        "capability_notes": caps,
        "blocked_capabilities": _blocked(edition, probe),
        "note": ("Derived per engagement. Do not restate a capability table from memory; read this "
                 "file. An UNKNOWN or INDETERMINATE edition is a reason to look at Burp, not a "
                 "reason to assume the smaller one."),
    }


def _blocked(edition: str, probe: dict) -> list[dict]:
    """What cannot be done here, each with what it costs and what would unblock it."""
    out = []
    if probe["state"] != _mcp.BurpState.READY:
        out.append({"capability": "everything via MCP", "why": probe.get("operator", probe["state"]),
                    "unblocked_by": "start Burp and load the MCP Server BApp"})
        return out
    names = set(probe.get("tools") or [])
    if "get_scanner_issues" not in names:
        out.append({"capability": "scanner issue list",
                    "why": "get_scanner_issues is not registered (Professional-only)",
                    "unblocked_by": "a Professional licence",
                    "claim_rule": "there is NO scan output in this mode and none may be implied"})
    if "generate_collaborator_payload" not in names:
        out.append({"capability": "out-of-band / blind confirmation (SSRF, XXE, blind SQLi)",
                    "why": "Collaborator tools are not registered (Professional-only)",
                    "unblocked_by": "a Professional licence, or our own callback listener on an "
                                    "internet-reachable host with a DNS name we control",
                    "claim_rule": "a blind class is NEEDS_EXTERNAL_SIGNAL - suspected, never "
                                  "CONFIRMED. Do not record it as CLEAR."})
    out.append({"capability": "Burp UI screenshots",
                "why": "no MCP tool and no Montoya UI-capture API exist, in either edition",
                "unblocked_by": "tools/burp_capture.py (in-repo)",
                "claim_rule": "a capture corroborates an anchor; it is never an anchor itself"})
    return out


# --------------------------------------------------------------------- write out ---
def _yaml_dump(obj, indent=0) -> str:
    """A tiny emitter so this module has no yaml dependency for writing. Read with yaml.safe_load."""
    pad = "  " * indent
    if isinstance(obj, dict):
        if not obj:
            return " {}\n"
        out = "\n" if indent else ""
        for k, v in obj.items():
            rendered = _yaml_dump(v, indent + 1)
            out += f"{pad}{k}:{rendered}" if rendered.startswith(("\n", " ")) else f"{pad}{k}: {rendered}"
        return out
    if isinstance(obj, list):
        if not obj:
            return " []\n"
        out = "\n" if indent else ""
        for item in obj:
            r = _yaml_dump(item, indent + 1).lstrip("\n")
            if isinstance(item, (dict, list)):
                first, _, rest = r.partition("\n")
                out += f"{pad}- {first.strip()}\n" + (rest if rest else "")
            else:
                out += f"{pad}- {r.strip()}\n"
        return out
    if isinstance(obj, bool):
        return f" {str(obj).lower()}\n"
    if obj is None:
        return " \n"
    s = str(obj)
    if s == "" or any(c in s for c in ":#\n'\"") or s.strip() != s:
        return " " + json.dumps(s) + "\n"
    return f" {s}\n"


def env_path(slug: str) -> Path:
    return ROOT / "work" / slug / "revalidation" / "burp-environment.yml"


def write(slug: str, url: str = _mcp.DEFAULT_URL) -> tuple[Path, dict]:
    data = resolve(url)
    p = env_path(slug)
    p.parent.mkdir(parents=True, exist_ok=True)
    header = ("# Burp environment - DERIVED, not recited. Written by burp/edition.py.\n"
              "# Read this instead of restating a capability table: the table in prose was wrong\n"
              "# for months because Community gained an automation surface and nobody re-read it.\n")
    p.write_text(header + _yaml_dump(data).lstrip("\n"), encoding="utf-8")
    return p, data


if __name__ == "__main__":
    print(json.dumps(resolve(), indent=2))
