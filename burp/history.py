#!/usr/bin/env python3
"""burp/history.py — get evidence back out of Burp, and bind each item to what caused it.

Two inbound routes, one outbound artefact.

INBOUND
  live      `get_proxy_http_history` over MCP (ungated on Community, but approval-gated by
            default, so a stall here means a human has to click - see mcp_client)
  export    Proxy -> HTTP history -> select -> right-click -> "Save items", with
            *base64-encode requests and responses* ticked. This is the only route on Community
            that survives a restart, because Community has no project files.

A Burp export is UNTRUSTED INPUT. It embeds responses captured from the target, so it is parsed
with defusedxml and never the stdlib default. An export carrying a DTD or an entity declaration is
not a parsing inconvenience, it is a finding about the evidence, and it is recorded as one rather
than worked around.

OUTBOUND
  `work/<slug>/revalidation/burp-items.json` - one record per item, each classified against the
  engagement's response-class fingerprint and joined to the transcript id that produced it.

THE JOIN is the point of the module. `PROVEN_LIVE` requires "a transcript T##### id or a named Burp
item", and until now nothing could produce the latter. Two join strengths, and they are not
interchangeable:

  strong   the X-Research-Id header the scoped session stamped on the request (opt-in; see
           dynamic/scope.py ScopedSession.correlate)
  weak     timestamp window + method + path + body sha256, used when the header was deliberately
           omitted for a literal PoC replay

A weak join is recorded as weak. A record with no join at all is `unjoined` and may not be cited as
`PROVEN_LIVE` - an unanchored item is one nobody can re-walk.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:
    from defusedxml import ElementTree as _SafeET
    from defusedxml.common import DefusedXmlException
    _HARDENED = True
except ImportError:                                    # pragma: no cover
    _SafeET = None
    DefusedXmlException = Exception
    _HARDENED = False

try:
    from . import mcp_client as _mcp
except ImportError:                                    # running as a script
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from burp import mcp_client as _mcp

ROOT = Path(__file__).resolve().parent.parent

# Markers that make an export a finding rather than a file. Checked on the raw bytes before any
# parser sees them, because the point is to NOTICE them, not merely to survive them.
_XML_DANGER = (
    (re.compile(rb"<!DOCTYPE", re.I), "DOCTYPE declaration"),
    (re.compile(rb"<!ENTITY", re.I), "ENTITY declaration"),
    (re.compile(rb"SYSTEM\s+[\"']", re.I), "SYSTEM external identifier"),
    (re.compile(rb"PUBLIC\s+[\"']", re.I), "PUBLIC external identifier"),
)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _sha(s) -> str:
    if isinstance(s, str):
        s = s.encode("utf-8", "replace")
    return hashlib.sha256(s or b"").hexdigest()


class ExportRefused(RuntimeError):
    """The export itself is reportable. Raised instead of silently parsing around it."""


@dataclass
class Item:
    index: int
    method: str = ""
    url: str = ""
    path: str = ""
    status: str = ""
    length: int = 0
    request: str = ""
    response: str = ""
    time: str = ""
    research_id: str = ""         # from the X-Research-Id header, if it was stamped
    source: str = "export"
    join: str = "unjoined"        # strong | weak | unjoined
    transcript_id: str = ""
    response_class: str = "UNKNOWN"
    counts_as_application: bool = False
    classified_by: list = field(default_factory=list)

    def body_sha256(self) -> str:
        # The request body is everything after the blank line that ends the headers.
        parts = re.split(r"\r?\n\r?\n", self.request, maxsplit=1)
        return _sha(parts[1] if len(parts) > 1 else "")

    def as_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k not in ("request", "response")}
        d["request_sha256"] = _sha(self.request)
        d["response_sha256"] = _sha(self.response)
        d["request_bytes"] = len(self.request or "")
        d["response_bytes"] = len(self.response or "")
        d["anchorable"] = self.join in ("strong", "weak") and bool(self.transcript_id)
        return d


# ------------------------------------------------------------------ export route ---
def _b64(text: str) -> str:
    try:
        return base64.b64decode(text or "", validate=False).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return text or ""


def parse_export(path: str | Path) -> list[Item]:
    """Parse a Burp 'Save items' XML export. Refuses, loudly, on a dangerous document."""
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as e:
        # A path problem is still a refusal to parse, not a crash. The caller's contract is
        # "ExportRefused or items", and leaking an OSError broke it for the commonest mistake.
        raise ExportRefused(f"cannot read {p}: {type(e).__name__}: {e}") from None

    found = [why for rx, why in _XML_DANGER if rx.search(raw)]
    if found:
        raise ExportRefused(
            f"{p.name} contains {', '.join(found)}. A Burp export embeds responses captured from "
            "the target, so this is attacker-influenced content and the declaration is itself "
            "worth recording as a finding about the evidence. Not parsed. Do not 'just allow' it: "
            "re-export, or treat the file as hostile and read it by hand.")
    if not _HARDENED:
        raise ExportRefused(
            "defusedxml is unavailable, and a Burp export is untrusted input. Refusing to parse "
            "with the stdlib default parser. Install defusedxml.")

    try:
        root = _SafeET.fromstring(raw)
    except DefusedXmlException as e:
        raise ExportRefused(f"{p.name} was refused by the hardened parser: {e}") from None
    except Exception as e:                             # malformed, not malicious
        raise ExportRefused(f"{p.name} is not parseable XML: {type(e).__name__}: {e}") from None

    items: list[Item] = []
    for i, node in enumerate(root.findall(".//item"), start=1):
        def txt(tag: str) -> str:
            el = node.find(tag)
            return (el.text or "") if el is not None else ""

        def maybe_b64(tag: str) -> str:
            el = node.find(tag)
            if el is None:
                return ""
            body = el.text or ""
            return _b64(body) if (el.get("base64") or "").lower() == "true" else body

        it = Item(index=i, method=txt("method").strip(), url=txt("url").strip(),
                  path=txt("path").strip(), status=txt("status").strip(),
                  time=txt("time").strip(), source="export",
                  request=maybe_b64("request"), response=maybe_b64("response"))
        try:
            it.length = int((txt("responselength") or "0").strip() or 0)
        except ValueError:
            it.length = len(it.response or "")
        if not it.length:
            it.length = len(it.response or "")
        m = re.search(r"(?im)^X-Research-Id:[ \t]*(\S+)", it.request or "")
        if m:
            it.research_id = m.group(1).strip()
        items.append(it)
    return items


# -------------------------------------------------------------------- live route ---
def fetch_live(count: int = 100, offset: int = 0, url: str = _mcp.DEFAULT_URL) -> list[Item]:
    """Pull recent proxy history over MCP. Approval-gated: a stall is a person, not the network."""
    client = _mcp.BurpMCP(url)
    res = client.call("get_proxy_http_history", {"count": count, "offset": offset})
    if not res.ok:
        raise RuntimeError(f"get_proxy_http_history failed: {res.error}")
    return _items_from_live(res.content)


def _items_from_live(payload) -> list[Item]:
    """The tool returns text. Accept JSON if it gives JSON, else keep the text verbatim.

    Deliberately conservative: an unparsed blob is recorded as one item with the raw text rather
    than regex-guessed into fields that would then be cited as evidence.
    """
    if isinstance(payload, (list, dict)):
        data = payload
    else:
        try:
            data = json.loads(payload)
        except (TypeError, json.JSONDecodeError):
            return [Item(index=1, source="live", request="", response=str(payload or ""),
                         response_class="UNKNOWN")]
    rows = data if isinstance(data, list) else (data.get("items") or data.get("history") or [])
    out = []
    for i, r in enumerate(rows, start=1):
        if not isinstance(r, dict):
            continue
        req = str(r.get("request") or "")
        it = Item(index=i, source="live",
                  method=str(r.get("method") or ""), url=str(r.get("url") or ""),
                  path=str(r.get("path") or ""), status=str(r.get("status") or r.get("statusCode") or ""),
                  time=str(r.get("time") or r.get("timestamp") or ""),
                  request=req, response=str(r.get("response") or ""))
        it.length = len(it.response)
        m = re.search(r"(?im)^X-Research-Id:[ \t]*(\S+)", req)
        if m:
            it.research_id = m.group(1).strip()
        out.append(it)
    return out


# ----------------------------------------------------------------- classification ---
# Signature keys `classify` actually evaluates. Anything else in a fingerprint is reported as
# unevaluated so a partial match is never mistaken for a full one.
_SUPPORTED_SIG_KEYS = frozenset({"body_contains", "headers_present", "headers_absent",
                                 "header_equals", "header_isfatal"})


def _load_classes(slug: str) -> dict:
    p = ROOT / "work" / slug / "revalidation" / "response-classes.yml"
    if not p.is_file():
        return {}
    try:
        import yaml
        return yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}


# The proxy's OWN answer, which is never the target's. Built in rather than left to a per-target
# signature, because the failure mode is universal, silent, and already happened: in this
# engagement two responses were recorded as `status: 200` from the bank over cleartext HTTP with
# `alteonp: false` - and the bytes are `<html><head><title>Burp Suite</title>`, Burp's own
# "Failed to connect" page. That reading supported the exact opposite of the truth about the
# finding it was gathered for.
#
# A per-engagement fingerprint cannot be relied on to catch this: the operator writes it by looking
# at the target's classes, and the proxy's page is not one of them. So it is checked first, before
# any class match, and it can never be counted.
_PROXY_ANSWER = (
    (re.compile(rb"<title>\s*Burp Suite\s*</title>", re.I), "Burp Suite error page"),
    (re.compile(rb"Failed to connect to ", re.I), "Burp 'Failed to connect' body"),
    (re.compile(rb"Burp Suite Professional|Burp Suite Community", re.I), "Burp chrome in the body"),
    (re.compile(rb"ZAP Error|OWASP ZAP", re.I), "ZAP's own page"),
    (re.compile(rb"mitmproxy", re.I), "mitmproxy's own page"),
)
PROXY_ERROR = "PROXY_ERROR"


def _proxy_answer(response: str) -> str:
    raw = (response or "").encode("utf-8", "replace")
    for rx, why in _PROXY_ANSWER:
        if rx.search(raw):
            return why
    return ""


def classify(items: list[Item], slug: str) -> tuple[list[Item], dict]:
    """Classify by body and headers against THIS engagement's fingerprint. Never by status code.

    The trap this exists for is recorded in the live engagement's own fingerprint: the generic
    application error page also carries an X-ORACLE-DMS-ECID, so a liveness check keyed on ECID
    alone counted thirteen rejected requests as successful application responses. The
    discriminator there is an isFatal header. So the signatures come from the file, per
    engagement, and the file's own `counts_as_application_response` flag decides what may be
    counted - this function does not re-derive a signature or carry one over from another target.
    """
    spec = _load_classes(slug)
    classes = (spec.get("classes") or {}) if isinstance(spec, dict) else {}
    meta = {"fingerprint_present": bool(classes), "classes": sorted(classes),
            "unclassified": 0, "application_responses": 0}

    # A signature key this function cannot evaluate makes every match on that class LOOSER than the
    # fingerprint specifies - which is a silent false positive in the direction that matters. So
    # unevaluated keys are counted and reported rather than skipped quietly. The live
    # engagement's fingerprint carries header_connection and set_cookie_count, neither of which
    # is implemented here.
    unevaluated: dict[str, list] = {}
    for name, c in classes.items():
        if not isinstance(c, dict):
            continue
        extra = sorted(set((c.get("signatures") or {})) - _SUPPORTED_SIG_KEYS)
        if extra:
            unevaluated[name] = extra
    if unevaluated:
        meta["unevaluated_signature_keys"] = unevaluated
        meta["unevaluated_warning"] = (
            "these signature keys are not implemented by the classifier, so a match on those "
            "classes is weaker than the fingerprint specifies - treat such a class as a candidate "
            "and confirm by hand before counting it")
    if not classes:
        meta["warning"] = ("no response-classes.yml for this engagement: nothing may be counted "
                           "yet. Capture the edge-deny control FIRST.")
        return items, meta

    proxy_answers = 0
    for it in items:
        head, _, _ = (it.response or "").partition("\r\n\r\n")
        blob = it.response or ""

        # FIRST, before any class signature: is this the proxy talking rather than the target?
        # An HTTP 200 carrying Burp's own error page is not a 200 from the host.
        pa = _proxy_answer(blob)
        if pa:
            it.response_class = PROXY_ERROR
            it.classified_by = [f"proxy's own answer: {pa}"]
            it.counts_as_application = False
            proxy_answers += 1
            continue

        best, why = "UNKNOWN", []
        for name, c in classes.items():
            if not isinstance(c, dict):
                continue
            sig = c.get("signatures") or {}
            hits, needed = [], 0
            for s in (sig.get("body_contains") or []):
                needed += 1
                if str(s) in blob:
                    hits.append(f"body~{s!r}")
            for h in (sig.get("headers_present") or []):
                needed += 1
                if re.search(rf"(?im)^{re.escape(str(h))}\s*:", head):
                    hits.append(f"hdr+{h}")
            for h in (sig.get("headers_absent") or []):
                needed += 1
                if not re.search(rf"(?im)^{re.escape(str(h))}\s*:", head):
                    hits.append(f"hdr-{h}")
            # Generic header-value matching. `header_equals: {Name: value|absent}` works for any
            # target; `header_isfatal` is kept only as an alias for the first engagement's
            # fingerprint, which was written before this key existed.
            #
            # The hardcoded spelling it replaces is the mistake the user flagged: the KEY was
            # generic but the HEADER NAME was baked in as `isFatal`, so on the next target - whose
            # discriminator will be some other header - the fingerprint would have had no way to
            # express it, and the class would simply never match while the code looked fine.
            equals = dict(sig.get("header_equals") or {})
            if "header_isfatal" in sig and "isFatal" not in equals:
                equals["isFatal"] = sig["header_isfatal"]
            for hname, want in equals.items():
                needed += 1
                if str(want) == "absent":
                    if not re.search(rf"(?im)^{re.escape(str(hname))}\s*:", head):
                        hits.append(f"{hname} absent")
                elif re.search(rf"(?im)^{re.escape(str(hname))}\s*:\s*{re.escape(str(want))}", head):
                    hits.append(f"{hname}={want}")
            if needed and len(hits) == needed:
                best, why = name, hits
                break
        it.response_class = best
        it.classified_by = why
        it.counts_as_application = bool(
            classes.get(best, {}).get("counts_as_application_response")) if best != "UNKNOWN" else False
        if best == "UNKNOWN":
            meta["unclassified"] += 1
        if it.counts_as_application:
            meta["application_responses"] += 1

    # The fingerprint can declare a class it has never actually seen. One live engagement's
    # APPLICATION class carried status_of_this_class: NOT_YET_CAPTURED and example.file: null,
    # which means no application response had EVER been observed on that target - and so nothing
    # on it could carry PROVEN_LIVE. Surfacing that here is what lets the gate refuse it
    # mechanically.
    never = [n for n, c in classes.items()
             if isinstance(c, dict) and c.get("counts_as_application_response")
             and (str(c.get("status_of_this_class", "")).upper() == "NOT_YET_CAPTURED"
                  or not (c.get("example") or {}).get("file"))]
    meta["proxy_answers"] = proxy_answers
    if proxy_answers:
        meta["proxy_answer_warning"] = (
            f"{proxy_answers} response(s) are the PROXY's own page, not the target's. Classified "
            "PROXY_ERROR and never counted. Any claim resting on one is void - a 200 carrying "
            "Burp's error page is not the host answering, and in this engagement two such "
            "responses were already recorded as the bank answering over cleartext HTTP.")
    meta["application_classes_never_captured"] = never
    if never and not meta["application_responses"]:
        meta["proven_live_available"] = False
        meta["proven_live_blocker"] = (
            f"no response has ever been classified {', '.join(never)} on this target "
            "(the fingerprint has no captured example), so no claim here can carry PROVEN_LIVE")
    else:
        meta["proven_live_available"] = meta["application_responses"] > 0
    if never and meta["application_responses"]:
        # We just saw one, so PROVEN_LIVE is available - but the fingerprint still says no example
        # exists, and the next run reads the file, not this result. Say so rather than leaving the
        # two records disagreeing.
        meta["fingerprint_stale"] = (
            f"{meta['application_responses']} response(s) classified as "
            f"{', '.join(never)} here, but the fingerprint still records no captured example for "
            "that class. Update response-classes.yml with one of these as the example and its "
            "anchor, or the next run will re-derive this blocker from a file that is now wrong.")
    return items, meta


# ------------------------------------------------------------------------- join ---
def _transcript(slug: str) -> list[dict]:
    p = ROOT / "work" / slug / "web" / "transcript.jsonl"
    if not p.is_file():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def join(items: list[Item], slug: str) -> dict:
    """Bind items to transcript ids: strong by header, weak by method+path+body hash."""
    tx = _transcript(slug)
    by_id = {str(e.get("id")): e for e in tx if e.get("id")}
    weak_index: dict[tuple, list[str]] = {}
    for e in tx:
        if e.get("refused") or e.get("dry_run") or e.get("error"):
            continue
        key = (str(e.get("method") or "").upper(),
               str(e.get("url") or "").split("?")[0].rstrip("/"),
               str(e.get("req_body_sha256") or ""))
        weak_index.setdefault(key, []).append(str(e.get("id")))

    stats = {"strong": 0, "weak": 0, "unjoined": 0, "ambiguous_weak": 0,
             "transcript_entries": len(tx)}
    for it in items:
        if it.research_id and it.research_id in by_id:
            it.join, it.transcript_id = "strong", it.research_id
            stats["strong"] += 1
            continue
        key = (it.method.upper(), (it.url or it.path).split("?")[0].rstrip("/"), it.body_sha256())
        cands = weak_index.get(key) or []
        if len(cands) == 1:
            it.join, it.transcript_id = "weak", cands[0]
            stats["weak"] += 1
        elif len(cands) > 1:
            # Several transcript entries match. Picking one would invent an anchor.
            it.join, it.transcript_id = "unjoined", ""
            stats["ambiguous_weak"] += 1
            stats["unjoined"] += 1
        else:
            it.join, it.transcript_id = "unjoined", ""
            stats["unjoined"] += 1
    stats["note"] = ("a weak join rests on method+path+body-hash and is recorded as weak; an "
                     "unjoined item may NOT be cited as PROVEN_LIVE")
    return stats


# -------------------------------------------------------------------- write out ---
def items_path(slug: str) -> Path:
    return ROOT / "work" / slug / "revalidation" / "burp-items.json"


def ingest(slug: str, export: str | Path | None = None, count: int = 100,
           url: str = _mcp.DEFAULT_URL) -> tuple[Path, dict]:
    if export:
        items, source = parse_export(export), f"export:{Path(export).name}"
    else:
        items, source = fetch_live(count=count, url=url), "live:get_proxy_http_history"
    items, cls = classify(items, slug)
    jn = join(items, slug)
    doc = {"schema": "burp/items v1", "slug": slug, "ingested_at": _now(), "source": source,
           "hardened_parser": _HARDENED, "count": len(items),
           "classification": cls, "join": jn,
           "items": [it.as_dict() for it in items]}
    p = items_path(slug)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return p, doc


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python -m burp.history <slug> [export.xml]", file=sys.stderr)
        raise SystemExit(2)
    pth, d = ingest(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    print(json.dumps({k: v for k, v in d.items() if k != "items"}, indent=2))
    print(f"wrote {pth}")
