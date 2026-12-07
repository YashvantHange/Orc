#!/usr/bin/env python3
"""
Regression tests for the web-PoC path: driving a real browser through the scope guard and through
Burp, and capturing the render as evidence.

Run:  .venv/Scripts/python.exe -m pytest tests/test_web_poc.py -q

Why these exist. `web/browser.py` already routed every request through the scope check and into the
transcript, and refused to run without a scope file - that part was sound. Two things were missing
and both were the kind that produce confident false evidence:

  * the browser ignored the scope file's `proxy` block, so browser traffic never reached Burp and a
    browser-observable claim could never carry a citable Burp item
  * `page.screenshot()` was installed and unused - 22 hits in the vendored Playwright, every one a
    docstring or an internal forward, zero call sites in this repo. So a `poc_photo` verdict on a
    rendered claim was being made against the submitter's photo and nothing of our own.

The TLS half is the part worth testing hardest. Chromium rejects Burp's generated leaf because its
CA is not in the store, and the easy fix - `ignore_https_errors=True` - trusts every certificate
from everybody, which is exactly the pattern the lane refuses for scripted requests. So the CA is
pinned by SPKI hash: that one certificate and nothing else, and a genuine certificate problem on
the target still surfaces as a finding rather than a suppressed warning.
"""
from __future__ import annotations

import base64
import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
for _s in (ROOT, ROOT / "dynamic", ROOT / "web"):
    sys.path.insert(0, str(_s))

import browser as B  # noqa: E402
import scope as S  # noqa: E402

from conftest import engagement_path  # noqa: E402

CA = engagement_path("burp-ca.pem")


class FakeScope:
    """Only what _proxy_for touches. Scope.proxy is a read-only property on the real object."""

    user_agent = "selftest"

    def __init__(self, proxy):
        self.proxy = proxy


# ------------------------------------------------------------------------------ spki ---
@pytest.mark.skipif(CA is None, reason="no exported Burp CA on this machine")
def test_spki_pin_matches_an_independent_computation():
    """The pin must be base64(sha256(SPKI)) - recomputed here rather than trusted."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_pem_x509_certificate(CA.read_bytes())
    der = cert.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
    assert B.spki_pin(CA) == base64.b64encode(hashlib.sha256(der).digest()).decode()


def test_spki_pin_refuses_a_file_that_is_not_a_certificate(tmp_path):
    bad = tmp_path / "not-a-cert.pem"
    bad.write_text("-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n",
                   encoding="utf-8")
    with pytest.raises(Exception):
        B.spki_pin(bad)


# ----------------------------------------------------------------------------- proxy ---
@pytest.mark.skipif(CA is None, reason="no exported Burp CA on this machine")
def test_a_real_ca_is_pinned_and_tls_verification_stays_on():
    proxy, args, note = B._proxy_for(FakeScope({"https": "http://127.0.0.1:8080",
                                                "verify": str(CA)}))
    assert proxy == {"server": "http://127.0.0.1:8080"}
    pins = [a for a in args if a.startswith("--ignore-certificate-errors-spki-list=")]
    assert len(pins) == 1, "exactly one SPKI pin, naming one certificate"
    assert pins[0].split("=", 1)[1] == B.spki_pin(CA)
    # The blanket form must never appear: it would trust everything on the path.
    assert not any("--ignore-certificate-errors" == a for a in args)
    assert not any(a == "--ignore-certificate-errors" or a.endswith("ignore-certificate-errors")
                   for a in args)
    assert "pinning only the CA" in note


def test_verify_false_is_refused_for_the_browser_too():
    """The scripted path refuses `verify: false`; the browser is the easier place to be lazy."""
    with pytest.raises(S.ScopeViolation) as e:
        B._proxy_for(FakeScope({"https": "http://127.0.0.1:8080", "verify": False}))
    assert "refused" in str(e.value).lower()


def test_an_unreadable_ca_is_refused_rather_than_silently_dropped():
    """Silently continuing would mean no pin, so every navigation fails at TLS looking like a
    dead target - the misdiagnosis this whole module is built to avoid."""
    with pytest.raises(S.ScopeViolation) as e:
        B._proxy_for(FakeScope({"https": "http://127.0.0.1:8080",
                                "verify": str(ROOT / "work" / "does-not-exist.pem")}))
    assert "could not read the proxy CA" in str(e.value)


def test_no_proxy_is_allowed_but_says_the_traffic_will_not_reach_burp():
    proxy, args, note = B._proxy_for(FakeScope({}))
    assert proxy is None and args == []
    assert "will NOT appear in Burp" in note


def test_a_proxy_without_a_ca_warns_that_tls_will_fail_for_trust_reasons():
    """Not an error - but the operator must not read the TLS failure as the target being down."""
    proxy, args, note = B._proxy_for(FakeScope({"https": "http://127.0.0.1:8080"}))
    assert proxy == {"server": "http://127.0.0.1:8080"}
    assert not args, "no CA means no pin"
    assert "NOT the target being down" in note


# --------------------------------------------------------------------------- capture ---
def _loopback_scope(tmp_path: Path, port: int) -> Path:
    p = tmp_path / "scope.yml"
    p.write_text(f"""schema: 1
program:
  name: loopback selftest
  platform: private
  researcher: selftest
  authorized_by: "Selftest fixture - loopback server launched by this test, not a third party."
in_scope:
  schemes: [http]
  hosts: ["127.0.0.1"]
  ports: [{port}]
  paths: ["^/"]
  allow_private: true
out_of_scope: {{hosts: [], paths: [], params: []}}
methods: {{allow: [GET, HEAD], deny: [PUT, PATCH, DELETE, TRACE, CONNECT]}}
limits: {{rps: 20, burst: 10, concurrency: 2, max_requests: 200, timeout_s: 15, max_redirects: 2}}
safety: {{respect_robots: false, user_agent: "selftest", dry_run: false, destructive_paths: []}}
""", encoding="utf-8")
    return p


@pytest.fixture
def loopback():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    html = (b"<html><head><title>Login</title></head><body style='font:16px sans-serif'>"
            b"<h1>Sign in</h1><div style='background:#36c;color:#fff;padding:20px'>banner</div>"
            b"<p>real content, several colours</p></body></html>")

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(html)

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield port
    finally:
        srv.shutdown()


def _playwright_ready() -> bool:
    try:
        return bool(B.available()[0]) if hasattr(B, "available") else True
    except Exception:
        return False


@pytest.mark.skipif(not _playwright_ready(), reason="playwright/chromium unavailable")
def test_a_real_render_captures_OK_and_a_blocked_one_is_UNRELIABLE(tmp_path, loopback, monkeypatch):
    """The two arms together. Either alone proves nothing.

    The blocked arm is the important one: a failed navigation screenshots perfectly happily, and a
    blank image filed as proof is a claim that the page shows nothing. Here the scope guard refuses
    an out-of-scope port FOR THE BROWSER, and the resulting empty render must come back UNRELIABLE.
    """
    monkeypatch.setattr(B, "ROOT", tmp_path)
    sc = S.Scope.load(str(_loopback_scope(tmp_path, loopback)))
    sc.raw["_base"] = f"http://127.0.0.1:{loopback}/"

    with B.browser(sc, "_webpoctest", headless=True) as (page, sess):
        page.goto(f"http://127.0.0.1:{loopback}/", wait_until="load")
        good = B.capture_page(page, "_webpoctest", anchor="T00001", note="login view")

        # A port the scope file does not allow. The guard aborts it at the browser.
        with pytest.raises(Exception):
            page.goto(f"http://127.0.0.1:{loopback + 1}/", wait_until="load", timeout=3000)
        blocked = B.capture_page(page, "_webpoctest", anchor="T00002", note="refused nav")

    assert good["reliability"] == "OK", good["unreliable_because"]
    assert good["content"]["distinct_colours"] > 10 and not good["content"]["blank"]
    assert good["url_settled_on"].endswith(f":{loopback}/")
    assert good["title"] == "Login"
    assert good["sha256"] and good["bytes"] > 0

    assert blocked["reliability"] == "UNRELIABLE"
    assert any("navigation almost certainly failed" in r for r in blocked["unreliable_because"])

    # And the scope guard recorded both, the second as a refusal with the rule that did it.
    #
    # The transcript is read from the REAL tree, not tmp_path: `capture_page` resolves its output
    # under browser.ROOT (patched above), but ScopedSession takes its workdir from
    # static/_common.workdir(slug), which resolves against the repo root regardless. In production
    # both are the same path so it makes no difference; in a test it does, and asserting against
    # the patched path silently failed to find the file rather than finding it empty.
    import json
    import shutil
    tp = ROOT / "work" / "_webpoctest" / "web" / "transcript.jsonl"
    assert tp.is_file(), f"no transcript at {tp} - the scope guard recorded nothing"
    rows = [json.loads(l) for l in
            tp.read_text(encoding="utf-8").splitlines() if l.strip()]
    shutil.rmtree(ROOT / "work" / "_webpoctest", ignore_errors=True)
    assert all(r.get("via") == "browser" for r in rows)
    refused = [r for r in rows if r.get("refused")]
    assert refused, "the out-of-scope navigation must appear as a refusal, not be missing"
    assert refused[0]["rule"] == "in_scope.ports"


@pytest.mark.skipif(not _playwright_ready(), reason="playwright/chromium unavailable")
def test_a_capture_without_an_anchor_is_flagged(tmp_path, loopback, monkeypatch):
    monkeypatch.setattr(B, "ROOT", tmp_path)
    sc = S.Scope.load(str(_loopback_scope(tmp_path, loopback)))
    sc.raw["_base"] = f"http://127.0.0.1:{loopback}/"
    with B.browser(sc, "_webpoctest", headless=True) as (page, _sess):
        page.goto(f"http://127.0.0.1:{loopback}/", wait_until="load")
        rec = B.capture_page(page, "_webpoctest")
    assert rec["reliability"] == "UNRELIABLE"
    assert any("nothing to corroborate" in r for r in rec["unreliable_because"])
    assert "never an anchor" in rec["evidence_rule"]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
