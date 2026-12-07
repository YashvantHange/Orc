#!/usr/bin/env python3
"""burp/mcp_client.py — a minimal MCP client for PortSwigger's "MCP Server" BApp.

Transport is Streamable HTTP at http://127.0.0.1:9876/mcp by default (the extension also serves
legacy SSE on :9876 and ships a stdio proxy jar; neither is needed here).

The reason this is hand-rolled rather than an SDK dependency: we need the failure modes separated,
and a generic client collapses them. Three things look identical to a naive caller and mean
completely different things to an operator:

  NOT_RUNNING        nothing is listening on the port - Burp is closed
  EXTENSION_ABSENT   something answers but speaks no MCP, or lists no tools - the BApp is not loaded
  AWAITING_APPROVAL  the call was accepted and never came back - a human has to click Approve
                     INSIDE Burp before it will

That third one is the trap worth the whole module. The extension asks for approval in Burp before
sending HTTP requests or reading proxy history, so an unattended run just stops. Reported as a
network error it looks like the target is down, and the honest conclusion ("nobody pressed the
button") is the one nobody reaches. This is the same shape as the recorded Intercept-ON trap, where
a scripted run hangs on its first request and looks like a network failure.

No scope decisions are made here. Callers reach this through dynamic/scope.py.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any

try:
    import requests as _requests
except ImportError:                                    # pragma: no cover - requests is a hard dep
    _requests = None

DEFAULT_URL = os.environ.get("BURP_MCP_URL", "http://127.0.0.1:9876/mcp")

# Tools the extension gates behind a human click by default. Keep this list as *observed
# behaviour*, not as a claim about the extension's source: it decides only whether a timeout is
# reported as AWAITING_APPROVAL or as a plain timeout, and being wrong in the cautious direction
# costs nothing. The README's wording is "asks for approval in Burp before sending HTTP requests or
# reading proxy history".
APPROVAL_GATED = frozenset({
    "send_http1_request", "send_http2_request",
    "get_proxy_http_history", "get_proxy_http_history_regex",
    "get_proxy_websocket_history", "get_proxy_websocket_history_regex",
    "get_organizer_items", "get_organizer_items_regex",
})

# Registered only when the installed edition is Professional. Absence of these in tools/list is how
# we corroborate an edition reading rather than trusting a version string.
PRO_ONLY_TOOLS = ("get_scanner_issues", "generate_collaborator_payload",
                  "get_collaborator_interactions")

# Short, because a correctly-working call returns promptly and a gated one never returns at all.
# Waiting longer does not turn an unapproved call into an approved one.
CONNECT_TIMEOUT_S = 3.0
READ_TIMEOUT_S = 20.0


class BurpState:
    NOT_RUNNING = "NOT_RUNNING"
    EXTENSION_ABSENT = "EXTENSION_ABSENT"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    READY = "READY"
    PROTOCOL_ERROR = "PROTOCOL_ERROR"


class BurpMCPError(RuntimeError):
    """Carries the state so a caller can report the right thing instead of 'request failed'."""

    def __init__(self, state: str, detail: str, tool: str = ""):
        self.state = state
        self.detail = detail
        self.tool = tool
        super().__init__(f"{state}: {detail}" + (f" (tool {tool})" if tool else ""))

    def operator_message(self) -> str:
        """What to put in front of a human. Never 'the target is down' for an approval stall."""
        if self.state == BurpState.NOT_RUNNING:
            return ("Burp is not running, or its MCP server is not listening. Start Burp, then "
                    "Settings -> MCP: tick Enabled. Nothing was sent.")
        if self.state == BurpState.EXTENSION_ABSENT:
            return ("Something answered but it is not the Burp MCP server, or the extension "
                    "exposes no tools. Install the 'MCP Server' BApp (Extensions -> BApp Store) "
                    "and confirm the MCP tab shows it enabled. Nothing was sent.")
        if self.state == BurpState.AWAITING_APPROVAL:
            return (f"The call to {self.tool or 'Burp'} was accepted and never returned. This is "
                    "almost certainly Burp waiting for a human to approve it: look at the Burp "
                    "window. Enable the auto-approve options in the MCP tab for unattended runs. "
                    "THIS IS NOT A NETWORK FAILURE and says nothing about the target.")
        return self.detail


@dataclass
class ToolResult:
    ok: bool
    content: Any = None
    raw: dict = field(default_factory=dict)
    error: str = ""


def _parse_body(resp) -> dict:
    """Streamable HTTP may answer as JSON or as a single SSE frame. Accept both."""
    ctype = (resp.headers.get("Content-Type") or "").lower()
    text = resp.text or ""
    if "text/event-stream" in ctype or text.lstrip().startswith("event:"):
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                chunk = line[5:].strip()
                if not chunk:
                    continue
                try:
                    return json.loads(chunk)
                except json.JSONDecodeError:
                    continue
        raise BurpMCPError(BurpState.PROTOCOL_ERROR, "SSE frame carried no JSON data line")
    try:
        return json.loads(text) if text.strip() else {}
    except json.JSONDecodeError as e:
        raise BurpMCPError(BurpState.EXTENSION_ABSENT,
                           f"answer was not JSON-RPC ({e}); first 200 bytes: {text[:200]!r}")


class BurpMCP:
    """One session against the extension. Construct, `probe()`, then `call()`."""

    def __init__(self, url: str = DEFAULT_URL, read_timeout: float = READ_TIMEOUT_S):
        if _requests is None:
            raise BurpMCPError(BurpState.PROTOCOL_ERROR, "the requests package is unavailable")
        self.url = url
        self.read_timeout = read_timeout
        self._id = 0
        self._session_id = ""
        self._initialized = False
        self._tools: list[dict] = []
        self._http = _requests.Session()
        # Loopback only. A proxy env var pointing this at Burp's own proxy would be a loop.
        self._http.trust_env = False

    # ------------------------------------------------------------------ transport ---
    def _rpc(self, method: str, params: dict | None = None, *,
             notify: bool = False, tool: str = "") -> dict:
        self._id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        if not notify:
            payload["id"] = self._id
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        try:
            resp = self._http.post(self.url, json=payload, headers=headers,
                                   timeout=(CONNECT_TIMEOUT_S, self.read_timeout))
        except _requests.exceptions.ConnectTimeout as e:
            raise BurpMCPError(BurpState.NOT_RUNNING, f"connect timed out: {e}") from None
        except _requests.exceptions.ConnectionError as e:
            raise BurpMCPError(BurpState.NOT_RUNNING, f"nothing listening at {self.url}: {e}") from None
        except _requests.exceptions.ReadTimeout:
            # The call was accepted. It did not come back. For an approval-gated tool that is a
            # person, not a packet - and saying otherwise is how a run gets misdiagnosed.
            state = (BurpState.AWAITING_APPROVAL if tool in APPROVAL_GATED
                     else BurpState.PROTOCOL_ERROR)
            raise BurpMCPError(state, f"no response within {self.read_timeout}s", tool) from None

        sid = resp.headers.get("Mcp-Session-Id")
        if sid:
            self._session_id = sid
        if resp.status_code == 404 and not self._initialized:
            raise BurpMCPError(BurpState.EXTENSION_ABSENT,
                               f"{self.url} returned 404 - wrong path, or the BApp is not loaded")
        if resp.status_code >= 400:
            raise BurpMCPError(BurpState.PROTOCOL_ERROR,
                               f"HTTP {resp.status_code} from {self.url}: {(resp.text or '')[:200]!r}")
        if notify:
            return {}
        body = _parse_body(resp)
        if "error" in body:
            err = body["error"] or {}
            raise BurpMCPError(BurpState.PROTOCOL_ERROR,
                               f"JSON-RPC error {err.get('code')}: {err.get('message')}", tool)
        return body.get("result") or {}

    def initialize(self) -> dict:
        if self._initialized:
            return {}
        res = self._rpc("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "opensource-revalidation", "version": "1"},
        })
        try:
            self._rpc("notifications/initialized", {}, notify=True)
        except BurpMCPError:
            pass          # a server that does not want the notification still works without it
        self._initialized = True
        return res

    # ----------------------------------------------------------------------- api ---
    def list_tools(self, refresh: bool = False) -> list[dict]:
        if self._tools and not refresh:
            return self._tools
        self.initialize()
        res = self._rpc("tools/list")
        tools = res.get("tools") or []
        if not isinstance(tools, list) or not tools:
            raise BurpMCPError(BurpState.EXTENSION_ABSENT,
                               "the server answered tools/list with no tools")
        self._tools = tools
        return tools

    def tool_names(self) -> list[str]:
        return sorted(str(t.get("name", "")) for t in self.list_tools() if t.get("name"))

    def call(self, name: str, arguments: dict | None = None) -> ToolResult:
        self.initialize()
        res = self._rpc("tools/call", {"name": name, "arguments": arguments or {}}, tool=name)
        # MCP wraps output in content blocks; flatten the text ones, which is all this server sends.
        blocks = res.get("content") or []
        texts = [b.get("text", "") for b in blocks
                 if isinstance(b, dict) and b.get("type") == "text"]
        joined = "\n".join(t for t in texts if t)
        if res.get("isError"):
            return ToolResult(ok=False, content=joined, raw=res, error=joined or "tool reported an error")
        return ToolResult(ok=True, content=joined, raw=res)

    def probe(self) -> dict:
        """What is actually there. Never raises: this is the thing that reports the bad news."""
        out = {"url": self.url, "state": BurpState.NOT_RUNNING, "tools": [],
               "pro_tools_present": [], "edition_implied": "", "detail": "", "operator": ""}
        try:
            names = self.tool_names()
        except BurpMCPError as e:
            out["state"] = e.state
            out["detail"] = e.detail
            out["operator"] = e.operator_message()
            return out
        out["state"] = BurpState.READY
        out["tools"] = names
        present = [t for t in PRO_ONLY_TOOLS if t in names]
        out["pro_tools_present"] = present
        # Corroboration, not proof: the tool list is what the running build registered. An edition
        # string read somewhere else that disagrees with this is the thing to investigate, which is
        # exactly why both get written down.
        out["edition_implied"] = "professional" if len(present) == len(PRO_ONLY_TOOLS) else (
            "community" if not present else "indeterminate")
        return out


def probe(url: str = DEFAULT_URL) -> dict:
    return BurpMCP(url).probe()


if __name__ == "__main__":
    import sys
    print(json.dumps(probe(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_URL), indent=2))
