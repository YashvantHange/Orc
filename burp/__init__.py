"""burp/ — Burp Suite as a driven tool, not a GUI we only talk about.

Until now the pipeline's position was that Burp "cannot be driven from an agent loop" because
Community has no REST API. That was true of the REST API and false of Burp: PortSwigger ships an
MCP server as a BApp, and exactly three of its tools are gated on Professional
(`get_scanner_issues`, `generate_collaborator_payload`, `get_collaborator_interactions`).
Everything else — raw send, proxy history, Repeater tabs, the active editor — registers on
Community.

The three modules here keep that distinction honest:

  mcp_client   speak MCP to the extension, and tell the three failure modes apart: not running,
               extension absent, and *waiting for a human to approve the call inside Burp*
  edition      read what is actually installed and write it down, so no capability table is
               recited from memory again
  history      pull proxy history back out and bind each item to the transcript id that caused it

Nothing here decides scope. Every request still goes through dynamic/scope.py, which is the only
object allowed to put bytes on the wire at a scoped target; these modules give that path a Burp
transport and give evidence a citable Burp item.
"""
