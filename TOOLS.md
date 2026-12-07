# Tools

Every tool this pipeline uses, and what invokes it. Check what you have installed:

```bash
python tools/install_tools.py --check
```

## Prerequisites

| Tool | Required | Why |
|---|---|---|
| Python 3.10+ | yes | the pipeline |
| git | yes | clones targets, pins the commit cited in evidence |
| Node.js + npm | JS/TS targets only | `npm audit`, and booting JS targets |
| GitHub CLI (`gh`) | no | stars/activity/advisory counts for target ranking |
| MSVC + Windows SDK | C/C++ targets only | `cl -fsanitize=address` — the **symbolized** ASAN path, and the one report evidence is built on (`native-sanitizer` skill) |
| WSL2 + clang/cmake/ninja | C/C++ targets only | ASAN/MSAN/TSAN/UBSAN and `-fsanitize=fuzzer`; cmake projects and in-repo libFuzzer targets |
| `llvm-symbolizer` (in WSL) | C/C++ targets only | **without it every WSL sanitizer trace is bare addresses** — `apt install llvm-21` |
| Node `cluster` | cross-request state class | two requests on one pooled worker, for `state-integrity` § S2. Built in, and **the only working pool runtime here**. **gunicorn is installed but cannot run on Windows** (`fcntl` is POSIX-only), so the Python lane is `NEEDS_EXTERNAL_SIGNAL`, not a `pip install` away; `instrument.py` refuses it up front on win32 |

`--check` reports the native toolchain and says plainly when the symbolizer is missing. Nothing in
this pipeline installs a compiler — detection only.

## Installed by `tools/install_tools.py`

Downloaded from the vendors' official GitHub releases into `tools/bin/`. Never system-wide.

| Tool | Used for | Invoked from |
|---|---|---|
| **gitleaks** | secrets scanning | `static/run_secrets.py` |
| **osv-scanner** | dependency CVEs from any lockfile | `static/run_depaudit.py` |
| **CodeQL CLI** | dataflow / taint, Python + JS packs | `static/run_codeql.py` |

```bash
python tools/install_tools.py                # gitleaks + osv-scanner
python tools/install_tools.py --with-codeql  # also CodeQL (~500 MB)
```

Set `GITHUB_TOKEN` if you hit the releases-API rate limit.

## Installed by `requirements.txt`

**Static analysis**

| Package | Used for | Invoked from |
|---|---|---|
| semgrep | multi-language SAST + the rules in `rules/` | `static/run_semgrep.py` |
| bandit | Python SAST → SARIF | `static/run_bandit.py` |
| pip-audit | Python dependency CVEs | `static/run_depaudit.py` |

**Reading code**

| Package | Used for | Invoked from |
|---|---|---|
| tree-sitter + tree-sitter-languages | AST endpoint extraction, cross-language de-dupe | `intel/ast_scan.py`, `correlate/merge.py` |
| libcst | richer Python CST | `intel/ast_scan.py` |

> Keep the pin `tree-sitter==0.21.3` + `tree-sitter-languages==1.10.2`. Version 0.22 changed the API
> and breaks the prebuilt grammars.

**Dynamic testing**

| Package | Used for | Invoked from |
|---|---|---|
| requests | every crafted HTTP probe, scope-gated | `dynamic/scope.py`, `dynamic/probe.py` |
| PyJWT | JWT forgery — `alg:none`, hardcoded secret, algorithm confusion | `dynamic/primitives/authn.py` |
| cryptography | RS256/ES256 JWT probes | `dynamic/primitives/authn.py` |
| dnspython | DNS rebinding, SSRF-guard bypass | `dynamic/primitives/authn.py` |
| websockets | WebSocket probes | `dynamic/primitives/apis.py` |
| hypothesis | property-based fuzzing | `dynamic/fuzz.py` |
| watchdog | filesystem-delta — proves a write or traversal landed | `dynamic/instrument.py` |

**Live websites**

| Package | Used for | Invoked from |
|---|---|---|
| beautifulsoup4 | HTML parsing during crawl | `web/recon.py` |
| playwright | headless Chromium — SPA render, DOM XSS execution, real cookie behaviour | `web/browser.py` |

Playwright needs its browser too:

```bash
.venv/Scripts/python -m playwright install chromium
```

**Plumbing:** PyYAML · GitPython · packaging · rich · flask + pytest (test fixtures)

## Offensive web tools — `--with-offensive`

For **authorized targets only**: a host you booted yourself, or one a validated `scope.yml` places
inside a published bug-bounty scope.

```bash
python tools/install_tools.py --with-offensive
```

**Binaries** → `tools/bin/`, from each vendor's GitHub releases

| Tool | Used for |
|---|---|
| ffuf | content and parameter fuzzing |
| nuclei | templated vulnerability checks |
| httpx | fast HTTP probing across many hosts |
| katana | crawling |
| subfinder | subdomain enumeration |
| dnsx | DNS toolkit — rebinding checks |
| naabu | port scanning (the installable nmap alternative) |
| gobuster | directory / DNS / vhost brute force |
| amass | attack-surface mapping |
| dalfox | XSS scanning |
| trufflehog | secrets, with verification |

**Python** → the project venv

| Tool | Used for |
|---|---|
| mitmproxy | scriptable intercepting proxy |
| sqlmap | SQL injection exploitation |
| arjun | HTTP parameter discovery |
| dirsearch | path brute force |

**Source trees** → cloned into `tools/bin/`

| Tool | Used for |
|---|---|
| jwt_tool | JWT attack toolkit |
| commix | command injection |
| nikto | web server scanning (needs perl) |
| testssl.sh | TLS configuration testing |

**Installer / GUI — detected, never fetched**

These need an MSI, admin rights, a JRE or a licence, none of which belong in an unattended script.
`--check` reports whether each is on PATH.

| Tool | Get it from | Note |
|---|---|---|
| **Burp Suite** | <https://portswigger.net/burp/releases> | GUI proxy, and a **driven** tool: install the *MCP Server* BApp (Extensions → BApp Store), which **works on Community** — only `get_scanner_issues` and the two Collaborator tools are Professional-gated. Streamable HTTP on `127.0.0.1:9876/mcp`. Drive it with `hunt burp`; it writes the edition/capability facts to `burp-environment.yml` so no table is recited. The REST API *is* effectively Professional-only, but that never meant Burp could not be automated — four files here said it did. |
| **OWASP ZAP** | <https://www.zaproxy.org/download/> | Needs a JRE. Has a REST API and a headless daemon (`-daemon -config api.key=…`). Still the better pick for unattended scanning, since Burp Community has no Scanner — but Burp is no longer the un-automatable one. |
| **nmap** | <https://nmap.org/download> | Windows needs the MSI, admin and Npcap. `naabu` above covers most port-scan needs without that. |
| **Wireshark** | <https://www.wireshark.org/download.html> | Use `tshark`, the CLI half, not the GUI. |

Everything lands in `tools/bin/` or the project venv — never on your system PATH.

## What the agents use

The agents in `.claude/agents/` are Markdown, not scripts. Their tools are Claude Code's own; through
`Bash` they reach everything above.

| Agent | Tools | Model |
|---|---|---|
| `sec-orchestrator` | Read, Grep, Glob, Bash, Write, WebFetch, WebSearch | opus |
| `web-recon-hunter` | Read, Grep, Glob, Bash, Write, WebFetch | opus |
| `report-writer` | Read, Grep, Glob, Bash, Write, WebFetch, WebSearch | opus |
| `authz-logic-hunter` | Read, Grep, Glob, Bash, Write | opus |
| `injection-hunter` | Read, Grep, Glob, Bash, Write | opus |
| `authn-crypto-hunter` | Read, Grep, Glob, Bash, Write | opus |
| `client-side-hunter` | Read, Grep, Glob, Bash, Write | opus |
| `report-auditor` | Read, Grep, Glob, Bash, Write | opus |
| `report-editor` | Read, Grep, Glob, Bash, Write | sonnet |

Taken from each agent's `tools:` frontmatter. `python hunt.py agents` prints the live roster.

### The orchestrator

`sec-orchestrator` runs the hunt but tests nothing itself — it plans, routes work to the specialists,
checks what they return, and holds the gates. It works through `hunt.py`:

| Command | Role |
|---|---|
| `hunt scope --lint` / `--check <url>` | authorization gate, before any packet reaches a host it doesn't own |
| `hunt dup <owner/repo> --query` | prior-art check, run early — to exclude, not to copy |
| `hunt scan <src>` | scan → merge → exploit_score → ranked `findings.json` |
| `hunt web <target>` | live-site recon and coverage |
| `hunt sweep <target>` | boots once, then probe + authz differential + fuzz |
| `hunt probe` | one primitive against one endpoint |
| `hunt authz-scaffold` / `hunt authz` | authorization differential |
| `hunt cvss <vector>` | CVSS 3.1 score |
| `hunt poc-run <id> --cmd` | runs the PoC for real, records `runlog.json` |
| `hunt evidence <id>` | builds the evidence bundle |
| `hunt validate-report <id>` | delivery gate — issues the receipt |
| `hunt report <id>` | report scaffold |
| `hunt ledger` / `hunt metrics` | investigation state, so work is never repeated |
| `hunt board` | the live run board |
| `hunt agents` | the roster |

Skills it loads: `guardrails` · `run-board` · `variant-analysis` · `vuln-playbooks` ·
`web-playbooks` · `dynamic-hunt` · `deep-trace` · `cwe-map` · `report-craft` · `report-standards` ·
`disclosure-ethics` · `env`.

> `Task` and `TodoWrite` appear in the orchestrator's instructions (routing to hunters, mirroring the
> board) but not in its `tools:` frontmatter. If that field is a strict allowlist, add them.

## If a tool is missing

It is reported as missing and skipped. A stage that could not run is never a `CLEAR` verdict.
