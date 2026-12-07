# X / xAI (SpaceXSI) — Cursor Family / Grok Build — destination dossier

Resolved 2026-12-07 from the live programme page and the public asset CSV. Scope file:
`work/grokbuild-web/scope.yml`. Asset list pinned at
`work/grokbuild-web/evidence/spacexsi-assets.csv`
(sha256 `6f2f2309798afb7c139cf50d36a09f919a0f7736d6776c944ceddefa8bec4c04`, 33 assets).

## Intake

`https://hackerone.com/spacexsi` (`hackerone.com/x` redirects there). Cursor's own
`cursor.com/security` still lists `security-reports@cursor.com` but predates the 2026-11-30 rebrand
of Cursor to Grok Build — file at HackerOne.

SLA: first response 2 business days, triage 10, bounty 14. Measured averages: 1d5h to first
response, 6d12h to triage, 2 months to resolution.

## The assets that matter here, with their own caps

| Asset | Type | Max severity | Bounty |
|---|---|---|---|
| `cursor.com` | URL | critical | yes |
| `cursor.sh` | URL | critical | yes |
| Grok Build Desktop | DOWNLOADABLE_EXECUTABLES | critical | yes |
| Grok Bot Desktop | DOWNLOADABLE_EXECUTABLES | critical | yes |
| **`grok-build-cli`** | DOWNLOADABLE_EXECUTABLES | **medium** | yes |
| `co.anysphere.cursor` / `co.anysphere.sand` | Apple app ids | critical | yes |
| **`authenticator.cursor.sh`** | URL | **none** | **not submittable** |

`authenticator.cursor.sh` is `eligible_for_submission=false` — it is refused in the scope file. Do
not send it a request.

**The CLI caps at Medium.** A code-execution finding in `grok-build-cli` therefore pays in the
$150–500 band, not the High/Critical band, however severe it looks.

**Scope conflict to carry into any report:** the CSV lists `cursor.com`/`cursor.sh` as `URL` (apex
only); the policy Overview prose says "cursor.com and subdomains, cursor.sh and subdomains" are part
of the Cursor Family. Recon proceeds on the prose. A report on a subdomain must quote the prose.

## Rewards — Cursor Family is the cheap tier

| Severity | Cursor Family | All Other Assets |
|---|---|---|
| Low | $100–150 | $100–500 |
| Medium | $150–500 | $500–2,000 |
| High | $500–1,500 | $2,500–7,000 |
| Critical | $1,500–3,000 | $7,500–20,000 |

Severity is set by an internal risk matrix (Impact × Likelihood), not by a CVSS vector you supply.
Previous awards are explicitly not precedent.

## Every report must carry, or it is closed

A clear description, step-by-step repro, a **working proof of concept**, and a realistic security
impact. Desktop/mobile reports must state the **exact version tested** and reproduce on the latest
public version at submission time. One vulnerability per report unless chaining is needed for
impact. Reports must show a **realistic external-attacker** scenario — a self-triggered crash in
your own environment is not eligible.

Open-source code (this includes `xai-org/grok-build`): a working PoC **against their hosted
services** is required for acceptance; if you cannot show that, they ask for a PR on the repo
instead.

## Hard exclusions — do not open a lane

**Grok Build / Cursor specifically:**

- Malicious or user-admitted context — malicious repositories, workspace files, prompts, fetched
  content, MCP responses, rules — **out unless the report demonstrates bypass of a direct control
  implemented in their application.**
- Client-side bypass of auto-approval for safe/trusted commands — **ineligible for bounty**.
- Sandbox bypass in permissive modes (Agent mode "Run Everything" or equivalent) — expected
  behaviour; `.cursorignore` bypass there included.
- Command-allowlist bypass without boundary failure — the allowlist is "a best-effort usability
  feature, not a security boundary". Out unless a direct command-execution control (approval
  requirement or sandboxing) also fails.

**Programme-wide:** local machine compromise scenarios · malicious MCP servers the user installed ·
malicious VS Code extensions · attacks needing physical device access · social engineering ·
volumetric DoS · security-hygiene and best-practice findings with no demonstrated exploit chain
(session revocation timing, DMARC/SPF/DKIM, CSP and security headers, cookie flags, TLS/cipher
config) · SSL/TLS scan output · banner grabbing · missing CSRF tokens without a demonstrated CSRF ·
logout CSRF · open redirects unless the risk exceeds phishing · outdated-software claims without a
PoC · password/recovery policy · account oracles · public information disclosure · system prompt
extraction · unvalidated automated-tool output · cross-scope chaining from excluded subdomains.

**Core Ineligible Findings** apply on top. DoS is out — consistent with
[[no-dos-findings-google-oss-vrp]].

## What they will pay for that is unusual

- **Grok Build CLI:** an attacker with **no pre-existing access** to the machine gaining code
  execution, where **the victim does not clone an attacker-controlled repository**. This is the one
  lane stated as in scope rather than carved out.
- DoS only when a single user with one or a few requests can trigger it.
- Valid employee credentials from data dumps; leaked-credential bounties are an Exemplary Standard.
- Subdomain takeover — **fixed $500**, needs a reproducible claim and takeover proof; not eligible
  if already remediated before triage.
- Billing/paywall bypass, trial reset abuse, subscription-state bypass — **fixed $500** each, all
  requiring reproducible server-side effect (UI-only unlocks and local tampering excluded).

## Rules of engagement

Test accounts only; use the `<handle>@wearehackerone.com` alias. Never touch another user's data.
No automated-tool output without validation — that disqualifies the report and may trigger further
action. Free accounts can be created through their websites. Reports are not publicly disclosed.
