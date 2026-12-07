---
name: revalidation
description: >
  Re-verifying a vulnerability report somebody ELSE wrote, against an authorized client target,
  before it is issued. The opposite direction of work from a hunt: nothing here is about finding a
  novel bug, and the hunting gates (novelty, severity floor, duplicate check, programme
  eligibility) do not apply. Holds the component matrix (every finding is judged on title,
  description, scope, severity, PoC steps, PoC photos, impact and remediation separately), the
  three verdict axes, the black-box rules that decide what the output is allowed to assert, the
  two-pass consensus procedure, the response-class liveness rule, and the banking rules of
  engagement. Load before any claim in a client's report is adjudicated.
---

# Revalidation — judging somebody else's report

A client sends a vulnerability report a third party wrote. It arrives as screenshots, as do the
submitter's PoC photos and the output format the client expects. Our job is to say, per claim,
what is correct, what is wrong, and why — before the report goes out.

The bar is not "find something". The bar is **no false statement in the output**. A revalidation
that wrongly calls a true finding false is worse than no revalidation, because the client acts on
it: a real defect gets closed and the bank stays exposed.

> Read with `guardrails` (No Assumption, No Hallucination outrank everything here),
> `disclosure-ethics` (the authorization floor), and `dynamic-hunt` (a class read but not
> exercised is never CLEAR). This skill does not relax any of them.

## Why the hunting gates are off, and what replaces them

| Hunting gate | Why it is wrong here |
|---|---|
| Novelty / zero-day-only | A claim duplicating a known CVE is still valid in a client's report |
| CVSS severity floor | A Low claim still has to be adjudicated, not dropped |
| Duplicate check | There is no advisory surface to dedupe against |
| Programme eligibility | There is no bounty programme; there is a client |
| Impact gate | The decision "is this worth writing up" was already made by the submitter |

What replaces them is the component matrix, the basis axis and the two-pass consensus. Nothing
below is optional because a finding looks obviously right.

## 1. The component matrix — eight judgements, not one

Every finding is decomposed into individual **assertions**, and every assertion belongs to a
component. One per-finding verdict is the single biggest way a bad report ships clean.

| Component | The question |
|---|---|
| `title` | Does it name the vulnerability that was actually proven? |
| `description` | Does it describe what the evidence shows, with the right root cause? |
| `scope` | Are the named endpoints/pages the ones actually affected? |
| `severity` | Does the vector survive being re-derived metric by metric? |
| `poc_step` | Replayed literally, in order, as written — does it reproduce? |
| `poc_photo` | Does it corroborate the step it is attached to? |
| `impact` | Does the stated impact follow from what was proven? |
| `remediation` | Is it correct, complete, feasible, and aimed at the root cause? |

Every finding owes a verdict on all of these except `poc_photo`, which is owed only where a photo
was supplied. A finding with no reproduction steps still owes a `poc_step` verdict — the absence
is itself the defect.

**These fail independently, and in this engagement each already has.** One finding was factually
correct in every claim while its framing implied the session cookie was exposed when it was not.
Another was real and confirmed, but its PoC evidence was a form *load* rather than a submission —
the steps did not do what they claimed. A third had correct facts and a remediation aimed at the
wrong layer. A fourth had a remediation that could not be implemented as written. A single
verdict per finding would have hidden all four.

## 2. Black-box — what the output is allowed to assert

**The original testing was black-box, so the revalidation is black-box.** No source, no
configuration, no server access: only what the target emits over HTTP. This is a constraint on
the *claims we make*, not just on the method, and it is the main way a revalidation produces a
confident false statement.

- **A root cause is an inference.** From outside, `HttpOnly` emitted twice on a cookie is strong
  evidence the cookie string is hand-built rather than set through a cookie API. It is evidence,
  not the code. Mark it as an inference; the client's own developers can confirm or kill it in a
  minute by reading the source we cannot see.
- **"Absent" means "not observed on the views tested"** — never "not present". A header absent
  across twelve enumerated views is a strong scope claim. It is not proof of all views. Upholding
  an absence claim requires naming the views it was tested across.
- **Remediation is bounded.** We can say a fix is infeasible *as written, on the platform
  observable from outside*, and we can check what a vendor emits by default. We cannot see the
  configuration we are recommending a change to, so a remediation verdict is never live-verified.
- **Black-box cannot refute an implementation claim.** It can only fail to corroborate it. A
  claim we cannot test from outside is `NEEDS_INFO`, not `FALSE`. Those are different sentences
  in a client deliverable and the difference is the whole value of the pass.

**Do not read a source tree, config file or server-side artefact into the engagement**, even when
one is available locally. The submitter did not have it, and a revalidation resting on evidence
the original tester could not have had produces findings the client cannot act on against the
original report. The mode runs at target kind `url`, never `grey`.

## 3. The three verdict axes

The hand-run engagement used six different vocabularies across its own documents and they did not
compose. These are canonical.

### Axis 1 — the claim

| Verdict | Meaning | Action for the report |
|---|---|---|
| `CORRECT` | Verified true | Keep |
| `INCOMPLETE` | True as far as it goes, omits part of its own subject | Extend |
| `WRONG` | Stated incorrectly; the underlying issue is real | Correct the statement |
| `FALSE` | Not true | Remove |
| `NEEDS_INFO` | Cannot be determined from what was supplied | Obtain evidence or withdraw |
| `NOT_TESTED` | Blocked on a prerequisite | State as a scope limitation |
| `MISLEADING` | Facts correct, framing or root cause wrong | Reframe |

### Axis 2 — the basis

`PROVEN_LIVE` · `PROVEN_FROM_ARTIFACT` · `INFERRED_BLACK_BOX` · `UNVERIFIED` · `NOT_TESTED`

The basis is printed **beside the verdict, visibly** — never as a footnote. An inference presented
as a finding is the defect this axis exists to prevent.

Rules that bind, each of which corresponds to a real near-miss:

- `CORRECT` requires `PROVEN_LIVE` or `PROVEN_FROM_ARTIFACT`. An inference or an untested claim
  cannot carry it.
- `FALSE` requires `PROVEN_LIVE` plus an anchor, and requires the claim to be testable black-box.
- `NOT_TESTED` requires a named blocker — the missing prerequisite, not "no time".
- `NEEDS_INFO` cannot sit on a proving basis: if it is proven it is not undetermined.
- Any root-cause or mechanism statement carries `INFERRED_BLACK_BOX`.
- `PROVEN_LIVE` requires a transcript `T#####` id or a named Burp item. Unanchored means nobody
  can re-walk it.
- `PROVEN_FROM_ARTIFACT` requires the artefact reference (`S-nn`).

### Axis 3 — our own position

`WITHDRAWN`, for a verdict **we** issued and have since retracted. It names the retracted verdict
and goes in the deliverable's `# Corrections to this review`, recorded rather than silently
removed. Last time five reviewer claims and two transcription errors were withdrawn this way, and
publishing that list is what made the rest of the document credible.

### Per-component outcomes

**PoC steps** — replayed literally, in order, as written. Not "a request that demonstrates the
same thing": the steps themselves, because the client's reader will follow them.

**A read-only step is replayed by default, not asked about.** A safe method against a host the
engagement authorizes costs the target nothing and answers the question; holding it back for a
decision is how a deliverable fills with `NOT_TESTED` where the answer was one request away.
`python -m revalidation.poc_steps <slug>` sorts the steps, and the gate blocks a `CANNOT_REPLAY`
on a read-only step whose blocker is about approval rather than a missing prerequisite. Anything
state-changing or attempt-consuming is unchanged and stays behind the rules of engagement: a login
POST is a failed authentication, `P-2` gates volume and `P-1` gates lockout. A step whose text
names no method is `unclear` and the agent settles it - the classifier does not guess one.

| Outcome | Meaning |
|---|---|
| `REPRODUCES` | The steps as written produce the stated result |
| `REPRODUCES_WITH_CORRECTION` | Real, but a step is wrong as written — supply the replacement |
| `STEPS_DO_NOT_SHOW_IT` | The steps run; what they demonstrate is not the claim |
| `CANNOT_REPLAY` | Blocked on a prerequisite — a `NOT_TESTED`, never a refutation |

`REPRODUCES` requires `PROVEN_LIVE`: a step that was not run did not reproduce. A PoC needing a
correction is a defect worth reporting even when the vulnerability is confirmed.

**PoC photos** — `CORROBORATED` · `CONTRADICTED` · `UNVERIFIABLE_FROM_PHOTO`.

**Remediation** — `CORRECT` · `INCOMPLETE` · `MISDIRECTED` · `INFEASIBLE` · `ABSENT`. Never
`PROVEN_LIVE`; `INFEASIBLE` always carries its reason and its bound.

**Severity** — `AGREE` · `TOO_LOW` · `TOO_HIGH` · `NO_CALL`. Any disagreement carries our own
re-derived CVSS 3.1 vector (`hunt cvss`), computed metric by metric, never eyeballed.

### Every verdict record carries

The report's own words verbatim (`said`), then `correct`, `wrong`, `why`, the evidence anchors,
the basis, and the component. **A verdict with no `why` is an opinion**, and an opinion is not
shippable to a bank. A paraphrase in `said` is not acceptable: we are judging their wording, so
their wording is the subject.

## 4. Two independent passes, then consensus

Every verdict is reached twice, by two agents, from the same evidence.

1. **Pass A — `claim-validator`.** Aims each assertion, sends probes through the scoped path,
   reaches a verdict.
2. **Pass B — `claim-adjudicator`.** Runs **cold**: the claim text, the dossier, the evidence
   references and the transcript ids, and *never* pass A's reasoning or verdict. This mirrors what
   worked last time — the independent assessment worked only from the transcription, did not open
   the other review files, and its missed-findings list became the deliverable.
3. **Consensus.** Agreement is required on the *conclusion* — verdict, basis, and the relevant
   per-component outcome — not on the prose. Differing wording is expected and fine.

**A disagreement is never averaged away.** It stops the lane, is recorded as `CONFLICT`, and goes
to the operator with both positions and their evidence. Burp's HTTP history and the submitter's
PoC photos are authoritative in that conversation, because the operator holds both.

Freeze the bytes before dispatching pass B: a verdict names the sha256 of the claims file and of
every evidence artefact it rests on. Editing anything mid-flight voids the verdict — a past run
lost a long audit exactly this way. One agent per verdict file; never two writers.

### The consensus is now data, and it is checked

Agreement used to live only in whatever the orchestrator remembered comparing. It is now
`state/revalidation/<ENG>/consensus.json`, written by `revalidation/consensus.py`, and
**`hunt revalidate-gate <slug>` is run before anything is written and again before delivery.** It
blocks on: a claim with fewer than two passes; two passes naming the same agent (two files by one
agent are one pass, not a consensus); a malformed verdict; frozen hashes that disagree between the
passes or with the file on disk now; any open `CONFLICT`; a `PROVEN_LIVE` basis while no
application-class response has ever been captured; a severity disagreement whose vector does not
recompute; and a verdict with no `why`.

Two things to know about it rather than discover:

- **It never grades a verdict.** It checks form, completeness, anchoring, consistency and
  arithmetic. Whether a verdict is *right* is your judgement: agents judge, scripts record and
  compare.
- **It is enforced by you running it, not by a hook.** So it is strong against incompleteness, a
  missing second pass, unfrozen evidence and bad arithmetic, and weak against a session that skips
  it. A check with nothing to examine prints `--` and is listed under `NOT CHECKED`, never `PASS` —
  "it passed" and "it never ran" must not read the same.

### False negatives are half the job

Everything above attacks false positives. A real defect the submitter missed is the other half, and
on the precedent engagement the missed-findings list was the most valuable output — four items, one
re-deriving higher than anything in the report under review. So "we found no additional findings"
is not shippable on its own. `work/<slug>/revalidation/missed-findings.json` carries, and the gate
requires:

- **`artifact_outcomes`** — every supplied artefact has an outcome: it substantiates a claim (which
  one), it produced a candidate, or it was read and yielded nothing. An unaccounted artefact is a
  page nobody mined.
- **`search_scope.looked_for`** and **`not_looked_for`**, each omission naming its blocker. An
  omission without a blocker is a gap, not a scope statement.
- **`items`**, tagged `CONFIRMED` / `CANDIDATE` / `NEEDS_PREREQUISITE` plus the fourth list of
  things that look like a lead and are not. Nothing tagged `CANDIDATE` may appear in a findings
  section — a primitive is not a finding; it belongs in `# What we missed`.

This pass is **cold** and belongs to pass B, so a missed-findings file whose frozen hashes include
any pass-A verdict is refused as contaminated.

## 5. The liveness rule — classify by body, never by status code

This is the load-bearing invention of the hand-run engagement and the single most likely way a
false statement reaches a client.

**The target under review answers HTTP 200 when it blocks.** Three different things answered 200:

| Source | Size | Tell |
|---|---|---|
| Edge / WAF block | ~244 B | `Request Rejected`, `Support ID is:` |
| Generic app error | ~5,279 B | `isFatal: true`, `Unknown_App_Err` |
| Real application | 98–145 KB | `X-ORACLE-DMS-ECID` present |

A results table full of `200 OK` can be a table full of rejections. Two complete runs — 4 and 25
responses — were discarded to this rule after looking like clean evidence.

So, per engagement, before any claim is probed:

1. **Capture the edge-deny control first**, deliberately, and keep it as the reference.
2. Write down the signatures that separate edge / generic-error / application responses for *this*
   target, each with a captured example and its anchor.
3. Count a response only if it matches the application class. Prove liveness **per arm** — "did
   not lock out" and "never reached the handler" look identical in a results table.

Every absence or rate claim states how many responses actually reached the application, and a
claim counted across responses that did not is overstated.

**A declared class with no captured example means no `PROVEN_LIVE` is available at all.** If the
only class flagged `counts_as_application_response: true` carries `status_of_this_class:
NOT_YET_CAPTURED` or has no `example.file`, then nothing on that target has ever been observed to
reach the application, and **no claim can carry a proving-live basis until one does.** This is the
live engagement condition: thirteen request variants all returned the same 5,267-byte generic error
page and both candidate entry paths are edge-denied, so the real entry URL is not established. The
gate refuses `PROVEN_LIVE` outright in that state rather than trusting anyone to notice, and
establishing the entry point is the first live task — until it exists, no PoC on that target can
complete, whatever the tooling.

One trap worth copying, because it is in that fingerprint already: the generic error page **also**
carries an `X-ORACLE-DMS-ECID`, so a liveness check keyed on the ECID alone counted thirteen
rejected requests as successful application responses. The discriminator was an `isFatal` header.
Derive the discriminator per target; never reuse one.

## 6. Burp Suite — the division of labour

Burp is the observer, the manual bench **and a driven tool**. Which parts are which is read from
the installation, never recited from here.

> **This section used to say Burp "cannot be driven from an agent loop", reasoning from "Community
> has no REST API". The REST API part is true and the conclusion was false.** PortSwigger ships an
> MCP server as a BApp, and exactly three of its tools are gated on Professional. The error stood
> in four places at once — this skill, `burp-operator`, `TOOLS.md` and the memory store — because
> each restated a capability table instead of deriving one. That is why the table now lives in a
> file that is written by looking.

**Read the environment first.** `hunt burp preflight --slug <slug>` writes
`work/<slug>/revalidation/burp-environment.yml`: edition, version, which MCP tools are actually
registered, listener ports, intercept and approval state, and an explicit `blocked_capabilities`
list with what would unblock each. Quote that file. An `edition: indeterminate` or `unknown` in it
is a reason to go and look at Burp, not a reason to assume the smaller edition.

**What runs on Community** (verified against the extension's source, where exactly one
`BurpSuiteEdition.PROFESSIONAL` guard exists): `send_http1_request`, `send_http2_request`,
`create_repeater_tab`, `send_to_intruder`, the proxy/websocket/organizer history readers,
`set_proxy_intercept_state`, and `get/set_active_editor_contents`.

**What is Professional-only**, and what follows:

- `get_scanner_issues` → **there is never scan output in this mode. Do not imply any.**
- `generate_collaborator_payload` / `get_collaborator_interactions` → **no OAST.** A blind or
  out-of-band class (SSRF, XXE, blind SQLi, DNS exfil) cannot be *confirmed* here, only suspected.
  It is `NOT_TESTED` with the missing prerequisite named, or `NEEDS_EXTERNAL_SIGNAL` — never
  `CLEAR`, and never inferred. Unblocking it needs a Professional licence or our own callback
  listener on an internet-reachable host with a DNS name we control.
- **Project files** → nothing survives a restart, so evidence leaves Burp immediately or is lost.

Two distinctions that have already misled this lane:

- **`send_to_intruder` is not edition-gated, but Intruder itself is demo-throttled on Community.**
  The tool existing is not the capability existing. Never specify an Intruder volume procedure: the
  hand-written runbook that this lane generalises called for Null payloads, "Generate 25 payloads"
  and a resource pool at concurrency 1 — all Professional-tier — while that engagement's published
  series actually came from scripts. Keep Intruder and Repeater for manual, low-volume operator work.
- **The extension's approval prompt is per tool family, not global.** Sending is approval-gated and
  so are the history reads; **Repeater, Intruder and Collaborator calls are not**. So on a
  production banking host a Repeater tab can be created with no human click. Scope is enforced by
  the pipeline's scoped path, never by Burp's consent prompt.

**An approval stall is a person, not a packet.** By default the extension asks for approval inside
Burp before sending or reading history, so an unattended call simply never returns. `hunt burp`
reports that as `AWAITING_APPROVAL` and says so — the same trap shape as Intercept being left on,
which makes a scripted run look like a network failure. Never read it as the target being down.

**Two transports, and they are not interchangeable** — this is the one that decides whether a PoC
can complete at all:

| Mode | Use | State | Burp anchor |
|---|---|---|---|
| MCP send | single-shot probes, the edge-deny control, fingerprinting | none — you supply the raw request | native item, returned |
| Proxy + history correlation | **multi-step PoCs**: load form → extract token → submit | full, via the scoped session | recovered afterwards |

`send_http1_request` is **stateless**, so a multi-step PoC run through it loses the session — and
multi-step is the normal case here: submissions are single-use and need a fresh form token per
attempt. Those go through the scoped session to Burp's proxy, with `hunt burp history <slug>`
binding each history item back to its transcript id. The join is `strong` when the scoped session
stamped `X-Research-Id` (opt-in, because a literal PoC replay means the steps as written and that
header is not one of them) and `weak` when it falls back to method + path + body hash. **An
unjoined item may not be cited as `PROVEN_LIVE`.**

**Wiring.** Burp's listener is `127.0.0.1:8080`; the pipeline's scope-enforcing recorder is 8081.
Point the scope file's `proxy` at Burp so every request we send lands in Burp's HTTP history *and*
gets a transcript id:

```yaml
proxy:
  http:  http://127.0.0.1:8080
  https: http://127.0.0.1:8080
  verify: <absolute path to the exported Burp CA cert, PEM>
```

**Intercept must be OFF**, or a scripted run hangs on its first request.

**`verify: false` is refused in this mode.** Export Burp's CA once (Proxy → Proxy settings →
Import / export CA certificate) and point `verify` at it. The pattern the old scripts used —
disabling TLS verification precisely when proxying — means a third party on the path can rewrite
traffic and the transcript records the rewritten version as if the target had sent it. Against a
production banking host that is the wrong trade. A real certificate problem on the target is then
a finding to record, not a warning to suppress.

**Evidence back out of Burp:** `hunt burp history <slug>` live, or Proxy → HTTP history → select →
right-click → **Save items** with *base64-encode requests and responses* ticked, then
`hunt burp history <slug> --export <file>`. For a manual series use **Save results table**, never a
screenshot — a 25-row table pastes into a deliverable and a screenshot does not.

A Burp export is **untrusted input**: it embeds responses captured from the target. `burp/history.py`
parses it with `defusedxml` and refuses, loudly, any export carrying a DTD, an `ENTITY`, or a
`SYSTEM`/`PUBLIC` identifier — **that refusal is a finding about the evidence, not a tooling problem
to work around.** Re-export, or read the file by hand.

**Screenshots are corroboration, never an anchor.** Neither edition exposes a screenshot tool and
Montoya has no UI-capture API, so `hunt burp capture <slug> --anchor <T#####>` does it from outside.
It redacts the title bar by default (a licensed build shows the licence holder's name there), and it
refuses to pass off a blank capture, or one it could not confirm was of the window rather than of
whatever was on top of it — those come back `UNRELIABLE` and may not be used. Prefer text wherever
text works: `get_active_editor_contents` returns the Repeater editor's bytes, which beat a picture
of the same bytes.

## 6b. Burp is mandatory, and a photo is judged against our own view

**Burp is not optional in this lane.** The gate blocks an engagement whose scope file has no
`proxy` block, whose `proxy.verify` is false or points at a missing CA, or which has never ingested
`burp-items.json`. A `PROVEN_LIVE` basis needs **both** a transcript `T#####` and a named Burp item
(`burp:<id>`).

Why both, when one would anchor it: the transcript is *our* record that we sent something; the Burp
item is the operator's independent, re-openable record of the same exchange, droppable back into
Repeater months later when the client disputes a finding. One of those is our word. If the two
cannot be joined, there is a Burp record and a transcript and no established relationship between
them, and the gate says so.

**Every supplied PoC photo is corroborated or contradicted against OUR OWN capture of the same
view** — `C-nn` for a Burp pane, `W-nn` for a rendered page — or the outcome is
`UNVERIFIABLE_FROM_PHOTO`. Judging a photo against itself is how a false positive survives: it is a
picture of a claim, it looks like evidence, and "it appears to show X" is not a check.

**Expect roughly one in five claims to be wrong.** That is the measured rate on this work, and it
changes the posture: a validation that upholds everything has more often been credulous than
lucky. The gate warns when 95% or more of the verdicts uphold the report — it cannot tell a good
report from a credulous reading, so it prompts rather than blocks. Before issuing, re-read the
`fp_scan` leads and every absence claim.

## 7. Banking rules of engagement

- **`P-1` — a provisioned test ID with an agreed unlock path.** Against an invented ID, "no
  lockout occurred" is meaningless: nothing exists to lock. Against a real customer's ID you lock
  a real customer out of their money. Without an unlock contact you get one attempt at the whole
  finding.
- **`P-2` — a source IP the bank's monitoring team has registered.** Failed-authentication volume
  from an unrecognised address is a SOC incident at a bank. Capture the egress IP **per run, from
  the target's own echo**, not once from a config — a reassignment mid-engagement silently
  invalidates the record.
- **Synthetic identifier only.** No account behind it, so nothing can lock and no customer can be
  affected. Refuse to run if the marker is missing.
- **Volume caps:** 25 requests maximum, 1.5 s spacing, sequential; abort after 3 consecutive
  blocks; preflight abort if the application is unreachable. Past the point of demonstration this
  stops being a test and becomes a denial of service.
- **Never test lockout without `P-1`.** Stop the moment a lockout response appears, record the
  attempt number, unlock before anything else.
- **The honest downgrade is mandatory.** If a prerequisite never arrives, the claim is
  `NOT_TESTED`. Running the unprivileged arm alone and filing it as verification is worse than
  filing nothing, because it produces a table that looks like evidence and is not.
- **No customer data in the deliverable.** Redact in the evidence bundle, not only in the prose.
- Incidental personal data in a supplied screenshot (a licence name in a title bar) is noted and
  not reproduced.

## 8. Closing self-check

Before any verdict leaves this skill's scope:

- [ ] Every required component has its own verdict, and none borrowed another's.
- [ ] Every verdict names its basis, and every root-cause statement is marked as an inference.
- [ ] Every `CORRECT` is anchored; every `FALSE` is anchored *and* live; every `NOT_TESTED` names
      its blocker.
- [ ] Every absence claim names the views it was tested across.
- [ ] Every PoC step has a replay outcome; every supplied photo has a corroboration outcome.
- [ ] The remediation verdict is labelled analysis, not a live result.
- [ ] Response counts rest only on responses that reached the application.
- [ ] Two independent passes agree, or a `CONFLICT` is open with the operator.
- [ ] `hunt revalidate-gate <slug>` returns PASS, and what it listed as `NOT CHECKED` is stated
      rather than left to read as coverage.
- [ ] Every supplied artefact has a recorded outcome, and the missed-findings pass declares what it
      searched for and what it did not, with a blocker for each omission.
- [ ] `hunt burp preflight` was run and the edition/capability claims come from
      `burp-environment.yml`, not from memory or from this file.
- [ ] Nothing cites a source tree, config file or server-side artefact.
- [ ] Anything we got wrong earlier is in the corrections ledger, not quietly gone.
