# Revalidation — <CLIENT> <REPORT TITLE>

**Reviewer:** <name>
**Date:** <date>
**Report reviewed:** <exact document name>
**Evidence:** <n> supplied artefacts (S-01…S-nn), plus live verification <date>
**Method:** black-box, through Burp. <n> findings, <n> assertions.
**Test source:** <egress IP, captured from the target's own echo> · single User-Agent · <UA>
**Identifier:** <synthetic id> — no account exists, so no customer account could be affected and
no lockout could occur.

> Used when the client has supplied no format screenshot. If they have, `format-transcriber`
> produces the spec and this file is not used — a transcribed spec always wins over this default.

## Verdict

| Finding | Verdict | Basis | Severity |
|---|---|---|---|
| R-01 | | | |

One row per finding, but the verdict in it is a summary of the component table below — never a
substitute for it.

---

# R-0N — <the original finding's title, verbatim>

> *"<the original finding title and severity, quoted>"*

### Verdict: <one sentence>

**Basis:** <verified live / read from the supplied evidence, not re-tested / inferred from external
behaviour>

### Components

| Component | Verdict | Basis |
|---|---|---|
| Title | | |
| Description | | |
| Affected scope | | |
| Severity | | |
| PoC steps | | |
| PoC photos | | |
| Impact | | |
| Remediation | | |

### Evidence — <n> attempts, <date>

<The measured series. One row per request: what was sent, what came back, and the signature that
proves it reached the application rather than an edge device. State how many of the responses
counted actually reached the application.>

### What is correct

### What is wrong

### PoC as written

<Replay outcome: REPRODUCES / REPRODUCES_WITH_CORRECTION / STEPS_DO_NOT_SHOW_IT / CANNOT_REPLAY.
Name the step number that diverges. Supply the replacement step where one is needed.>

### Remediation as written

<CORRECT / INCOMPLETE / MISDIRECTED / INFEASIBLE / ABSENT, with the reason. This is analysis, not a
tested result: we cannot see or change the configuration. An INFEASIBLE carries its bound.>

### Recommended wording

> <Paste-ready replacement text for the finding, with its scope limitation stated.>

---

# What we missed

<Items present in the evidence and absent from the report. Tag each: CONFIRMED (anchored) /
CANDIDATE (visible, untested) / NEEDS_PREREQUISITE. Then a short list of things that look like a
lead and are not, with why — so the next pass does not re-chase them.>

# Corrections to this review

| Claim | Status |
|---|---|
| *<a verdict this review issued earlier>* | **WITHDRAWN.** <what the evidence actually showed> |

Recorded rather than silently removed. Publishing this list is what makes the rest credible.

# Test methodology

**Liveness rule.** <This target's response classes: what an edge/WAF block looks like, what a
generic application error looks like, and what proves the application itself answered. Every
response in this review was classified by body and headers, never by status code.>

**Volume.** <Requests sent, spacing, elapsed window, and the caps observed.>

**Not tested.** <Every claim blocked on a prerequisite, with the prerequisite named. A claim that
was not tested is never presented as verified.>

**Black-box boundary.** No source, configuration or server-side artefact was available or used.
Root-cause statements are inferences from external behaviour and are labelled as such.
