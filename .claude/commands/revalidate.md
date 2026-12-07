---
description: Re-verify a vulnerability report somebody else wrote against an authorized client target (black-box, through Burp)
argument-hint: <report-screenshots-dir> --scope <scope.yml> [--format <format-screenshot>] [--photos <dir>]
---

Re-verify the third-party vulnerability report at: **$ARGUMENTS**

This is a **revalidation**, not a hunt. The report was written by somebody else and is about to go
to a client. The job is to say, per claim, what is correct, what is wrong, and why — and the bar is
that **no statement in the output is false**.

Print the opening run board (`run-board`), then delegate to the **revalidation-orchestrator**
agent. Give the agent call a `description` that says what is starting — `Revalidate <client>: 5
findings, 21 assertions` rather than `Report review` — and tell it that it **owns the board from
that moment**: it is a subagent, so its output is all the user will see, and the board you just
printed goes stale the instant it starts. Print the final board yourself when it returns.

Do **not** dispatch `sec-orchestrator` for this. Its spine — novelty gate, zero-day-only, CVSS
floor, duplicate check, programme eligibility — would refuse correct work here, and its standing
instruction to reach grey-box is the opposite of what this lane requires.

Give the orchestrator this brief:

**Inputs.** The report screenshots are the only description of the findings; the target host comes
from the report itself. PoC photos, if supplied, are claims *about* behaviour and are checked, not
trusted. A format screenshot, if supplied, is transcribed to a spec and confirmed by the user once
before anything is rendered.

**Authorization is a hard gate.** Before any packet: an engagement record under `programs/`, and a
lint-clean `work/<slug>/scope.yml` naming the host the report targets, with a human-written
`authorized_by` — never generated. `proxy.verify: false` is refused; export Burp's CA instead.
Refuse if the report's host is not the authorized one.

**Black-box, both sides.** The original testing was black-box, so this is: kind `url`, never
`grey`, and no source tree, config file or server-side artefact is read into the engagement even if
one is available locally. A root cause is an inference and is labelled one. "Absent" means "not
observed on the views tested". A claim that cannot be tested from outside is `NEEDS_INFO`, never
`FALSE` — failing to corroborate is not refuting.

**Every component of every finding gets its own verdict**: title, description, scope, severity, PoC
steps, PoC photos, impact, remediation. One per-finding verdict is the main way a bad report ships
clean — in the precedent engagement a finding was real and confirmed while its PoC showed a form
load rather than a submission, another's remediation was infeasible as written, and a third was
correct in every sentence while misleading the reader.

**PoC steps are replayed literally, in order, as written** — not a request that demonstrates the
same thing. Name the step that diverges.

**Liveness before anything.** Capture the edge/WAF deny control first and write this target's
response-class fingerprint, then classify every response by body and headers, never by status code.
The precedent target answers HTTP 200 when it blocks, and two complete runs were discarded to that
rule after looking like clean evidence.

**Twice, independently.** `claim-validator` reaches pass A; `claim-adjudicator` reaches pass B cold
from the same evidence with no sight of A's reasoning or verdict. Agreement on the conclusion
ships. A disagreement stops that claim and comes to the user with both positions — never averaged,
never resolved by picking the more confident pass.

**Report honestly.** For every claim, which passes actually ran. Anything blocked on a missing
prerequisite is `NOT_TESTED` with the blocker named, never presented as verification. Anything this
review got wrong earlier is recorded as `WITHDRAWN`, not quietly removed.

If no arguments were given, ask which engagement and where the report screenshots are. Do not
start a hunt instead.
