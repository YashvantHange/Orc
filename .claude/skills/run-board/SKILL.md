---
name: run-board
description: >
  The run board — the numbered vertical roster of every agent in a hunt, its status, and the running
  tally, re-emitted at every step boundary so the user can always see what is running and what is
  still queued. One source of truth for how progress is displayed. Load at the start of every hunt
  (the orchestrator owns the board; every agent writes lines that reference it).
---

# The run board

A hunt is a fleet of agents, and the user cannot see any of them. The board is the fix: **one numbered
vertical list of every agent in the run, printed in full at every boundary**, with a status marker and
a one-line result per row. Not a paragraph about what is happening — a board you re-print.

Rule: **no boundary passes without a board.** Entering a step, tasking an agent, booting the target,
starting a sweep, an agent returning, a confirmation, a gate — reprint the board. If you are about to
go quiet for more than a couple of minutes, print it first.

## The board is state, not prose — drive it with `hunt board`

Do not retype the board from memory. It lives in `work/<slug>/board.json` and `hunt board` renders
it, so a reprint physically cannot disagree with what happened. Open it with the **whole roster** at
the start of the hunt, then mutate one row at a time:

```
hunt board init <target> --kind src --step 1/9 \
     --row "target-model:scopes, exits, invariants (the opening pass)" \
     --row "web-recon-hunter:surface inventory" \
     --row "target-aimer:aim the probes at this target" \
     --row "rce-exec-hunter:B code execution" \
     --row "server-side-hunter:C fetch, files & protocol" \
     --row "authz-logic-hunter:A access control" \
     --row "state-integrity-hunter:H error-path & cross-request state" \
     --row "dynamic-prover:runtime confirmation loop" \
     --row "chain-analyzer:compose findings into attack paths" ...

hunt board start  <target> 2 --result "tracing 6 ranked leads"
hunt board set    <target> 2 --result "7/11 classes · 1 HIT (SSTI /render)" --show
hunt board done   <target> 2 --result "1 HIT · 9 CLEAR · 1 BLOCKED"
hunt board block  <target> 5 --result "no browser — install playwright to unblock"
hunt board tally  <target> --step 5/9 --covered 23/47 --hit 3 --clear 18 --blocked 2 \
                  --not-confirmed 4 --needs-signal 1 --untested 6
hunt board lane   <target> <id> --layout github     # appends writer/auditor/editor/gate rows
hunt board show   <target>                          # reprint — this is what you paste
```

Every mutating call reprints the full board, so the reprint at a boundary is free: the call that
records the state *is* the call that prints it. Row numbers are assigned at `init` and never reused;
**Every verdict has a counter, on purpose.** `--not-confirmed`, `--needs-signal` and `--untested`
exist because a verdict with nowhere to be counted gets tallied as CLEAR or BLOCKED instead — the
absorption the `vuln-playbooks` legend forbids. They render only when non-zero, so a hunt without them
looks exactly as before, but a hunt that has them cannot hide them. `UNTESTED` is the honest count of
rows that have an owner and have not run: **owned is not tested.**

**Row 1 is the opening pass, and it is always row 1.** `target-model` runs before any class hunter,
so it opens at `[ ]` on the very first board the user sees and stays visible until it is closed —
the same mechanism that keeps the group-H manual rows from going quietly missing. Close it with the
validator's own numbers, not an impression:

```
hunt board done <target> 1 --result "model.md: 26 structures, 14 exits, 142 cells, 96% coverage"
```

A board whose row 1 is still `[ ]` at the end of a hunt is a hunt that only swept sinks. Say that in
the verdict rather than letting the class list imply otherwise. `hunt model-check <target>` is what
decides whether the row may be closed, and it checks form only — it cannot tell you the model is
*right*, so never close the row on a PASS alone if you know the model is thin.

`add` and `lane` append. The tally is forward-only — a call that would lower `covered`/HIT/CLEAR/
BLOCKED is refused rather than silently accepted, because a tally that can go down is a tally that
was guessed at. Elapsed clocks per row come from the state, not from your sense of how long it felt.

`hunt board show <target> --watch` redraws every 2s — hand that to the user in a second terminal and
they can watch the fleet without reading the transcript.

The roster itself is queryable: **`hunt agents`** prints every agent with its model, tools and the
skills it loads, and `hunt agents --skills` inverts it (each skill, and which agents load it). Read
it when planning the roster so the rows you open match agents that actually exist.

## The format

`hunt board show` emits exactly this. The format is documented here because you still need to read a
board — but you produce it with the command, never by hand.

```
HUNT BOARD — acme/example-app (src) · step 5/9 · covered 23/47 · 3 HIT · 18 CLEAR · 2 BLOCKED
  1. [x] web-recon-hunter     surface inventory     done     61 endpoints · 118 params · 3 identities
  2. [>] rce-exec-hunter      B code execution      RUNNING  7/11 sinks · 1 HIT (SSTI /render)
  3. [>] authz-logic-hunter   A access control      RUNNING  12/13 classes · 0 HIT
  4. [x] authn-crypto-hunter  C identity & secrets  done     0 HIT · 9 CLEAR · 1 BLOCKED
  5. [ ] xss-hunter           D cross-site scripting queued   browser required
  6. [ ] report-writer        EX-01 · github        queued
  7. [ ] report-auditor       EX-01 · factual       queued
  8. [ ] report-editor        EX-01 · editorial     queued
  9. [ ] delivery gate        EX-01 · receipt       queued
```

**Header line:** target + kind · `step <n>/<N>` · the coverage tally (`covered X/Y · n HIT · n CLEAR ·
n BLOCKED`). The tally is cumulative and only ever moves forward; the final coverage table is this
tally expanded.

**Rows:** `<n>. <status> <agent>  <scope>  <state>  <one-line result>`.

- Numbers are **stable for the whole hunt**. Row 3 is the same agent in every reprint. New work appends
  new rows; nothing is renumbered, ever — the user is tracking numbers between prints.
- **Every agent appears from the first print**, including ones not started yet. A roster that grows as
  you go hides how much is left. Print the plan, then watch it fill in.
- The result column is facts, not adjectives: counts, verdicts, the endpoint that fired.

**Status markers:**

| Marker | Meaning |
|---|---|
| `[ ]` | queued — planned, not started |
| `[>]` | running now |
| `[x]` | returned, work accepted |
| `[!]` | blocked — say what blocked it in the result column, and what would unblock it |
| `[-]` | not applicable — say why (`N/A black-box`, `no browser`) |

`[!]` and `[-]` are first-class outcomes. A row quietly flipped to `[x]` because it was inconvenient to
explain is the one failure mode this board exists to prevent.

## Per-agent lines reference the board

Every agent's own progress lines carry its board number, so any line traces to a row:

```
[2/9 injection] tracing 6 ranked leads + 3 unflagged handlers
[2/9 injection] SSTI HIT on /render?tpl — marker 49 in body, reproduced 3×
[2/9 injection] 7/11 classes done · 1 HIT · 5 CLEAR · 1 BLOCKED
```

Hunter subagents do not print the board (they cannot see the other rows). They print their own numbered
lines; the orchestrator folds those into the next reprint.

## Whoever is running the hunt owns the board

`sec-orchestrator` is usually itself a subagent, spawned by the main session. That hands off board
ownership, and getting this wrong is how a board gets printed once and never again:

- The **main session** prints the opening board when it delegates, and gives the `Agent` call a
  description that says what is starting — `"Hunt langchain: recon + scan"`, not `"Security hunt"`.
- From the moment it starts, **the orchestrator owns the board** and reprints it. Everything the user
  sees for the next hour is the orchestrator's output, so a board it doesn't print is a board that
  doesn't exist. Print one immediately on starting, before the first tool call.
- When the orchestrator returns, the main session prints the final board.

**Two counters, don't conflate them.** `step <n>/<N>` is the workflow step (`sec-orchestrator`
§ Workflow, 0–8). The row numbers are agents. A board can legitimately read `step 3/9` with 8 rows —
they count different things, so label them and never renumber rows to match the step count.

## Every action has to be legible

A board tells the user *which* agent is working. It doesn't tell them what that agent is doing right
now, and a column of raw shell is not an answer:

```
Bash(cd "C:/.../libs/langchain_v1/langchain" && sed -n '100,200p' chat_models/base.py)
Running…
```

That is the hunt's visible surface for minutes at a time, and it reads as noise. **Every tool call
carries a `description` written for the user, not for you** — say what it does and why it matters, in
active voice:

| Instead of | Write |
|---|---|
| `Security hunt on langchain` | `Hunt langchain: recon + static scan` |
| the raw `sed -n '100,200p' chat_models/base.py` | `Read the model-init path for an unvalidated provider string` |
| `tail -30 scan.log && ls work/langchain/` | `Check whether the static scan finished and what it produced` |
| `python -m venv lcvenv && pip install …` | `Build the throwaway venv the PoC will run in` |

Rules that make this hold up:

- **Name the intent, not the mechanics.** `cd`, `tail`, pipes and flags are visible in the command
  already. The description is the part the command cannot say: what you expect to learn.
- **Announce anything slow before you start it** — a dependency install, a clone, a boot, a fuzz pass,
  a crawl. `[2/9 injection] installing langchain into a throwaway venv, ~2 min` costs one line and
  removes the entire "is it stuck?" question.
- **A long silent stretch needs a board reprint, not just a description.** If several tool calls run
  back to back, reprint between them with the row's result column updated.
- **Say what came back.** A tool call whose result never gets mentioned reads as work that vanished.
  One line: what you read, and what it changed about the hypothesis.

## The report lane

The moment a lead is confirmed, the hunt opens a **report lane** for it and the lane's agents are
appended to the board as their own rows — writer, auditor, editor, gate — tagged with the finding id.
Confirming a bug and leaving no visible trace of what happens to it next is exactly the gap this
closes. See the report-first rule in `sec-orchestrator` and `report-craft`.

```
HUNT BOARD — acme/example-app (src) · step 6/12 · covered 31/47 · 1 CONFIRMED (EX-01) · 2 leads
  ...
  6. [x] report-writer        EX-01 · github    done     reports/acme__example-app-CWE-400-EX-01.md
  7. [x] report-auditor       EX-01 · factual   PASS     18/18 file:line verified at 6b0c9c1
  8. [>] report-editor        EX-01 · editorial RUNNING
  9. [ ] delivery gate        EX-01 · receipt   queued
 10. [ ] rce-exec-hunter      B — resume        queued   3 sinks left after EX-01 ships
```

A second finding opens a second lane with its own rows (11, 12, 13, 14), never by reusing the first
lane's numbers.

## Mirror it in TodoWrite

Keep the same rows in TodoWrite so the state is visible in the UI as well as in the text. Same numbers,
same order. The board is the narration; the todo list is the checkbox.

## What not to do

- Do not print a partial board ("the two agents that changed"). Reprint all of it — the value is that
  one glance answers *what is left*.
- Do not renumber, reorder, or drop finished rows.
- Do not print a board with an invented row state. A row is `[x]` when the agent returned and you read
  what it returned, not when you expect it to finish soon (No Assumption, `guardrails`). `hunt board
  done` is the only thing that sets `[x]` — call it *after* reading the return, never before.
- Do not hand-type a board block. If you find yourself typing `HUNT BOARD —` into a message, the state
  and the print have already diverged; run `hunt board show` instead.
- Do not replace the board with prose. Prose goes *after* it, when something needs explaining.

## Swarm rows

A sized swarm lands in ONE call, not row by row:

```
hunt board swarm <target> --member "rce-exec-hunter#1:services/api/** · deserialization"                           --member "rce-exec-hunter#2:workers/** · model loading" ...                           --passes 2 --plan sha256:...
```

This does not violate "the roster never grows as you go": a swarm's width and membership are decided
once, after recon and aiming, **before any member is tasked**, so the user sees the full shape
immediately. Numbers stay stable and nothing is ever renumbered, exactly as everywhere else.

- Member rows carry a disambiguated label — `rce-exec-hunter#2` — with the shard in the `scope`
  column. The renderer auto-widens, so nothing else changes.
- The header gains `· swarm 24` and, when the swarm runs in more than one pass, `· pass 1/2`.
- A degraded shared limiter shows as `· LIMITER_DEGRADED`. It means every request is being
  serialised and the swarm that is running is not the swarm that was sized — treat it as loud.
- `hunt board show <target> --watch` is the right view at 30 rows and already self-terminates.

### A fleet: several swarms, one board

`hunt board swarm <target> --id <role> --role <role> --member ...` adds each swarm of a fleet in its
own call. With more than one swarm the rows are printed under a group heading per swarm and the
header reads `fleet 4x30` instead of `swarm 30`; with a single swarm nothing changes.

```
HUNT BOARD — acme (src) · step 5/9 · covered 23/47 · 3 HIT · 18 CLEAR · fleet 4x30
  1. [x] web-recon-hunter              surface inventory        done     61 endpoints
  -- coverage --
  2. [>] coverage/rce-exec-hunter#1    code execution           RUNNING  7/11 sinks · 1 HIT
  -- depth --
  6. [~] depth/rce-exec-hunter#1       Registry / plugin table  HANDOFF  eval sink -> prove#1
  -- prove --
 14. [>] prove/dynamic-prover#1        handoffs from rce-exec   RUNNING  confirming F021
```

`[~] HANDOFF` is the sixth row state. A member that handed its lead to another is neither `done` (no
verdict was produced) nor `blocked` (nothing defeated it), and marking it either way lies about what
happened. It is **not** counted in the tally — the receiving member's verdict is the one that counts,
and counting both would count the row twice.

### The revalidation board

A revalidation is not a hunt and its board does not have coverage rows -- nothing is being swept.
The unit is the **assertion**, and the tally that matters is how many assertions have a verdict
that two independent passes agree on.

```
hunt board init <slug> --kind revalidate --step 1/9      --row "report-intake:report source -> dossier + assertions (transcribed twice)"      --row "engagement-scout:facts + claims -> what can be established live here"      --row "format-transcriber:client format screenshot -> confirmed spec"      --row "burp-operator:wiring, edge-deny control, response-class fingerprint"      --row "claim-validator:pass A -- settle each assertion"      --row "claim-adjudicator:pass B -- cold, same evidence, no sight of A"      --row "consensus:agree or CONFLICT to the operator"      --row "report-auditor:factual audit (document mode)"      --row "report-editor:format conformance against the confirmed spec" ...

hunt board set <slug> 4 --result "14/21 assertions - 9 CORRECT - 2 WRONG - 3 NEEDS_INFO" --show
hunt board block <slug> 5 --result "T-2 arm A blocked - no provisioned test ID (P-1)"
```

Two board rules specific to this lane:

- **`engagement-scout` runs before any probing is planned.** Its sheet says which assertions are
  worth aiming at and which are `NOT_TESTED` by construction, so a test plan written before it is
  a plan that does not know what it cannot establish.
- **`burp-operator` must be `done` before `claim-validator` starts.** A board showing pass A running
  without a response-class fingerprint is showing work whose every count is unsafe.
- **A `CONFLICT` is its own visible row state, not a `block`.** Nothing defeated the lane -- two
  passes disagreed, and the operator owes a decision. Showing it as blocked hides that a human is
  the next move.

An assertion with one pass is **never** tallied as verdicted. The double-verification is checked by
`hunt revalidate-gate`, which an agent has to run - it is a CLI, not a hook - so the board is still
where a missing second pass is visible at a glance.

Forged swarm members are registered below by `hunt swarm forge` and removed by `hunt swarm retire`.
Do not hand-edit the block.

<!-- SWARM-REGISTRY:BEGIN -->
- **ads-overlay-hunter** - forged swarm member, dispatched as part of the sized swarm (see `swarm` skill).
- **cast-ipc-hunter** - forged swarm member, dispatched as part of the sized swarm (see `swarm` skill).
- **linux-privesc-hunter** - forged swarm member, dispatched as part of the sized swarm (see `swarm` skill).
- **media-manifest-hunter** - forged swarm member, dispatched as part of the sized swarm (see `swarm` skill).
- **moq-transport-hunter** - forged swarm member, dispatched as part of the sized swarm (see `swarm` skill).
- **packaging-supplychain-hunter** - forged swarm member, dispatched as part of the sized swarm (see `swarm` skill).
- **shell-quoting-hunter** - forged swarm member, dispatched as part of the sized swarm (see `swarm` skill).
- **telemetry-egress-hunter** - forged swarm member, dispatched as part of the sized swarm (see `swarm` skill).
- **text-render-hunter** - forged swarm member, dispatched as part of the sized swarm (see `swarm` skill).
- **wayland-session-hunter** - forged swarm member, dispatched as part of the sized swarm (see `swarm` skill).
<!-- SWARM-REGISTRY:END -->
