# Engagement — <CLIENT> (revalidation)

Copy to `programs/<client>-engagement.md` and fill it. The revalidation lane **refuses to run**
without this file and a lint-clean scope file. Nothing here is generated: every line is a human's
attestation or a verbatim quote from the client.

## Authorization

| | |
|---|---|
| Client | |
| Authorized by | *name and role of the person who authorized it* |
| Authorization reference | *the document, ticket or email this rests on* |
| Date authorized | |
| Test window | *start and end, ISO-8601* |
| Our source IP | *captured per run from the target's own echo — a reassignment mid-engagement silently invalidates a one-off record* |

## Target

| | |
|---|---|
| Host(s) | *as named in the report under review* |
| Product / platform | *as fingerprinted from outside, not as assumed* |
| Context path | |

## The client's own stated scope — verbatim

> *Quote it exactly, including what it leaves blank.*

**Gaps to raise with the engagement owner, not to work around.** A recorded scope of one endpoint
with "Exclusions: None specified" and "Testing Instructions: N/A" against a production banking
authentication endpoint means there is no recorded authorization boundary. That belongs in the
methodology section and in an email, not in silence.

## Prerequisites

| Id | What | Status |
|---|---|---|
| P-1 | Provisioned test ID **and an agreed unlock path** | |
| P-2 | Source IP registered with the bank's monitoring team | |

Without P-1, lockout is `NOT_TESTED` — against an invented identifier "no lockout occurred" is
meaningless, and against a real customer's identifier you lock a real customer out of their money.
Without P-2, failed-authentication volume is a SOC incident.

## Rules of engagement

- Synthetic identifier only, with no account behind it. Refuse to run if the marker is missing.
- 25 requests maximum, 1.5 s spacing, sequential. Abort after 3 consecutive blocks.
- Preflight abort if the application is unreachable.
- Never test lockout without P-1. Stop at the first lockout response, record the attempt number,
  unlock before anything else.
- No availability testing, no destructive verbs, stop at n=1.
- No customer data in the deliverable; redact in the evidence bundle, not only the prose.

## Escalation

| | |
|---|---|
| Security contact | |
| Out-of-hours contact | |
| If we appear to have hit a live incident | Stop, preserve what we have, report immediately |

## Deliverable

| | |
|---|---|
| Output format | *the client's format screenshot → confirmed spec at `templates/formats/<client>.yml`* |
| Spec confirmed by | *operator, date — confirmed once before the first render* |
| Delivery folder | |
