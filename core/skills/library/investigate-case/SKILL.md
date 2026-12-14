---
name: investigate-case
description: Method for working one open case from its findings to a supported disposition. Load at the start of a case.
---

# Investigating a case

## 1. Read what the case holds

Start with the case's own records and the findings attached to it. Note every
entity they name: hosts, identities, IPs, domains, hashes, processes. Those are
your pivots. Note the time window the findings cover. For network-flow
findings, read the case's flow totals (answered flows, bytes back) before you
decide whether the activity went beyond discovery.

## 2. Say what could explain it

Write down two or three explanations before you query: at least one benign and
one malicious. Each should predict something you can check. A lockout storm,
for example, is a stale credential on a scheduled task (one source host, a
regular interval, one account) or password spraying (many accounts, many
sources, a short burst).

## 3. Check the predictions

Query for what would separate the explanations, not for more of what you have.

- Widen the window before you trust an empty search: the activity may sit just
  outside it.
- Ask the telemetry, not only the findings: detection only scored what it saw.
- Look an observable up in the indicator database before you call it clean.
- Search the findings for the same entity on other hosts or identities: one
  case is often part of a larger one.

## 4. Decide what you can support

- **malicious**: a cited result shows attacker activity.
- **suspicious**: results point toward it but do not show it.
- **benign**: a cited result positively shows a legitimate cause.
- **false_positive**: the detection fired on something that is not what it
  looks for, and a cited result shows what it actually was.
- **blocked_attempt**: a cited result shows the attack attempt and a control
  blocking it; telemetry for the accounts, sources and window it implicates
  shows nothing succeeded or followed; no response remains. The case closes
  as resolved. Failures alone, without that telemetry, are suspicious.
  proposed_actions is empty, unless the attempt exposed a credential though
  the access was blocked (the right password denied by MFA or conditional
  access, a refused token replay): then propose only revoke_session or
  disable_user on each implicated account, saying so in the reason. Any other
  proposal means a response remains, so the answer is not blocked_attempt.
- **inconclusive**: the tools could not separate the explanations. Say which
  query would.

Benign, false_positive and blocked_attempt are reviewed before they stand.
Absence of results does not support any of them.

## 5. Write it so a reader can act

Lead with what happened. Cite the refs you rest on. List every gap with the
reason it stayed open. Next steps go most important first, and each names who
or what it touches.
