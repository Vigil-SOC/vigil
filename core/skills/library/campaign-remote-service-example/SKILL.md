---
name: campaign-remote-service-example
description: An example campaign -- discovery, then a remote service and a transfer from source toward target. Read only when your brief names this campaign.
metadata:
  roles: "source target"
---

# Campaign: remote service (example)

A campaign of three steps across two hosts. Run it as `attack-emulation` says a
campaign runs. The brief names a listed host for each role; this skill names
no host.

## Roles

- `source`: the host the steps run on.
- `target`: the host the second and third steps act toward.

## Steps

1. T1018 on `source`.
2. T1021.002 on `source`, toward `target`.
3. T1570 on `source`, toward `target`. Requires step 2.

## An honest result

Three scored steps, in this order, read from the run with `analyze_coverage`
`by_layer`. A step that did not run, or whose runner failed, reads unknown and
is named with its reason; it is never counted as caught or missed. If step 2
did not run, step 3 is skipped and said so. If either role has no listed host
in the brief, nothing runs and the role is named.

What each technique's test does on a host is decided by the operator's own
emulator and its content. Vigil neither ships nor inspects that content; this
campaign names techniques only.
