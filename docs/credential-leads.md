# Credential leads

A credential lead is a SIEM or identity-provider alert that says an application
identity signed in or called from a new source. Examples are an Elastic
`new_terms` rule on service-principal sign-ins, Entra workload-identity risk,
GuardDuty credential exfiltration, or Vigil's own `agent-identity` finding. The
lead starts a quiet hunt on a restricted Case, with the hypothesis that someone
else holds the identity's credential. The hunt changes nothing for the identity.

It is the third kind on the threat-hunt lead list, beside insider and
[decoy](decoys.md) leads. The row is `workflows.credential_leads` in
SystemConfig: `{sources, rule_names, readers, teams}`, the same shape as the
insider row. Edit it in the console (Agents & workflows → Threat Hunt → Credential
leads) or with `PUT /api/workflows/threat-hunt/insider-leads` and a
`credential` body. A save without `credential` leaves the saved row as it is.

- A finding is a lead when its `data_source` is in `sources`, or its title is in
  `rule_names` in any letter case.
- One source or rule name is on one kind only. A save that puts one on two kinds
  is refused, and no row is written.
- A list with a source or rule name needs a reader or a team. They are the only
  people who read the Cases it opens.

## Who a credential lead hunts

The lead hunts the finding's `user:` keys. A finding with no `user:` keys is
hunted on its `arn:` keys, and one with neither on its `email:` keys. Each
identity gets one claim, on one line:

> The credential of `user:<app id>` was used from `198.51.100.7` by a party
> other than the workloads that usually hold it, in the days around finding
> `<id>`

The claim names the finding's source addresses. A finding with none names its
hosts instead. Neither one is a subject of the hunt. When a declared agent
lists the identity literally in its `identities`, the claim names that agent.

A second matching finding on the same identity joins the hunt that is running.
A finding that names no identity starts no hunt. Its intake row says "names no
identity (account, ARN or email)".

## Getting the identity onto the finding

An Entra service-principal or managed-identity sign-in (`azure.signinlogs`,
category `ServicePrincipalSignInLogs`) has no `user.name`. When an Elastic alert
has no `user.name`, Vigil reads `azure.signinlogs.properties.app_id` as the
account. The finding then names `user:<app id>`.

## Worked example: Elastic, a service principal from a new address

**Unverified:** this rule has not been run against a live Elastic.

This `new_terms` rule alerts the first time a service principal signs in from an
address. "First time" means the first time in the last 30 days.

```json
{
  "name": "Entra service principal sign-in from a new source",
  "type": "new_terms",
  "index": ["logs-azure.signinlogs-*"],
  "language": "kuery",
  "query": "event.dataset:azure.signinlogs and azure.signinlogs.category:ServicePrincipalSignInLogs and event.outcome:success",
  "new_terms_fields": ["azure.signinlogs.properties.service_principal_id", "source.ip"],
  "history_window_start": "now-30d",
  "interval": "5m",
  "from": "now-6m",
  "severity": "medium",
  "risk_score": 47,
  "description": "A service principal signed in from an address it has not used in 30 days."
}
```

Put the rule's name in the credential list's rule names, and add a reader.

Once a source is accepted, it stops alerting, because the SIEM's history window
now holds it. Vigil keeps no baseline of its own.

## What is recalled

- **The hunt's verdict** is recalled on the identity.
- **A person's close** is recalled on the keys listed as IOCs on the Case.

A lead Case gets no IOCs by itself. To have a person's close recalled on the
identity or the address, add them as IOCs on the Case before closing it, for
example `user:<app id>` and `ip:198.51.100.7`.

A lead Case is restricted, so what it holds is recalled only by reads made for
that Case. A read for any other Case does not see it.
