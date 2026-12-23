# Owners of data sources

When a SIEM data source stops sending events, or stops carrying a field rules
need, the rule health bell folds the broken rules into one item for that source
or field. Declare who owns the source in the site's `owners` section, and that
team is told when the item opens.

## Declaring an owner

`owners` takes one more selector kind, allowed nowhere else:

```yaml
---
owners:
  - team: Platform Logging
    selectors:
      - "data_source:elastic:logs-endpoint.events.*"
      - "data_source:splunk:index=main sourcetype=WinEventLog:Security"
      - "data_source:wazuh:sshd"
---
```

- `data_source:<siem>:<source>`, where `<siem>` is `elastic`, `splunk` or
  `wazuh`, and `<source>` is the source exactly as the Sees check stores it:
  Elastic's index pattern list (`logs-*,winlogbeat-*`), Splunk's
  `index=X sourcetype=Y` or `datamodel DM.Dataset`, or Wazuh's decoder.
- Only the first two colons split it, so a source can hold colons, spaces and
  commas. Quote the line in YAML: a source that starts with `*` or holds `: `
  is otherwise not one string.
- Matching ignores case and surrounding spaces. `*` matches any run of
  characters and is the only wildcard.
- A `data_source:` selector in `zones`, `crown_jewels` or any other list is
  refused with its file and line. It never matches or overlaps an Entity Key or
  a `cidr:` range, so a source owner never shows as owning a crown jewel, a zone
  or an agent.
- `team` is resolved against active teams, ignoring case. Several matching
  owners make several owning teams.

An item with no owner shows, in the bell and on its `declare` field, the exact
line to add under `selectors`.

## Who is told

At the end of each rule sync, for every open source or field item with a
resolved team, each member of that team who holds `detections.read` and has an
active account gets one notice (kind `rule_source_down`) in the bell, and by
mail when mail is configured. One notice per sync names every item newly open
for that team, and links to Rules filtered to their rules.

A team is told about an item once. The notices are the record: an item is
skipped when the team already has a notice holding its key created after the
item's Sees flags opened. A source that recovers and stops again is told again.
An item with no declared owner sends nothing and stays in the bell.

## Filtering to my teams

- Bell: the **My teams** toggle.
- API: `GET /api/detection-rules/health-inbox?mine=true`.
- Agents and `/mcp`: `identify_gaps` and `get_gaps_report` take `mine`, which
  narrows `rule_health.items` to the items a team of the caller owns.
