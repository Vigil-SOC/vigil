# Site traffic

Once a day, Vigil reads connected sources for the connections between the zones and crown jewels the site declares (`site/*.md`), and keeps totals only. No address, machine name or record from the traffic is stored, and none is logged. The totals inform only: nothing here raises an alert, opens a case, sends a notice, changes a verdict or permits an action. The Day 1 Report's site section reads them (#6515).

## The daily read

The daemon's `site_traffic` task runs hourly. Each run reads every whole UTC day that has been closed for two hours, up to 7 days back, so a day missed while a source was down or unset is read on a later run. A day already read is not read again.

It does nothing when:

- the Day 1 Report's site module (`site`) is switched off;
- no zone or crown jewel is declared;
- no tool binding in force carries a `traffic` part.

Replicas take turns under an advisory lock. Each source is read on its own: one that fails does not stop the others.

### Two passes

1. **The first pass** reads crown jewel traffic and admin-type access: RDP (3389), SSH (22), SMB (445), WinRM (5985, 5986), RPC (135) and VNC (5900). Its rows carry first and last seen.
2. **The second pass** reads all traffic, including the first pass's, as totals.

When both are read, counts and machine counts come from the second pass, and first and last seen come from the first. The two are never added together. When the second pass cannot be read, the day is **first pass only**, and only crown jewel traffic and admin-type access were read.

### Where a row is placed

Each returned row is placed in memory with the `core.site` matchers on its two addresses. Then the addresses are dropped.

| End | When |
|---|---|
| `zone:<name>` | A zone's selector covers the address. An address in two zones counts in each. |
| `crown_jewel:<name>` | A crown jewel's selector covers the address. It also counts in its zone. |
| `administrators:<crown jewel>` | The address matches one of that crown jewel's `administered_by` `cidr:`/`ip:` selectors, and the other end is that crown jewel. Counted apart from its zone. |
| `undeclared` | A private address in no zone. |
| `internet` | A public address in no zone. |

Multicast, broadcast, loopback and link-local rows are dropped. So is a row whose two ends are the same: traffic inside one zone is not covered.

### What is kept

`site_traffic_totals` holds one row per day, source, from-end, to-end, port and outcome:

- the connections, and the distinct machines on each end that day;
- first and last seen, from first-pass rows only;
- a fingerprint of each end's declaration that day: a short hash of the item's kind, name and selectors. It is null for `undeclared` and `internet`;
- whether the source can tell the direction.

An end pair keeps at most 50 ports a day, admin-type ports first and then the busiest. The rest fold into one row with no port, and `folded` says how many ports it holds.

`site_traffic_reads` holds one row per day and source: `read`, `first_pass_only`, or `not_read` with a reason:

| Reason | Meaning |
|---|---|
| `no_network_index` | The source's index field is unset (Elastic: no network index named). No call is made. |
| `cut_off` | The answer held more rows than the part's `limit`. None of its rows is kept. |
| `source_failed` | The source could not be reached, refused the call, or answered without its records. Only the failure's kind is kept, never its text. |
| `no_records` | Both passes returned no rows. This is "not read", never "not seen". |

A later run asks again for a day that was not read, or read first pass only, because the source failed or no index was named. A retry that reads less than the first pass did keeps what it kept. A cut-off or empty day stays as read.

The daemon's cleanup removes rows older than 90 days.

## The `traffic` part

A fact read (see [Entity facts](entity-facts.md#the-fact-read)) may carry a `traffic` part beside `list` and `at`. Like `at`, it needs no `kinds`.

```yaml
label: Elastic
traffic:
  first:                  # crown jewels and admin-type ports
    - args: {…}           # tool optional, as for other parts
  second:                 # all traffic
    - args: {…}
  rows: aggregations.flows.buckets   # dotted path to the records
  source: key.src                    # paths into each record
  destination: key.dst
  port: key.port
  count: doc_count                   # optional; a row without one is 1 connection
  outcome: key.outcome               # optional
  blocked: [failure]                 # the outcome values that mean blocked
  first_seen: [first.value_as_string, first.value]   # optional, ISO 8601 or epoch ms
  last_seen: [last.value_as_string, last.value]
  direction:                         # optional; without it the source side opened it
    path: network.direction
    opened: [outbound]
    replies: [inbound]               # a reply row is dropped
  limit: 10000                       # rows per pass, 1 to 60000; default 10000
  target: {arg: index, config: network_index}   # optional; no default
```

- **Placeholders.** Both passes fill `{from}` and `{to}` (the day, ISO 8601 UTC, to the last millisecond) and `{limit}` (the row limit plus one, so a full answer and a cut-off one differ). The first pass also fills `{addresses}` (every crown jewel's `cidr:`/`ip:` selector value) and `{ports}` (the admin-type ports). The second pass refuses those two.
- **Filling.** An argument that is a placeholder alone takes the value itself: a list stays a list and `{limit}` a number. Inside a longer string, a list or a number is written as JSON (`[22, 135]`), and text as `{value}` is written in other parts. `{{` and `}}` are literal braces.
- **The row limit.** Ask the source for `{limit}` rows. An answer holding more than `limit` rows reads "not read: cut off at N rows" for the first pass, or makes the day first pass only for the second. It is never truncated and kept.
- **target** names the argument that says what is searched, and the integration field it is read from. Unlike the `at` part's, it has no default: while the field is unset, the day reads "not read: no network index named" and nothing is called.
- **Never stored.** Every path goes through the [never-stored check](entity-facts.md#never-stored). A path into an aggregation bucket's `key` (`key`, `key.src`) and `doc_count` pass it.
- The tool's class is checked before every call, as for facts.

### Elastic

Elastic ships this part on `elastic_search_logs`. It reads the ECS `source.ip`, `destination.ip`, `destination.port` and `event.outcome` (`failure` is blocked), one composite aggregation a pass, and `@timestamp` for the first pass's first and last seen. ECS `source.*` is the side that opened the connection, so there is no direction path. A reply that the sensor recorded in the same connection's document is counted with it, not as a link back.

Its index is the Elastic integration's **Network Index** (`network_index`), under Settings › Integrations › Elastic. Name the index or pattern of ECS network records. The alert index pattern is not used. Until it is set, every day reads "not read: no network index named".

### Microsoft Defender (unverified)

Defender ships this part on its `mde_address_devices` binding, beside the `at` part: a server's first fact read is its only one. Both passes call `mde_network_traffic`, one fixed advanced-hunting query over `DeviceNetworkEvents` through Microsoft Graph `runHuntingQuery`, on the same app credential and the **ThreatHunting.Read.All** permission as the address read. It takes no query text. The first pass's addresses (IPs or CIDRs) and ports are validated, then written into the query only as literals.

- **What it sees.** Only the connections Defender's onboarded devices recorded, not every connection on the site. Traffic between two machines with no sensor is not read. Advanced hunting keeps 30 days.
- **Direction.** Defender writes each row from the device's side. The tool turns each row around so its source is the side that opened the connection: `InboundConnectionAccepted` is the remote address to the device's port, and `ConnectionSuccess`, `ConnectionFailed`, `ConnectionRequest` and `ConnectionAttempt` are the device to the remote port. Any other action type keeps the device's side as the source and reads direction not known. `ListeningConnectionCreated` and rows with no remote address are left out. An IPv4-mapped IPv6 address reads as IPv4.
- **Blocked.** The outcome is the `ActionType`. `DeviceNetworkEvents` documents no action type that means blocked, and `ConnectionFailed` is a failure, so no row reads blocked.
- **The first pass** keeps rows with either end in a crown jewel's address or range, or on an admin-type port, with first and last seen. Each pass ends at `{limit}` rows.
- **Failures.** A 401 or 403 answers "Microsoft Defender refused the traffic read (<status>): the ThreatHunting.Read.All permission or the module licence may be missing". The daily read keeps only "not read: the source failed", and the other sources' days still read.

**Unverified: not yet run against a real Microsoft Defender tenant.** Its label says so.

### A Splunk binding (unverified)

Splunk ships none, because the index and field names are the site's own. To add one, rebind `splunk_execute` (Settings › Limits & autonomy) with a copy of its binding plus a `traffic` part, and adjust the index and fields. This reads CIM Network Traffic field names. **Unverified: not yet run against a real Splunk.**

```yaml
label: Splunk
traffic:
  first:
    - args:
        spl_query: 'search index=network | where isnotnull(mvfind(json_array_to_mv("{ports}"), "^".dest_port."$")) | stats count min(_time) as first max(_time) as last by src_ip dest_ip dest_port action | eval first=strftime(first, "%Y-%m-%dT%H:%M:%SZ"), last=strftime(last, "%Y-%m-%dT%H:%M:%SZ")'
        earliest: "{from}"
        latest: "{to}"
        max_results: "{limit}"
  second:
    - args:
        spl_query: 'search index=network | stats count by src_ip dest_ip dest_port action'
        earliest: "{from}"
        latest: "{to}"
        max_results: "{limit}"
  rows: results
  source: src_ip
  destination: dest_ip
  port: dest_port
  count: count
  outcome: action
  blocked: [blocked, dropped]
  first_seen: first
  last_seen: last
  limit: 10000
```

This first pass reads admin-type ports only. Crown jewel traffic on other ports comes from the second pass, without first and last seen.

### A Security Lake binding (unverified)

Security Lake reads the OCSF Network Activity class (VPC Flow Logs, `vpc_flow`) through `security_lake_query`, one region a call, only in a region the integration's `allowed_regions` holds. Add one call to each pass for each allowed region you want read. A region not allowed answers with no rows and reads "not read: the source failed".

AWS charges for the data each Athena query scans, and a filter on address or port rarely reduces it. **Adding this binding is what consents to that daily cost**: declaring a zone or crown jewel does not. **Unverified: not yet run against a real Security Lake.**

```yaml
label: Security Lake
traffic:
  first:
    - args:
        region: us-east-1
        sql: 'SELECT src_endpoint.ip AS src, dst_endpoint.ip AS dst, dst_endpoint.port AS port, action, count(*) AS n, min(time) AS first, max(time) AS last FROM vpc_flow WHERE contains(ARRAY{ports}, dst_endpoint.port) GROUP BY 1, 2, 3, 4 LIMIT {limit}'
        start: "{from}"
        end: "{to}"
        max_results: "{limit}"
  second:
    - args:
        region: us-east-1
        sql: 'SELECT src_endpoint.ip AS src, dst_endpoint.ip AS dst, dst_endpoint.port AS port, action, count(*) AS n FROM vpc_flow GROUP BY 1, 2, 3, 4 LIMIT {limit}'
        start: "{from}"
        end: "{to}"
        max_results: "{limit}"
  rows: ocsf_events
  source: src
  destination: dst
  port: port
  count: n
  outcome: action
  blocked: [Denied]
  first_seen: first
  last_seen: last
  limit: 499          # security_lake_query returns at most 500 rows a call
```

As with Splunk, this first pass reads admin-type ports only.

## Not covered

- **Roles as ends.** Many roles are declared by machine name, which would add a third way to count each connection.
- **Traffic inside one zone.**
- **Ends declared only by host name**, unless the record names the machine. An address at a time (the `at` part) is too slow for a day of traffic.
- **The true sender behind address translation.** It can appear in the zone of the firewall.
- **Which machine is behind a link.** The totals name the source, the day and the port, so a person or an agent can search there.
