# Palo Alto

Vigil's Palo Alto server carries two acts on one firewall's `vsys1` through the
User-ID API: `block_ip` (`pan_block_ip`, Unblock `pan_unblock_ip`) and
`mark_ip` (`pan_mark_ip`, Unmark `pan_unmark_ip`) ([acts.md](acts.md)). Each
registers or unregisters one IPv4 or IPv6 address under one fixed tag, with no
commit and no timeout: the registration lasts until Vigil removes it, on an
Unblock or Unmark or at the act's end time. Vigil never writes a policy,
address group or rule. All four tools ship classed irreversible.

| Act | Tag | What the site's own rule does |
|---|---|---|
| `block_ip` | `vigil-block` | denies or drops the group |
| `mark_ip` | `vigil-mark` | whatever the site chose: a route, a NAT, a limit, a tighter rule |

## One-time setup

1. Settings → Integrations → Palo Alto: the firewall's hostname and an API key
   whose admin role can read the configuration and use the User-ID API.
2. Create a dynamic address group whose filter is the tag alone, for example
   `vigil-mark` (or `'vigil-mark'`). Only a plain or-list is read: a filter with
   `and` or `not` counts as not matching, because the tag alone may not join
   it. A group in `vsys1` or in `shared` counts.
3. Write the site's own rule that uses the group as its source or destination,
   not negated, and enabled. For a block that is a security rule with action
   deny, drop or a reset. For a mark it is any rule kind below.
4. Commit, then press **Test** on the integration.

## The rule kinds Vigil reads

Vigil reads the running config of `vsys1` (`rulebase/security`, `pbf`, `nat`,
`dos` and `qos`) and the address groups of `vsys1` and `shared`. Rulebases
Panorama pushes (pre- and post-rulebases) are **not** read: a rule that lives
only there is not seen, so the Test and `pan_mark_ip` say no rule uses the
group.

- The **Test** reports block and mark each. It passes when either works and
  says which; it fails only when neither does. A site with no group on
  `vigil-mark` gets the same result and words it always has. A mark list whose
  only rules deny it (a security deny, a PBF discard, a DoS deny) reads "the
  mark list is denied: it acts as a block".
- **`pan_mark_ip`** reads the same config before it registers. It refuses, with
  the reason, when no enabled rule in those rulebases uses a group the tag
  alone joins. A rule that denies the group is listed, not refused: the site
  wrote that rule. On success its answer lists each rule found
  (`rules: [{rulebase, name, action, group}]`), and the case row shows them.

## What Vigil claims

Vigil claims that the address is on the tag's list and that a rule named the
list when the act was carried out. It does not claim what the rule does: the
rule is the site's, and the case row says so.

## Example policies the site owns

Each of these is the site's own rule on a dynamic address group filtering on
`vigil-mark`. Vigil reads that the rule names the group and nothing more.

- **Route to a decoy network.** A policy-based forwarding rule, source the
  group, action forward to the next hop of a decoy network the site runs.
- **Rate limit.** A DoS protection rule, source the group, action protect, with
  a classified DoS profile that limits connections per second.
- **Tighter segment.** A security rule above the general allow rules, source
  the group, that allows only what the site still wants that address to reach.
- **Destination NAT.** A NAT rule, source the group, translating the destination
  to a decoy service.

The finding exclusion list is not a way to declare the site's proxies and
shared exits: declare those as a `ProxyServer`, `VPNServer`, `Router` or
`Firewall` role ([acts.md](acts.md)).
