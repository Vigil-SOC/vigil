---
enabled: true
instance_of: http-push
fields:
  title_path: memo
  hostnames_path: memo
  src_ips_path: src_ip
  max_per_hour: 60
---

Canarytokens, self-hosted (thinkst/canarytokens), for tokens planted as bait:
each token's alert webhook points at this source. The token's memo names the
token, not who holds it, so it goes to the finding's title and to `hostnames`,
where the token's key decoy's `identified_by` matches it. That key is the
decoy and never its reader. `src_ip`, the address that used the token, is the
reader. Nothing else in the alert is stored. The file name is the source id:
in the declared directory it is `integrations/http-push-canary.md`.

The secret is set in Settings → Integrations → HTTP Push → Configure. See
docs/decoys.md#planted-bait-in-fake-environment-files and docs/http-push.md.
