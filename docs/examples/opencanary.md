# OpenCanary as a network decoy

[OpenCanary](https://github.com/thinkst/opencanary) is a network honeypot
daemon from Thinkst. It runs fake services (FTP, SSH, HTTP, SMB, MySQL and
others) and logs every connection and login attempt. No legitimate user or
system has a reason to log in to one, so any login attempt is a signal.

- **Licence.** BSD 3-Clause, "Copyright (c) 2018, Thinkst Applied Research",
  as its repository's `LICENSE` states.
- **Vigil contains no OpenCanary code.** You run OpenCanary yourself, outside
  Vigil, with `pip install opencanary` or its own upstream image. Vigil ships
  no container, compose service or relay for it. OpenCanary posts to a
  declared [push source](../http-push.md), and the field map below turns each
  post into a finding.
- **A read names only the source address**, so it
  [hunts that address](../decoys.md#who-a-decoy-read-hunts) as an `ip:` key.

The declared files are in [`opencanary/`](opencanary/), laid out as in a
declared directory.

## Why a push source, not a SIEM rule

The run behind this page used OpenCanary 0.9.10. Its `WebhookHandler` fills its
`data` setting from one value, `%(message)s`, which is the whole event
serialized as JSON text. It does not offer the event's fields one by one.

- Given `data` as an object, such as its own example
  `{"message": "%(message)s"}`, the post holds the event as text inside one
  field. The field map reads paths into JSON, not JSON inside text, so it
  cannot reach `src_host`.
- Given `data` as the bare string `"%(message)s"`, the event's JSON is itself
  the request body, and the field map reads its fields.

So this example uses the bare string, and a push source. If OpenCanary's log
already reaches your SIEM, a SIEM rule on its login events can be the decoy's
reporter instead: set `reported_by` to the rule name and list that rule name on
the decoy lead list. The rest of this page is the push route.

## OpenCanary's config

[`opencanary.conf`](opencanary/opencanary.conf), the part that matters:

```json
{
  "device.node_id": "opencanary-dmz-1",
  "logtype.ignorelist": [1001],
  "logger": {
    "class": "PyLogger",
    "kwargs": {
      "handlers": {
        "vigil": {
          "class": "opencanary.logger.WebhookHandler",
          "url": "http://<daemon-host>:8081/ingest/http-push-opencanary/<secret>",
          "method": "POST",
          "data": "%(message)s",
          "status_code": 200,
          "headers": {"Content-Type": "application/json; charset=utf-8"}
        }
      }
    }
  }
}
```

- **`data` must be the string `"%(message)s"`**, not an object (see above).
- **The content type must not be exactly `application/json`.** When a header
  value is exactly that, OpenCanary sends `data` with `requests`' `json=`, so
  the event's text is encoded again as one JSON string. The post is then not
  an object, and Vigil drops it as `unmapped`. With
  `application/json; charset=utf-8`, or with no header, it sends the text as
  the body as it is.
- **`logtype.ignorelist: [1001]`** keeps OpenCanary's own start-up messages
  ("Added service from class CanaryFTP…", "Canary running!!!") out of Vigil.
  They carry an empty `src_host` and are not reads, but each one would be tied
  to the decoy and confirm it.
- OpenCanary sends no secret header, so the secret goes in the URL. It prints
  any answer other than `status_code` and does not retry.
- `device.node_id` names this node. The field map makes it the finding's
  title and its `host:` key, which ties the read to the declared decoy.

## Its post

An FTP login attempt (log type 2000), as OpenCanary posts it:

```json
{
  "dst_host": "172.17.0.1",
  "dst_port": 2121,
  "local_time": "2026-12-16 03:07:43.688586",
  "local_time_adjusted": "2026-12-16 03:07:43.688616",
  "logdata": {"PASSWORD": "hunter2", "USERNAME": "admin"},
  "logtype": 2000,
  "node_id": "opencanary-dmz-1",
  "src_host": "172.17.0.2",
  "src_port": 60842,
  "utc_time": "2026-12-16 03:07:43.688611"
}
```

An SSH login attempt has log type 4002 and the same shape. An SSH connection
also posts 4000 (new connection) and 4001 (client version), each with the
same `src_host`.

## The push source

[`integrations/http-push-opencanary.md`](opencanary/integrations/http-push-opencanary.md):

```yaml
fields:
  title_path: node_id
  time_path: utc_time
  src_ips_path: src_host
  hostnames_path: node_id
```

**What is stored.** One finding under `http-push-opencanary`: title
`opencanary-dmz-1`, the event's own UTC time, and entity context
`{"src_ips": ["172.17.0.2"], "hostnames": ["opencanary-dmz-1"]}`. Nothing else
is kept: not the log type, not the username or password tried, not
`dst_host`, not the ports. The hunt's Case is titled
"Threat Hunt - opencanary-dmz-1".

- `src_ips_path` maps `src_host`, the address that tried to log in. That is
  the key the read hunts.
- `dst_host` is the canary's own address. It is not mapped, so it can never
  become a subject.
- No `description_path`: OpenCanary's only field saying what happened is the
  numeric `logtype`. Mapped as the description, it would become the Case's
  title, "2000".
- No `id_path`: OpenCanary sends no event id. The body hash differs per event,
  since its times do.
- `utc_time` is `YYYY-MM-DD HH:MM:SS.ffffff` with no zone, read as UTC.

Set the secret in Settings → Integrations → HTTP Push → Configure, on
`http-push-opencanary`.

## The decoy

[`decoys/opencanary.md`](opencanary/decoys/opencanary.md):

```yaml
decoys:
  - name: dmz-opencanary
    kind: network_service
    place: dmz
    reported_by: http-push-opencanary
    identified_by: [host:opencanary-dmz-1]
```

`place` names a zone your `site/` declares. `identified_by` is optional while
this is the source's only decoy; with several OpenCanary nodes on one source,
give each its own `node_id` and its own `host:` selector, so each read is tied
to the right one.

## The lead list

In Workflows → Threat Hunt → Decoy leads, add `http-push-opencanary` as a
source. From then on each login attempt starts a quiet, restricted hunt on the
source address (`ip:172.17.0.2` above), and the read is tied to
`dmz-opencanary`, which shows as confirmed in the coverage.

A read from behind NAT names the NAT's address, and so hunts that. A read
whose `src_host` is empty starts no hunt.

## A test read

To confirm the decoy end to end without a hunt: in Declared decoys, as a
reader of the decoy lead list, pick `dmz-opencanary`, name the `ip:` key of
the host you will test from, and a window. Then try to log in to the canary
from that host:

```sh
ftp <canary-address>    # any username and password
```

The read starts no hunt, its intake row reads "test read", and the test is
recorded as passed. See [Test reads](../decoys.md#test-reads).
