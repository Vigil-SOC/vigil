# Metrics endpoint

Settings › Integrations › Metrics endpoint reads the metrics you name from any
HTTP endpoint that serves the
[Prometheus text exposition format](https://prometheus.io/docs/instrumenting/exposition_formats/):
a node_exporter, or a service's own `/metrics`. Vigil keeps the latest value of
each, and the endpoint's row on the Integrations screen shows them. Add one
instance per endpoint (Configure › Add another). The integration has no agent
tools and needs no Prometheus server.

This is not monitoring. Vigil keeps the latest value only: no history, no
charts, no queries. Your own Prometheus stays the tool for those.

## Settings

| Field | What it does |
| --- | --- |
| Metrics URL | The full URL, e.g. `http://10.0.0.5:9100/metrics`. `http` and private or loopback addresses are allowed; the cloud metadata address (`169.254.169.254`) is refused at save and before every read. Redirects are not followed: save the final URL. |
| Bearer Token | Optional. Sent only over `https`. A token with an `http` URL is refused at save. |
| Read Interval | Seconds between reads. Default 60, minimum 15. |
| Metric Names | Comma-separated exact sample names, at most 50 (`node_load1,node_filesystem_avail_bytes`). For a counter that is the name with `_total`; for a histogram, `_bucket`, `_sum` or `_count`. |

Every other sample is discarded before anything is stored. At most 200 series
are kept per endpoint, label values are cut to 128 characters, and sample
timestamps are ignored. A response over 1 MB, or one not answered within 10 s,
is a failed read.

## Pointing it at node_exporter's textfile collector

A system with no `/metrics` of its own can write its values to a file that
node_exporter serves:

```sh
node_exporter --collector.textfile.directory=/var/lib/node_exporter/textfile
# written by the system, atomically (write a temp file, then rename):
echo 'backup_last_success_timestamp_seconds 1764720000' \
  > /var/lib/node_exporter/textfile/backup.prom.$$ \
  && mv /var/lib/node_exporter/textfile/backup.prom.$$ /var/lib/node_exporter/textfile/backup.prom
```

Then save an instance with the URL `http://<host>:9100/metrics` and the metric
name `backup_last_success_timestamp_seconds`.

## What the screen shows

The row reads each kept sample as `name{label="value"}=value`, on one line
(the full line is in its tooltip). Test reads the endpoint once and says how
many listed metrics it found.

- A read that fails keeps the last values and counts one failure; three in a
  row turn the row unhealthy, with the error.
- Values older than two intervals read **Unknown since** the last good read.
- Removing an instance deletes its settings, stored token and health record.

## How it is read

`services/api/metrics_endpoint_facts.py` wakes every 15 s on every API replica
and reads each switched-on endpoint whose last read is an interval old. A
per-endpoint advisory lock and a stamped attempt make one replica read it; no
database transaction is held during the read, and at most four reads run at
once, so one endpoint that does not answer does not delay the others. The
values are stored as `facts` on the endpoint's `source_health` row:
`{collected_at, interval_seconds, samples: [{name, labels, value}]}`. A value
of NaN or ±Inf is stored as the string Prometheus writes.
