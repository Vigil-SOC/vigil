# Metrics endpoint

Vigil reads Prometheus text from any URL it is pointed at, keeps the metrics you
list, and shows them on the endpoint's row in Settings → Integrations beside its
health. Nothing is installed on the other system: it only has to serve the
[Prometheus text format](https://prometheus.io/docs/instrumenting/exposition_formats/)
(node-exporter, a service's `/metrics`, a pushgateway).

Add one instance for each system: **Add another** in the drawer of a saved
Metrics endpoint. An instance has its own URL, token, interval and metric list,
its own row, and its own switch.

## Settings

| Field | |
| --- | --- |
| Metrics URL | `http` or `https`. A loopback or private address is allowed; the cloud-metadata address is refused. Checked at save and again before every read. |
| Bearer Token | Optional. Sent as `Authorization: Bearer …` on **https only**. A token saved beside an `http` URL is refused at save, and the collector never sends it over `http`. |
| Read Interval | Seconds. Default 60, minimum 15. |
| Metric Names | Comma-separated exact names, at most 50. A name that is not listed is never stored. |

## What is read

- One `GET` per interval, 10 s timeout, redirects not followed, at most 1 MB.
  Anything else is a failed read.
- Only the listed names are kept, at most 200 series per endpoint. Label values
  are cut at 128 characters, and sample timestamps are ignored. A NaN or
  infinite value is stored as `null`.
- The result is the instance's `facts` on its Integration Health record:
  `{collected_at, interval_seconds, samples: [{name, labels, value}]}`.

## On the row

The row shows each kept sample as `name{label="value"}=value`, and **Unknown
since** once the last read is older than two intervals. A failed read leaves the
last facts in place and adds one to the failure run; the third in a row makes
the row unhealthy. A successful read ends the run. **Test** reads the endpoint
once and does not change the facts.

Vigil reads every instance from one loop that wakes every 15 s. Each replica
claims an instance before it reads (so one reads per interval), up to four reads
run at once, and an endpoint that never answers costs only its own 10 s.

## Worked example

For a complete setup pairing a declared `metrics-endpoint` with a supplied
Medic add-on pack (and Kubernetes manifests), see
[Trapman decoy network: Watching the decoy with Medic](examples/trapman.md#watching-the-decoy-with-medic).
