# Beacon scoring

A beacon is two machines that talk on a rhythm: a host that calls its update
server every hour, a malware callback every ten minutes. The rhythm is the
signal, because people do not browse the web on a metronome. Beacon scoring
finds those pairs in a Zeek `conn.log` and files each one as a Finding.

This page says what Vigil scores, how a score becomes a severity, and what to
set to turn the sweep on. The scoring itself is pure: it reads the log and
returns scores, with no database and no history behind it.

## What is scored

Zeek writes one `conn.log` row per connection. The sweep groups the rows by
source and destination address and scores each pair that has at least four
connections. A pair's score (0 to 1) is the weighted average of four subscores:

| Subscore | What it measures |
|---|---|
| **timestamp** | How regular the gaps between connections are. A fixed interval scores 1. |
| **datasize** | How similar the connections are in bytes. Same-size requests score 1. |
| **histogram** | How even the connections are across the hours of the day. A steady rate scores 1. |
| **duration** | How much of the day the pair was active. Activity spread over the whole window scores 1. |

A pair that connects at or above 86,400 times — one connection every second,
for a day — is not a beacon but a **strobe**: a flood, usually a scan or a
broken retry loop. Strobes are reported with a fixed impact score instead of
the four subscores, because a flood's rhythm says nothing.

A pair can also reach the board without a rhythm at all. The sweep sums each
pair's Zeek `duration` column, so a small number of very long connections —
a 12-hour session nobody hung up — scores as a long connection even when its
beacon score is quiet.

## From score to severity

The score is bucketed into the threat levels Findings already carry, and the
pair's long-connection time is bucketed the same way. The worse of the two
becomes the Finding:

| Threat level | Beacon score | Long-connection time | Severity |
|---|---|---|---|
| low | 50 or more | 1 hour or more | `low` |
| medium | 75 or more | 4 hours or more | `medium` |
| high | 90 or more | 8 hours or more | `high` |
| critical | 100 | 12 hours or more | `critical` |

A score between two levels lands between their severities: the bucketing
interpolates, so 92 is a little above `high`, not already `critical`.

Each pair becomes one Finding, titled `Beacon <src> → <dst>` (or `Strobe` for
a flood), with `data_source` `zeek`. The Finding's `entity_context` keeps the
pair's four subscores, its connection count, and its summed duration, so the
score can be read without re-running the sweep.

## Turning the sweep on

The sweep ships dark. Both knobs are needed:

```bash
DAEMON_BEACON_SWEEP_ENABLED="true"
DAEMON_BEACON_CONN_LOG_PATH="/var/log/zeek/conn.log"
```

The daemon re-reads the whole file on its interval (hourly by default) and
upserts: a pair it has seen before updates the same Finding rather than
filing a second one, because the Finding's id and external id are derived
from the pair alone. A missing or unreadable log is a skip with a warning,
not an error — the sweep runs on a timer and one bad path does not stop the
daemon. `DAEMON_BEACON_MIN_SCORE` (default `0.2`) is the lowest threat level
that becomes a Finding.

Because the sweep re-reads the whole file each pass, keep the log to what
fits in memory: point it at the current day, not at an archive.

## What this is not

The full engines this code mirrors stack a few more numbers on top —
prevalence, first-seen, threat-intel hits — but those need a database of
history behind them, and Vigil's beacon scoring deliberately does not. There
is no table, no migration, and no endpoint here yet: the sweep writes
Findings, and everything that reads Findings already reads these.
