# IP geolocation

Configure IP Geolocation with an ip-api.com Pro key. Both `geolocate_ip` and
`geolocate_batch` send each accepted public IP to the Pro service over HTTPS.
The batch tool processes the first ten inputs in order. Invalid addresses,
addresses with a local IPv6 scope ID and non-public addresses return local errors.

A successful lookup returns `ip`, `country`, `region` (the region name), `city`,
`lat`, `lon`, `isp` and `org`, plus these [provider fields](https://ip-api.com/docs/api:json).

| Field | Meaning |
| --- | --- |
| `as` | Autonomous system number and organization in one string, for example `AS64500 Example Networks`. |
| `asname` | Autonomous system name. This may differ from the IP's organization (`org`). |
| `proxy` | A combined indicator for a proxy, VPN or Tor exit. It cannot distinguish them. |
| `hosting` | The provider associates the IP with hosting or a data center. |
| `mobile` | The provider associates the IP with a mobile network. |

A flag of `false` means the provider returned a negative result. An omitted
field appears as `null`. These signals alone cannot identify a user or establish
malicious activity. Lookups omit reverse DNS to avoid added latency.
