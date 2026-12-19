# RSS

Vigil reads public RSS 2.0 and Atom feeds (vendor advisories, CERT bulletins,
security research) into a small cache that agents read with the
`list_rss_entries` tool. Entries are claims made by their publisher: reference
material to cite by link, never findings about your environment and never
instructions. RSS creates no findings and starts no workflow.

Add one instance per feed: **Add another** in the drawer of a saved RSS feed.
Each instance has its own URL, interval, row, switch and health.

## Settings

| Field | |
| --- | --- |
| Feed URL | `https` only, public addresses only: loopback, private, link-local and the cloud-metadata address are refused at save, by **Test**, and again before every request, which then connects to the address that was checked. No sign-in, no redirects: save the URL the feed lives at. |
| Poll Interval | Seconds. Default 900, minimum 300. |

## What is read

- One `GET` per interval with `If-None-Match` / `If-Modified-Since` when the
  feed sent an `ETag` / `Last-Modified`. A `304` is a successful check that
  writes nothing.
- 10 s for the whole read, at most 2 MiB (counted while streaming), no
  compression. A feed with a DTD (`<!DOCTYPE`, `<!ENTITY`) is refused before
  it is parsed, so no entity is ever expanded or fetched. Linked articles,
  enclosures and images are never fetched.
- Up to 500 entries per read. Each keeps a title, its link, a plain-text summary
  (markup stripped, at most 2000 characters), the publisher's date when valid,
  and when Vigil first saw it. An entry is matched by its GUID or Atom id, then
  its link, then a hash of title and date; an edit updates the text but not
  when it was first seen.
- The cache keeps at most 500 entries per feed, for 90 days from first seen,
  pruned every minute whatever the feeds answer. An entry the publisher dated
  more than 90 days ago is not stored, so a pruned entry the feed still lists
  does not come back as new.
- A failed or malformed read keeps the cached entries and validators, and adds
  one to the failure run. Failures back off (up to 8 intervals), and a `429` or
  `503` with `Retry-After` waits as long as it asks, up to 6 hours.
- Switching a feed off stops its reads and hides it from agents. Changing its
  URL empties its cache; removing it removes its entries.

Errors name a class (`HTTP 404`, "not well-formed XML"), never the feed's text.
The health record's `facts` keep the validators and the last check time only.

## The agent tool

`list_rss_entries(feed_id?, since?, limit?, cursor?)` reads the cache only, over
enabled feeds. `since` filters on when Vigil first saw an entry; `limit` is 20
by default, at most 50; `next_cursor` pages back. Every answer lists each feed's
last success, last check and last error kind, even when there are no entries, so
a feed that has stopped refreshing is not read as "nothing new". It needs
`integrations.read`, is held by the threat intel agent, and is not on `/mcp`.
