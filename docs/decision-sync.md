# Decision synchronization in v1.2.4-3

The Bouncer polls a single LAPI stream and applies additions and deletions by
Decision ID. IP, CIDR, Origin and Scenario can overlap between IDs. A request
matches the most specific active BAN, with a deterministic ID tie-break.

## LAPI compatibility and recovery

- Both `startup=true` and delta pulls ask for `dedup=false`. CrowdSec v1.6.1
  supports the flag in the server's full and delta database queries. The
  acceptance environment uses CrowdSec v1.7.8. Check the installed server
  version before rollout. An older server that ignores the flag can still omit
  updates between full polls. [v1.6.1 source](https://github.com/crowdsecurity/crowdsec/blob/v1.6.1/pkg/database/decisions.go)
- The Go client at CrowdSec v1.7.8 and v1.8.3 has no `dedup` field. The Bouncer
  uses the existing API-key transport, TLS trust and User-Agent, and sets the
  stream query explicitly. Use the final `agent_url` because the stream rejects
  redirects. The existing Community, additional-list, scope, origin and
  scenario query settings are preserved.
  [Go stream options](https://github.com/crowdsecurity/crowdsec/blob/v1.8.3/pkg/apiclient/decisions_service.go)
- `stream_update_frequency` still defaults to 10 seconds. The full interval is
  `full_sync_interval: 15m` by default and accepts 1 second through 168 hours.
  After a successful full pull, a normal delta runs before the next scheduled
  full. A scheduled full uses the first eligible poll after the interval. An
  error forces the next pull to be full, with at least five seconds between full
  retries. Both modes have a 10-second request deadline.
- HTTP 200, complete `new` and `deleted` arrays (or `null` for an empty array in
  older releases), positive IDs and end of body are required. The Bouncer caps
  the decoded body at 512 MiB. Failures leave current bans in place until their
  deadlines. A validated empty full response clears the cache.
- A full pull builds the new index while requests use the prior one, then swaps
  it into place. Full pulls can temporarily hold both caches and the decoded
  response. Select a full interval with headroom for the larger response after
  deduplication is disabled.

CrowdSec v1.7.8 can complete a syntactically valid HTTP 200 response after a
database paging error. The stream has no expected row count, completion marker,
or consumer acknowledgement to distinguish that response from a valid snapshot.
HTTP/body validation catches malformed and truncated responses. A periodic full
can recover gaps after a valid-looking response or cursor drift. A well-formed
partial full response can release a previously cached BAN until a subsequent
full pull supplies its active Decision again. Give each
running Bouncer its own key because another process using the same key advances
the LAPI cursor. The production CrowdSec version and LAPI cursor are deployment
checks. [CrowdSec v1.7.8 stream controller](https://github.com/crowdsecurity/crowdsec/blob/v1.7.8/pkg/apiserver/controllers/v1/decisions.go)

## Local management diagnostics

Use the loopback plugin listener or the authenticated Zoraxy plugin management
path. `/api/decision-diagnostics` returns the last 64 denials, newest first. Each
entry includes `at` and a `reason` of `ban` or `ip-resolution-error`. A BAN has
a `match` with `ip`, `prefix`, `id`, `scope`, `origin`, `scenario`, and `expiresAt`
in UTC. For example, query `/api/decision-diagnostics?ip=192.0.2.17` to inspect
the current match and the recent records for that IP. A `null` match means the
cache currently has no matching active BAN. View unfiltered recent denials for IP
resolution errors, which have no resolved IP. These records are held in memory.

`/api/config-status` reports `lastFullSyncSuccess`, `lastDeltaSyncSuccess`, and
`syncFailures`. `latestSync` includes the attempted `mode`, the elapsed
`durationMillis`, LAPI counts `receivedNew` and `receivedDeleted`, and cache
counts `appliedNew`, `removed`, and `unknownDeletes`. For a delta, `removed`
counts cached IDs removed by the supplied deletion events. For a full, it counts
cached IDs absent from the new snapshot. Full pulls can include historical
deleted rows, so a high `unknownDeletes` count on a full is expected. A success
timestamp records a validated and applied response. It cannot certify a complete
view of the database.

## Build and rollout

The upstream rename uses `makefile`, which GNU make discovers automatically.
On Windows with a case-insensitive filesystem a Zoraxy probe for `Makefile`
also sees `makefile`. Install only the packaged binary, required metadata and
private configuration in Zoraxy's plugin directory. The release asset list
excludes source and the build file. [Upstream rename](https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/60)

Use the verified release SHA and backups described in [releasing.md](releasing.md)
and [migration.md](migration.md) for deployment and rollback.

## Reproduce the duplicate deletion

In the isolated E2E stack, add a five-minute BAN for the IPv4 test client and
wait for the Bouncer to poll. Add a ten-minute BAN for the same IP and wait for
another poll. Use two independent observer keys to compare a full pull and
subsequent deltas with the default query and `dedup=false`. Delete the older
Decision with `cscli decisions delete --id`, then delete the remaining Decision
with `cscli decisions delete --ip`. The default stream omits the older ID and
the v1.2.4-2 cache can keep it. With `dedup=false`, the Bouncer removes both IDs
by delta and access returns in the same process. The fixture also removes the
newer ID first to confirm the older BAN remains effective. See [the E2E commands](testing.md#docker-e2e).
