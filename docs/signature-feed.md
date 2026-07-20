# Keeping signatures current from a threat feed

The device syncs from this backend every day. This is the other half of the
loop: the backend pulling fresh malware hashes from a public feed so its
database actually grows, instead of being frozen at whatever shipped.

```
public feed (MalwareBazaar)
   -> FeedIngestor (every few hours, in-process)   # adds new hashes, bumps version
   -> device daily sync (delta)                    # already built; carries them out
```

## Why "every few hours", not "always"

Threat feeds publish in batches, not a live stream, so polling on an interval is
how ingestion is actually done — the same model commercial engines use. Nothing
is lost by not crawling continuously; the feed simply is not updated
continuously. Real-time is a marketing word; batch ingestion is the mechanism.

## Turning it on

Off by default. With no feed key set, the backend serves the bundle it shipped
with and makes no outbound requests. To enable it, set:

```sh
# A free MalwareBazaar (abuse.ch) Auth-Key. Register at bazaar.abuse.ch.
export AVENGINE_FEED_API_KEY="your-malwarebazaar-auth-key"

# How often to poll, in hours. Default 6. Set 0 to disable the in-process timer
# (e.g. if you drive ingestion from cron via the admin endpoint instead).
export AVENGINE_FEED_INTERVAL_HOURS="6"

# Required to use the manual trigger endpoint below.
export AVENGINE_ADMIN_KEY="a-long-random-secret"
```

With the key set, a daemon thread inside the `uvicorn` process pulls on the
interval and folds new Android hashes into the database. The next device sync
carries them out as an incremental delta — no extra plumbing, because the delta
already keys on the version the ingest bumps.

## Manual / cron-driven ingestion

To drive it on your own schedule instead of the in-process timer, set
`AVENGINE_FEED_INTERVAL_HOURS=0` and hit the admin endpoint from cron:

```sh
curl -X POST https://your-backend/admin/ingest -H "X-Admin-Key: $AVENGINE_ADMIN_KEY"
# -> {"ok": true, "fetched": 100, "added": 7, "version": 42, "error": ""}
```

The endpoint is gated by the admin key — an open "add to the malware database"
endpoint would let anyone flood it with junk or a chosen hash.

## What is ingested

Only Android packages (`file_type == apk`, or an `apk`/`android` tag), because
this engine scans APKs and a Windows or ELF hash would only add a signature that
can never match. Records without a valid SHA-256 are dropped rather than stored
with a hash that could never match — or match the wrong thing. A sample the feed
re-lists on the next poll (all feeds repeat their recent window) is recognised as
already held and does not bump the version, so the fleet does not re-sync for
nothing.
