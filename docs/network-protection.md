# Network protection (VPN firewall)

A local VPN that inspects DNS and blocks connections to known-bad hosts —
command servers, phishing sites — the way personal firewalls do, without root.
`VpnService` makes an ordinary app the device's network gateway once the user
approves it, so every connection passes through the app first.

## How it decides

The firewall works at the **DNS layer**: before a phone reaches a server it asks
DNS for that server's address, and the query carries the hostname in the clear.
`DnsPacket` reads the queried name; `NetworkFilter` says whether it is blocked;
a blocked query receives DNS `REFUSED`, so the connection is stopped at the
name before any application data flows.

Both are pure Kotlin and unit-tested exhaustively — the block decision (exact
and subdomain matching, look-alike rejection) and the packet parsing (every
malformed shape returns null). The blocklist always includes a tiny bundled
seed and is joined with a signed ThreatFox snapshot from the backend. The
backend atomically persists its last known-good snapshot; Android verifies the
ECDSA signature, rejects rollback/oversized/malformed bundles, persists accepted
bytes atomically, and hot-swaps the in-memory filter.

The normal DNS path never waits for the cloud:

1. The backend pulls recent C2 domains from ThreatFox every six hours.
2. `GET /network/blocklist` serves the snapshot signed with the definition key.
3. Android syncs it with the daily definition job and when the VPN starts.
4. Every DNS request is decided by the local in-memory set.

`POST /admin/network/blocklist/refresh` triggers an immediate provider refresh
and is admin-gated whenever API roles are configured.

## Why it is safe to run

**Fail open.** The filter blocks only a host it can positively name as bad;
anything unknown or unparseable is forwarded. A firewall that over-blocked
would break ordinary connectivity and get switched off, so the default is
always to let traffic through. The proxy tries the active physical network's
DNS servers before public fallbacks. If every upstream resolver fails, or the
packet loop errors, it tears the tunnel down and Android restores normal
networking instead of leaving every domain unanswered.

## What needs on-device verification

The **decision core is fully tested here**. The **plumbing** — establishing the
tunnel and relaying allowed traffic back to the real network — can only be
exercised on a device, and the current packet loop is the DNS-inspection
skeleton; the full TCP/UDP relay is what to confirm live.

```sh
# On an emulator or phone:
# 1. Install the app; start the VPN from the app (the OS shows a consent dialog).
adb shell am start-foreground-service -n com.sentinel.antivirus/.service.VpnFirewallService
# 2. Add a test host to the blocklist and confirm a lookup for it is refused
#    while other names resolve normally.
adb shell nslookup malware-c2.example      # should fail
adb shell nslookup example.com             # should resolve
```

To enable live updates, set `AVENGINE_THREATFOX_API_KEY` on the backend. Without
it, the signed endpoint stays at version zero and devices retain only their seed
list; normal browsing is unaffected.
