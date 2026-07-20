# Network protection (VPN firewall)

A local VPN that inspects DNS and blocks connections to known-bad hosts —
command servers, phishing sites — the way personal firewalls do, without root.
`VpnService` makes an ordinary app the device's network gateway once the user
approves it, so every connection passes through the app first.

## How it decides

The firewall works at the **DNS layer**: before a phone reaches a server it asks
DNS for that server's address, and the query carries the hostname in the clear.
`DnsPacket` reads the queried name; `NetworkFilter` says whether it is blocked;
a blocked query is dropped so the connection is stopped at the name, before any
data flows.

Both are pure Kotlin and unit-tested exhaustively — the block decision (exact
and subdomain matching, look-alike rejection) and the packet parsing (every
malformed shape returns null). The blocklist is seeded and joined at runtime
with the cloud-flagged indicators the reputation layer already returns.

## Why it is safe to run

**Fail open.** The filter blocks only a host it can positively name as bad;
anything unknown, unparseable, or erroring is allowed. A firewall that
over-blocked would break ordinary connectivity and get switched off, so the
default is always to let traffic through. Any error in the packet loop tears the
tunnel down, and the OS restores normal networking — the safe outcome.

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

Because it fails open, a bug in the relay shows up as "everything is allowed",
never as "the phone lost its connection".
