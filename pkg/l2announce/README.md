# pkg/l2announce

Leaf raw-socket L2 neighbor-announcement and proxy-ARP responder primitives (#17325).

## Files

- `garp_na.go`: AF_PACKET raw-socket senders for IPv4 gratuitous ARP (`SendGratuitousARP`, `SendGratuitousARPBurstGated`), IPv4 ARP probes (`SendARPProbe`, `PrimaryIPv4`), IPv6 unsolicited Neighbor Advertisements (`SendGratuitousIPv6`, `SendGratuitousIPv6BurstGated`, `SendProxyGratuitousIPv6BurstGated`), IPv6 Neighbor Solicitations (`SendNDSolicitation`, `SendNDSolicitationFromInterface`), the required abdication predicate `BurstStillValid` (#2867/#17158), and the atomic follow-up error counter `BurstSendErrors()` (#2623/#17327).
- `garp_na_mac_20933.go`: explicit source-MAC GARP/unsolicited-NA senders (`SendGratuitousARPBurstGatedWithMAC`, `SendGratuitousIPv6BurstGatedWithMAC`) and frame builders for RFC VRRP virtual MACs (#20933).
- `owed_20936.go`: owed L2 announcement tracker (`OwedTracker`, `OwedTiming`, `OwedLinkRef`, `OwedInterfaceCommit`) emitting GARP/unsolicited-NA on interface address commits, link-up transitions (`{0,1,2,4,8,16,32}s` exponential repeat), and newly joined IRB bridge-domain members (#20936).
- `arp_responder.go`: IPv4 proxy-ARP frame parser, policy verdict (`DecideARPReply`, `HandleARPFrame`), unicast reply builder (`BuildARPReply`), and cancellable AF_PACKET receiver (`OpenARPReceiver` via `linuxsock.PpollRecv`, #8621/#17231).
- `announce_engine.go`: failover announcement target types (`AnnounceKind`, `AnnounceTarget`, `AnnounceSender`, `AnnounceResult`), `EffectiveAnnounceBurstCount`, `AnnounceTargetsFromVIPMap`, `PoolAnnounceMaxAddresses`, and `SendAnnounceTargets` (#17052; #19475 adds work-conserving per-family fair-share pool budgeting and per-family attempted/truncated accounting so IPv4 proxy-ARP cannot starve IPv6 proxy-NDP or vice versa).
- `test_seams.go`: `ExerciseBurstFollowupsForTesting` for cross-package observability tests (e.g. `pkg/cluster` #17327 FormatStatistics / Prometheus metric tests).

## Dependencies

Standard library, `golang.org/x/sys/unix`, and `pkg/linuxsock` only. Must NOT import `pkg/cluster` or `pkg/config` (pinned by unit test so `pkg/vrrp`'s build and CI reverse-import test closure stays minimal).

## Callers

`pkg/vrrp`, `pkg/daemon`, and `pkg/cluster` (which retains `triggerGARP`, config-based target builders, and one-release forwarding aliases).
