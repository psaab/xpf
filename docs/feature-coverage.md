# xpf feature coverage

xpf replicates the Juniper vSRX feature set on a Rust AF_XDP userspace
dataplane driven by a Go control plane. vSRX parity tracking lives in
[`feature-gaps.md`](feature-gaps.md) and [`vsrx-gaps.md`](vsrx-gaps.md);
the userspace dataplane admission boundary is in
[`userspace-dataplane-gaps.md`](userspace-dataplane-gaps.md).

## Firewall & security

- **Zone-based policies** with stateful inspection, address books,
  application matching (multi-term apps), global policies, filtered
  session clearing.
- **NAT**: source (interface + pool, userspace-v2 address-persistent),
  destination (with hit counters), static 1:1 (with optional
  `match destination-port` + `mapped-port` per-port forwarding, #2491),
  NAT64, NPTv6 (RFC 6296 stateless prefix translation).
- **Dual-stack**: IPv4 + IPv6, DHCPv4/v6 clients, embedded Router
  Advertisement sender (replaces radvd), SLAAC.
- **Screen/IDS**: 16 checks (land, SYN flood, ping of death, teardrop,
  winnuke, ip-sweep, port-scan, SYN-FIN, no-flag, FIN-no-ACK, syn-frag,
  source-route-option, icmp-flood, udp-flood, icmp-fragment, limit-session)
  — each enforced in the dataplane; 15 carry a dedicated per-reason drop
  counter (`SCREEN_REASON_DROP_COUNT`, `screen_reason_drop_index` in
  `userspace-dp/src/screen/mod.rs`, session-limit-src/dst folded to one) and
  icmp-fragment folds to the aggregate `screen_drops` counter. Plus SYN cookie flood
  protection (userspace-minted/validated SYN-ACK cookies replied through
  the AF_XDP TX path). **SYN-flood sub-thresholds (#3315)**:
  `source-threshold` / `destination-threshold` are per-source-IP /
  per-destination-IP SYN/s caps enforced by a per-zone count-min sketch of
  `TokenBucket`s (no eviction, fail-closed over-count; #13954, ex-`RateCounter`). The per-destination
  cap is primary and spoof-resistant (all SYNs to a victim land in the same
  sketch cells) and runs even when the zone is SYN-cookie active; the
  per-source cap is secondary and skipped while the zone is cookie-active
  (the cookie governs the spoofed-flood regime). `alarm-threshold` raises a
  log-only, ≤1/sec/zone NOTICE alarm event below `attack-threshold` without
  dropping. Memory per configured zone per worker is ~192 KiB
  (`ROWS*DST_COLS + ROWS*SRC_COLS` × 16 B); the Go compiler emits a
  commit-time advisory if `attack-threshold / source-threshold` exceeds
  ~1000 (the regime where the sketch can over-throttle). `timeout` is
  ENFORCED (#3527, the #3315 follow-up): it is NOT a screen-rate control —
  it maps to the per-zone half-open TCP session window (`tcp_opening_ns`,
  20 s default), crossing the wire as `ScreenProfileSnapshot.syn_flood_timeout`
  and applied as a per-ingress-zone override (`session_opening_overrides` →
  `SessionTable::set_opening_overrides`), so a bare-SYN session in a screened
  zone reaps on the operator's window instead of the global default. It is
  node-local config-derived state (re-derived per HA node, never on the
  session-sync wire); the #3315 accepted-but-inert commit warning is removed.
  **Flood shaper token bucket (#3607)**: the ICMP/UDP flood per-zone
  aggregates, the standby SYN-cookie ACK validation budget, and the SYN-flood
  aggregate DROP path when `syn-cookie` is OFF use a monotonic-ns fixed-point
  `TokenBucket` (`screen/rate.rs`, 16 B, integer refill, no per-packet clock
  read) so a sustained sender parked at exactly the threshold is admitted at
  the configured rate instead of being throttled to ~0 after the first second
  (the fixed-window over-throttle), while a sub-ms burst is still bounded to
  the capacity (#2937). The SYN-flood aggregate that ACTIVATES cookies when
  `syn-cookie` is ON, the alarm-threshold measurement, and the #3315 sketch
  deliberately stay on the count-all sliding-window `RateCounter` (there
  "admitted" means "skip the cookie / alarm / per-IP cap").
- **Dynamic-neighbor map cap (#5673, pre-policy DoS bound)**: source-address
  learning runs on RX (`stage_parse_flow_and_learn`) BEFORE screen/policy
  admission, so a spoofed-source flood on an untrusted segment could otherwise
  grow the shared `dynamic_neighbors` map by one entry per distinct fake
  source (memory) and serialize every worker on the 64-shard `with_all_shards`
  bulk lock (CPU) WITHOUT passing any policy check. The map now enforces a
  per-shard cap (`MAX_DYNAMIC_NEIGHBORS_PER_SHARD`, aggregate
  `MAX_DYNAMIC_NEIGHBORS`, `afxdp/sharded_neighbor.rs`): a NEW data-path learn
  whose target shard is full is refused (the packet still forwards — a
  learn-path guard, not a packet filter). The pre-policy source-learn is
  create-only: a differing live MAC is preserved and the refusal is counted
  separately, so a policy-denied spoof cannot poison a live neighbor. Once a
  packet passes screen, policy, and output-filter admission, its live source
  MAC may update an existing entry; this preserves convergence for a genuine
  permitted host move. Authoritative control-plane / on-demand-resolver
  installs retain their existing update semantics.
  The RX-learn caller short-circuits the bulk lock once its pre-check sees every
  candidate key new-and-at-cap, so a steady flood no longer serializes the shards. Capacity
  refusals are surfaced as `xpf_userspace_dynamic_neighbor_learn_cap_drops_total`;
  NDP Neighbor Advertisement learn refusals are separately surfaced as
  `xpf_userspace_ndp_na_frag_refused_total` (RFC 6980 Fragment header) and
  `xpf_userspace_ndp_na_bad_source_refused_total` (invalid on-link-unicast
  source), so cap pressure is not conflated with malformed-control-plane
  learns. **The shard index is seeded per process (#7752)** so that cap cannot
  be aimed. `FxHash` is a fixed public function, so with an unseeded index, an
  attacker who chooses neighbour addresses could compute offline a set in ONE
  shard — filling it for 2048 entries against an aggregate capacity of 131,072,
  a 64x discount, and choosing WHICH later addresses are refused, since a new
  learn into a full shard is denied. A random per-process seed (`SHARD_SEED`,
  `getrandom`, with a process-varying fallback that never degrades to a
  compile-time constant) removes the OFFLINE precomputation: the attacker must
  probe the live mapping, which is slow and observable. It is not cryptographic
  keying and is not claimed as such — the Knuth post-multiply already handled
  the ACCIDENTAL case (a `/24` whose low bits correlate); the seed handles the
  CHOSEN-input one.
  ARP replies also enforce solicited preference (#10704): the production
  RTM_NEWNEIGH monitor and XSK parser arm allow a differing live MAC only
  after a recent userspace probe, a kernel NUD_PROBE event, or an
  authoritative NUD_PERMANENT entry; otherwise they apply NDP Override=0
  semantics. Refusals (including gratuitous overwrites) are counted and
  warned at most once per minute.
- **Firewall filters**: policer (token bucket + three-color), lo0 filter,
  flexible match, port ranges, hit counters, logging, forwarding-class
  DSCP rewrite, DSCP action.
  - **`source-address 0.0.0.0/0` + `source-prefix-list X except`
    composes (#4338).** The canonical Junos "match any EXCEPT the
    management hosts, then reject" lockdown idiom — a match-any positive
    address (`0.0.0.0/0` / `::/0`) alongside an `except` prefix-list in
    one direction — is ACCEPTED at commit (both inet and inet6). The
    match-any is the universe, so `any AND NOT X` reduces to the
    sole-`except` representation, and the userspace lowering
    (`ResolveFilterPrefixListAddrs`) drops the redundant `0/0` and emits
    the term as `except=true` over X ("match every address NOT in X").
    A SPECIFIC positive literal (e.g. `10.0.0.0/8`) or a positive
    prefix-list combined with an `except` list is still REJECTED — that
    mixed shape would need both a positive and a negated set in one
    direction, which the boolean-inversion matcher cannot represent, so
    it would fail open for discard/reject (#3359). The #3359 reject
    message no longer falsely claims "Junos rejects this"; it explains
    the xpf single-term representability limit instead.
  - **No-match is the Junos implicit final DISCARD (#18728).** A packet
    that matches no term of a stateless firewall filter (interface
    `filter input` / `filter output`, inet and inet6, and the lo0 input
    filter) is DISCARDED, and a filter with no terms discards everything
    — Junos parity. It is counted per filter as the synthetic final term
    `implicit-discard`, shown by `show firewall` / `show firewall filter
    <name>` (`Term: implicit-discard (Junos implicit final discard: no
    term above matched)` with its hit count) and exported as
    `xpf_filter_hits_total{term="implicit-discard"}`. A filter that is not
    bound to an interface, or a family with no filter bound, filters
    nothing (still accepted); the #6835 routing-instance defer is
    unchanged. A filter with a terminal catch-all term — an unconstrained
    `then accept`/`discard`/`reject`, an unconstrained modifier-only term
    (`then count c;`, which terminates as implicit accept, #14632), or an
    unconstrained `then routing-instance` — never reaches the implicit
    discard; `then { ...; next term; }` is not a catch-all. `commit check`
    WARNS for every attached filter without one; for permit-by-default
    add a final `term <name> { then accept; }`. Implicit discard of an
    established flow revokes the session like an explicit static
    discard (#7212). Filter lists (`input-list`/`output-list`) are not
    supported (#10293), so the Junos one-discard-per-list rule does not
    arise. See `userspace-dp/src/filter/README.md`.
    - **What counts as a catch-all (and what does not).** The predicate
      keys on an UNCONSTRAINED `from`, so a term that matches the whole
      family by address — `from source-address 0.0.0.0/0` (or `::/0`)
      `then accept` with nothing else — is not counted: `commit check`
      warns and `show firewall` lists an `implicit-discard` row that can
      never count (traffic never reaches it). Harmless; drop the `from` to
      silence it. `implicit-discard` is the synthetic term's reserved name:
      an authored term with that name commits with a warning, because
      name-scoped consumers (the Prometheus `xpf_filter_hits_total` series)
      fold the two counters into one.
    - **lo0 kernel mirror.** The kernel `inet xpf_lo0` chain ends each
      family's lo0 filter with `meta nfproto <f> iifname != { "lo",
      <control link>, <fabric> } counter drop` (named counter
      `xpflo0implicit_inet` / `xpflo0implicit_inet6`, shown in `show
      firewall` as `Kernel lo0 implicit-discard` and exported as
      `xpf_lo0_implicit_discard_hits_total{family}`). The exempt netdevs
      are loopback plus the explicitly configured chassis-cluster
      `control-interface`, `fabric-interface`/`fabric1-interface`, fabric
      interfaces and their `fabric-options member-interfaces`
      (`config.Lo0ImplicitDiscardExemptNetdevs`); a standalone node
      exempts only `lo`. The exemption is matched on BOTH `iifname` and
      `meta sdifname`: xpfd enslaves fxp/em/fab to `vrf-mgmt`, and for a VRF
      slave the input hook's iifname is the VRF master, so an iifname-only
      exemption missed the control link and fabric and cut them on the loss
      cluster (#18755 incident; `TestLo0ImplicitDiscardExemptsVRFSlavesOnRealKernel18728`
      pins it on a real kernel). Both legs are needed: IPv6 neighbor
      discovery on a VRF slave arrives with the slave as iifname and no
      sdif (the VRF code keeps the ingress device for NDISC), everything
      else with the master as iifname and the slave as sdifname. The VRF
      master itself is not exempt, so
      fxp0 (a slave of the same VRF) stays subject to the drop.
      **Locally generated traffic and internal-traffic exemptions (#18728,
      #18786, #18729).** Immediately after the `#16841` zero-hop-limit DROP and
      strictly BEFORE the first operator lo0 term, `inet xpf_lo0` renders an
      ordered exemption covering:
      - `iifname { lo, <control>, <fabric> } accept` (loopback IPC for gRPC
        127.0.0.1:50051, REST 127.0.0.1:8080, FRR IPC, non-VRF cluster links,
        and `#16861` IPv6 NDISC on VRF-enslaved control/fabric links);
      - when cluster links exist, `iifname { <VRF masters> } meta sdifname {
        <control>, <fabric> } accept` (VRF-enslaved control/fabric links;
        co-slaved `fxp0` and external zone ports stay subject to all operator
        lo0 terms);
      - for IPv4 when a `family inet` lo0 filter is bound:
        `meta nfproto ipv4 iifname { <VRF masters> } meta sdifname { <VRF
        masters> } accept` (`config.Lo0ImplicitDiscardVRFMasters`), exempting
        IPv4 traffic the box sends to its own address inside a VRF (which
        arrives with the VRF master as both `iifname` and `sdifname`, resting
        on the kernel invariant that wire traffic always carries the slave as
        `sdif`);
      - for IPv6 when a `family inet6` lo0 filter is bound (#18786):
        an `output`-hook chain (`type filter hook output priority 0; policy
        accept`) marks unmarked locally generated VRF IPv6 packets with the
        reserved bit `Lo0VRFLocalMarkBit` (`0x80000000`) via
        `meta nfproto ipv6 oifname { <VRF masters> } meta mark 0x00000000 meta
        mark set 0x80000000`, and `chain input` accepts `meta nfproto ipv6
        iifname { <VRF masters> } meta mark & 0x80000000 == 0x80000000 accept`
        ahead of all operator terms. Because wire packets cannot carry an skb
        mark, spoofed own-source IPv6 arriving on `fxp0` stays dropped; because
        `meta mark 0x00000000` guards the output rule, pre-marked sockets
        (including exact-match RPM `ip -6 rule fwmark 0x1000..0x1031/0xffffffff`
        pins) are never mutated on `vrf_process_v6_outbound`.
      Because all of these exemptions run strictly ahead of operator terms
      (#18729), BOTH explicit `term deny-all { then discard; }` filters and
      implicit-discard filters preserve loopback IPC, cluster control/fabric
      links, and VRF-local self-traffic while still dropping external and
      unmatched `fxp0` traffic. `show firewall` (CLI, gRPC, and REST) renders
      the internal exemption line ahead of the filter's terms. The real-kernel
      netns cells assert both implicit-discard and explicit `deny-all` behavior
      (including IPv4/IPv6 VRF-local ping/TCP/UDP across `vrf-mgmt` and a
      routing-instance VRF, untouched remote-bound RPM fwmark routing, the
      fabric as an IPVLAN child on node1, and rejection of spoofed own-source
      IPv6 on `fxp0`). The renderer and installer FAIL CLOSED (the prior table,
      or the cold-boot fence, stays) when an exemption name is empty or the set
      lacks a control-link/fabric netdev resolved independently from the cluster
      roles (`config.Lo0ImplicitDiscardRequiredNetdevs`). The helper's own lo0
      evaluation (the AF_XDP host-bound subset: interface-NAT addresses,
      solicited replies, Stage-11 IPsec passthrough) applies the synthetic term
      without the exemption; control-link and fabric host traffic reaches the
      kernel, not that path.
    - **What a lo0 filter without a catch-all drops.** Everything
      host-bound it does not explicitly accept, on every interface but
      the exempt ones — **fxp0 included** (as on Junos, the lo0 filter
      governs management traffic). Before writing one, list what the box
      needs and accept each:
      - management: SSH, NTP, DNS, SNMP, ICMP and ICMPv6 (the REST and
        gRPC listeners are on 127.0.0.1, which arrives on exempt `lo`);
      - **IPv6 neighbor discovery and router advertisements** (ICMPv6
        133-137): the kernel processes them through the input hook, so
        without a term ND stays INCOMPLETE and all IPv6 to and from the
        box fails;
      - **DHCPv6 client replies** (UDP 547 -> 546): the DHCPv6 client
        uses a UDP socket (`nclient6`), so its replies pass the input hook.
        DHCPv4 is unaffected: its client uses a raw AF_PACKET socket
        (`nclient4`), which receives before netfilter;
      - **IKE (UDP 500/4500) and ESP**: IPsec terminated on the box is
        host-bound, and Stage-11 IPsec passthrough is local delivery that
        walks the lo0 filter in the helper
        (`afxdp/poll_descriptor/mod.rs`, `apply_lo0_filter_action`), so
        without terms the VPN — and the transit traffic it carries — goes
        down;
      - **routing protocols**: BGP (TCP 179), OSPF (protocol 89), BFD (UDP
        3784/3785/4784), and any protocol run inside a GRE tunnel. The
        GRE outer header itself is decapsulated by the helper (native GRE,
        `afxdp/gre.rs`) and gated by host-inbound, not lo0, so the tunnel
        stays up, but host-bound packets inside it are lo0-filtered;
      - **probe replies**: RPM probes and `services ip-monitoring` (#1827).
        Their replies are host-bound return traffic, so dropping them
        fails the probes and triggers WAN failover;
      - **IPv6 the box sends to its own in-VRF addresses** (for example to
        its own fxp0 IPv6 address from inside vrf-mgmt; see "Locally
        generated traffic" above). A term keyed on the box's own source
        address also admits that source spoofed from the wire;
      - **return traffic of every connection the firewall itself opens.**
        The chain is STATELESS (no `ct state established` accept), so a
        host-originated ping, TCP connect or UDP query sees its reply
        dropped. Review seat AG measured this in a private netns for
        ping, a TCP connect, a UDP query and ping6, where the neighbor
        entry stays INCOMPLETE.
      An empty lo0 filter is therefore drop-all-but-exempt for its family.
      One exception: authored kernel lo0 terms carry no family guard
      (#18747), so a `family inet` accept term with no family-specific
      match also admits IPv6 ahead of the inet6 implicit discard. Make lo0
      changes with **`commit confirmed <minutes>`** so a filter that cuts
      management rolls back on its own — but on a CLUSTER that is not a
      safety net for a change that can cut the control link: the
      auto-rollback runs on the committing node and cannot reach a peer
      that lost the link, and the split hands RG0 to the node that holds the
      bad config (#18755 incident). Bind a risky lo0 change on ONE node
      (`groups nodeN`) with a node-local revert (for example a timer that
      runs `nft delete table inet xpf_lo0` and removes the binding if `show
      chassis cluster interfaces` reports the control link Down).
    - **lo0 and routing instances.** xpf binds only `lo0 unit 0` (other
      lo0 units are unsupported and warned) and the kernel chain has no
      VRF scope, so the lo0.0 filter — and its implicit discard — governs
      host-bound traffic in EVERY routing instance: VRF BGP and BFD, VRF
      RPM probes, pings to VRF addresses. This matches Junos, where an
      instance without its own loopback unit inherits the lo0.0 input
      filter. Accept each instance's host services in the lo0.0 filter
      (scope terms by destination address where needed).
    - **Upgrade note.** Before #18728 xpf ACCEPTED unmatched traffic
      (#3295). On upgrade a filter written for that default — an
      allowlist that meant "and permit the rest", a classify-and-pass CoS
      output filter such as the lab `bandwidth-output` filters, or a lo0
      filter without a final accept (a management LOCKOUT risk, see the
      list above) — starts dropping what it used to pass. **Add the final
      `then accept` term BEFORE upgrading.**
      - **The deb upgrade refuses an affected config.** `debian/xpf.preinst`
        runs before unpack (the earliest point that still aborts cleanly:
        the old package and daemon stay untouched). It asks the running
        daemon for `show system alarms`. If that lists a pre-#18728
        `has no terminal catch-all term; xpf accepts traffic matching no
        term` warning, it prints the filters and refuses. The old warning
        flags a superset (it did not count modifier-only or
        routing-instance catch-alls), so it can refuse a filter the new
        build would not discard on, never the reverse. Override with
        `XPF_UPGRADE_ACCEPT_IMPLICIT_DISCARD=1` (pass it through to dpkg).
        A daemon that cannot be queried is reported but does not block the
        upgrade (that is the recovery path). Without the gate, a standalone
        node's postinst would perform the cut itself, so an `apt upgrade`
        over fxp0 could cut its own session.
      - **Where the check does not run:** image upgrades (no maintainer
        scripts), and `xpfd upgrade --rolling`, which executes the old
        `/usr/local/sbin` binary and cuts over a build that apt has
        already staged. For the rolling path, the preinst gate ran at that
        apt step on each node.
      - **After the upgrade** the new semantics apply at boot through the
        tolerant load path with no commit prompt. The warning appears as a
        `config validation` WARN in the journal and in `show system alarms`
        / `show security alarms`.
      - **During a rolling cluster upgrade** the two nodes evaluate the same
        filter differently (the upgraded node discards unmatched traffic,
        the old node accepts it), so a flow's treatment can change at
        failover until both nodes run the new build. Fix the filters first.

## Flow processing

- **TCP MSS clamping** in the userspace AF_XDP dataplane (all-tcp
  and GRE gre-in/gre-out; `ipsec-vpn` is rejected at commit — #2486).
- **Path MTU Discovery** on the forwarding path: a forwarded frame that
  exceeds the effective egress MTU (the minimum of the nonzero egress
  interface MTU and selected route RTAX_MTU) and is not transparently TCP-segmented
  (UDP, ICMP, ESP, GRE, TCP seg-miss) triggers an ICMPv4 Fragmentation
  Needed (type 3 code 4, next-hop MTU) for IPv4 DF / ICMPv6 Packet Too
  Big (type 2, MTU) for IPv6 back to the sender, instead of a silent MTU
  drop (#2301). RFC 792/4443 suppression applies (no reply to inbound
  ICMP errors or non-first fragments). NAT64 already translates
  PTB↔Frag-Needed across the boundary (#2219). The generated PTB is
  classified by its OWN egress 5-tuple through the shared
  `classify_generated_reply` output classifier (#2328, #2238 contract
  parity with the Time Exceeded / policy-reject / SYN-cookie generators):
  an output firewall filter `then discard` / CoS forwarding-class / DSCP
  rewrite keyed on the generated ICMP fires, and a parse failure of the
  built bytes fails CLOSED (drop + `generated_reply_classify_parse_errors`).
  Output-filter drops of the PTB land on `ptb_output_filter_drops`.
  An absent route MTU adds no constraint. Tunnel PMTUD keeps inner/overlay
  and outer/transport route MTUs distinct: outer MTUs are converted through
  the tunnel overhead/padding budget before comparing with the inner packet.
- **Forwarded TCP over egress MTU is re-segmented, not PTB'd — including
  DF-set (#1199, #6125).** An oversize *whole* (unfragmented) transit TCP
  datagram whose L3 length exceeds the effective egress MTU (interface plus
  selected-route constraint) is transparently
  re-segmented into within-MTU TCP segments
  (`forwarded_tcp_may_need_segmentation` → `tx/tcp_segmentation.rs`),
  regardless of the IPv4 Don't-Fragment bit. This is a **deliberate
  delivery-over-strict-PMTUD choice**: each output is an independent whole IP
  datagram ≤ MTU (no IP fragmentation, so it is DF-compliant on the wire) and
  it guarantees delivery even where ICMP Frag-Needed is filtered (a common
  PMTUD black-hole). The tradeoff is that a DF sender's PMTUD is not driven by
  re-segmentation — it never learns the real path MTU the way it would from a
  Frag-Needed reply. The PTB path (the bullet above) fires only for the
  datagram classes that are NOT transparently TCP-segmented (UDP, ICMP, ESP,
  GRE, and the TCP seg-miss cases: any IP fragment, or an unknown egress MTU).
  #5159 made this uniform — master previously PTB'd DF TCP only in the
  sub-1280 MTU gap, an artifact of the removed `.max(1280)` floor, not a
  design choice. Adjudicated in #6125: the delivery posture is retained;
  strict PMTUD (DF → PTB) would require an explicit operator config knob.
- **ALG control**, allow-dns-reply, allow-embedded-icmp.
- **Configurable SYN-first TCP session-miss guard**: SYN-first by default;
  `no-syn-check` admits non-closing mid-stream transit misses, while bare
  RST/FIN always drop (#10703/#4400); `strict-syn-check` drops
  SYN-carrying-data and pre-handshake data and is commit-exclusive with
  `no-syn-check`/`no-syn-check-in-tunnel` (#16479); host-inbound
  `LocalDelivery` still caches only SYN-first sessions and delivers declined
  packets to the local stack (#4539).
- **Configurable timeouts** (per-application inactivity).
- **Session management**: filtered clearing, idle time tracking, brief
  tabular view, aggregation reporting.

## Routing & networking

- **FRR integration**: static, OSPF, BGP, IS-IS, RIP, ECMP multipath,
  export/redistribute, route filtering by protocol/CIDR.
- **Protocol interface scoping (#11310)**: references to declared interfaces in
  global OSPF/OSPFv3/RIP/IS-IS stanzas must belong to the default instance;
  per-instance stanzas may reference only interfaces owned by that instance,
  through either routing-instance membership or an explicit tunnel
  `routing-instance destination` claim. Cross-instance references are rejected
  on commit and dropped during tolerant FRR assembly.
- **VRFs** with inter-VRF route leaking (next-table + rib-group). The
  `interface-routes rib-group` import into the main table leaks each source
  instance's connected (interface) routes per-prefix so a specific imported
  prefix wins over a main-table default route — see
  `docs/rib-group-route-leaking.md` (#3876).
- **GRE tunnels**, XFRM interfaces, PBR (policy-based routing).
- **Probe-driven WAN failover** (`services ip-monitoring` preferred-route
  injection, #1827).
- **VLANs**: 802.1Q tagging, trunk ports.
- **IPsec**: strongSwan config generation, IKE proposals, gateway
  compilation.
- **Full interface management**: xpfd owns ALL interfaces — renames via
  `.link` files, configures addresses/DHCP via `.network` files, brings
  down unconfigured interfaces (see
  [`network-topology.md`](network-topology.md) and the interface-management
  notes in [`../CLAUDE.md`](../CLAUDE.md) "Critical Patterns to Know").

## High availability

- **Chassis cluster**: state machine with weight-based failover, manual
  failover/reset, and Junos-style show/request commands. The compiler default
  is private-RG election over the control
  link; RETH VRRP is suppressed (`compileChassis` in `pkg/config/compiler_chassis.go` — `PrivateRGElection` default;
  `CollectRethInstances` in `pkg/vrrp/vrrp.go`). Under private-RG election a cluster with
  redundancy groups must set BOTH `control-interface` and `peer-address`:
  the heartbeat is the only peer detector and starts only with the complete
  pair, so strict commit rejects an incomplete pair (#16746 —
  dual-primary when `control-interface` is absent, permanent no-primary
  when only `peer-address` is absent; `validateChassisClusterStrict` in
  `pkg/config/compiler_validate_strict_chassis.go`). The legacy
  fabric-transport shape must set `no-private-rg-election` so RETH VRRP
  arbitrates instead. Heartbeat staleness is interval × threshold,
  configured with `set chassis cluster heartbeat-interval <ms>` and
  `set chassis cluster heartbeat-threshold <n>`: 100ms × 5 = 500ms at runtime
  defaults or 200ms × 5 = 1s in the deployed lab config. <!-- mirror:private-rg-peer-loss-detection n=6 -->The receiver checks
  staleness every quarter heartbeat interval (interval / 4, floored at 10 ms;
  #18639), so a peer is declared within that check period of its last admitted
  heartbeat turning interval × threshold old. While session sync looks
  connected, a peer that has acked a sync-level heartbeat on this incarnation
  (#18570) must answer a liveness probe sent at its first missed heartbeat
  (once its last heartbeat is 1.5 intervals old); any sync frame handled after
  the probe counts as the answer. A hard-crashed peer is then declared at the
  threshold, provided the ack latch had armed and no frame the peer queued
  before it died is handled after the probe: about 0.5–0.525 s after its last
  heartbeat (0.4–0.525 s after the crash) at defaults and 1.0–1.05 s (0.8–1.05
  s) in the lab. A frame is stamped when it is handled, not when it arrived
  (`notePeerLiveness`), so a pre-crash backlog handled after the probe answers
  it; on the half-open socket a hard crash leaves, no FIN watchdog bounds that
  backlog, and the recency rule below runs from the last such frame. If no
  probe could be pre-armed because the late heartbeats fell inside the 5 s
  restart grace or the boot floor, the crash is declared counting from the
  grace's end: at the first check after it if sync is then disconnected or
  more than 2 s stale; otherwise an ack-capable peer is probed then and gets
  (threshold − 1.5) intervals (350 ms at defaults, 700 ms in the lab) plus a
  check period, and a peer without ack support follows the rule below. A
  peer without ack support keeps the #17056 recency rule: max(threshold,
  remaining 2 s sync window) plus a check period, with a 5 s cap on continuous
  suppression. A process crash that sends FIN, or sync idle for more than 2 s,
  falls back to the plain threshold when the receiving standby is caught up,
  subject to startup/restart grace; a standby still draining a backlog when
  the peer's FIN/RST arrives keeps sync installed while it drains, and its
  frames refresh peer recency for up to one 1 s watchdog tick, so there
  detection is up to max(threshold, ~3 s) plus a check period — about 3.0 s at
  defaults and 3.05 s in the lab, under the 5 s cap (#18521; the probe does
  not shorten it, because backlog frames handled after the probe answer it).
  `show chassis cluster information` prints "Liveness probes sent: N
  (unanswered at timeout: M, peer acks probes: yes|no)", which tells an
  operator which case applies. These are detection times, not traffic
  restoration: activation adds about 0.34–0.44 s from peer-lost to the first
  ping reply on the lab clusters (#18561), so a lab crash outage lands near
  1.4 s.<!-- /mirror:private-rg-peer-loss-detection --> (`DefaultHeartbeatInterval`/`DefaultHeartbeatThreshold` in
  `pkg/cluster/heartbeat.go`; `timeoutCheckInterval` and
  `heartbeatReceiver.checkTimeout` in `pkg/cluster/heartbeat.go`;
  `prearmPeerLivenessProbe`, `peerAnsweredLivenessProbeLocked` and
  `syncSuppressesPeerTimeoutLocked` in `pkg/cluster/heartbeat_suppress.go`;
  `notePeerLiveness` in `pkg/cluster/sync_payload_caps_16041.go`;
  `handlePeerTimeout` in `pkg/cluster/heartbeat_manager.go`;
  `heartbeat-interval`/`heartbeat-threshold` in `docs/ha-cluster-userspace.conf`).
- **Legacy VRRP-backed RETH mode** (`no-private-rg-election`, unless
  `no-reth-vrrp` is also set): the 30ms default advertisement yields a
  >90ms/<120ms steady-state master-down timer for priorities 1–255; timer
  formula, not measured end-to-end restoration (`CollectRethInstances` in `pkg/vrrp/vrrp.go`;
  `skewFor`, `masterDownFor`, and `vrrpInstance.masterDownLocked` in
  `pkg/vrrp/instance_timing.go`).
- **Native VRRPv3**: Go state machine, AF_PACKET, per-instance sockets, IPv6
  NODAD; the 30ms RETH advertisement default applies only in legacy
  VRRP-backed mode. Async GARP burst is independent of single-interface
  tracking, which uses nested `track-interface <if> priority-cost <n>`
  (effective-priority demotion clamped `[1,254]` on link-down; owner-255
  exempt).
  Tracking follows the configured interface NAME (Junos semantics) and is
  robust to a runtime kernel rename: the link watcher keys rename detection
  on the stable ifindex, so when the tracked name is renamed away (a single
  `RTM_NEWLINK` with the same ifindex with a new name, no `RTM_DELLINK`) the
  instance demotes rather than holding stale "up" state (#2944). The IP
  address owner (priority 255) always preempts a lower-priority master
  irrespective of the `no-preempt` flag (RFC 5798 §6.1, #4116) and is exempt
  from track-down demotion.
  **VRRP `authentication-type` / `authentication-key` are REJECTED at commit**
  (#4288): RFC 5798 VRRPv3 removed authentication (VRRPv2 had it), so the
  native dataplane cannot authenticate adverts. Accepting the auth config
  silently would be a false-security posture — an operator would believe
  mastership is protected when a rogue host can still hijack it. The compiler
  hard-rejects the statement on operator commit. On the tolerant load /
  peer-sync path it FAILS CLOSED (#5834): the auth-carrying vrrp-group is
  DROPPED from the AST before compilation and a loud warning is recorded, so a
  persisted or peer-synced legacy config never leaves an unauthenticated group
  ACTIVE claiming the VIP while the operator required authentication. Only the
  VRRP VIP claim is dropped — the base interface address survives, and no-brick
  is preserved (only the one group is dropped, not the whole config). The
  operator's REQUIRE-auth intent wins over availability
  (`validateVRRPAuthenticationAST`, `pkg/config/compiler_interfaces.go`).
- **Redundancy-group IP monitoring** (`chassis cluster redundancy-group N
  ip-monitoring`): each configured target is ICMP-echo probed every poll,
  driving weight-based failover. An omitted `global-weight` defaults to
  **255** (Junos parity, #16667) — the aggregate deduction, and the weight
  an unweighted target inherits, are never silently 0; an explicit
  `global-weight 0` still means no demotion. **`global-threshold` gates `global-weight`
  (vSRX semantics, #5271):** when `global-threshold` is configured (> 0), each
  unreachable target's `weight` accumulates into a per-RG cumulative
  reachability-loss sum, and a **single** deduction of `global-weight` is
  applied to the RG only while that cumulative sum is ≥ `global-threshold`
  (cleared when it falls back below). Below the threshold **no** election debt
  is applied, so a single (or otherwise sub-threshold) probe loss cannot move
  services — closing the split-brain / premature-failover risk of the previous
  behavior, which deducted every failed target's weight independently and
  ignored `global-threshold` entirely. A target with no explicit `weight`
  contributes `global-weight` to the cumulative sum (the same effective weight
  it would subtract in independent mode). Each poll **reconciles** the RG's
  installed ip-monitor debts to exactly what the current mode + dampened
  reachability dictate (firing only on a change), so a live `global-threshold`
  edit while a target is down is correct in both directions: enabling it drops
  the stale per-target debts in favor of the single aggregate deduction (else
  they would coexist and over-demote the RG → spurious failover), and disabling
  it (or removing `ip-monitoring`) on a **kept** group releases the stale
  aggregate deduction (else the RG stays stuck demoted), and a `global-weight`
  value change while the RG stays crossed re-installs the deduction at the new
  amount (else the stale amount would persist until the RG clears and
  re-crosses). An already-down target produces no dampening transition, so this
  cleanup relies on the reconcile, not transition edges; the reconcile fires
  `SetMonitorWeight` only when the installed value actually changes, so steady
  state is churn-free (#5271).
  A target may carry `interface <unit>` and `secondary-ip-address <addr>`
  (#15038): the primary probes from the unit's RETH VIP, the secondary
  from the secondary address it actually holds. On a dual-stack unit the
  primary uses the first VIP/unit address of the target's own family
  (#16425 — authoring order no longer decides), and strict commit
  rejects a bound target whose unit has no address of that family, or a
  non-IPv4 target/`secondary-ip-address` under `family inet`. A probe that cannot be
  sent from this node's source (bind or send failure on a non-primary) is
  not a measurement — it installs no debt and leaves dampening untouched,
  so the survivor stays promotable instead of being pinned at weight 0
  with the RG ownerless after a primary loss. That neutrality holds only
  while the node can use its configured source: a bound target on a
  non-primary with no `secondary-ip-address`, or with a configured
  secondary source absent from the live target interface (#17759), is
  unmeasurable. An unbound target (no `interface` configured) whose
  non-primary `WriteTo` fails with an allowlisted routing/source-absence
  error (`ENETUNREACH`, `EHOSTUNREACH`, `EINVAL` on FRR's cluster Null0
  blackhole default, or `EADDRNOTAVAIL`) is likewise unmeasurable on that
  node (#19218), while all other write errors fail closed (neutral) and an
  independently-routable unbound target keeps measuring normally.
  A not-completed probe then RELEASES any dampened down
  state measured in a prior primary epoch (#16734, #19218) once its
  dampening hold-down has elapsed, gated on peer posture (#19341) so a
  shared upstream outage dead for both nodes does not ping-pong ownership:
  while a live peer primary is also at weight 0 (#16736 both-zero
  tie-break), at the dataplane-arm floor (weight 1), actively losing
  weight, or still inside its initial probe-detection window, the
  unmeasurable secondary holds its down state instead of returning to
  weight 255 and triggering `"Peer weight 0"` (or preempt); under
  `preempt`, a higher-priority node that suffered a local-only failure
  also holds while the peer stays healthy rather than bouncing back onto
  an unverified path. Once the peer is lost, transfers out
  (`StateSecondaryHold`), stays ownerless at weight 0 past the bounded
  grace (e.g., `kernelUpgradeHold`), recovers to healthy primary weight,
  fails after having been confirmed healthy, or an operator issues
  `ResetFailover` / `RequestPeerFailover`, the debt reconciles away and
  the demoted node becomes promotable again instead of staying frozen at
  weight 0 for life.
  Only a clean address list without the configured address, or a clean
  link-list confirmation of a missing interface, proves absence. A typed
  `LinkNotFoundError` from `LinkByName` is confirmed only by a clean
  `LinkList` because its legacy dump fallback can hide `ErrDumpInterrupted`;
  lookup errors and interrupted partial dumps remain inconclusive.
  A clean list containing the address remains measurable, so transient
  bind/send failures keep the neutral treatment.
  When `global-threshold` is unset (0),
  the historical **independent per-target** behavior is preserved exactly: each
  unreachable target subtracts its own `weight` (or `global-weight` when the
  per-target weight is unset) immediately. The probe **validates the echo
  reply against the request** before counting it as reachable — the responder
  source must equal the probed target, the ICMP identifier must equal the
  one the request used, and the sequence must match the value just sent. The
  probe uses a Linux SOCK_DGRAM ICMP socket, where the kernel overwrites the
  identifier with the socket's local port and demuxes replies by it, so the
  matched identifier is that port (per-probe unique), not a fixed constant;
  the sequence is stamped per probe. A reply failing any check is ignored, so
  a stray or spoofed echo reply cannot mask a genuinely down path and
  suppress the intended failover (#4156). Each poll probes a per-cycle
  immutable snapshot of every target (across all RGs) **concurrently** through
  a bounded worker pool (`ipProbeConcurrency`) under an overall cycle deadline,
  then applies the results **serially in stable RG/target order** — so a sweep
  of N unreachable targets completes in roughly one probe deadline per
  `ipProbeConcurrency` targets instead of N × the 800 ms per-socket deadline
  (an all-down 64-target sweep no longer blocks ~51 s, starving later RGs and
  delaying failover detection). The failover decision + weight accumulation is
  byte-identical to the old serial path; only the probe I/O is parallelized.
  `Stop()` cancels in-flight probe sockets so shutdown does not wait out a
  sweep, and a cycle that exceeds its deadline defers (never fails) its
  unfinished targets (#5301). `pkg/cluster/monitor.go`.
- Monitors poll every 1s, require 3 consecutive failures to mark down (and
  3 successes to recover), and use a default 5s hold-down after a state
  change. Probe-cycle budget is `ceil(targets/16) × 800ms + 500ms` slack;
  >16 targets add waves (for example, 64 unreachable targets have a 3.7s
  cycle budget, not a sub-second bound) (`DefaultMonitorFailThreshold`,
  `DefaultMonitorPassThreshold`, `DefaultMonitorHoldDown`,
  `ipProbeConcurrency`, `ipProbeReadDeadline`, `ipProbeCycleSlack`,
  `Monitor.evaluateTransition`, `Monitor.loop`, and `Monitor.ipCycleTimeout`
  in `pkg/cluster/monitor.go`).
- **Bondless RETH**: RETH uses physical-member mapping (`RethToPhysical`
  resolution) rather than Linux
  bonding. In legacy VRRP-backed mode, VRRP runs on those physical members;
  private-RG election is the compiler default and suppresses RETH VRRP
  (`CollectRethInstances` in `pkg/vrrp/vrrp.go`; `compileChassis` in `pkg/config/compiler_chassis.go`).
  The virtual MAC is per-node, per-RETH
  (`02:bf:72:CC:RR:(2*reth-index+node-id)`).
- **VRRP L2 identity is a deliberate deviation from RFC 5798 (#5091).** The RFC
  specifies a *shared* virtual-router MAC — `00-00-5E-00-01-{VRID}` for IPv4 and
  `00-00-5E-00-02-{VRID}` for IPv6 — which both routers use, so the virtual
  router's L2 identity survives a failover untouched. xpf instead derives a
  **per-node, per-RETH** locally-administered MAC
  (`02:bf:72:CC:RR:(2*reth-index+node-id)` = cluster, RG, RETH index, node)
  and advertises from the physical member interface. Two consequences an
  - **Failover changes the L2 identity**, so recovery depends on the
    gratuitous-ARP burst (IPv4) and unsolicited neighbour advertisements
    (IPv6) reaching peers and updating switch FDBs, rather than on the MAC
    simply not moving. That path is engineered rather than best-effort —
    `becomeMaster` sends GARP asynchronously with a forced burst after a MAC
    change (#2081) — but it is still an update-the-peers mechanism, not an
    identity-preserving one.
  - **xpf cannot form a virtual router with a third-party VRRP speaker.** The
    protocol is on the wire, but a standards-conformant peer expects the shared
    MAC. Treat RETH VRRP as an xpf-to-xpf mechanism between the two chassis of
    one cluster, not as general VRRP interop.

  The reason is not oversight: on this platform both nodes' member interfaces
  routinely share an L2 domain — SR-IOV VFs from the same PF, or two ports on
  the same physical switch — and a genuinely shared MAC there produces FDB
  conflicts and MAC flapping as the switch sees one address on two ports. The
  per-node/per-RETH key also keeps sibling RETHs in one RG distinct. See
  `RethMAC` in `pkg/cluster/reth.go`.
- **Legacy RETH VRRP reserves VRIDs 101-115 on every RETH member segment
  (#9724).**
  - **When it applies.** RETH VRRP runs only under `set chassis cluster
    no-private-rg-election`. The compiler default, private-RG election, elects
    over the control link and builds no RETH VRRP instance at all, so none of
    this applies to it.
  - **The VRIDs.** In the legacy mode each RETH redundancy group runs VRRPv3 with
    **VRID = 100 + its redundancy-group id**, on a fixed base that is not
    configurable. Redundancy-group ids are 1..15: `MaxRedundancyGroups` is 16
    dataplane slots, and group 0 is the control plane. So the VRIDs in use are
    101-115.
  - **No cluster identity.** An advertisement is accepted on its arrival
    interface, TTL 255, a source that is not one of this node's own addresses,
    its VRID and packet integrity. Nothing checks which cluster sent it: the
    heartbeat rejects a foreign cluster id, and VRRP does not.
  - **The rules**, on every segment a RETH member attaches to:
    - No other VRRP speaker, such as a third-party router, may use VRID
      100 + <rg> for a redundancy group with a RETH on that segment. A
      higher-priority advertisement from it makes this cluster's master step
      down, and a priority-0 one makes the backup take over at once.
    - Two legacy-mode clusters may share the segment only if their
      redundancy-group ids are disjoint.

  Put other VRRP on VRIDs 1-100 or 116-255, or on another segment.
- **Session sync**: incremental 1s sweep + ring buffer + helper
  session-delta deletes, TCP on fabric link.
- **Config sync**: RG0 primary → secondary with `${node}` variable expansion;
  only the RG0 primary pushes, including on peer reconnect (#78). Each push
  carries a monotonic config generation and applies through a single-consumer
  ordered queue, so a rapid commit pair cannot leave the standby on the older
  config (#3931).
- **IPsec SA sync**: not synchronized — SAs are not shared across cluster nodes; the primary sends active connection names every 30s and a new primary re-initiates each tunnel via `swanctl --initiate`, so failover has a per-tunnel IKE renegotiation window (see feature-gaps.md IPsec SA Synchronization, #9415).
- **Dual fabric links**: independent fab0/fab1 for redundancy (no
  bonding).
- **Fabric cross-chassis forwarding**: redirects to peer when FIB fails
  for synced sessions — prevents TCP death on VRRP failback (see
  [`fabric-cross-chassis-fwd.md`](fabric-cross-chassis-fwd.md)).
- **Dataplane watchdogs**: userspace heartbeat fails closed on
  daemon/helper failure; config naming the retired `ebpf` backend runs in
  config-only mode until updated.
- **Readiness gate**: per-RG readiness (interfaces + VRRP) + hold timer
  gates election.
- **Planned shutdown**: legacy VRRP-backed mode sends three priority-0
  advertisements and arms a 1ms backup timer; the run-loop test requires
  MASTER advertisement within 50ms (test constraint, not SLA)
  (`vrrpInstance.resignForShutdown` in `pkg/vrrp/instance.go`;
  `vrrpInstance.handleBackupRx` in `pkg/vrrp/instance_rx.go`;
  `TestRun_PriorityZeroResignPromotesPeerImmediately` in
  `pkg/vrrp/instance_prio0_run_test.go`). An orderly default
  private-RG stop with a live peer resigns every RG at weight 0 after the
  fail-closed actions, and sends a heartbeat at once. The peer normally
  promotes on that frame, even through a manual-failover hold (#18540).
  These cases still wait at least the heartbeat threshold (500ms runtime
  defaults / 1s lab config), and the sync-recency guard can extend that gap:
  - a stop that never reaches the resign (crash, SIGKILL);
  - a lone node, which skips the resign;
  - a peer carrying an aborted-transfer marker.

  No end-to-end restoration bound is asserted (`Daemon.runShutdownSequence` in
  `pkg/daemon/daemon_run_shutdown.go`; `Manager.ResignForPlannedShutdown` in
  `pkg/cluster/planned_shutdown_resign.go`; `Manager.Stop` in
  `pkg/cluster/manager.go`;
  `DefaultHeartbeatInterval`/`DefaultHeartbeatThreshold` and
  `heartbeatReceiver.checkTimeout` in `pkg/cluster/heartbeat.go`;
  `Manager.syncSuppressesPeerTimeoutLocked` in
  `pkg/cluster/heartbeat_suppress.go`).
- **ISSU**: in-service software upgrade with rolling deploy.
- **RA lifecycle**: goodbye RAs (lifetime=0) on failover/startup to
  prevent stale IPv6 ECMP routes.

## Observability

- **Syslog**: facility/severity/category filtering, structured RT_FLOW
  format, TCP/TLS transport, event mode local file. A `system syslog file`
  destination is written to `/var/log/<name>` via an rsyslog drop-in; its
  `archive` block (rotation, retention, `start-time`, `transfer-interval`,
  `archive-sites`) is accepted for Junos compatibility but **not implemented**
  and raises a commit advisory saying so (#7146) — xpf does not rotate or
  archive these files.
- **NetFlow v9 / IPFIX**: 1-in-N flow-granularity sampling (for sampled
  groups with `SamplingRate > 1`, IPFIX advertises the rate to collectors via
  a sampler Options Template — Set ID 3, template 258, RFC 7014
  flow-selection IEs `flowSelectorAlgorithm` (390) / `samplingFlowInterval`
  (396) / `samplingFlowSpacing` (397), scoped by `observationDomainId` (149);
  `#3748`/`#5312`, replacing the removed PSAMP packet-selection IEs
  304/305/306. Note: xpf samples 1-in-N at session-record granularity, so a
  collector scales the flow population by N and must not multiply per-record
  volume — each record carries the full per-session byte/packet counts.
  Active-timeout interim delta records (`flow-active-timeout`, emitting
  `FlowEndReasonActive`) are implemented for both IPFIX and NetFlow v9 via
  the shared `FlowTracker`, `#15655`/`#15946`/`#16303`, with interim + final +
  close-remainder deltas summing to the session total — see
  `pkg/flowexport/README.md`), per-collector write-health
  (`show flow-monitoring statistics`, REST `/api/v1/services/flow-exporters`,
  `xpf_flow_export_collector_*` Prometheus metrics — a collector going
  unreachable surfaces write_failures + a state-change warn, #2464).
  Per-collector source-address bind: a `flow-server <addr> {
  source-address <src>; }` pins THAT collector's local bind independently,
  so two collectors of the same family can each dial with their own
  source; a bare `source-address` under `output` is the per-output
  default every flow-server inherits. The effective source is resolved
  per collector, not collapsed to one family-wide value (#3745), and is
  surfaced in every health surface (`... source <src>` in the CLI,
  `source_address` in the REST JSON, and the `source` label on the
  `xpf_flow_export_collector_*` metrics). The Prometheus family is also
  labeled by `instance` and `template` (#3741): the daemon returns one
  health row per template group / family-disjoint sampling instance, so
  two groups that share a single collector address stay distinct series —
  without those labels the rows collide on an identical `{protocol,
  collector, source}` labelset and Prometheus either rejects the duplicate
  (scrape error) or silently collapses the failing group.
- **Prometheus metrics** (`/metrics` endpoint). Three kernel-nftables surfaces
  are scraped independent of dataplane load (emitted before the dataplane gate,
  so they stay visible in a config-only / degraded boot):
  `xpf_host_inbound_kernel_denies_total{zone,family}` (host-inbound catch-all
  DROP counters), `xpf_lo0_counter_hits_total{counter}` (#4422 — lo0
  loopback input-filter `then count` hits from the `inet xpf_lo0` chain,
  DISTINCT from the userspace fast-path `xpf_filter_hits_total`), and
  `xpf_host_inbound_icmp_nd_accept_total{type}` (#4759 — the GLOBAL ICMP-error /
  ND accept rules on the `inet xpf_hostinbound` chain, counted per type-class
  `icmp6_nd` / `icmp6_error` / `icmp4_error`; AGGREGATE across all zones because
  routing (filter-based-forwarding) build health is exported as the
  gauges `xpf_pbr_rules_desired` (config-derived), `xpf_pbr_rules_applied`
  (even-priority entry count in the PBR priority band, not a structural
  verification), `xpf_pbr_rules_mismatched` (missing or structurally different
  expected rules plus unexpected/duplicate entries, using netlink-visible
  fields), and `xpf_pbr_degraded_terms`; both readback gauges are omitted if
  either address-family read fails. `xpf_pbr_rules_installed` remains a
  deprecated alias of `xpf_pbr_rules_desired` (#4422, #7422, #11440 — see
  `docs/multi-wan.md` for readback limits).
- **SNMP**: system + ifTable MIB. Community `clients` source-IP restriction
  ENFORCED (#4289): `snmp community <c> clients { <prefix> [restrict]; }`
  scopes a community to the listed source prefixes — a v2c query from a source
  outside the allowlist is dropped (longest-prefix match, `restrict` denies; a
  community without `clients` is allow-all). Enforced in the agent v2c path
  (`pkg/snmp/agent.go` `handleV2cPacket` → `SNMPCommunity.AllowsSource`).
  Same-name `community <c>` blocks MERGE (#5472): two hierarchical
  `community public { ... }` siblings accumulate their `clients`/authorization
  into one entry before the immutable client-prefix cache is built, so a later
  duplicate with NO `clients` cannot overwrite an earlier block and silently
  erase its allowlist (an empty allowlist reads as allow-all → fail-open).
  A malformed `clients` token is REJECTED at commit (#4834) and, on the tolerant
  load / peer-sync path, QUARANTINES the affected community to deny-all (#5833):
  a mistyped `restrict` (e.g. `0.0.0.0/0 restric`) detaches from its prefix and
  used to leave a surviving unrestricted `0.0.0.0/0` allow, so on
  restart/upgrade/peer-sync the community answered from every source. A
  LEADING/orphan `restrict` — `restrict` BEFORE any prefix (`clients restrict
  0.0.0.0/0`, invalid-Junos ordering) — was likewise silently dropped, leaving
  the following prefix a plain allow (#5898); `parseSNMPClients` now records that
  orphan `restrict` as a client entry so it is flagged malformed on the SAME
  path. The lenient path compiles the affected community fail-CLOSED
  (`snmpQuarantineClientNets` → deny-all) instead of fail-open, while the rest of
  the config loads with a warning; the strict commit path rejects it outright,
  naming the token. A well-formed `<prefix> restrict` is unaffected.
  The NAMED spelling of the same restriction is ENFORCED too (#9416):
  `snmp client-list <name> { <prefix> [restrict]; }` plus
  `community <c> client-list-name <name>` resolves the referenced list into the
  SAME allowlist the inline `clients` form populates, so one enforcement path
  serves both spellings. It appeared nowhere in `pkg/config` or `pkg/snmp`
  before #9416, so the named form committed clean on all four config channels,
  compiled to an empty allowlist, and left the community answering EVERY source
  — the fifth spelling of a fail-open the inline sibling had already had
  repaired five times (#4289, #5472, #5833, #5898, #8778), every one of which
  assumed the restriction is written inline. An UNRESOLVABLE or EMPTY reference
  is REJECTED at strict commit and QUARANTINES the community to deny-all on the
  tolerant path — never allow-all, which an empty allowlist would otherwise
  mean. The per-routing-instance spelling
  `community <c> routing-instance <ri> { clients | client-list-name }` — the
  SIXTH, found by censusing the family instead of fixing the fifth, and measured
  fail-open in exactly the same way — applies its source restriction to the
  community and carries a commit advisory saying the routing-instance SCOPING
  itself is not enforced (the agent binds one socket in the default instance).
  An UNKNOWN community child — `client 10.0.0.0/8`, `clinets …`,
  `client-list-nam L`, or any other undeclared keyword — is REJECTED at
  strict commit naming the token and, on the tolerant path, warns and
  QUARANTINES the community to deny-all (#15124, A85-05): prior fixes in
  this family each repaired a named spelling, and this is the default
  arm they all lacked, scoped to the community level in the compiler
  (not `closedWorld`, whose inheritance would refuse the legal flat-set
  chain and the `view` advisory). A defined-but-unreferenced
  `snmp client-list` is likewise named at commit instead of sitting
  silently inert.
  The remaining SNMP source-restriction axes are named at commit rather than
  silently ignored: `snmp interface` / `filter-interfaces` (restrict by arrival
  interface), `snmp routing-instance-access`, and `community <c> logical-system`
  (xpf has no logical systems, so a restriction nested inside one is NOT
  applied).
  Trap-group `categories` ENFORCED (#5522): `snmp trap-group <g> categories
  [ <cat> ]` scopes which notification categories a group receives — a link
  up/down trap (category `link`) is dispatched to a group only if the group
  lists `link` (or has no `categories` stanza = all categories, the Junos
  default). Enforced in `pkg/snmp/traps.go` `groupWantsCategory`
  (`sendLinkTraps` dispatch gate). Before #5522 the compiler recognized
  `categories` but DISCARDED it, so a group scoped to exclude a category still
  received every trap (a silent filter bypass; concrete instance under #4313).
- **RPM probes**, dynamic address feeds.
- **Dataplane buffer utilization** (`show system buffers`): AF_XDP
  UMEM/TX-ring capacity, CoS queued-byte capacity, helper-published
  session-table and flow-cache capacity.
- **LLDP**: link layer discovery protocol.

## Management

- **Interactive CLI**: Junos-style prefix matching, tab completion, `?`
  help ("Possible completions:" headers), pipe filters (`| match`, `| count`,
  `| except`), zone/interface/policy descriptions, flow statistics, and
  config validation warnings.
- **Remote CLI**: `cli` binary connects via gRPC with full tab/`?` parity.
- **gRPC API**: 48+ RPCs (config, sessions, stats, routes, IPsec, DHCP,
  cluster).
- **REST API**: HTTP on port 8080 (health, Prometheus, config). Broad
  surface parity with gRPC. Configure-mode mutations enter through
  `configstore.Store` (`pkg/api/config.go` calls `EnterConfigureSession` and
  returns HTTP 409 on `ErrClusterReadOnly`), so once the store's cluster
  read-only gate is armed a seated secondary rejects REST configure too
  (`#6890` closed; REST has no separate transport-level `IsLocalPrimary(0)`
  pre-check ahead of the store gate during the brief pre-first-reconcile
  window).
- **Config management**: candidate/active with commit model, 50 rollback
  slots, `load override`/`load merge`, `show | display set`.
- **Configure mode protection**: the RG0 primary is the config authority.
  Once armed, `configstore.Store` rejects every user mutation
  (`ErrClusterReadOnly`) across every entry point (console CLI, remote CLI,
  gRPC, and REST). `reconcileRG0ConfigOwnership` (`pkg/daemon/daemon_ha.go`,
  invoked at the top of `reconcileRGState`) derives the gate from local RG0
  state (`StatePrimary` -> writable; `StateSecondary` / `StateSecondaryHold`
  -> read-only; `StateLost` / `StateDisabled` untouched), closing both the
  cold-start never-transitioned secondary (`#6890`) and dropped-event
  (`#6889`) gaps. `clusterReadOnly` starts `false` before the first reconcile
  pass, so gating converges on the first reconcile pass (and within one
  reconcile pass after a dropped event) rather than instantaneously — see
  `pkg/cluster/README.md` and `pkg/configstore/README.md` "Cluster read-only
  gate".
- **DHCP server**: Kea integration with lease display; static / fixed /
  reserved host bindings (`static-binding <mac> { fixed-address; host-name; }`
  under `dhcp-local-server`/`dhcpv6-local-server` → Kea per-subnet
  `reservations`, HA-consistent via config-sync — #2243).
- **DHCP relay**: DHCPv4 and the supported RFC 8415 DHCPv6 Relay-Forw /
  Relay-Reply agent. DHCPv6 uses `forwarding-options dhcp-relay dhcpv6` with
  multicast client intake, configured UDP/547 upstream servers, per-group
  Interface-ID inheritance, and the existing HA master gate (#9553). The
  unsupported-child remainder is still refused strictly and warned
  tolerantly; see the #9411 history in `docs/config-schema.md`.
- **Event engine**: event-driven automation.

## Userspace dataplane capability matrix

The userspace dataplane covers the transit feature set in native Rust.
The exact admission boundary is documented in
[`userspace-dataplane-gaps.md`](userspace-dataplane-gaps.md).

| Capability | Userspace AF_XDP (the runtime path) |
|------------|-----------|
| Stateful forwarding | Yes |
| Zone + global policies | Yes |
| Application matching | Yes |
| Source NAT (interface + pool) | Interface and pool mode yes; userspace `address-persistent` uses a documented userspace-v2 seeded FxHash selector (#2349 replaced the prior SHA-256; see `docs/userspace-dataplane-gaps.md` for the authoritative algorithm/contract). Non-HA per-pool `persistent-nat` lease reuse and pool exhaustion counters are implemented in helper-local runtime state; HA/restart persistence and cross-backend new-flow parity remain outside the current contract. **CGNAT / Dynamic PBA (`#19581`):** source pools enforce dynamic Port Block Allocation (`port block-allocation { block-size <1..65535> (default 64); maximum-blocks-per-host <1..1024> (default 8); active-block-timeout <0..86400>; block-hold-down <0..86400> (default 120); }`, RFC 6888), per-pool `port-overloading-factor <1..32>` (concurrent translations per external port across distinct remote endpoints), pool `exclude <prefix>`, cross-VRF pool egress `routing-instance <ri>`, automatic RFC 4787 subscriber-scoped hairpinning, non-blocking RFC 8158 IPFIX (to configured flow-monitoring collectors) and RFC 5424 `npblock` syslog (to configured syslog hosts) attribution logging, capability-gated HA PBA block-lease replication (`MinProtocolPBABlockLease = 88`), live `show security nat consistency` audit, and `request security nat test-logging` (deterministic CGNAT is covered separately in `docs/deterministic-nat-cgnat.md`; `interface port-overloading off` and `port no-random-allocation` remain accepted-only advisories — see `docs/feature-gaps.md`). **Small-pool reuse delay (#16035):** in a PAT pool whose port range spans at most 256 ports PER TRANSLATED ADDRESS (`SMALL_POOL_QUARANTINE_MAX_RANGE`, compared against each address's `port_high - port_low + 1`, not the pool total), a freed port is held for 60 s (`PAT_PORT_QUARANTINE_NS`) before a DIFFERENT flow can take it, so a late packet of the old flow is never delivered to the new one. The hold applies to TCP as well as UDP and ICMP. Such a pool admits at most addresses x range new distinct flows per 60 s; beyond that, new flows are refused and the pool-exhaustion counter increments. A pool with a wider per-address range has no time-based hold: freed ports go to a FIFO recycle queue and are reused oldest-first once the fresh range is spent. The freed port is not leaked: it is reusable when the delay ends (#18698). Design follow-ups (per-remote keying, the TCP rationale, the threshold, and a standby-refusal window in HA) are tracked in #18713 |
| Destination NAT | Yes; `match destination-address` accepts a host (bare IP, /32, /128), a bracket list of hosts (#2395, one table entry per host), AND a non-host CIDR prefix (#3164). A prefix DNAT (`match destination-address 198.51.100.0/24`) translates EVERY host in the block to the rule's pool (many:1) — the Go builder carries the canonical prefix on the additive `destination_prefix` wire field and the Rust `DnatTable` installs a longest-prefix-match entry. Overlapping prefixes resolve by longest match, and an exact-host entry (the longest possible prefix) always wins over a covering block via the O(1) exact-host fast path. Block-mapping semantics (a 1:1 host-N->host-N offset map) remain out of scope. The #3029 commit-time reject of a multi-host prefix destination (fail-closed against the old silent-narrowing) is removed now that the prefix is honored. Whole-block local-address registration (proxy-ARP/ND) is bounded: a block at or below 4096 usable hosts (a v4 /20 or longer) is expanded host-by-host; a larger block registers only its network base and must be ROUTED to the firewall (the DNAT match itself is independent of this set, so a large block still translates fully). **Bare `match destination-port` matches tcp AND udp (#6462):** a destination-port rule with no `match protocol` installs BOTH a tcp- and a udp-keyed entry (Junos matches a bare destination-port across both), so UDP services behind a port-based DNAT (DNS, SIP, VPN) are translated — before #6462 the builder defaulted to tcp-only and UDP to the VIP:port was silently NOT translated (a silent outage plus an observability lie: `show security nat destination` still listed the rule). An explicit `match protocol` is honored verbatim; a protocol-less rule with no destination-port stays a single match-any entry. Two explicit protocol rows (never PROTO_ANY, which would over-match ICMP/other) share the rule's single hit counter. **Static NAT takes precedence over destination NAT (#6473, Junos parity):** the inbound pre-routing evaluation consults static NAT FIRST and falls back to the DNAT pool table only on a static miss — the Junos first-packet order (static NAT → destination NAT → route → policy → reverse static → source NAT; "static NAT rules take precedence over destination NAT rules"), and the same order the outbound direction already used (static SNAT before pool SNAT). Before #6473 the pool table was consulted first, so an external address covered by BOTH a static rule and a DNAT pool rule took the pool translation and the static mapping was silently shadowed (policy, written for the static tuple, diverged from the delivered tuple). Where the static rule does NOT match (e.g. a port-specific static rule and a packet to another port) the pool still applies. Migration: a deployment that RELIED on the DNAT-first shadowing (a pool rule intentionally overriding a co-covering static rule) changes behavior — the static mapping now wins for every packet the static rule matches; make the override explicit by narrowing the static rule's scope (`from` zone / interface / routing-instance, or `match source-address` / `match destination-port`) or by removing the overlap. **Unspecified base excluded (#5658, security):** a `/0` DNAT match prefix (`0.0.0.0/0` / `::/0`) is a legitimate "all routed destinations" rule and is PRESERVED for routed traffic (the pre-routing lookup keys on the destination directly), but its canonical network base is the UNSPECIFIED address, which `destination_ips_scoped` no longer projects into `local_v4`/`local_v6` — registering `0.0.0.0` / `::` as a firewall-local / proxy-ARP / ND-owned address would perturb local-delivery classification and proxy-ARP for the unspecified address. Only the base push was affected; host expansion for a `/0` is already skipped by the 4096-host bound |
| Static NAT (1:1) | Yes; optional per-port forwarding (#2491) — `match destination-port <port>` + `then static-nat prefix <ip> mapped-port <port>` translates the destination port on the inbound DNAT and un-translates the source port on the reverse SNAT, so several services can share one external IP. A port-less rule is the whole-address 1:1 fallback; both can coexist on one external IP. Per-port forwarding is HOST-scope only: a subnet block map (`static-nat prefix <subnet>`, #3031) is address-only 1:1 and a `match destination-port` / `mapped-port` combined with a block prefix is REJECTED at commit (`StaticNatBlock` has no port fields, so the port mapping would be silently dropped into an all-port whole-subnet NAT, #3202). **Zero-length block rejected (#5658, security):** a block pair whose prefix length is `/0` on both sides (`0.0.0.0/0 <-> 10.0.0.0/0`, or `::/0 <-> ::/0`) remaps the ENTIRE address family 1:1 — the host mask for a `/0` is all-ones, so `contains()` matches every address and the equal-length offset remap preserves all host bits, an identity translation that, installed in the ordered block scan, SHADOWS every narrower static/DNAT rule while claiming to translate (traffic hijack / blackhole / policy bypass). It is HARD-REJECTED at strict commit (`validateNATHostMaskStrict`, downgraded to a warning on the tolerant load / peer-sync path) and DROPPED with a bounded parse-error diagnostic by the Rust `StaticNatTable::from_snapshots` backstop. The reject is zero-length ONLY (no arbitrary non-zero floor): a legitimate large-but-intentional equal-length block (`/8`, `/64`, …) still commits, preserving documented subnet static-NAT parity. Applies identically to IPv4 and IPv6. The inbound DNAT lookup evaluates the `from zone` constraint PER CANDIDATE (#2864): a port-specific entry whose zone does not match the packet's ingress zone falls through to the whole-address `(dst_ip, None)` entry (which is then zone-checked on its own) instead of short-circuiting to no-DNAT — the port-specific entry still wins when its zone matches. The reverse SNAT lookup is symmetrically gated on the EGRESS zone (#2871): static NAT is bidirectional, so the reverse (source) translation applies only when the packet egresses TOWARD the rule's configured `from zone` (the same per-candidate zone check as DNAT, but on the destination/egress zone instead of the ingress zone). An empty `from zone` ("any zone") still matches every egress zone. Without this gate an outbound packet sourced from a static-NAT internal IP but destined for ANOTHER internal zone was source-translated to the public external IP — an east-west cross-zone leak. Scope-differentiated (split-horizon) rules that share the same `(external_ip, match-port)` key but differ by `from zone` / `from interface` / `from routing-instance` / `match source-address` now COEXIST (#3605): each map key holds a `Vec` of entries (mirroring the #3031 block Vec and the sibling `DnatTable`), so the same public address can translate to a different internal host per ingress context. Before #3605 the single-entry map silently overwrote all but the last such rule (last-write-wins), so a packet hitting a lost rule's scope was forwarded UNtranslated (identity leak) or mis-translated. Within a key a zone-SCOPED entry that admits the packet wins over a coexisting zone-WILDCARD entry regardless of config order (two-tier specificity match); the finer interface/routing-instance/source gates are AND-ed in per candidate  On an overlap with a destination-NAT pool rule the static rule wins (#6473, Junos static-first order — see the Destination NAT row for the precedence and migration note). **Block hosts are registered for proxy-ARP/ND (#7219):** `external_ips()`/`external_ips_scoped()` used to push only a block's network BASE, so on a directly-connected external segment the firewall answered ARP/ND for `203.0.113.0` alone and every other address the block translates was unreachable — peers got no reply for `.1`-`.254`, inbound traffic never arrived, and the translation that would have handled it correctly was never reached (silent, and indistinguishable from a routing problem). The base-only comment was a sound argument about the DNAT MATCH path, which is prefix-keyed and independent of `local_v*`; it did not address `local_v*`'s SECOND role as the proxy-ARP/ND and local-delivery address set. A block at or below 4096 usable hosts now expands host-by-host, sharing `DnatTable::MAX_LOCAL_PREFIX_HOSTS` rather than a second constant that could drift — both tables register into the same `local_v*` set, so a divergent bound would mean one NAT family proxy-ARPs a block size the other refuses. A larger block still registers only its base and must be ROUTED to the firewall. `external_ips()` is implemented ON TOP of `external_ips_scoped()` so the deduped and scoped views cannot drift on the bound; they were independent implementations before, which is how one could have been fixed and the other not. Static NAT has NO exemption concept, so DNAT's #6025 `exact_off` shadowing has no analogue to port — an exact-host static entry is always a TRANSLATE and can only duplicate an address the expansion also yields |
| NAT64 (IPv6↔IPv4) | Yes; translates ICMP echo AND error messages (Destination-Unreachable, Time-Exceeded, Packet-Too-Big↔Fragmentation-Needed with MTU adjustment, Parameter-Problem) per RFC 7915 §4.2/§5.2, including the embedded quoted packet — so PMTUD and traceroute work across the boundary (#2219, wired live on the flowless arm in #6472: a non-query ICMP error never has a flow, so the translators previously reachable only from the flow-backed arm were dead in production — the same-family #5690 builders decline the cross-family `original_src` and the flowless L3 enforcement dropped the error). The flowless NAT64 arm runs AFTER the interface input filter and the PBR verdict (#9528: it used to run ahead of both, so a `discard` term could not drop a translated error and its counter did not advance), BEFORE the #5690 same-family reversal, and is NOT gated on `allow_embedded_icmp` (translating errors for the translator's OWN admitted sessions is core RFC 7915 behavior). Both directions match the quote against the installed session halves with an RFC 792 fail-closed consistency gate (the error's outer destination must equal the quote's source): v4→v6 (an error about the forward wire packet, matched via the v4 reverse companion) translates to ICMPv6 toward the client with outer src = Pref64 ∷ error-sender (§6 stateless mapping), and v6→v4 (an error about the translated reply, matched via the forward session) translates to ICMPv4 toward the server with outer src = the translator's pool address. The embedded quote's L4 port/echo identifier is restored to the value the error RECEIVER carries for the flow (v4→v6 the client's original source port, v6→v4 the translated pool port) — without the restore the error would be delivered but unassociable. Per-packet **fragment translation** is RFC 7915 §4/§5 compliant (#2488): v6→v4 derives the IPv4 MF/offset/Identification from the IPv6 Fragment Header (low 16 bits of its 32-bit id) instead of the `no-v6-frag-header` config; v4→v6 inserts an IPv6 Fragment Header (next-header 44) for a fragmented IPv4 input. The TCP/UDP checksum on a first fragment is adjusted incrementally for the pseudo-header address change (RFC 1624, the full payload is not present). **Non-first fragment traversal (#2562):** a stateful fragment-association cache (`nat64::FragAssoc`, port-free key `(family, src, dst, ip_id, protocol, ingress-authority)`, bounded LRU + ~2s TTL, cross-worker via the shared `Arc<ForwardingState>`, NOT HA-synced) lets a non-first fragment INHERIT the first fragment's translation instead of dropping: the FIRST fragment installs the association on the cold path, and a non-first fragment consults it on the flowless arm and translates L3-only (payload verbatim, no L4 checksum — there is no L4 header), so the whole datagram reassembles at the receiver. The forward (v6→v4, large client uploads) direction is wired end-to-end; the reverse (v4→v6, large DNS64/DNSSEC replies) translator + frame-builder are in place with the reverse-reply poll-loop install/consult a follow-up. **Fail-closed:** a non-first fragment with NO association (reorder / orphan / eviction / cross-node failover) is dropped (#4617, `nat64_frag_dropped`) rather than forwarded to a wrong source, on the disposition where that could otherwise happen. The enforcing gate is scoped to `ForwardCandidate` — the only arm that would emit the packet natively — so this is not a blanket claim over every disposition: NoRoute, MissingNeighbor, HAInactive and LocalDelivery reach their own arms and are safe for their own reasons (#6835 r2). **#6835 — what enforces that:** until #6835 nothing did. `nat64_consult_forward_fragment_assoc` returns `None` on a miss, which means only "no association"; the packet then resolved like any other IPv6 destination and, with a default route in the FIB, FORWARDED — untranslated, still addressed to the synthetic Pref64 destination and still carrying the client's real IPv6 source. The claim read as true because the test fixture DELETED the v6 default route. The enforcement is now a Pref64-destination gate on the flowless arm (`poll_descriptor/mod.rs`): a packet reaching that arm whose destination lies inside a configured Pref64 is refused, because a Pref64 is a translation namespace and no downstream router can deliver it as native IPv6. The fixture keeps `::/0`, and `nat64_frag_assoc_miss_must_drop_with_default_route_6927` asserts the drop against it. **Ingress-authority scoping (#5798):** the key additionally carries the upper-layer protocol (the IPv4 Protocol byte / the IPv6 Fragment Header's Next Header — both L3 fields present in EVERY fragment, so no payload byte is read as L4) AND the ingress security authority the first fragment was admitted under: effective logical ingress interface (ifindex + VLAN), ingress zone after the RAW fabric/tunnel stamp (deliberately pre-#6458-gate — the owner-RG gate needs a resolved decision that does not exist yet at the install/consult sites, and both sites read the same pre-gate value so the key stays symmetric), and routing instance. A hit short-circuits the flowless enforcement arm and returns the first fragment's WHOLE decision, so without this a non-first fragment from ANY other security domain that merely reproduced `(src, dst, ident)` — a **16-bit** IPv4 Identification (32-bit on the IPv6 Fragment Header), guessable or brute-forceable, and in neither case an authorization mechanism — inherited the first domain's permit + egress + NAT and bypassed its own input filter, PBR, zone derivation and zone policy (broadened from NAT64 to all SNAT/DNAT/static-NAT/NPTv6 by #6095). Scoping the key is FAIL-CLOSED BY CONSTRUCTION: a cross-domain fragment computes a different key, MISSES cleanly, and falls through to full enforcement under its own real identity — there is no window in which a wrong decision is returned and then rejected. The shard index deliberately stays the coarse `(family, src, dst, ident)` digest; membership is decided by full-key equality inside the shard, so same-datagram candidates stay co-located. **A hit does not bypass the interface input filter (#5798):** the per-packet non-PBR input filter previously ran ONLY in the association-MISS branch, so even a correctly-scoped same-domain hit skipped a `from is-fragment then discard` / address / protocol term. It now evaluates on BOTH the hit and miss paths against the non-first fragment's own L3 identity; a hit inherits only the STATEFUL zone-policy permit + NAT translation + egress route. Screen is unaffected (it already runs earlier in the poll loop for every packet). **#6835: the hit path also evaluates PBR.** `evaluate_non_pbr_input_filter` — the only evaluator the hit arm ran — returns `FilterResult::default()` the moment a matching term carries a non-empty `routing-instance`, BEFORE recording its counter and BEFORE applying its action, and that default action is `Accept`. So a configured `from { is-fragment; } then { routing-instance scrub; discard; count X; }` was silently ACCEPTED on an association hit and `X` stayed at zero — a reachable configured drop guard that could not fire, with no counter to notice it by. The hit arm now also calls `ingress_route_table_override` (sink-less, the flowless contract: `reject` degrades to the same silent drop as `discard`), honours its `RouteOverride::Drop`, and deliberately does NOT apply a non-drop routing-instance steer — re-steering only the non-first fragments would split one datagram across two egresses. Counter ownership follows: `routing_eval_follows = true` on both arms now, because a routing evaluator really does follow on both. It was `false` before #6835 for a reason that has inverted — with nothing following, `Always` was the only way the fragment got counted at all; with the routing walk following (it counts every matched term unconditionally), `false` would count each matched term twice. **Config-generation invalidation (#5624):** because the cache `Arc` is deliberately shared across config reloads (so in-flight datagrams keep translating), each association is STAMPED with the config-snapshot generation it was installed under (`Nat64State::build_generation`, sourced from `snapshot.generation`), and a lookup REJECTS (miss + evicts) any association whose stamped generation != the current one — so a commit that changed deny/NAT64 rules cannot keep hit-refreshing and forwarding fragments the OLD config admitted; a new first fragment must re-establish the association under the current config. Mirrors the flow-cache `config_generation` guard. **Fragmented ICMP/ICMPv6 stays dropped** both directions (#4617): the ICMP checksum covers the whole datagram and cannot be recomputed from a fragment. TCP/UDP only. True IP reassembly (`force-ip-reassembly`) remains a separate feature. **Source eligibility (#5623, RFC 6146 §3.5):** an incoming IPv6 packet whose SOURCE lies within a configured Pref64 — a looping/synthesized "already-translated" source (the §5 hairpin construction), including the lower boundary `<prefix>::`, the upper boundary `<prefix>::ffff:ffff`, and any source whose embedded v4 is non-global — is rejected fail-closed BEFORE route lookup, policy, or `allocate_source` (`Nat64State::classify_ipv6_packet` → `Nat64Match::IneligibleSource`), so no session, BIB, or allocation state is minted for a spoofed/looping source. Distinct from the pool counters, the drop is surfaced as the `NAT64 ineligible-source drops` operator counter. A legitimate global-unicast source outside every Pref64 translates unchanged (no over-reject). **Extension-header translation eligibility (#5625, RFC 7915 §5.1/§5.1.1):** the v6→v4 forward translator now REJECTS fail-closed — before resolving the terminal L4 — a packet carrying an Authentication Header (AH authenticates IP fields NAT64 rewrites → a translated packet's ICV is broken, §5.1.1 "SHOULD be dropped and logged"), an ACTIVE Routing header (Segments Left > 0, an undelivered source route → §5.1 "MUST NOT be translated"), or a Mobility/HIP/Shim6 header (active end-to-end semantics with no IPv4 equivalent that the parity walker would otherwise silently strip). Hop-by-Hop, Destination Options, a Routing header with Segments Left == 0, and Fragment headers are NOT rejected (they are "ignored ... and the packet translated normally" per §5.1 — no over-reject). Surfaced as the `NAT64 ext-header ineligible drops` operator counter. **Protocol eligibility (#8670, RFC 6146):** stateful NAT64 is specified for TCP, UDP and ICMP only. Every other IP protocol has no L4 identity the shim can resolve (#6837), so it stays FLOWLESS and reaches the Pref64-destination gate on the flowless transit arm still addressed to the synthetic prefix — measured for GRE (47), ESP (50), OSPF (89), SCTP (132), IPIP (4) and PIM (103), while TCP/UDP translate and forward normally. Refusing is correct (a Pref64 is a translation namespace no downstream router can deliver), but the refusal was attributed to `nat64_frag_dropped` — the `NAT64 fragment drops` row — for packets that are not fragments, so a broken ESP or GRE tunnel across a NAT64 prefix reported a FRAGMENTATION fault and pointed the operator at PMTU. That is a false accusation, not a missing number: "dropped because it is a fragment" and "dropped because this protocol cannot traverse stateful NAT64 at all" need opposite next actions (PMTU / fragment-association capacity vs. an architectural mismatch in the path). The gate now attributes by reason in the SAME order the TX dispatcher uses — ext-header, then fragment, then protocol — so one packet gets one answer whichever site refuses it, which also routes AH (51) to the correctly-named `nat64_exthdr_ineligible` counter it already had but was not reaching from this arm. Surfaced as the `NAT64 ineligible-protocol drops` operator counter. **Destination eligibility (#6475, RFC 6052 §3.1):** a prefix-matched destination whose extracted embedded IPv4 is non-global — 0.0.0.0/8 (includes the `<prefix>::` lower boundary), 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, or 240.0.0.0/4 (subsumes 255.255.255.255/32 and the `<prefix>::ffff:ffff` upper boundary) — is rejected fail-closed BEFORE the pool check, route lookup, policy, or `allocate_source` (`Nat64State::classify_ipv6_dest` → `Nat64Match::IneligibleDestination`), so no session, BIB, or allocation state is minted and the destination never reaches the `local_v4` LocalDelivery resolution. Pre-gate, `64:ff9b::127.0.0.1` classified `MatchReady(127.0.0.1)` and, with lo0 configured (its addresses land in `state.local_v4`), LocalDelivered NAT64-client traffic to sockets bound to 127.0.0.1 on the firewall itself (the localhost-only admin plane, gRPC 50051 / REST 8080). The gate applies to every configured Pref64; RFC 1918 / TEST-NET embedded destinations still translate (the issue scopes that screening to optional — an NSP may legitimately target internal v4). Surfaced as the `NAT64 ineligible-destination drops` operator counter. **Cold-start neighbor-miss (#5174, fail-closed):** because NAT64 classification + source allocation are gated inside the ForwardCandidate session-miss branch, a NAT64 forward flow whose extracted-IPv4 next-hop's ARP/NDP is unresolved reaches the MissingNeighbor cold-path arm carrying a NON-NAT64 decision (`decision.nat` default). The arm now (a) re-classifies the destination (`classify_ipv6_dest`) so its zone-policy is evaluated on the SAME post-translation (V6 src, extracted V4 dst) tuple as the ForwardCandidate path (#2358) rather than the synthetic IPv6 dst (closing a policy-divergence bypass — a v4-destination rule otherwise matches the synthetic IPv6 dst as match-any), and (b) for a PERMITTED such flow fires the kernel ARP/NDP probe then DROPS the packet fail-closed (`nat64_missing_neigh_drop`) instead of seeding a plain-forward `MissingNeighborSeed` + buffering the untranslated IPv6 frame — the same-family cold-path replay (`rewrite_forwarded_frame_in_place`, MAC/VLAN/NAT only) cannot perform the v6→v4 cross-family rebuild, so a buffered replay would TX the untranslated IPv6 frame to the IPv4 gateway and persist a broken, HA-synced session that poisons the flow. The flow forwards correctly via the ForwardCandidate path (which builds the real NAT64 translation) once the neighbor resolves — the first cold-start packet(s) drop and TCP retransmits. Full buffer-and-translate parity (zero cold-start packet loss) is a deferred follow-up. A DENIED NAT64 MissingNeighbor flow exits via the normal PolicyDenied path (never probe-loops); a non-NAT64 MissingNeighbor flow is unchanged (still seeds/buffers). **Native tunnel egress does NOT compose with NAT64 (#8890, fail-closed):** a NAT64-translated packet whose route resolves through a native GRE or WireGuard endpoint is DROPPED, counted as `nat64_tunnel_encap_unsupported` and surfaced as the `NAT64 tunnel encap unsupported drops` operator row. The TX copy path selects its frame builder on `is_nat64` exclusively and only the branch it skips carries the tunnel post-pass, so before #8890 the inner packet was emitted on the physical NIC unencapsulated — measured byte-identical to the no-tunnel control (plain IPv4, no drop, no counter), i.e. traffic an operator routed through WireGuard leaving as plaintext on the underlay. The drop matches the posture already chosen for the sibling cases (#1873 R-E's unresolved outer next-hop, #2327's unknown tunnel mode). Encapsulating instead is desirable and tracked separately: the post-pass parses the inner frame via `inner_meta.addr_family`, which after NAT64 still describes the IPv6 ingress, so composing needs a corrected meta plus a re-derivation of the outer identity (#2680/#3992/#5292). See `docs/userspace-dataplane-gaps.md` |
| NPTv6 (RFC 6296) | Yes; stateless 1:1 source-prefix translation, checksum-neutral by design (the RFC 6296 adjustment word preserves the address's ones-complement sum, so the L4 checksum is untouched for the NPTv6 term). **Composes with destination NAT (#3121):** an outbound IPv6 flow that matches BOTH an NPTv6 source rule and a DNAT/static-DNAT destination rule now applies BOTH translations — DNAT rewrites the destination, NPTv6 the source — because the two NAT stages are orthogonal. The decision path attempts NPTv6 regardless of whether a `rewrite_dst` is already present and `merge()`s the source rewrite into the DNAT decision (previously NPTv6 was gated on `rewrite_dst.is_none()`, so a composed flow leaked its internal IPv6 source onto the wire). The composed L4 checksum folds in the DNAT destination delta while the NPTv6 source term nets zero (checksum-neutral, direction-agnostic — the neutral side is the source on the forward path and the destination on the reverse), so the checksum path no longer blanket-skips on the `nptv6` flag when a destination rewrite is also present. **Checksum-neutral prefix pair (#3233):** when the internal and external prefixes have equal ones-complement sums the precomputed adjustment is ones-complement zero (`compute_adjustment` represents this as `0xFFFF`, never the literal `0x0000`), so the interface-ID word fixup is SKIPPED entirely — the translation is a pure prefix swap. Previously `adjust_word` still ran and folded a host whose adjustment word (word[3] for /48, word[4] for /64) was `0xFFFF` down to `0x0000` outbound and never restored it inbound, collapsing that host onto the `0x0000` host (return traffic misdelivered, the `0xFFFF` host unreachable). The RFC-6296-mandated `0xFFFF -> 0x0000` fold is unchanged for the general (non-neutral) case. **Multi-scope self-overlap fixed (#4339):** the #2241 overlap gate (`validateNPTv6Strict`) now skips comparing a rule against ITSELF. A single NPTv6 rule bound to more than one from-scope (`from zone A; from zone B`, or several interfaces) is scope-expanded into one rule-set entry per scope, all sharing the rule-set + rule name; the shared seen-lists made the second expansion's prefixes match the first's exactly, so the rule was rejected as "overlaps rule-set NPTv6-INBOUND rule map-v6-neutral" — blocking any NPTv6 mapping with >1 from-scope. The gate now skips the same `(rule-set, rule)` identity while still detecting a genuine overlap between DISTINCT rules. **Zone-scoped translation enforced (#5176, security):** an NPTv6 rule now matches ONLY within its static-NAT rule-set `from` scope — a rule scoped `from zone untrust` translates (and thus routes) NPTv6 traffic ONLY for the matching zone, not for every zone as before. The rule-set `FromZone` (Go `nat_nptv6.go`, already serialized on the `from_zone` snapshot field — a bounded consume of existing wire data, no protocol bump) is now carried on `Nptv6Rule.from_zone` and gated in both lookups: `translate_inbound` checks the packet's INGRESS zone, `translate_outbound` the EGRESS zone, and an empty `from_zone` is a wildcard that matches any zone (unscoped rule-sets are unchanged). Before #5176 both lookups selected purely by prefix, so a scoped rule performed a security-domain crossing (translated traffic from every zone) and the #2241 overlap gate wrongly rejected legitimate per-zone split-horizon (same prefix, distinct zones). The overlap check is now partitioned by zone scope: two rules conflict only when their zone scopes can both match one packet (either empty, or equal). **Other scope dimensions fail closed (#5818, security):** the config model retains the full static-NAT match scope, but the NPTv6 snapshot/wire/dataplane carry ONLY `from zone` — a rule-set `from interface` / `from routing-instance` scope and a per-rule `match source-address` are all dropped. Before #5818 an NPTv6 rule so scoped was installed as a broader zone/global rewrite, translating (and routing) traffic that could not match the configured rule — the same security-widening class #5176 fixed for `from zone`, for the remaining dimensions. Until the wire+dataplane carry and evaluate those dimensions (deferred /research follow-up #6043), an NPTv6 rule carrying `from-interface`, `from-routing-instance`, or `match source-address` is REJECTED at strict commit (`validateNPTv6ScopeStrict`) and FAILS CLOSED on the tolerant/lenient load (downgraded to a warning; `buildNptv6Snapshots` excludes the scope-carrying rule so it installs nothing rather than a widened rewrite). A `from zone`-only or fully-unscoped NPTv6 rule is unaffected; ordinary (non-NPTv6) static NAT still honors interface/RI scope (#3096) and `match source-address` (#3435) |
| Screen/IDS (16 checks) | Yes; userspace SYN-cookie runtime is wired. **Unresolved profile reference visibility (#5806):** strict commit REJECTS a zone that references an undefined `screen ids-option` profile, but tolerant startup/recovery of an older or externally modified `active.json`, HA config-sync from a schema-skewed peer, and rolling-upgrade intervals all downgrade that to a warning — and the dataplane USED to enforce NONE of that zone's screen checks while the active config still claimed a screen was attached. **#7168 settled that posture** — see the enforcement paragraph below. That state is now reported on three surfaces instead of a single rate-limited runtime WARN (#6860, FIXED: the WARN previously could not fire when NO profile resolved at all — `stage_screen_check` gated on `has_profiles()`, which consults only the RESOLVED map, so the all-or-nothing tolerant-load shape returned before either missing-profile branch. The gate now asks `has_screen_state()` — is there something to ENFORCE *or* something to REPORT — and the runtime WARN fires in the one configuration it was written for. `has_profiles()` keeps its meaning and its other call site: `stage_screen_syn_cookie_ack_on_session_miss` only enforces and emits no diagnostic, so an unresolved reference gives it nothing to do and widening that gate would run the stage on every packet for no signal. Partial resolution was never affected): the Prometheus gauge `xpf_screen_unresolved_profile_zones{zone,profile}` (config-derived, so it is emitted even on a config-only / degraded boot, and present ONLY while a reference is unresolved — `max_over_time(...)` alerts on any zone ever left unscreened), plus an `Unresolved screen profile references:` block at the top of `show security screen` in BOTH the local CLI and the gRPC renderer. All three derive from ONE exported builder, `dpuserspace.ScreenMissingProfileRefs` — the same function whose output is published to the helper as `ConfigSnapshot.ScreenMissingProfiles` and drives the dataplane WARN. Routing every surface through it is the CONTRACT, not a convenience — stated with its condition: WHENEVER a snapshot has been published for the config being rendered, that snapshot's `ScreenMissingProfiles` and every surface above are the same function of the same input, so no surface can name a different set than the dataplane was told about. That identity is Go-struct to Go-struct; the dataplane is the Rust helper and reads JSON, so struct → wire → decoder is a SECOND hop, bound separately by `TestScreenMissingProfilesPublishedToSnapshot`, which marshals the snapshot and pins the wire key `screen_missing_profile_zones` with its `zone`/`profile` elements. The unqualified form ("impossible to report a different set") is false when NO snapshot has been published — the config-only / degraded boot these surfaces exist to cover — because there is then no told-about set to disagree with, and what the surfaces report is the set the dataplane WOULD be told on the next publish. The enforcement disposition is carried in the metric's HELP text and in ONE status line — not as a label — because it is a global statement about the implementation, identical for every zone, and a prose label value would add unbounded cardinality the day it varies. Its wording (`dpuserspace.ScreenUnresolvedDisposition`) states what #7168 actually does: *the profile reference does not resolve, so the dataplane enforces a substituted conservative default for this zone — the threshold-free malformed-packet checks only, with NO flood, scan or session-limit thresholds synthesised; policy evaluation is unaffected. The zone is protected but its configured profile is NOT in effect, so the reference still needs fixing.* It is NOT "forwarded unscreened", which reads as a permit and would suggest the firewall is passing traffic it would otherwise deny — zone policy still evaluates the packet normally. That string carries literal `#5806` AND `#7168` anchors because it asserts a decision made in the RUST runtime (`screen/mod.rs`'s `missing_profile_verdict` on the `None` branch) that the Go control plane cannot derive; both are required so a reader grepping from either the original issue or the settled one lands here. **Posture, SETTLED in #7168:** neither endpoint of the old fork was right. Failing OPEN silently removes a configured security control; failing CLOSED turns a config-reference typo into a per-zone outage on the one path whose reason to exist is #1960 no-brick, i.e. it converts a security gap into an availability incident at exactly the moment the tolerant path is load-bearing. Instead the zone is enforced against `ScreenProfile::conservative_default()`: the threshold-free malformed-packet subset (`land`, `teardrop`, `winnuke`, `syn-fin`, `no-flag`, `fin-no-ack`, `syn-frag`, `ping-death`, `source-route-option`) and NO rate checks. The line is drawn by whether a value must be GUESSED — those checks take no operator threshold and drop only packets invalid on their face, whereas a guessed flood/scan/session-limit threshold is site-specific and would itself be the outage. `icmp-fragment` is deliberately excluded despite being a threshold-free bool: a large ping legitimately fragments, so it could black-hole merely atypical traffic. Only STATELESS checks run, and that is structural rather than remembered — the rate checks need per-zone tracker state that by definition does not exist for an unresolved zone. Both the flow-present and flowless `None` branches route through it; a zone with NO screen configured still passes silently; drops are counted separately (`substituted_default_drops`) because a drop there means a broken reference is being MASKED and still needs fixing; and recovery is automatic, since the substitution is a property of the resolved map. **Third state — DEFINED but enforcing nothing (#7059/#7060):** "defined" is not "enforced". `buildScreenSnapshots` publishes a profile only when at least one check is enabled, so a zone whose profile is defined but enables ZERO checks publishes no snapshot, `ScreenState::zones` has no entry, and the zone's CONFIGURED profile enforces nothing — while every surface above stayed silent, because the reference *resolves*. Since #7888 the dataplane substitutes the same conservative default it uses for an unresolved reference, so the zone is protected even though the profile the operator wrote is not in effect; before #7888 it got a bare `Pass`. That state is strictly MORE reachable than the unresolved one it sat beside: `set security screen ids-option p alarm-without-drop` and nothing else passes STRICT commit with zero warnings (measured), whereas a dangling reference is strict-REJECTED and reachable only through the tolerant paths. It is now reported by its own distinct surfaces — the gauge `xpf_screen_inert_profile_zones{zone,profile}`, a `Screen profiles enforcing nothing:` block, and `dpuserspace.ScreenInertDisposition` — deliberately SEPARATE from the unresolved ones rather than folded into them, because `xpf_screen_unresolved_profile_zones`' HELP says "not defined" and widening it would make a shipped series' documented meaning false and silently change what existing alerts match. The two dispositions share a tail, the half of the sentence true of both, and its ownership has tracked one fact moving. #7059 shared it (`screenNoEnforcementTail`) because both states had the identical consequence. **#7168 split it**, because an unresolved reference became enforced against the substituted default, so "no screen checks are applied" was false for it and still true for the inert state. **#7888 re-shared it** (`screenSubstitutedDefaultTail`) after settling the same posture for the inert state: two configurations with the identical consequence must not get different protection, and the one that looks MORE correct to an operator must not get LESS. `TestScreenUnresolvedDispositionHasOneSource` still requires exactly ONE occurrence of that literal across pkg/ and cmd/; its self-check now anchors on BOTH constants, and it additionally asserts the two dispositions have not collapsed into one message — sharing the CONSEQUENCE must not erase the diagnosis, since "define the profile" and "add a check to it" are different remedies. `ScreenUnresolvedDisposition`'s value is byte-unchanged by that re-sourcing. The SSOT is `dpuserspace.ScreenInertProfileRefs`, which asks `buildScreenSnapshots` what it actually PUBLISHED rather than re-deriving the emit gate — a copy of the gate could disagree with the dataplane, a call to the publisher cannot. #7060 additionally carries both blocks into the two per-profile renderers (`show security screen ids-option <p>` and `... detail`), which print their own empty-inventory / `not found` line and previously answered a stranded zone with silence; the ordering contract `CheckScreenDiagnosticRenderOrderBefore` covers that second anchor so no third hand-written ordering assertion exists. NOT reported: a zone with no screen configured at all (nothing was asked for), which is why the three-state test carries that row. **The dataplane's runtime WARN covers this state as of #7888.** It used to warn "references undefined screen profile" — factually wrong here, and word-for-word the strict commit-time error in `compiler_validate_strict_screen.go` for a genuinely missing profile, so an operator went looking for an `ids-option` stanza that is present with no commit-time evidence to reconcile against. The inert set is now carried on the wire as `screen_inert_profile_zones`: an additive SIBLING of `screen_missing_profile_zones`, `omitempty` on the Go side and `#[serde(default)]` on the Rust side, so both skew directions degrade to the pre-#7888 behaviour (old helper ignores the field; old Go binary leaves the set empty — inert zones `Pass`, exactly as before). `ScreenState` holds it in a SECOND map, `inert_profile_refs`, deliberately NOT folded into `missing_profile_refs`: one map carrying both states would make the two WARN texts undecidable at the point they are emitted, which is this very defect one layer down. `unresolved_screen_kind` reads the three states off membership, with the legitimate silent `Pass` being "in neither map", and the inert WARN leads with IS DEFINED and names the actual cause (a modifier is not a check) rather than repeating the undefined wording. |
| Firewall filters + policers | Filters yes; three-color policers admitted for the reviewed color-blind `then discard` slice; broader color-aware and non-drop action work is tracked as production hardening. **Dangling `then policer` reference (#6540):** a term naming a policer defined under neither `firewall policer` nor `firewall three-color-policer` used to compile cleanly and forward UNPOLICED — the reference resolved to `None` and the meter no-opped, with no error, warning or counter. Strict commit rejects such a reference (#2217 Finding A); the Rust helper now also rejects the snapshot (`SnapshotIntegrityError::MissingPolicerRef`), closing the lenient boot / HA-peer-sync route that was the only remaining gate. The predicate is DEFINEDNESS, not presence in the compiled runtime map: #4514 deliberately skips a degenerate zero-rate meter-only policer, which is defined and has no action to enforce, so keying the rejection on the map would refuse a config that boots today. |
| TCP MSS clamping | Yes |
| GRE tunnel transit | Yes (passthrough). **Same-outer-family required (#5162):** a GRE/IPIP tunnel's outer `tunnel source` and `tunnel destination` must be the SAME address family (both IPv4 or both IPv6). A mixed pair (v4 source + v6 destination, or the reverse) passes per-leaf validation but the snapshot producer tags it `inet6` whenever either endpoint is v6, so the encoder hits the AF_INET6 arm, finds the v4 endpoint, and silently drops every encapsulated packet. It is HARD-REJECTED at strict commit (`validateTunnelOuterFamilyStrict`, mirroring the WireGuard endpoint-family gate — one encap = one outer family), downgraded to a warning on the tolerant load / peer-sync path (#1960 no-brick), and the Rust `populate_tunnel_endpoints` independently SKIPS a mixed-family non-WG row with a loud diagnostic so a peer-synced degenerate row installs nothing rather than a blackhole |
| IPIP (ip-in-ip) tunnel transit | **IPIP is NOT supported and is rejected at commit (#4785 half 1):** the userspace dataplane has no IPIP primitive in either direction (an endpoint is entered into the decap index only when its mode classifies `TunnelKind::Gre`; `TunnelKind::Unknown` is the egress dispatcher's fail-closed drop arm), so a `mode ipip` tunnel was created, came UP, and passed no traffic. `validateIpipTunnelUnimplementedStrict` hard-rejects it on the strict commit / commit-check path and warns on the tolerant load / peer-sync path (#1960), replacing the #4788 warn-only advisory. An `ip-*` interface defaults to `mode ipip` without an explicit `mode` statement, so this fires on configs that never name it. On a chassis cluster the rejection also covers the PEER's effective view (`ValidatePeerEffectiveStrict`), because the strict gate compiles only the submitting node while the RAW group tree is what synchronises and the standby ingests it leniently — a peer-only `${node}` IPIP stanza would otherwise commit green and install on the node that received it. That gate is handed the tree AFTER `rewriteRetiredDataplaneType` (#6861), on a clone: peer ingestion strips a retired `system dataplane-type` leaf before compiling, so on the raw tree a peer group carrying BOTH a retired leaf and an IPIP tunnel failed to compile at all and the gate returned success without ever running its IPIP subject. A stanza that emits no endpoint is not rejected but can still create a kernel ANCHOR device (`collectAppliedTunnels` screens the interface level on `tunnel source` and screens units on nothing); those raise a standing advisory naming the device and why no endpoint was emitted. A record that is ITSELF emitted is never reported — it belongs to the strict gate and the dead-endpoint advisory. That advisory keys on the RUNTIME DEVICE NAME, not on which `*TunnelConfig` the emitter published (#6861): an unemitted record whose Linux device name is ALSO produced by an emitted endpoint — `unit 0`, which shares the interface's base name, or a unit under an interface-level `tunnel mode wireguard` whose device the WireGuard endpoint resolves to via `TunnelNameMap` — is live and is not reported. Its remediations never instruct removing an interface-level `tunnel` stanza outright, because units inherit `source`/`destination` from it and would stop emitting; and under an interface-level `tunnel mode wireguard` stanza they do not suggest completing the unit's endpoints either, since the emitter publishes only the lowest unit so a completed unit still emits nothing (#6861). Use `mode gre`, `mode ip6gre` or `mode wireguard`; half 2 of #4785 implements the decap stage. Since #6924 the schema leaf itself carries `ValidateEnum(TunnelModeNames)`, mirroring the dataplane's `tunnel_mode_kind`, so an explicitly-typed `mode ipip` — and every other mode the dataplane does not carry — is refused at the leaf; the strict gate above still owns the case the leaf cannot see, an `ip-*` interface with no `mode` statement at all |
| IPsec / XFRM | Yes (passthrough) |
| VLANs (802.1Q) | Yes. The XDP dataplane derives VLAN (security-domain) identity SOLELY from the in-frame tag; a parent NIC's RX-VLAN hardware offload (which strips the tag into `skb->vlan_tci`, unreadable by XDP) MUST be disabled. **#5268/#19474 (security): disabling it is an ACTIVATION PRECONDITION on every XDP-adjudicated Ethernet parent** — if `ensureRxVlanParsePreconditions` cannot turn `rx-vlan-offload` off, compile/apply, post-RETH-cycle re-disable (#9946), link-refresh attach admission (#17736), and the #11446 runtime audit FAIL CLOSED / quarantine rather than admitting the shim, on BOTH VLAN-bearing and plain unit-less ports. Otherwise HW-stripped tagged frames parse as `vlan_id=0`, bypassing VLAN subinterface zone steering (#5268) and the #10656 unknown-VID drop on plain ports (#19474), and adjudicating as untagged traffic in the parent's zone. A NIC that reports the feature `off`/`off [fixed]` (e.g. virtio) or ABSENT never strips tags and is unaffected, as are non-XDP surfaces (disabled, control-plane `fxp*`/`em*`, tunnel, loopback). (#5268 also corrected a latent `strings.Contains(line,"off")` bug that matched the feature name `rx-vlan-offLOAD` and so read an ACTIVE offload as already-off — the offload is now detected by the value after the colon.) **#10655/#10915/#19587 (802.1ad S-tag and QinQ):** interfaces with valid stacked QinQ units (`outer 1..4094` + single `inner 1..4094` under `flexible-vlan-tagging`) advertise opt-in `userspaceIngressIfaceFlagQinQEnabled` (#19587) so the XDP shim unwraps the 22-byte stacked header and steers to the matching QinQ logical unit. On non-QinQ interfaces, a single outer 0x88a8 S-tag is dropped and counted as `stag_drop` and double-tagged frames retain `qinq_drop` (#9888/#10655). Invalid/unsupported QinQ stacks and `input-vlan-map`/`output-vlan-map` rewrites remain rejected at strict commit (#5879/#16433/#6178). The separate S-tag RX-strip offload (`rx-vlan-stag-hw-parse`) is checked and disabled by the same fail-closed activation/post-cycle/link-refresh gates (#10915). |
| Flow export (NetFlow v9) | Yes |
| HA cluster + session sync | Integrated; HA hardening tracked in open issues |
| SYN cookie flood protection | Yes |
| RX-ring balancing (RSS indirection + ntuple flow steering) | Yes (default on for multi-worker userspace-dp). `reapplyRSSIndirection` concentrates RSS indirection tables onto active worker queues on bound mlx5 NICs, and `flowSteeringBalancer` (`pkg/daemon/flow_steering.go`) installs daemon-managed native `SIOCETHTOOL` ntuple rules (up to 128 per capability-probed bound NIC) to rebalance >= 50 Mbps IPv4/IPv6 TCP/UDP elephant flows across worker RX queues and cleans up only daemon-owned rules on GC, unbind, disable, or shutdown (`#19108`). Both share one kill switch: `set system dataplane rss-indirection disable` reverts RSS tables and purges daemon-managed ntuple rules. Established bidirectional flows rely on `WorkerLocalImport` replication plus TCP/non-TCP sibling keepalive (`#16223`/`#18722`/`#19300`); unestablished one-way non-TCP flows remain outside `#19300` keepalive (see `docs/fairness-regimes.md` and `pkg/daemon/README.md`). |
| Throughput (25G mlx5) | See validation/perf docs for current results |

For the reverse NAT64 direction (IPv4 replies translated to IPv6), the
userspace translator fragments DF-clear output at the IPv6 egress MTU,
including the additional eight-byte Fragment Header on already-fragmented
IPv4 input. DF-set oversized IPv4 remains an ICMP Packet Too Big path.
Regression coverage: `nat64_v4_reply_fragments_at_ipv6_egress_mtu_13943`.

SYN-cookie-dependent screen behavior runs in userspace with bounded
SYN-ACK/RST replies and userspace status counters (#1374 closed). Port
mirroring has bounded userspace runtime admission (#1376 closed).
Three-color policers are admitted for the bounded color-blind
`then discard` runtime slice (#1375 closed); remaining color-aware,
non-drop action, and HA/restart continuity work is production hardening
tracked in open issues such as
[#1614](https://github.com/psaab/xpf/issues/1614) (CoS regression) and
[#1608](https://github.com/psaab/xpf/issues/1608) (cold-path hardening),
not the closed #1373 feature-gap trackers. Pool-mode SNAT is admitted,
#1385 added userspace-v1 `address-persistent` selection, and the runtime
fails closed for unusable or exhausted source-NAT pool rules before
forwarding.
