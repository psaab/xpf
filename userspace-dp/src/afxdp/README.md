# userspace-dp/src/afxdp/

Primary #1373 AF_XDP forwarding path. New dataplane hot-path work belongs here
or in the adjacent userspace modules unless a legacy eBPF regression/rollback
need is explicit.

The hot path. Coordinator + per-worker threads + UMEM + RX/TX/fill/
completion rings + frame parsing + session glue + neighbor cache + HA
sync.

## Submodules

- `coordinator/` — spawns and supervises workers, owns the binding
  plan, tracks worker liveness (`#925`), publishes status snapshots,
  receives lifecycle commands from the control socket. `mod.rs` is the
  single entry that owns shared state Arcs; `worker_manager.rs` keeps
  the per-worker handle table.
  - **Worker-liveness clock (`#2332`, Rust sibling of `#1792`):** the
    binding-readiness gate in `coordinator/refresh_bindings.rs` MUST use
    a monotonic-clock freshness verdict, never the wall clock. Each
    worker stamps its heartbeat slot with `monotonic_nanos()`
    (CLOCK_MONOTONIC); `BindingLiveState::snapshot()` computes
    `heartbeat_fresh` via `bpf_map::heartbeat_fresh_mono(last_ns,
    now_mono)` in the same monotonic domain and carries the verdict on
    `BindingLiveSnapshot`. The `last_heartbeat: DateTime<Utc>` field is
    back-projected onto the wall clock for operator display ONLY — a
    forward CLOCK_REALTIME step (NTP `makestep`, VM pause/resume) would
    poison any wall-clock age and falsely mark a healthy worker unready,
    which the control plane can read as a hung worker and turn into a
    spurious VRRP failover / route withdrawal.
- `worker/` — the per-worker poll loop. `worker/loop_body/mod.rs::worker_loop` runs
  each iteration, `worker/lifecycle.rs::poll_binding` polls one binding, and
  `worker/mod.rs` holds the `BindingWorker` struct (see `worker/README.md`).
- `parser.rs` — pure control-plane parsers (#947) for the two L2/L3
  learning shapes that drive the dynamic-neighbor cache: ARP replies
  (`classify_arp`) and IPv6 Neighbor Advertisements
  (`parse_ndp_neighbor_advert`). The poll-stage learn site
  (`poll_stages.rs::stage_link_layer_classify`) inserts the parsed
  `(ifindex, ip) -> mac` binding into `dynamic_neighbors` AND the kernel
  neighbor table, so these parsers are a MAC->IP write primitive — they
  MUST fail closed on untrusted input.
  - **Cold-outlined learn/program tails (`#6261`):** `classify_arp` and
    `parse_ndp_neighbor_advert` (the EtherType classifier + parser probes)
    stay inline in the hot `stage_link_layer_classify` stage, but the rare
    *accepted* ARP-reply and NDP-NA learn-and-program work (unicast/own-IP
    gates, `#2370` logical-ifindex resolve, `#4475` Override read-before-
    write, `#3048` `insert_if_changed`, `#5288`-limited kernel program) is
    moved into two dedicated `#[cold] #[inline(never)]` handlers,
    `outline_arp_reply_learn_and_program` and
    `outline_ndp_na_learn_and_program`. This is a pure codegen/layout
    change — behavior, gate ordering, and dispositions (ARP recycles, NDP
    continues/transits) are byte-for-byte identical to the pre-#6261 inline
    block; it only keeps the ordinary (non-ARP/NDP) fast path cache-hot.
    `#[cold]` is a layout hint, NOT a rate limiter — ARP/NDP flood bounding
    stays with the `#5288` per-worker `KernelNeighborProgramLimiter`.
  - **MAC-change invalidation (`#3048` / `#5147`):** the learn goes through
    `insert_if_changed`, NOT a plain `insert`, so a MAC change observed
    directly on the wire (e.g. an upstream gateway VRRP failover whose
    ARP reply / NDP NA traverses our XSK) advances that neighbor's
    **per-shard** MAC-change epoch (`ShardedNeighborMap::shard_mac_epochs`,
    indexed by the changed neighbor's shard) and evicts the now-stale
    cached `dst_mac`. Per #5147 the epoch is PER-SHARD, not a single global
    counter: a cached flow stamps the epoch of the specific shard its
    resolved next-hop lives in (`FlowCacheEntry::neighbor_shard`) and
    re-reads only that slot on each hit, so a MAC change to an UNRELATED
    neighbor (a different shard) no longer evicts it — closing the
    attacker-driven map-wide cache-thrash where one on-link IP's MAC flap
    collapsed the whole flow cache. A plain insert would write the new MAC
    first and then SHADOW the kernel-monitor RTM_NEWNEIGH that follows
    `add_kernel_neighbor` (the monitor would see `prior == new` and not
    bump), leaving the flow cache stale until session expiry. See
    `docs/flow-cache-simplification.md` "Neighbor MAC-change invalidation".
  - **Logical-ifindex keying (`#2370`):** the `ifindex` in that
    `(ifindex, ip)` key is the LOGICAL (L3) ifindex, NOT the physical
    ingress port. For a frame arriving on a VLAN sub-interface,
    `meta.ingress_ifindex` is the parent/bind port and
    `meta.ingress_vlan_id` selects the logical interface;
    `stage_link_layer_classify` resolves `(parent, vlan) -> logical` once
    via `resolve_ingress_logical_ifindex` and keys BOTH the
    `dynamic_neighbors` insert and `add_kernel_neighbor` under it. This
    matches the forwarder, which looks up neighbors by the connected-route
    (logical) ifindex (`lookup_neighbor_entry`; routes are stored under
    `iface.ifindex` in `forwarding_build/interfaces.rs`). Keying the
    insert by the physical parent (the pre-#2370 bug) made the just-learned
    entry invisible to the lookup on VLAN sub-interfaces → an avoidable
    MissingNeighbor cold-path probe and first-packet latency. Untagged
    interfaces resolve physical == logical (unchanged); a physical port
    with no matching logical sub-interface falls back to the physical
    ifindex (no drop). Two VLANs on one physical port resolve to distinct
    logical ifindexes, so a same-IP-different-subnet neighbor never
    collides in the cache.
  - **Same SSOT for zone / screen / generated-ICMP keying (`#3021` /
    `#3022` / `#3026`):** every per-ingress map keyed by the LOGICAL unit
    ifindex must resolve `(parent, vlan) -> logical` through
    `resolve_ingress_logical_ifindex` before indexing — not pass the raw
    `meta.ingress_ifindex`. `ifindex_to_zone_id` is keyed by the logical
    unit (`forwarding_build/interfaces.rs:76`); the physical parent ifindex
    only ever inherits its FIRST sub-interface's zone (lines 77-86), so a
    parent carrying multiple VLAN units in distinct zones would evaluate the
    wrong zone for every unit but the first. The three sites now mirror the
    filter (`poll_descriptor/filter.rs`) and CoS (`tx/cos_classify.rs`)
    call sites:
      - **#3021 — forwarding zone-pair:** both `from_zone` derivations in
        `poll_descriptor/mod.rs::poll_binding_process_descriptor` resolve
        the logical ingress ifindex before
        `zone_pair_ids_for_flow_with_override`, so a VLAN sub-interface is
        policed under its OWN ingress zone-pair.
      - **#3022 — screen / SYN-cookie:** `stage_screen_check` and
        `stage_screen_syn_cookie_ack_on_session_miss` resolve the logical
        ifindex before the `ifindex_to_zone_id` lookup, so the correct
        screen profile applies (a parent-zone miss would otherwise SKIP
        screening entirely, or apply the wrong profile).
      - **#3026 / #6102 — generated ICMP error (Time Exceeded + egress-MTU
        Packet-Too-Big):** `icmp.rs`
        (`build_local_time_exceeded_request`) and the TX dispatch PTB path
        (`compute_forwarded_egress_ptb` build +
        `enqueue_forwarded_ptb_reply` classify) resolve the LOGICAL egress unit
        ifindex once via the SSOT
        (`resolve_ingress_logical_ifindex`, from the physical
        `ingress_ident.ifindex` + `meta.ingress_vlan_id`) and key the egress
        lookup, the reply BUILD, and the output-filter/CoS classify off THAT,
        NOT the physical `ingress_ident.ifindex` / `target_ifindex` /
        `bind_ifindex`. #6102 fixed the pre-existing gap where both keyed on
        the physical index (the #3026 comment even mislabelled it "the LOGICAL
        egress ifindex"): on a tagged sub-if with no untagged parent the egress
        lookup missed and the generated ICMP was silently dropped (traceroute
        `* * *` / PMTUD blackhole); with a parent it was mis-classified on the
        parent's filter/CoS. `target_ifindex` (physical) still selects the XSK
        binding, while the generated TxRequest carries the logical ifindex as
        its CoS queue key (#11786). The #5856 per-zone rate-limit bucket
        deliberately stays keyed on the PHYSICAL `ingress_ident.ifindex`.
      - **#11410 — cold-neighbor replay:** `neighbor_dispatch.rs::retry_pending_neigh`
        uses the same PTB build/classify helpers after the replay output-filter
        drop verdict, so permitted oversized packets are signalled and dropped
        before direct TX.
      - **#3035 — generated SYN-cookie / reject reply:**
        `poll_descriptor/cookie_reply.rs` (SYN-cookie SYN-ACK / ACK-RST)
        `poll_descriptor/reject_reply.rs` (policy/filter `reject` TCP RST or
        ICMP/ICMPv6 unreachable, and zone `tcp-rst` session-miss TCP resets)
        classify the generated reply (CoS queue / DSCP rewrite / output filter) on the
        LOGICAL egress unit ifindex resolved from the physical bind /
        ingress ifindex via the SSOT, NOT the raw physical index. #11786 also
        keeps that logical index on the queued TxRequest so the CoS consumer
        selects the same unit's shaping queue; the physical binding remains
        the XSK transmitter. These paths pre-date #3034 (#2238) and were out
        of its scope.
      - **#3976 — non-TCP reject reply BUILD:** the ICMP/ICMPv6
        admin-prohibited unreachable synthesized by `reject_reply.rs`
        (`build_reject_icmp_unreachable`) also keys its egress lookup
        (`forwarding.egress`, for the reply's SOURCE address and the
        `vlan_id` tag fallback) off the LOGICAL unit ifindex — not the raw
        physical `ingress_ifindex`. `forwarding.egress` is keyed by the
        logical unit, so on a VLAN sub-interface (e.g. reth0.80) the
        physical parent had no entry: the build missed, `primary_v4/v6`
        came up None, the builder returned None, and `then reject`
        silently degraded to `then discard`. Even when the parent had an
        entry, the ICMP source and the VLAN tag were the parent's, not the
        sub-if's. The TCP RST build is self-contained (it reflects the
        inbound frame, no egress lookup) and is unaffected; this mirrors
        the Time Exceeded / Packet-Too-Big builders, which resolve the same
        logical unit (#6102 — before that fix they wrongly keyed the physical
        index).
      - **#18174 — the SOURCE of a generated ICMP error on a RETH:** every
        builder above sources the reply from `forwarding.egress[unit]
        .primary_v4/v6`. For an untagged RETH unit Go emits TWO rows on one
        ifindex: the base row (`reth1`, kernel-observed, carrying only the
        cluster-scoped per-node RETH placeholder and kernel fe80 address)
        BEFORE the unit row (`reth1.0`, carrying the LAN address). Each row
        picks first non-link-local, else first, but the merge in
        `forwarding_build/interfaces.rs` was first-row-wins, so the base row's
        link-local FALLBACK shadowed the unit's address and the firewall's own
        Time Exceeded answered as 169.254.2.1 (traceroute/mtr hop 1).
        `merge_undesignated_primary` now lets a non-link-local pick replace a link-local incumbent; between
        two non-link-local (or two link-local) undesignated picks the first
        row still wins, and a designated primary (#16513) still beats both.
        `primary_v4/v6` is not only the generated-error source: on an
        untagged RETH unit every consumer below flips from the cluster-scoped
        per-node placeholder / fe80 address to the unit address — interface
        source NAT toward that unit (`forwarding/nat.rs`), the WireGuard outer
        source (`frame/wg.rs`), ingress-interface local delivery
        (`forwarding/local_delivery.rs`), the fabric owner-RG gate for local
        addresses (`forwarding/fabric.rs::owner_rg_for_local_address`) and the
        peer-import translated-address check (`ha/session_import.rs`). Each was
        reading an unroutable, per-node address there (interface SNAT handed
        it out as a translation), so this is the intended identity; the
        169.254 address is still delivered locally through the FIB local route.
        Cell: `interface_snat_toward_reth_unit_uses_unit_address_18174`.
        Cells: `shared_ifindex_reth_base_link_local_does_not_shadow_unit_address_18174`
        (`forwarding_build/primary_address_15155.rs`) and
        `hop_one_time_exceeded_is_sourced_from_lan_address_not_reth_link_local_18174`
        (`tests_mtr_icmp_errors_18174.rs`, through the poll path).
      - **#3609 — per-interface host-inbound override:** the local-delivery
        host-inbound gate (`poll_descriptor/filter.rs::host_inbound_gated_lo0_action`
        → `forwarding::host_inbound_admits_iface_for_destination`) looks up
        `ifindex_host_inbound` — keyed by the LOGICAL unit ifindex in
        `forwarding_build/interfaces.rs` — with the resolved logical ingress
        ifindex threaded in by each caller (session HIT / MISS / flowless).
        Before #3609 it passed the raw physical `meta.ingress_ifindex`, so a
        host-bound packet on a VLAN sub-interface missed its per-interface
        override and silently fell back to the zone set.
      - **#5139 — flow-cache identity:** the per-worker flow cache
        (`flow_cache.rs`) now carries the LOGICAL ingress ifindex as an
        additional in-set match discriminator (`FlowCacheEntry.
        logical_ingress_ifindex` / `FlowCacheLookup.logical_ingress_ifindex`,
        resolved by `for_packet` the same way the insert path does), so a HIT
        requires the SAME VLAN unit, not just the same physical parent + 5-tuple.
        Before #5139 both lookup and insert keyed only on the physical
        `meta.ingress_ifindex`, so two VLAN units co-parented on one interface
        with the same 5-tuple aliased to one entry and VLAN B replayed VLAN A's
        decision/NAT/egress BEFORE the slow-path zone-pair policy ran
        (cross-zone fail-OPEN). Set placement and invalidation use the owning
        binding's physical ifindex. `FlowCache::insert` and lookup retain that
        bound physical identity even when tunnel decapsulation rewrites
        `meta.ingress_ifindex` to the tunnel's logical ifindex; the logical
        discriminator remains separate for zone-safe hits. Removal paths drive
        `invalidate_slot` with `binding.ifindex`, so they still reach decapped
        entries without scanning the full cache. Invalidation remains
        physical-only and may over-evict a co-5-tuple VLAN sibling (safe — a
        re-miss re-evaluates from policy), never stranding a stale entry.
      - **#6227 item 6 / #7198 — NPTv6 embedded-ICMP reverse lookup:**
        `icmp_embed/nat_match_v6.rs::match_outer_v6` resolves the LOGICAL
        ingress unit ifindex before the `ifindex_to_zone_id` lookup that
        gates the NPTv6 reverse (inbound) translation for an embedded
        ICMPv6 error. Before this fix it keyed on the raw physical
        `meta.ingress_ifindex` — the fourth instance of this class (the
        site's own comment already stated the #5176 intent it failed to
        implement: gate on "THIS packet's ingress zone", which on a VLAN
        trunk is the logical unit's zone, not the parent's). On a trunk
        carrying multiple units in different zones, an ICMP error (e.g.
        Packet-Too-Big) for any unit but the trunk's first-configured one
        evaluated the wrong zone; a zone-scoped NPTv6 rule for the real
        zone never matched, so the embedded source stayed untranslated and
        the reverse lookup failed outright — PMTUD black-holing for that
        flow. Confined to this one reverse-lookup site: it does not affect
        policy/screen zone resolution on the forward transit path (the
        sites above already resolve correctly) and gates no permit/deny
        decision.
    Untagged ports resolve physical == logical, so all ten sites are
    no-ops there (non-VLAN behavior preserved).
  - **NA validation (`#2368`, RFC 4861 §7.1.2 / RFC 4443):** before an
    NA learns a Target Link-Layer Address, `parse_ndp_neighbor_advert`
    enforces the §7.1.2 MUSTs — IPv6 Hop Limit == 255 (the off-link
    impersonation gate: a lower hop limit means a router forwarded the
    packet, so it did not originate on-link), ICMPv6 Code == 0, ICMP
    length >= 24, Target Address not multicast, and a valid ICMPv6
    checksum (computed over the IPv6 pseudo-header via the shared
    `frame::checksum16_*` accumulator). Any failure → `None` (no learn),
    so a spoofed/off-link NA cannot poison the cache.
  - **payload_len-bounded option walk (`#2368` B, #2361 class):** the
    NDP option walk (locating the TLLA) is bounded by the IPv6-declared
    packet end (`l3 + 40 + payload_len`, rejected if it overruns the
    frame), NOT the raw Ethernet frame length. A short NA whose declared
    payload covers only the fixed header cannot smuggle a forged TLLA in
    the L2 trailer/padding — trailing slack is never read as a
    link-layer address.
  - **NS scope:** there is NO Neighbor Solicitation learning path in the
    userspace dataplane (NS is never parsed or learned), so #2368 is
    NA-only; there is no sibling NS gap to close here.
  - **ARP fixed-header validation (`#2369`, RFC 826):** the sender MAC
    (`l3+8..14`) and sender IP (`l3+14..18`) sit at offsets that are only
    correct for Ethernet/IPv4 ARP. Before reading them, `classify_arp`
    now requires htype==1 (Ethernet), ptype==0x0800 (IPv4), hlen==6, and
    plen==4 (in addition to opcode==2 reply and a fully-present 28-byte
    body). A crafted opcode-2 ARP declaring a different hardware/protocol
    type or length would otherwise be read at the fixed Ethernet/IPv4
    offsets and the attacker-chosen bytes learned as a MAC->IP binding —
    an on-link neighbor-cache/kernel-table poisoning primitive. Any
    mismatch → `OtherArp` (recycled, never learned), the ARP sibling of
    the #2368 NA fail-closed discipline. Only opcode-2 replies are ever
    learned; ARP requests (opcode 1) classify `OtherArp` and never write
    the cache.
  - **Own-IP anti-poison (`#2851` / `#3182`, RFC 826 / RFC 4861):** the
    learn paths refuse to install a neighbor entry for an address the
    router OWNS, so a host on the local link cannot teach us
    `(ifindex, our_own_ip) -> attacker_mac`. The gate is the
    `ForwardingState::owns_configured_ip(ip)` predicate, applied at three
    sites BEFORE the cache write (so a rejected own-IP neither inserts nor
    bumps the neighbor's per-shard MAC-change epoch):
      - the ARP-reply arm and the NDP-NA arm of `stage_link_layer_classify`
        (`poll_stages.rs`), and
      - the **RX source-MAC learn path** `learn_dynamic_neighbor`
        (`neighbor_dispatch.rs`, the #1787 learn reached via
        `stage_parse_flow_and_learn`), which would otherwise cache
        `(ingress_ifindex, flow.src_ip) -> src_mac` from a transit packet
        whose source IP is spoofed to one of our own IPs.
    **`owns_configured_ip` reads the NAT-DECOUPLED `configured_iface_v*`
    set, NOT `local_v*` (`#3182`).** `local_v4`/`local_v6` exclude egress
    addresses selected by interface-mode SNAT's to-side matrix
    (`to-zone`, `to-interface`, `to-routing-instance`, or unscoped;
    `nat_translated_local_exclusions` routes them into `interface_nat_v*`),
    so under #2851 the router's own WAN/SNAT interface IP (e.g.
    `reth0.80`'s `172.16.80.8`) was NOT protected and an unsolicited
    ARP/NDP/RX-learn claiming it WAS cached. `configured_iface_v4`/
    `configured_iface_v6` capture EVERY configured interface address
    regardless of NAT role (populated in `populate_interfaces` BEFORE the
    NAT-exclusion branch); the predicate OR-s in `local_v*` so the
    late-stage static-NAT-external and DNAT-destination local-delivery
    targets appended to `local_v*` keep their protection too. NAT-translated
    POOL addresses are in neither set, so the gate stays scoped to addresses
    the router actually owns. `local_v*` continues to drive the
    `LocalDelivery` to-self disposition unchanged — only the anti-poison
    predicate switched sets.
  - **Illegitimate source-IP CLASS anti-poison (`#4889`, RFC 826 /
    RFC 4861):** ALL learn paths — including the RX source-MAC path
    (`learn_dynamic_neighbor`) — reject a learn whose learned IP falls in a
    class that can never name a real unicast next-hop: unspecified
    (`0.0.0.0` / `::`), loopback (`127/8` / `::1`), multicast
    (`224/4` / `ff00::/8`), or the IPv4 limited broadcast
    (`255.255.255.255`). The gate is the shared `neighbor_ip_is_learnable`
    predicate (single source of truth for v4+v6, `frame/inspect.rs`),
    applied BEFORE the cache write on the ARP-reply arm (`#2790`), the
    NDP-NA arm (`#2790`), and — as of `#4889` — the RX source-MAC learn
    path. That 5th path derives the neighbor identity from a LIVE transit
    frame's L3 source (`flow.src_ip`), so a normal TCP/UDP packet with a
    unicast source MAC but a spoofed source IP (`127.0.0.1` / `224.0.0.1` /
    `255.255.255.255` / `::1` / `ff02::1` / `0.0.0.0`) would otherwise seed
    an impossible `(ingress_ifindex, spoofed_ip) -> src_mac` entry. Before
    #4889 this path validated only the source-MAC class and the own-IP
    overlap (`#3182`), NOT the source-IP class — closing that gap brings it
    to parity with the L2 advert paths. Rejection is do-not-learn only (the
    packet still forwards); this is a learn-path guard, not a packet filter.
  - **RX-learned neighbor age (#11406):** the transit source-MAC path does
    not program the kernel table, so its dynamic-only rows carry a monotonic
    last-seen lease. Per-binding matching-packet lease writes are coalesced
    for at most 1s; they reuse the poll iteration's sampled clock and keep
    mutexes off repeated-packet hits. Lease writes use `max(old, sample)` so
    delayed cross-worker batches cannot move the timestamp backward. The
    neighbor-monitor sweep runs every 5s and expires at 60s idle plus a 1s
    coalescing grace (about 60–66s after the last packet), except manager-owned
    keys or rows subsequently confirmed by the kernel. Removal advances the
    owning shard's MAC epoch, so cached destination MACs are discarded and
    future resolutions enter the existing MissingNeighbor/probe path. This
    lease is process-local and is not HA-synchronized.
  - **STALE install + NDP Override honor (`#4475`, opus-172 H-2, RFC 4861
    §7.2.5):** the own-IP gate above only protects addresses the router
    OWNS. Every OTHER same-segment next-hop — including the WAN gateway —
    is still learnable from the data path, so an unsolicited advertisement
    (gratuitous ARP reply / unsolicited NA claiming a live next-hop with
    the attacker's MAC) is an on-link neighbor-cache poisoning / MITM
    primitive. Two bounded gates shrink that blast radius:
      - **Kernel entry is installed `NUD_STALE`, not `NUD_REACHABLE`**
        (`neighbor.rs::DATA_PATH_NEIGH_STATE`, consumed by
        `add_kernel_neighbor`). REACHABLE forced the kernel to trust the
        learned binding for the full reachable-time window with NO
        revalidation; STALE keeps the entry usable (STALE entries forward
        immediately) but runs the kernel's normal neighbor-validation state
        machine — a unicast PROBE / upper-layer reachability confirmation
        must succeed before the entry is promoted to REACHABLE, and a
        fire-and-forget poison ages out on its own. This matches Linux
        `arp_accept=0` gratuitous-ARP handling (refresh to STALE, never
        blind-promote). Post-#16505 a legitimate upstream VRRP-failover
        / genuine MAC change still updates the binding — through
        solicited evidence, `NUD_PERMANENT`, or the held-MAC
        verification cycle below — just as STALE so the kernel
        confirms it. A kernel `NUD_PROBE` of a differing MAC alone
        no longer updates it (see the refused-probe contract below).
      - **NDP NA honors the Override (O) flag AND requires firewall-side
        solicitation evidence** (`parser.rs`
        `NdpNeighborAdvert::{override_flag, solicited}` → the
        `stage_link_layer_classify` NA arm →
        `ShardedNeighborMap::insert_ndp_na_if_override_allows_at`). An NA
        with Override=0 is NOT allowed to overwrite a cached entry that
        maps to a DIFFERENT link-layer address (#4475); an unsolicited
        Override=1 NA (wire S=0) is also refused and counted (#11069).
        Post-#19230, the wire Solicited (S) flag alone is NEVER trusted as
        proof that this firewall solicited the neighbor: replacing a live
        differing LLA (whether held in `dynamic_neighbors` or only in the
        static snapshot `forwarding.neighbors`) requires wire `O=1`, wire
        `S=1`, AND an atomic one-shot match against an unexpired,
        MAC-compatible firewall probe token in `arp_solicited_at` (checked
        and consumed under `shards[idx] → arp_solicited_at[idx]`,
        eliminating the peek/take TOCTOU and matching XSK ARP and both
        kernel-monitor arms). Per-shard `shard_probe_counts` short-circuits
        lock-free when no probes are active on that shard, and `now_ns == 0`
        / `probed_at_ns == 0` fail closed without evicting live tokens.
        Same-MAC refreshes advance `last_seen_ns` (and RX lease if leased)
        without touching `arp_solicited_at` (#13661/#15769/#19231), and
        same-MAC refreshes on static-only rows return `Some(false)` so
        kernel `NUD_PERMANENT`/`NUD_REACHABLE` entries are never downgraded
        to `NUD_STALE`. First-time learns (absent from both dynamic and
        static tables) create the entry with an RX lease (#15247) and
        consume any matching probe token so a follow-up spoofed `S=1|O=1`
        NA cannot reuse the window. Refused `O=1` overwrites increment
        `na_unsolicited_override_refusals` and emit a 60 s rate-limited
        warning, leaving the map and kernel untouched.
    ARP replies have no wire Override bit; the shim intentionally sends them
    to the kernel, so the RTM_NEWNEIGH neighbor monitor is the production
    input to `dynamic_neighbors` (the XSK parser arm is guarded as well).
    #10704 records bounded, one-shot evidence for five seconds after a
    successful userspace probe. Post-#15097/#16505, a differing-MAC
    IPv4 monitor update is accepted only with that solicited evidence
    (key-only local-probe token, or a token bound to exactly the
    candidate MAC), or from an authoritative `NUD_PERMANENT` entry;
    otherwise it follows Override=0 semantics and can only create a
    first binding or refresh the same MAC. A kernel `NUD_PROBE` event
    by itself is NOT acceptance evidence for a differing MAC: a probe
    of the held MAC mints only a MAC-bound token for that MAC, and a
    probe of a differing (refused) MAC mints nothing, preserves any
    key-only local-probe token, and starts held-MAC verification
    (#16505/#19231) — the dataplane transmits a wire-level unicast ARP
    Request (IPv4) or L2-unicast ICMPv6 Neighbor Solicitation (IPv6,
    solicited-node multicast dst so RFC 4861 §7.2.4 mandates TLLAO)
    addressed directly to the held MAC via a monitor-reused TX-only
    `AF_PACKET` socket (retrying at 1.5 s > Linux `locktime`, up to 3
    probes, with strict interface-owned non-tentative source selection).
    While active verifications are in flight (`active_verifications >
    0`), the monitor thread also polls a cBPF-filtered `AF_PACKET` RX
    observer accepting only ARP Reply and ICMPv6 NA (closed immediately
    when `active_verifications == 0`, zero RX sockets in steady state)
    so a live gateway's reply is observed even under a 2+ pps spoofed
    ARP-reply `locktime` pinning attack. Any same-MAC kernel
    confirmation (`REACHABLE`/`STALE`/`DELAY`/`PROBE`/`PERMANENT`),
    wire reply, or RX/XSK liveness (`last_seen_ns`) keeps the held
    binding intact and clears/disarms verification; per-record
    `NeighborRecord::kernel_diverged` (immune to 60 s expiry and the
    4,096-key active verification cap) ensures `NUD_FAILED` /
    `RTM_DELNEIGH`, resolver probes, and Go `replace`/snapshot
    omissions do not evict the held binding or mint wildcard probe
    tokens. Only if at least one wire solicitation was sent AND the
    held MAC stays completely silent through the 5 s verification
    window (fail-closed if solicitation cannot transmit, the 4,096-key
    map is full, or verification ages out at 60 s) is the held binding
    dropped (bump-first `neighbor_generation`) and post-drop resolution
    triggered so fresh resolution adopts the new MAC. The kernel entry is
    NEVER REPLACE-re-asserted with the held MAC on the first refused
    probe (#16505: that overwrote the kernel's already-correct new MAC
    on a genuine move). The check and map write share one shard lock.
    Refused unsolicited IPv4 updates, including gratuitous overwrites,
    increment the exact refusal count and emit a warning at most once
    per minute. The kernel may update its own table before the monitor
    receives the event, but the dataplane cache keeps its existing
    live binding. Probe evidence comes from the warmer,
    MissingNeighbor path, pending-neighbor retry, and on-demand
    resolver.
  - **Bounded kernel-program rate limit (`#5288`,
    `neighbor_program_limiter.rs`):** `add_kernel_neighbor` allocates
    request/IP `Vec`s, opens a raw `AF_NETLINK` socket, `sendto`s an
    `RTM_NEWNEIGH`, and closes it — ALL ON THE XSK WORKER, per accepted
    advert. Before #5288 the call fired unconditionally, even for a
    same-key/same-MAC repeat whose `insert_if_changed` result was
    discarded, so an attacker streaming valid ARP replies / NAs for a
    non-owned unicast IP drove a `socket()`/`sendto()`/`close()` +
    allocations per frame → forwarding starvation on the affected queues.
    Both `stage_link_layer_classify` learn arms now gate the program
    through a per-worker `KernelNeighborProgramLimiter`
    (`BindingWorker::neigh_program_limiter`): a 64-bucket × 4-way
    set-associative table (256 slots total) recording the last
    `(key -> mac)` each way programmed and when. It **skips** a repeat the
    kernel already holds (proved by an owning way OR by
    `insert_if_changed == false`), **rate-caps** a changed-flood to ≤1
    program per 50 ms per way — which also bounds the AGGREGATE per-worker
    netlink rate to `≤ SLOTS / interval` under a many-distinct-IP flood —
    and does not lose a genuine change: a real MAC change on an owning way
    programs immediately (steady-state re-adverts do not consume the way's
    rate budget), and a change rate-limited amid a flood is retried on the
    next advert (the way keeps the OLD mac, so the binding stays "owed"). A
    genuine change whose key owns no way CLAIMS one — a never-fired way if
    free, else the LRU way, still honoring the rate cap (a way inside its
    interval is never evicted), so a single colliding key can no longer
    starve a victim (#6129): with 4 ways per bucket the victim lands in a
    different way. Owed bindings are per-bucket since #15770: each way
    carries one `(desired_key, desired_mac)` owed pair, so a bucket
    retains up to 4 distinct owed bindings — at most one owed way per
    key, updated in place when that key advertises a newer MAC (#16508)
    — a hot-bucket refusal or an in-owned-way rate-limited MAC change
    is recorded on its bucket and retried by the victim's next advert
    even after its way is evicted.
    Residual (bounded, self-healing): more than 4 simultaneously-owed
    distinct keys in one bucket evict the oldest owed entry, and that
    key's kernel program then waits for its next *changed* advert; the
    AF_XDP fast path and userspace neighbor map stay correct throughout,
    and host-path reachability self-heals under normal traffic via
    `NUD_STALE` + on-demand kernel ARP.
    The gate decision (`should_program`) is a pure,
    allocation-free, syscall-free function pinned by fail-on-revert tests.
    Neighbor programming is a LOCAL kernel-table op, NOT HA/session-sync
    state, so the limiter is per-worker with no peer coordination.
    Persistent-socket + off-worker coalescing of the netlink send itself is
    a DEFERRED follow-up (out of #5288 scope).
- `neighbor.rs` — netlink neighbor monitor (`neigh_monitor_thread`),
  startup dump (`initial_neighbor_dump` / `process_dump_batch`), the
  on-demand resolver glue, and `worker::pin_current_thread`. The monitor
  publishes `neighbor_generation` — the epoch counter the on-demand
  resolver snapshots for its guard, and whose value `1` is the
  **"initial baseline acquired" sentinel**.
  - **Generation-1 baseline invariant (`#2919`):** `neighbor_generation`
    is advanced to `1` ONLY when a full v4+v6 startup dump COMPLETES
    (`initial_neighbor_dump` → `Ok`). A failed dump (timeout /
    `WouldBlock` / `NLMSG_ERROR`) acquired no baseline and is NOT
    published as `1`; the monitor retries the full dump on a bounded
    backoff (`INITIAL_DUMP_RETRY_BACKOFF_MS`, `stop`-aware) until one
    pass succeeds. If every retry fails the generation stays `0`
    ("baseline incomplete"); the steady-state per-batch `fetch_add` and
    the ENOBUFS re-dump path then recover the population from `0` rather
    than from a bogus `1`. The publish/skip decision is the pure
    `dump_establishes_baseline` predicate (unit-tested fail-on-revert).
    The pre-#2919 bug stored `1` on BOTH the `Ok` and `Err` arms with no
    retry, so a failed initial dump looked like a completed empty
    baseline and quiet neighbors were stranded until an unrelated later
    event — an avoidable first-packet blackhole after startup / HA
    failover. The seq-0 absorb in `process_dump_batch` (`#2918`) is the
    sibling completeness fix on the success path and is preserved.
- `poll_stages.rs` — sibling of `worker/`, not inside it. Holds the
  per-packet pipeline stages extracted in #946 Phase 1.
  - **#7699/#11053 — admitted PPTP control-segment dispatch.**
    `stage_parse_flow_and_learn` recognizes TCP flows with port 1723 but does
    NOT capture their bytes: control association learning is authorization-
    sensitive. The descriptor path bypasses the flow cache for control traffic
    and copies a segment only after `build_live_forward_request_from_frame`
    succeeds, which is after the session/policy and output-filter checks. The
    cold copy goes into `WorkerContext::pptp_control`; parsing, installing and
    broadcasting happen on the worker's periodic drain.
    - **#16037 — teaching also requires an in-window data seq.**
      Admission alone does not bind the segment to the tracked TCP
      stream: a tuple-valid but out-of-window Outgoing-Call-Reply
      could teach attacker-chosen call IDs. The non-closing capture
      arm now requires `SessionTable::tcp_data_seq_verdict` to return
      `Valid`, judged against the PRE-NOTE sequence state (the
      verdict is snapshotted beside the read-only closing verdict,
      before the deferred `note_tcp_seq` advances `rcv_nxt` with
      this very segment — a post-note verdict would validate the
      payload against its own mutated state). `Invalid` and
      `Unknown` (HA-synced or otherwise untracked sessions) learn
      nothing while the packet itself still forwards; once a real
      handshake segment has been noted, later control segments are
      fully window-checked. `tcp_no_sequence_check` opts out of
      non-closing data-segment validation and FIN closing validation
      (when `tcp_rst_sequence_check` is also set, RST closing validation
      remains enforced per #19298). A close still tears down
      learned calls regardless of the verdict.
    - **Why capture is post-admission.** A pre-policy segment, including a
      spoofed Outgoing-Call-Reply, must not teach call IDs when its packet will
      be denied. The association is needed by later GRE data, not by the
      control segment itself.
    - **The interval gate lives in `PptpControlInbox::take_pending`, not at
      the call site.** The drain's caller runs at packet rate, so a call-site
      gate is one edit from becoming per-poll work — the defect #8399 shipped
      when association expiry landed above `expire_stale_entries_ha`'s gate.
    - **The drain installs locally AND broadcasts.**
      `WorkerContext::peer_worker_commands` excludes this worker, so a
      broadcast alone teaches everyone but the worker that saw the segment —
      and RSS does not co-locate control and data channels.
    - **Control-channel close is replicated (#11053/#19303).** An admitted
      FIN/RST calls `forget_pptp_control_channel_with_liveness`; control-session
      expiry uses the same path. Channels that never taught any PPTP association
      (neither local `PptpAssociations::by_control` nor node-wide
      `PptpControlInbox::taught_channels` / pending installs) short-circuit
      without locking peer queues or recording retries (and lock-free when no
      PPTP channel state is active). Taught closes clear local calls, purge
      buffered Reply segments in one inbox lock, shed dead peers via
      `WorkerCommandQueues`, and record only live full peer queues in O(1)
      hash-keyed, 256-capped, `FORGET_RETRY_TTL_NS`-pruned retry maps
      (`MAX_PENDING_CHANNEL_FORGETS` / `MAX_PENDING_CALL_FORGETS`). Periodic
      drain retries forgets once per peer queue lock with single-pass batch
      acknowledgement — including while the PPTP ALG is disabled (teardowns
      only, never installs) so disabled-ALG closes cannot leak retry rows.

    The control-port test is two comparisons on an already-parsed tuple;
    `capture_pptp_control_segment_at_epoch` then runs an O(1), zero-alloc,
    lock-free 12-byte RFC 2637 header pre-filter
    (`pptp_control::is_relevant_control_header`, #19304) before copying up to
    `MAX_CONTROL_CAPTURE_LEN` (256) bytes or locking `PptpControlInbox`, so
    bulk non-PPTP port-1723 traffic and PPTP Echo keepalives cannot starve the
    64-slot inbox. `drain_pptp_control_inbox_at_epoch` requires every
    `Outgoing-Call-Reply` / `Incoming-Call-Reply` to pair with a prior
    opposite-direction `Outgoing-Call-Request` / `Incoming-Call-Request` on
    the same `ControlChannelId` (bounded per-channel and globally with 60 s
    TTL, or same-sender TCP retransmission of an already-paired call), and
    enforces `MAX_CALLS_PER_CONTROL_CHANNEL` (64) without broadcasting
    permanent over-cap refusals.

    **The DATA-channel resolve is wired** (`gre_discriminator::
    pptp_data_session_flow_in_domain`, called from `poll_descriptor/mod.rs`,
    default-on unless `security alg pptp disable` sets `ALG_DISABLE_PPTP` per
    #15655). A version-1 GRE packet resolves `(routing_domain, dst, src,
    call_id)` against the peer-scoped association table (#19304) via
    `PptpAssociations::resolve_and_touch_in_domain` and gets
    `TunnelDiscriminator::Pptp(handle)`. An unresolved packet increments
    `unassociated` and falls through to flowless transit, where stateless zone
    policy (`l4_present = false`) and flowless SNAT guards still govern whether
    it forwards or drops.

  - **#9298 — the QUOTED Call ID, for ICMP errors about a PPTP tunnel.**
    Because the data path above gives a live PPTP call
    `TunnelDiscriminator::Pptp(handle)`, and `SessionKey`'s Hash/Eq include the
    discriminator (#7188), an ICMP error QUOTING such a packet has to arrive at
    the same handle or its lookup misses. It could not:
    `gre_transit_discriminator` returns `Unparseable` for every version-1
    header, deliberately (version 1 re-purposes the 32 bits after the flags as
    `Payload Length | Call ID`, and reading them as an RFC 2890 Key would
    promote a per-packet-varying length into a tunnel identity). #9031 closed
    the RFC 2890 half of the embedded lookup and named this half as remaining.

    The split, mirroring the transit path: `icmp_embed/parse.rs` extracts the
    quoted Call ID as raw BYTES (`EmbeddedV4Header::pptp_call_id` /
    `EmbeddedV6Header::pptp_call_id`, bounded by the quoted datagram's DECLARED
    end per #2361), and `icmp_embed::resolve_quoted_pptp_discriminator` turns
    it into a handle where the association table is in scope. It upgrades ONLY
    `Unparseable` — a correctly-parsed RFC 2890 identity is returned untouched
    — and a Call ID that resolves to nothing STAYS `Unparseable` rather than
    matching anything, because PPTP calls between one address pair are
    distinguished by nothing else. It uses non-touching `resolve`, not
    `resolve_and_touch`: an ICMP error is traffic ABOUT the call, not on it, so
    refreshing on it would let errors keep a dead association alive and hold a
    16-bit id against reuse.

    A miss here is a MISS, not a drop: `try_reverse_embedded_icmp_error`
    returns `NotHandled` and the caller falls through to normal flowless
    enforcement. What the miss costs is the NAT reversal — PMTUD and
    unreachables for the tunnel — which is the same loss #9031 measured for
    keyed GRE.

  The screen and
  SYN-cookie stages decide the L3 offset (14 vs 18) on tag PRESENCE
  (`meta.ingress_vlan_present != 0`), not `vlan_id > 0` — 802.1p
  priority-tagged frames carry a real 802.1Q tag with VID 0, so a
  VID-based test would mis-read the IP header at offset 14 (#2145).
  - **#3064 + #3902 — source-independent screens on the flowless path:**
    `stage_screen_check` resolves the ingress zone BEFORE branching on
    `flow`, and on the flowless branch (`flow == None`) it runs the
    SOURCE-INDEPENDENT screens via `ScreenState::check_flowless_screens`
    against the zone profile: LAND anti-spoof, the three L3-header fragment
    screens (ping-of-death, teardrop, icmp-fragment), ip-source-route, and
    the per-zone ICMP/UDP flood counters. A non-first IP fragment (`#2344`)
    and a non-query ICMP/ICMPv6 control message (`#3290`) are deliberately
    flowless (`parse_session_flow_from_bytes` returns `None` so the payload
    is never parsed as an L4 tuple). #3064 first restored the three fragment
    screens here (before it, the flowless branch short-circuited to `Pass`,
    leaving them DEAD so hostile Teardrop / Ping-of-Death contributions
    transited unscreened). #3902 closes the remaining gap: the flowless
    branch ran ONLY those three fragment screens, so LAND / ip-source-route /
    ICMP flood / UDP flood — which need NO transport flow — were BYPASSED on
    the flowless path (screen fail-open). The branch now derives the REAL L3
    source/destination addresses from the IP header (`flowless_l3_addrs`) so
    LAND (`src_ip == dst_ip`) evaluates correctly instead of on the pre-#3902
    unspecified placeholder (which would have looked like `src == dst` on
    every flowless packet); if the frame is too short to hold the addresses,
    LAND is skipped (`addrs_known == false`) rather than false-dropped. The
    branch still never reads L4 ports or does a session lookup, so the #2344
    flowless fast path is NOT reintroduced. Flow/session-dependent screens
    (TCP-flag bits, the SYN-flood per-source/per-destination sketches,
    scan/sweep, SYN-cookie) require a flow / real TCP header and stay gated
    on the flow-present `check_packet_with_zone_id` path — unchanged, with no
    screen double-run on the flow path. A truncated/unparseable header fails
    CLOSED (drop), matching the flow path (`#2146`).
  - **#4567 — flowless UDP fragment folds into the per-destination-IP flood
    bucket:** the flow-present UDP flood cap keys on `(dst_ip, dst_port)`
    (Junos parity, `#4112` F18), but a non-first fragment carries no L4 port,
    so the flowless caller passes `dst_port == 0`. `udp_flood_drop` now counts
    that port-less fragment via the per-destination-IP `increment(dst_ip)`
    bucket — the SAME abstraction the ICMP flood path uses (`icmp_flood_drop`)
    — instead of `increment_ip_port(dst_ip, 0)`, which parked trailing
    fragments in a stray `(dst_ip, 0)` sentinel-port cell distinct from both
    the datagram's real `(dst_ip, port)` cell and the ICMP per-IP cell. A
    first/atomic fragment or a normal datagram carries its real port and still
    counts at `(dst_ip, dst_port)`, unchanged. Converging a trailing fragment
    onto its datagram's real `(ip, port)` cell would need reassembly context
    xpf lacks, so the per-IP fold is the bounded, honest abstraction (LOW —
    per-port datagram DELIVERY is already capped by first-fragment counting;
    this only keeps trailing-fragment noise in one consistent per-IP cell).
  - **#4155 — no screen rate double-count on fabric-redirected traffic:**
    a packet that ingressed the non-owner node was already screened there
    before being fabric-redirected to the RG owner (`docs/fabric-cross-chassis-fwd.md`).
    Stage 9 sets `FABRIC_INGRESS_FLAG` on `meta.meta_flags`; `stage_screen_check`
    now derives `skip_rate_flood` from it and threads it into
    `check_packet_with_zone_id_opts` / `check_flowless_screens_opts`. When set,
    the stateless per-packet screens (land, ping-of-death, teardrop,
    icmp-fragment, source-route) still run on the owner — they are idempotent —
    but the RATE-based flood counters (icmp/udp/syn-flood + SYN-cookie) are
    skipped so the same packet is not counted twice against the per-zone /
    per-destination thresholds (which would false-trip a flood Drop on a legit
    synced session). The per-`(zone, src)` scan/sweep new-flow counter is
    skipped the same way (`packet_fabric_ingress`) at the session-miss decision
    in `poll_descriptor/mod.rs`; the per-IP session-limit check there still runs.
    The per-destination flood sketches (#4132) are untouched — the fix skips the
    re-count, it does not disable the screen. vSRX parity: screens fire once, on
    the true cluster-ingress node.
  - **#12875 — screen stages gate on the INGRESS zone's own state, not the
    global one:** `stage_screen_check` and
    `stage_screen_syn_cookie_ack_on_session_miss` used to ask only
    `has_screen_state()` / `has_profiles()` — is screening configured
    ANYWHERE — then resolve the zone and run `extract_screen_info`
    unconditionally, fail-closing its parse errors (#2146/#4167). With a
    profile resolved for one zone, a malformed frame on a DIFFERENT zone
    with no screen configuration was dropped as an `ip-malformed` screen
    drop and never reached policy — a screen-specific denial manufactured
    by another zone's profile. Both stages (and the #11332 pre-screen
    input-filter walk in `poll_descriptor/mod.rs`, which exists only to
    keep filter-denied packets off the screen state) now resolve the zone
    via `screen_zone_with_state` and return early unless THAT zone has
    state (`ScreenState::zone_has_screen_state`: a resolved profile, or an
    unresolved/inert reference). The missing/inert reference zones are
    still admitted, so the #7168/#7888 substituted conservative default
    keeps the tolerant doctrines fail-closed, and a screened zone's
    parse-error fail-close is untouched.
  - **#13000 — the session-miss SYN-alarm drain gates on the ingress
    zone's own state too:** `syn_alarm_pending` is a WORKER-GLOBAL flag,
    and #12875 gated the screen stages' drains by returning early for
    zones without screen state — but the session-miss drain in
    `poll_descriptor/mod.rs` (#12872) still ran its `take_syn_alarm_event`
    for EVERY zone's session-miss packet. An ingress zone with no screen
    configuration of its own could therefore consume — and emit as its own
    log-only `syn-flood-alarm`, against its tuple and `from_zone_id` — a
    pending alarm a different, screened zone raised. The drain now runs
    only when `zone_has_screen_state(from_zone)` (the same three sets as
    the stages: resolved profile, unresolved reference, inert reference)
    and short-circuits BEFORE the take, so an unscreened zone leaves the
    flag pending for the next screened-zone packet instead of clearing it
    unserved.
  - **#16051 (RN-04) — ambiguous fabric arrivals are screen-judged
    under the union of raw + claimed profiles:** stage 10 runs before
    any resolution exists, so the #15916 owner-RG promotion cannot
    adjudicate its zone, and resolving only the raw fabric ingress
    zone skipped the withheld claimed zone's profile entirely.
    `stage_screen_check_with_ambiguous` /
    `stage_screen_syn_cookie_ack_on_session_miss_with_ambiguous` (the
    poll loop passes `ambiguous_zone`; the plain wrappers pass `None`
    and are byte-identical to before) resolve
    positional `screen_zone_roles` (raw ingress slot, claimed slot) and
    preserve raw as the positional first role (even when unscreened) and charge the FULL profile (flood/cookie state, counters, challenge,
    validated-client bypass, cookie-ACK validation) to the raw zone
    only. The claimed zone contributes only a stateless veto via
    `ScreenState::stateless_screen_drop_for_zones` (LAND / TCP-flag /
    fragment / source-route; #7168 conservative default for an
    unresolved claimed reference; claimed `alarm-without-drop` makes
    it log-only): a claimed Drop recycles at stage 10 and vetoes even
    a Validated cookie ACK, so no SYN-ACK/ACK-RST is earned under a
    dropping claimed profile, and no claimed-zone flood/cookie state
    is created before owner proof. See
    `docs/fabric-cross-chassis-fwd.md` (#16051 section).
  - **#3291 — zone policy / input filter / PBR on the flowless TRANSIT
    arm:** #3064 restored only the *screen* engine on the flowless path;
    zone security policy, the interface input filter, and firewall-filter
    PBR (`then routing-instance`) still ran ONLY inside the
    `if let Some(flow)` arms, so a non-first fragment (or any flowless,
    no-L4 transit packet) was forwarded the moment a route existed — a
    `deny-all` zone pair, a `from is-fragment then discard` filter, and a
    `from is-fragment then routing-instance <ri>` PBR term all silently
    no-op'd (fail-OPEN). The flowless `else` arm of
    `poll_binding_process_descriptor` now builds a synthetic L3-only
    `SessionFlow` (`frame::l3_session_flow_from_meta`, ports forced to 0,
    NEVER inserted into any session index) and runs, in the same order as
    the flow-backed session-miss arm: (1) `evaluate_non_pbr_input_filter`
    (the frame `TermMatchExtra` carries `is_fragment` + `l4_present = false`,
    so an `is-fragment` term matches while tcp-flags / icmp-type / flex
    predicates fail closed); (2) `ingress_route_table_override` PBR, then a
    route lookup against the override table when a PBR term matched — a
    routing-instance term that also carries `reject`/`discard` returns
    `RouteOverride::Drop` (#4392) and the packet is recycled here (silently,
    no reject reply is synthesized on the flowless path), NEVER forwarded into
    the routing instance;
    (3) zone policy via `evaluate_policy_result_l3_aware(.., l4_present =
    false)` — gated to `ForwardCandidate` (transit) so host-inbound
    (#3292) / NoRoute / fabric arms are untouched. The `MissingNeighbor`
    flowless case is enforced separately (#4024): #3291 deferred it to
    "its own cold-path arm", but that arm's #1913 policy gate is
    `if let Some(flow)` and so never fired for a flowless (flow == None)
    packet — a flowless fragment whose next-hop neighbor was unresolved
    was FIB-reinjected and the kernel forwarded it, so a `deny-all` zone
    pair FAILED OPEN for it. The `MissingNeighbor` arm now has an `else`
    (flow == None) branch that rebuilds the L3 tuple
    (`frame::l3_session_flow_from_meta`) and runs the SAME
    `evaluate_policy_result_l3_aware(.., l4_present = false)` gate BEFORE
    the neg-cache probe / `#1769` resolver enqueue / kernel ARP-NDP probe
    / `pending_neigh` buffer / trailing reinject — a deny converts the
    disposition to `PolicyDenied` so the #1913 reinject chokepoint drops
    it fail-closed; a permit stays `MissingNeighbor` and takes the normal
    buffer-and-retry forward path. A non-Permit verdict is a SILENT drop
    (a fragment has no L4 header to synthesize a TCP RST / reject from)
    plus a `PolicyDeny` event. The
    `l4_present = false` flag makes PORT-BEARING application/filter terms
    fail closed (a flowless packet's port 0 can never confirm an
    `application junos-http` or a `destination-port 80` term), while
    `application any` / address / protocol / `is-fragment` terms still
    match — so legitimately-permitted flowless forwarding survives.
    **Plain-session fragments (#11412):** a flow permitted only by an
    L4-specific term used to lose its decision on the first non-first fragment
    because that packet has no recoverable ports. A plain-forward first
    fragment now installs the committed session decision in the shared
    authority-keyed fragment-association cache, with a default (no-NAT)
    `NatDecision`; later middle/last fragments inherit that decision through
    the same session-liveness, generation, authority, and HA fences as NAT
    associations. Installation is post-commit, so a first fragment denied by
    a port-specific rule installs neither a session nor an association; the
    flowless skipped-fragment-deny override keeps its tails denied. An
    association miss still uses the existing flowless L3 policy path, where
    an L4-only permit fails closed under default-deny.
    The #10660 MissingNeighbor gate runs before the neighbor
    probe/seed/buffer: an unassociated non-first fragment is dropped and
    counted as `nat_frag_untranslated_dropped` when a live forward NAT
    session's reverse identity matches the tail or a matching source-NAT
    rule has L4 selectors satisfied by the fragment's known attributes.
    At admission, native protocol 255 is an unknown-protocol wildcard for
    protocol selectors; missing L4 ports cannot satisfy port constraints.
    blanket-only rule without a live session is intentionally not sufficient
    to drop at admission, because raw IPsec/passthrough is indistinguishable.
    If such a tail parks for a missing neighbor, retry recovers its wire
    protocol and rebuilds a concrete source-NAT decision before TX, dropping
    any untranslatable candidate; raw ESP/AH remains unchanged for Stage-11
    passthrough and reassembly. Plain no-NAT fragments still use the normal
    buffer-and-retry path.
  - **#11435 — address-only DNAT/NPTv6 before flowless route and policy:** the
    flowless base resolver applies the flow-backed pre-routing order (static
    DNAT, dynamic DNAT, inbound NPTv6) before local/route resolution, and transit
    policy sees the translated L3 destination. Ambiguous L4-dependent rules,
    selected port mappings, AH/ESP, and address-rewrite protocols without a
    proven checksum-safe path fail closed; unmatched packets remain unchanged.
    IPv4 VRRP rewriting is limited to version 2. A selected but unsupported
    rewrite preserves an original LocalDelivery target so host-inbound, lo0, and
    junos-host gates still run; transit is dropped and counted once. The static
    pre-route ambiguity probe is DNAT-only, so unrelated static SNAT cannot
    preempt a destination rewrite. A selected translated NoRoute or
    MissingNeighbor now flows into its disposition arm instead of being
    dropped (#12905): the cold paths DO carry the rewrite — MissingNeighbor
    parks the frame in `pending_neigh` with the translated decision (the
    retry TX applies it) and NoRoute reinjects through
    `extract_l3_packet_with_nat`, which applies the recorded rewrite before
    the kernel FIB sees the packet. The cold arms adjudicate the
    post-translation tuple (#2345 doctrine) and their NAT fences probe only
    the un-applied source side for a translated decision, so a deny stays a
    policy deny and the untranslated population keeps its fail-closed fence.
    Plain no-NAT cold traffic retains its existing retry/reinjection behavior.
    Regression cells cover local ambiguity, cold park/reinject liveness and
    its fail-closed deny halves, checksum protocol boundaries, non-first
    fragments, port maps, NPTv6, and SNAT preservation.
  - **#5467 — egress `filter output` on the flowless TX path:** the #3291 gate
    above enforces the INGRESS input filter / PBR / zone policy on a flowless
    packet, but the EGRESS interface `filter output` was evaluated only on the
    flow-keyed TX-selection path (`resolve_cos_tx_selection_*`,
    `afxdp/tx/cos_classify.rs`). A non-first fragment / non-query ICMP packet
    reached that resolver with `flow_key = None` and hit an early return that
    skipped output-filter evaluation entirely — so an egress
    `then discard`/`reject`/`log` term matching such a packet was silently
    bypassed (fail-OPEN). The flowless `None` arm now reconstructs the packet's
    own L3 tuple from the shim-stamped meta (`ForwardPacketMeta::l3_addrs`,
    ports forced to 0) and evaluates the output filter through the SAME entry
    point the flow-keyed path uses (`interface_output_filter_needs_tx_eval` +
    `evaluate_filter_ref_tx_selection_{,runtime_}counted`), collapsing
    `drop`/`reject`/`filter_log` identically. Ports are marked unknown
    (`ports_unknown = true`, #7992/#9894/#19309), so a port-BEARING output
    term (positive or `-except`) never matches a flowless packet (no spurious
    drop or misclassification — the #2357/#3290 guarantee is preserved); only
    an L3-only term (`source-address`/`destination-address`/`protocol`/`dscp`/
    bare `then`) takes effect, and with no matching term the packet still
    egresses (pass-through unchanged). Since #19309, both the live and cached
    flowless arms also consume `output_result.forwarding_class` and
    `output_result.dscp_rewrite` (including metered three-color-policer DSCP
    remarks) with output-overriding-input precedence, bringing flowless CoS
    queue and DSCP-rewrite selection to full parity with the flow-keyed path.
    A flowless `then reject` is a SILENT drop (the fragment
    has no L4 header to synthesize a reply from, #3615) — `forward_request`
    keeps the reject reply gated on a real L4 flow — but the packet is still
    dropped, and when a `then log` term matched, the filter-log event is
    attributed via the L3-only flow (`frame::l3_session_flow_from_meta`).
  - **#6055 — cached flowless TX arm brought to #5467 parity (latent
    fail-open closed):** the #5467 fix above landed only on
    `resolve_cos_tx_selection_internal` (the non-cached `_at`/queue-id path).
    Its sibling `resolve_cached_cos_tx_selection` (the flow-cache SEED / mirror
    descriptor builder, `afxdp/tx/cos_classify.rs`) kept a flowless
    (`flow_key = None`) arm that returned `drop:false, reject:false,
    filter_log:None` WITHOUT evaluating the output filter. That arm is
    UNREACHABLE for enforcement today (the seed caller always passes a flow
    key; the mirror caller read only `.queue_id`, and since #8367 asks for the
    queue alone), so there is no active bypass — but any future caller reading
    `.drop`/`.reject` from a flowless result would silently reintroduce the
    #5467 fail-open.
    The cached flowless arm now evaluates the output filter through the SAME
    entry the flow-keyed cached arm uses
    (`interface_output_filter_needs_tx_eval` +
    `evaluate_filter_ref_tx_selection_cached`, ports forced to 0) and collapses
    `drop`/`reject`/`filter_log` identically, so an L3-matching egress deny
    FAILS CLOSED at parity with `_at`. The cached eval applies
    `TermMatchExtra::default()` (every per-packet-L4 term fails closed); the
    flow-cache SEED path already declines caching for any filter carrying such
    a term (`interface_output_filter_has_per_packet_l4_match`,
    `afxdp/flow_cache.rs`), so no per-packet-L4 output term ever reaches this
    arm. The `drop` bit is the OUTPUT terminal action only (a three-color
    policer runs at replay via `apply_cached_three_color_policers`), matching
    the flow-keyed arm's #3608 convention. rev5467 MINOR 2 (`port_match` not
    gated on `l4_present`, an over-block that is fail-CLOSED and pre-existing on
    both the #3291 input and this output flowless path) is left as a tracked
    follow-up.
  - **#8367 — the cached flowless arm's tuple must be POST-NAT, and the key is
    now REQUIRED rather than defaulted:** the #6055 arm above evaluated the
    output filter from three INDEPENDENT reads of the ingress `meta` — the
    filter FAMILY (`meta.addr_family`), the matched ADDRESSES
    (`ForwardPacketMeta::from(meta).l3_addrs()`) and the PROTOCOL
    (`meta.protocol`). `meta` is the PRE-NAT tuple for any translated packet,
    and Junos applies an interface `filter output` on the EGRESS interface
    AFTER NAT (#3642), so under plain SNAT/DNAT a `from source-address <pool>`
    term did not match a packet whose on-wire source IS the pool address, and a
    `from source-address <private range>` term matched one that no longer
    carries it. #7656 fixed the same defect on the FRESH flowless arm, but only
    reached this one for NAT64 — and `flow_cache::should_cache` excludes NAT64
    (`&& !decision.nat.nat64`), so the cached arm's entire population is exactly
    the plain SNAT/DNAT case #7656 could not touch. **Measured before changing
    anything, and it changes what the fix is for:** the arm was UNREACHABLE with
    a wrong tuple. `flow_cache.rs` always seeds with a flow key, and
    `mirror_cos_queue_id` — the only caller that reached the flowless arm —
    consumed `.queue_id`, which is computed BEFORE and INDEPENDENTLY of the
    filter block. So this is HARDENING of a trap armed for the next caller, not
    an outage repair, and the trap would have presented as "the output filter
    matched the wrong address" long after the commit that armed it. The arm was
    not simply emptied instead: #6055 populated those fields deliberately so a
    future caller fails CLOSED, and returning "not evaluated" restores exactly
    the fail-open #6055 removed — while a pre-NAT tuple is *confidently wrong*,
    which is worse than either. The fix is therefore a TYPE change rather than
    three patched reads: `CachedTxTuple::{Flow{egress_wire_key,
    ingress_flow_key}, Flowless{wire_l3}}` makes the post-NAT key a REQUIRED
    field of both variants (`resolve_cached_cos_tx_selection{,_prenat,_flowless}`
    take `&SessionKey`, not `Option`), and the mirror path asks for what it
    consumes — `resolve_cached_cos_tx_queue_id`, whose flowless answer is the
    behavior-aggregate lookup alone and therefore byte-identical to what it got
    before. A caller that wants `.drop` must supply the tuple to get it and
    cannot get a wrong one by default. On the FRESH arm nothing changed: it has
    been post-NAT for any NAT since #7656 (`forward_wire_key` rewrites
    `src`/`dst` unconditionally; only family and the ICMP/ICMPv6 swap are gated
    on `nat.nat64`) — but every #7656 cell is NAT64, so that was right by side
    effect and unbound: narrowing `l3_wire_session_flow_from_frame` to
    `if nat.nat64 { forward_wire_key(..) }` left 5251 of 5252 cells green.
    Cells: `flowless_snat_egress_output_filter_matches_the_postnat_tuple_8367`
    (`tests_fragment.rs`, end-to-end interface SNAT, address-bearing terms on
    both the pre- and post-NAT source, flow-bearing positive control, and
    separate assertions for the MATCH site and the log-ATTRIBUTION site — each
    reverts independently),
    `cached_flowless_output_filter_matches_the_postnat_source_8367` and
    `cached_flowless_output_filter_reads_family_and_protocol_from_the_wire_key_8367`
    (`cos_classify_tests.rs`).
  - **#5690 — generic embedded-ICMP NAT reversal on the flowless arm:** an
    inbound non-query ICMP error (Time-Exceeded, Dest-Unreachable, PTB,
    Parameter-Problem, Redirect) referencing a NAT'd flow is itself FLOWLESS
    (#3290 above), so it never entered the flow-backed session-miss arm where
    the reversal was historically wired — the capability was helper-tested but
    DEAD in production (an ICMP error never has a flow). The flowless `else`
    arm now calls `embedded_icmp::try_reverse_embedded_icmp_error` FIRST (before
    the #3291 L3 enforcement): it matches the quoted inner packet against the
    forward NAT session (`try_embedded_icmp_nat_match_from_frame`, #8271 —
    see below), reverse-translates the
    inner tuple + outer destination back to the pre-NAT client, classifies the
    rebuilt frame's egress CoS/output filter with `flow_key = None` (a
    synthesized L3 reply carries no trustworthy 5-tuple), and queues it as a
    `Prebuilt` forward toward the client — or falls through to normal flowless
    enforcement on any miss / no-source-rewrite / unbuildable frame / CoS drop.
    The reversed error NEVER seeds a session or flow-cache entry (`flow_key =
    None`), so the #3290 no-fake-session invariant is preserved, not bypassed.
  - **#6474 — OUTBOUND ICMP error through source NAT is re-NAT'd, not
    leaked (RFC 5508 §4):** an internal host behind SNAT that emits an ICMP
    error about the session's REPLY (e.g. a port-unreachable for a closed
    socket) quotes the PRE-NAT tuple, so the quote's reply key EQUALS the
    forward session's primary key and the session-fallback matched with
    `is_reverse == false`. The #5690 builders only rewrote the outer source
    under `had_dst_nat`, so the error went out with the INTERNAL (pre-NAT)
    source on the wire and a quote the remote cannot associate — silently
    consuming the descriptor so it could not even fall through to clean
    untranslated forwarding. The fallback arms (`nat_match_v4` /
    `nat_match_v6`) now discriminate direction: a reply-key hit with
    `is_reverse == false` on a pure source-NAT flow (`rewrite_src` set, no
    dst NAT) marks the match `outbound_snat` (#14628: an as-is hit on the
    locally installed REVERSE half — whose translated alias equals the
    pre-NAT reply quote — is classified the same way by direction, with
    the FORWARD decision recovered from the forward companion), and
    `build_snat_outbound_icmp_error_{v4,v6}` re-NATs the outer source to
    the SNAT address and the embedded quote's destination address + L4
    port/echo id to the translated value (every affected checksum
    recomputed) — the remote associates the error with its session. A
    DNAT-only or no-NAT flow keeps the pre-#6474 behavior bit-for-bit,
    and an error quoting the REPLY wire tuple (as-is hit, `is_reverse ==
    true`) was already declined by the historical `rewrite_src.is_none()`
    gate into clean untranslated flowless forwarding. Both directions ride
    the admitted session like the #5690 inbound reversal (prebuilt forward,
    `flow_key = None`). Session-matched same-family errors are reversed
    regardless of `allow_embedded_icmp`; the option is a legacy no-op in the
    userspace dataplane. Misses continue through ordinary flowless policy
    enforcement.
    **#14665:** every same-family matcher (and the test-only session
    matcher) now also requires the outer destination to equal the
    quoted source — the translated equivalent (`rewrite_src`) on the
    forward-NAT arm, the quoted source itself on the fallback arm —
    porting the NAT64 RFC 792/4443 gate; a mismatch declines to
    ordinary flowless enforcement instead of authorizing delivery to
    an arbitrary outer destination. Composed SNAT+DNAT outbound errors
    now carry the outbound mark too (including portless SNAT+DNAT), and
    (**#19316**) the SNAT-outbound builders rewrite outer destination
    and quoted source/source-port to the real DNAT server
    (`rewrite_dst` / `rewrite_dst_port`) so the server accepts and
    associates the error with its socket while the private client stays
    translated to `rewrite_src`. Pure DNAT and inbound static-NAT
    reply-quote errors (`R -> VIP` quoting `VIP:vp -> C:cp`, no source
    rewrite) are likewise un-DNAT'd toward the real server (`R -> S`
    quoting `S:sp -> C:cp`, preserving outer source `R` and routing to
    `S`) on both owner workers (as-is reverse alias hit) and non-owner
    workers (reply-key shared forward hit), keeping `outbound_snat ==
    false` and PMTUD-only zone-validated RELATED admission.
    The untranslated RELATED shortcut is zone-scoped (#10671) and type-scoped
    (#10684). Only a resolved, nonzero quoted-session arrival zone that matches
    the packet's actual zone can bypass the reverse flowless policy pair, and
    the error must be a supported path error (v4 3/11/12; v6 quoted errors
    remain unchanged). Source Quench (v4 type 4, deprecated by RFC 6633) and
    Redirect (v4 type 5, link-scoped) remain policy-gated even when they quote
    a live untranslated session; their NAT reversal support remains intact.
    Zone mismatches and unresolved zones also receive ordinary arrival-to-egress
    policy judgment.
  - **#6472 — NAT64 (cross-family) ICMP error translation on the flowless
    arm:** the RFC 7915 §4.2/§5.2 translators in `nat64/translate.rs` were previously
    reachable only via `build_nat64_forwarded_frame` on the FLOW-BACKED path,
    which an ICMP error never enters — and the #5690 same-family builders
    decline a cross-family `original_src`, so PTB / Time-Exceeded /
    Dest-Unreachable toward a NAT64 session dropped fail-closed (MissingNeighbor
    on the pool address, NoRoute on the synthetic Pref64 destination) and
    PMTUD + traceroute were dead across the boundary despite the #2219 doc
    claim. The flowless arm now tries
    `nat64_icmp_error::try_translate_nat64_icmp_error` FIRST (before the
    #5690 reversal, NOT gated on `allow_embedded_icmp` — translating errors
    for the translator's OWN admitted sessions is core RFC 7915 behavior).
    `icmp_embed::nat64_match` classifies the direction with an RFC 792
    fail-closed consistency gate (the error's outer destination must equal
    the quote's source): an ICMPv4 error quoting the forward wire packet
    matches the installed v4 reverse companion and translates v4→v6 toward
    the client (outer src = Pref64 ∷ error-sender); an ICMPv6 error quoting
    the translated reply and addressed to the synthetic Pref64 destination
    matches the forward session and translates v6→v4 toward the server
    (outer src = the translator's pool address). The embedded quote's L4
    port/echo id is restored to the value the error receiver carries
    (`write_v4_to_v6_icmp_error_into` /
    `write_v6_to_v4_icmp_error_into`: v4→v6 the original client port,
    v6→v4 the translated pool port) — without the restore the error would
    be delivered but unassociable. The translated frame shares the
    extracted `queue_prebuilt_embedded_icmp_error` tail with the #5690 arm
    (HA/fabric finalizer, CoS classify with `flow_key = None`, prebuilt
    forward, never seeds a session).

  - **#11332 — input-filter denies are excluded from screens and SYN
    cookies:** before flood/scan screen processing or SYN-cookie ACK validation
    can run, the poll loop evaluates a side-effect-free verdict walk over the
    logical-interface input filter, including its PBR routing-instance term. A
    deny bypasses both stages and continues to the existing counted/logged
    filter enforcement site, so denied packets do not affect sketches or
    generate cookie SYN-ACK/RST replies and filter counters/logs still run once.
    Flowless packets use the same L3-only, ports-unknown match context as their
    ordinary filter path. Cells are `*_11332` in
    `tests_embedded_poll_filter.rs`.


  - **#10666 — NAT/NAT64 PMTUD is RELATED only on the quoted packet's
    actual arrival side:** the flowless error builders mark IPv4
    Fragmentation-Needed and IPv6 Packet-Too-Big errors as RELATED only when
    the resolved ingress zone matches the zone dictated by the quoted
    packet's direction: a forward quote expects the forward egress zone,
    while a reply quote expects the forward ingress zone. The same-family
    NAT matcher carries this normalized `related_expected_zone` on every
    match arm (`via_reply_key XOR is_reverse`), including as-is reverse-half
    reply quotes (#10671/#10929); NAT64 applies the same direction rule at
    the translation boundary. The queued policy gate skips reverse-zone
    policy only for that validated PMTUD disposition and only when resolution
    is `ForwardCandidate`; route, HA, and fabric dispositions remain
    authoritative. A wrong-zone error still follows zone policy (#9948). The
    #10286 path is type-scoped by #10684: v4 types 4/5 retain
    arrival-to-egress policy.
  - **#18174 — NAT'd Time Exceeded / Destination Unreachable are RELATED
    too (same-family):** #10666 admitted only NAT'd PMTUD, so every NAT'd
    Time Exceeded (each traceroute/mtr hop past an SNAT firewall) and every
    NAT'd Destination Unreachable (a UDP traceroute's final port
    unreachable) was matched, reversed and then default-denied on the
    reverse `wan -> lan` pair — live on loss and tcp as `POLICY_DENY
    src=<hop> dst=<LAN host>` for every hop, mtr showing `???` past hop 1.
    The same-family arm now applies ONE type set to translated and
    untranslated matches alike (`outer_is_related_path_error`: v4 3/11/12,
    v6 1-4) with the same direction-derived zone check. The builders are
    the same code for PMTUD and Time Exceeded, so the narrower NAT'd scope
    bought no safety; the per-session F-077 budget and the arrival-zone
    check bound both. The widening applies to FORWARD quotes only (the new
    `EmbeddedIcmpMatch::quoted_is_reply == false`: errors the session's far
    side sends back about the client's packets). A NAT'd REPLY-quote error
    keeps #10666's PMTUD-only scope: the outbound SNAT error (#6474 — the
    internal host originates it and the builder re-NATs it to the public
    identity) and its already-re-NAT'd fabric hand-off at the peer (#13772,
    where `outbound_snat` is deliberately false) remain a `lan -> wan`
    policy decision on the internal sender (#13649). A wrong-zone forgery (the retargeted
    `poll_descriptor_embedded_icmp_reversal_zone_policy_denies_9948`), a
    NAT'd Redirect, HAInactive and every non-ForwardCandidate disposition
    stay gated. A FabricRedirect is still adjudicated on the peer — and
    the peer could not match it at all: the redirecting node had already
    reversed the frame (outer dst = client, quote in pre-NAT form), the
    quote hit the forward session's CANONICAL reply alias in the
    forward-NAT arm (`reply_matches_forward_session`), and the #14665
    outer-destination gate expected `rewrite_src` (the SNAT address), so
    every split-RG SNAT error — traceroute AND PMTUD — declined to
    `NoMatch` at the LAN-RG owner. At FABRIC ingress only, a quote whose
    source equals the forward key's pre-NAT source now expects that source
    as the outer destination (`nat_match_v4.rs`/`nat_match_v6.rs`); the
    match is then a forward quote whose expected zone (the forward egress
    zone) equals the authenticated WAN stamp, and the RELATED rule admits
    it.
    **Split RGs, live (tcp, RG2 on node1):** two more defects the harness
    shape above could not see. (a) The WAN-RG owner's session for the probe
    is its own FABRIC-INGRESS row, whose reverse half production synthesis
    stores as a "fabric return" FabricRedirect stamped with the FORWARD
    ingress zone (`lan`); the embedded arm reused that cached redirect, so
    the LAN owner saw a `lan` arrival, failed the RELATED check and
    default-denied every hop `lan -> lan` (live: `POLICY_DENY src=<hop>
    dst=10.0.62.102 ingress_zone=lan egress_zone=lan` on fw1).
    `restamp_embedded_fabric_redirect` now re-stamps an embedded error's
    FabricRedirect with the zone it ACTUALLY arrived in (never on a fabric
    arrival). (b) Hop 1: the LAN owner hands transit to the WAN owner over
    the fabric, so it is the router, but the session-hit and session-miss
    Time Exceeded sites only covered `ForwardCandidate`; the fabric build
    refused the expiring probe (`fabric_redirect_build_failed`) and the peer
    skips the decrement on fabric ingress, so nobody answered. The poll
    tail now answers a non-fabric, non-injected FabricRedirect whose TTL /
    hop limit would expire with a local Time Exceeded (the flow-cache hit
    path already did, #3779), and both #7770 punt-seed sites skip the seed
    for such a packet so it leaves no session row behind (a punt seed emits
    no HA delta; the
    FabricRedirect twin of the #14643 ForwardCandidate rollback). #18562:
    the punt seed is worker-local, so the FIRST error of a new split flow
    usually lands on ANOTHER worker of the LAN owner (the fabric NIC hashes it
    independently of the LAN probe) before the WAN owner's HA delta is
    imported; that worker's table and the shared maps were empty, so it
    returned NoMatch and was default-denied `wan -> lan`. Each worker now
    mirrors its forward punt seeds into the node's read-only
    `PuntSeedDirectory` (`session/punt_seed_directory.rs`, maintained at the
    table's `insert_record` / `remove_entry` / in-place-rewrite / `Drop`
    choke points; sharded, O(1) amortized, never blocks a worker), and the session-fallback arm consults it last, only for a
    fabric-ingress FORWARD quote (`icmp_embed::punt_seed_forward_quote_match`);
    every RELATED gate applies unchanged. Cells:
    `split_rg_first_error_on_another_worker_reaches_lan_host_18174`
    (un-ignored), `cross_worker_punt_seed_never_matches_off_fabric_18562`,
    and the lifecycle cells in `session/punt_seed_directory_18562_tests.rs`.
    The #18174 cells:
    `split_rg_live_shape_time_exceeded_reaches_lan_host_18174` (node1's own
    LAN-created row, node0's fabric-ingress row, both via the poll path),
    `split_rg_after_establishment_synced_import_reaches_lan_host_18174`
    (node1 holds the row only as an HA import through
    `synthesized_synced_reverse_entry` + `WorkerCommand::UpsertSynced`), and
    `split_rg_hop_one_time_exceeded_is_answered_by_lan_owner_18174`. NAT64
    (cross-family) RELATED admission was unchanged by #18174 and is widened
    under #18557 below.
    Cells: `tests_mtr_icmp_errors_18174.rs` (real ICMP-echo and UDP probes
    through the poll path, v4+v6, SNAT and non-NAT, single node and the
    split-RG fabric chain across both nodes) and
    `poll_descriptor_snat_time_exceeded_admitted_as_related_18174`.
  - **#18557 — NAT64 Time Exceeded / Destination Unreachable are RELATED
    from the expected zone:** the cross-family v4→v6 and v6→v4 arms now use
    `outer_is_related_path_error` (v4 types 3/11/12; v6 types 1–4) after
    validating arrival against the quoted session's direction-derived
    forward egress/ingress zone. Thus translator-side hop errors are delivered
    under default deny in both directions; a wrong-zone arrival still reaches
    queued zone policy and is denied under default deny (#9948). The
    #14123/#14316 policy-source and original-type cells are retargeted to
    wrong-zone arrivals, so they continue exercising the queued policy gate
    and retain mutation kills. Focused poll cells are
    `poll_descriptor_nat64_icmp_error_*_related_18557` in
    `tests_embedded_poll_filter.rs`.
  - **#9528 — both ICMP-error arms run AFTER the interface input filter and
    the PBR verdict:** each arm `continue`s with the descriptor consumed, and
    each used to run ahead of a gate below it. The #6472 arm ran before the
    input filter, and both ran before `ingress_route_table_override`. So an
    `input` `discard` did not drop a translated error, a `then {
    routing-instance X; discard; }` term could not drop either arm's error,
    and neither term's counter advanced. The flowless `else` arm now builds
    the L3 context, evaluates the non-PBR input filter, then evaluates the PBR
    verdict (`Drop` recycles the frame), and only then tries the #6472 and
    #5690 arms. Both evaluators are HOISTED, not duplicated: the flowless
    transit enforcement below consumes the same `route_table_override`, so
    every term counts once. A non-drop steer is not applied to an error an arm
    queues, which goes to the quoted session's owner (the #6835
    association-hit reasoning). Cells are `*_9528` in
    `tests_embedded_poll_filter.rs`, driven through `poll_binding` with a
    no-filter control each.
  - **#9162 — the embedded-ICMP reply key carries the ROUTING DOMAIN:**
    `icmp_embed::parse::embedded_reply_key` hardcoded `routing_domain: 0`,
    justified by the domain-agnostic convention in `session/key.rs`. THE
    CITATION WAS THE DEFECT: that convention governs the keys an INSTALLED
    session is INDEXED under (`reverse_wire_key` / `reverse_canonical_key`),
    whose probes `reverse_match_key` zeroes to match — it says nothing about a
    key a caller builds and hands to a lookup, which is all
    `embedded_reply_key` produces. #9271 settled the same distinction on the
    install side (the NAT64 reverse companion now carries the forward flow's
    domain); this is its lookup side, and the two must move together.
    Consequences that were live at `483badf39`:
      * **NAT64, both directions, dead in any routing instance.**
        `nat64_match.rs` resolves an INSTALLED session half through
        `lookup_session_across_scopes`, whose four probes (`key_to_handle`,
        `forward_wire_index`, and the two shared maps) are every one
        domain-PRESERVING, and it has no second, domain-agnostic arm. The
        v6→v4 arm (which resolves the forward session, domain-stamped since
        #7160) had been dead since #7160; the v4→v6 arm was correct only
        because the companion was ALSO installed at 0, and #9271 ended that
        accident. `forwards == 0` means the error is DROPPED, so PMTUD and
        traceroute across the NAT64 boundary were dead both ways in a VRF.
      * **The same-family #6474 outbound-SNAT arm** silently disabled in a
        routing instance: the quote's reply key IS the forward session's
        primary key there, so a domain-0 probe missed and the #5690 identity
        reversal put the INTERNAL (pre-NAT) source on the wire instead.
    The fix threads the caller's domain in.
    `nat64_match.rs` now derives it with `ingress_routing_domain` the way
    `nat_match_v4.rs` / `nat_match_v6.rs` already did — that file previously
    contained ZERO `routing_domain` references while both siblings carried
    one, which was the issue's own positive control. Ordinary reverse-session admission compares each candidate's forward egress routing domain with the reply's arriving domain (`#11298`), so A-ingress/B-egress replies match in B without treating domain 0 as a wildcard. Same-family embedded quotes instead use tuple-only lookup: they rewrite a quoted packet without installing a session, and an off-path router may send the error from another routing domain. The NAT64 companion arm remains an exact installed-session lookup: there is deliberately NO domain-0 retry there, which would name the DEFAULT instance rather than perform a domain-agnostic search. An error that does not match the installed session in its arrival domain declines to ordinary flowless enforcement, exactly as before the stamp existed.

- **#11361 — mixed-zero shared NAT replies need a unique owner, not a colliding
  alias.** The shared NAT map keeps translated reverse aliases in their forward
  session's routing domain and uses a bounded ambiguity index for neutral wire
  owners and alias collisions. Mixed-zero wire replies recover only when the index
  proves one owner. Translated aliases retain their owner's actual domain,
  including domain 0; they are not additionally normalized to domain 0. A nonzero-
  domain PRE-NAT reply may use the stored domain-zero canonical alias only when
  its translated-wire owner is unique and the canonical tuple has no displacement
  or conflicting wire-owner history. Every ordinary reverse-session candidate
  still passes the #11298 forward-egress-domain admission; A→0 and 0→A resolve
  only when the candidate's egress domain equals the reply domain. Ambiguous or
  saturated ownership fails closed. The existing tuple-only embedded-ICMP quote
  admission is unchanged.
- **#15104 — the ambiguity bound is a LIVE bound, not a lifetime latch.**
  `SharedNatAmbiguityIndex` computes saturation from its live size and
  maintains a per-alias owner multiset: `remove_shared_session_if` calls
  `forget_owner` for the removed forward entry's wire and canonical
  aliases, dropping the record only when no surviving forward entry maps
  to it (a sole survivor of a displaced alias is restored to unique).
  A live population at 16,384 keys still fails closed, and recovers once
  removals drop it below the bound — no helper restart. Live size and
  saturation for both indexes ride `ProcessStatus` as
  `shared_{nat,wire}_ambiguity_{keys,saturated}` /
  `xpf_userspace_shared_{nat,wire}_ambiguity_{keys,saturated}`.
- **#16564 — saturation-era aliases are backfilled, not stranded.** A
  publish that arrives while the index is saturated records its owner in
  `owners` but gets no alias record; pre-fix it stayed unresolvable for
  its whole lifetime. The index now keeps a bounded FIFO (16,384) of
  such unrecorded `(alias, owner)` claims and drains it, in arrival
  order, into alias capacity freed by `forget_owner`; multi-owner
  claims drain as ambiguous (`None`), never as unique. (The sibling
  wire-roster latch was separately made live by #16561.)
- `frame/` — packet parsing (L2 / L3 / L4), checksum helpers, TCP MSS
  clamp. Unit tests were relocated out of `frame/mod.rs` in #1046 Phase 1 and
  split into per-concern `frame/tests_*.rs` modules.
  `headers.rs` holds the consolidated outer-header serializers (#1440).
  The Ethernet writers emit an 802.1Q/802.1ad tag on tag *presence*
  via `TxVlanTag` (#2149), not `vlan_id > 0`: a tag is serialized when
  the VID is non-zero OR the PCP/DEI bits are set, so an 802.1p
  priority-tagged VLAN-0 frame (real tag, VID 0, PCP != 0) keeps its
  priority instead of collapsing to untagged. The reflected
  local-origin ICMP error path (`icmp.rs`) carries the inbound TCI
  (PCP + DEI + VID) and TPID through verbatim, so a priority-tagged or
  802.1ad-tagged inbound packet is reflected with its tag intact;
  untagged ingress still falls back to the egress interface's
  configured VID. The egress *config-driven* builders (forwarding,
  GRE/WG outer, TSO) still take a bare VID where VID 0 == untagged is
  the intended semantic (no PCP source on those paths) — `From<u16>`
  reproduces the legacy bytes exactly.
- `umem/` — UMEM memory region: `MmapArea` (raw `mmap`) and the
  `WorkerUmem` / `WorkerUmemPool` per-queue handle + free-frame pool.
  Frames are 4 KB (`UMEM_FRAME_SIZE = 4096`); index is `addr >> 12`.
  #6436 moved the per-binding runtime-state cluster out to
  `binding_state/`; `umem/` is now only the memory region.
- `binding_state/` — `BindingLiveState` per-binding atomics cluster
  (#6436): ring state + forwarding/session/screen/NAT counters,
  cacheline-isolated owner/peer telemetry profiles, the cross-worker
  redirect TX inbox (bounded lock-free MPSC + linearizable admission
  counter + `PendingTxAdmission` RAII token), the latency-histogram
  primitives (`bucket_index_for_ns` + wire-contract bucket counts),
  the HA session-delta RPC-fallback buffer with its #5290
  loss-of-sync latch, and the snapshot/debug-state renderers.
- `tx/` — TX ring management, batched enqueue, TSO segmentation
  (`tx/tcp_segmentation.rs` after PR #1199), per-binding TX counters.
  - `tx/dispatch/` — the per-tick forwarding dispatcher
    (`enqueue_pending_forwards`). **Recycle-on-every-path invariant
    (#2208):** the ingress descriptor is read directly from ingress
    UMEM (the RX ring already released it), so `recycle_ingress_frame`
    — pushing `source_offset` to `pending_fill_frames` → the fill ring
    — is the SOLE path that returns the frame to circulation. Every
    per-request exit MUST recycle exactly once: the loop finalizer does
    this (`if !retained_source_frame`), and `retained_source_frame` is
    true ONLY on the in-place-rewrite branch (where the descriptor IS
    the TX frame and is recycled by `PreparedTxRecycle::fill_on_slot`
    on completion). Exception/build-failure branches must FALL THROUGH
    to the finalizer, never `continue` past it — a bare `continue`
    leaks the descriptor (per-packet UMEM-pool drain → worker stall
    under TX congestion). The two enqueue-failure sites also set
    `build_failed=true; fallback_to_slow_path=true` so the finalizer's
    `handle_forward_build_failure` offers the frame to the slow path unless
    its routing decision carries a non-default table stamp. #11326 terminally
    drops such stamped ForwardCandidate fallbacks before the TUN: the kernel
    would see the TUN as iif and lose the FBF/next-table/l3mdev identity.
    The same shared reinject boundary drops stamped NoRoute decisions and
    every non-tunnel MissingNeighbor copy on ordinary link-layer interfaces,
    including an unstamped MAIN-table decision admitted on q0. Native
    MissingNeighbor frames on ordinary interfaces stay in `pending_neigh`;
    GRE-decapped frames retain the existing probe/resolver and retransmission
    recovery. **Exception (#19213):** an unstamped MAIN-table
    (`install_table_domain == 0`) MissingNeighbor whose post-NAT destination
    resolves directly in the default MAIN table (`inet.0` / `inet6.0`, with no
    `next-table` / `leak_rules` handoff and no non-MAIN routing instance) to an
    egress in `ForwardingState.lladdrless_egress` (an IPsec `xfrmi`,
    `ARPHRD_NONE`) bypasses `pending_neigh` buffering/suppression, enforces
    egress output firewall filters, TTL=1 / `#14642` expiry, `#9950` fragment
    overlap, session/zone/NAT/RST-invalidation accounting, and TCP MSS clamping
    (`all-tcp` / `gre-in`), and is admitted on `Adjudicated` q0 so outbound
    plaintext reaches the kernel XFRM stack. Table-stamped VRF/FBF and
    default-instance `next-table` `lladdrless_egress` decisions still drop
    fail-closed as `slow_path_ingress_identity_lost` with zero session seeding.
    Tunnel-marked frames remain
    fail-closed at the existing tunnel-encapsulation gate. Unstamped MAIN
    NoRoute and ForwardCandidate fallbacks still use delegated q1, which
    remains unmarked and is dropped by the armed forward fence. The two oversized sites set
    `build_failed=true` only (the frame is undeliverable — drop-and-recycle,
    no reinject).
    **Egress-MTU PTB (#2301):** for a forwarded frame the TCP-segmentation
    path did NOT handle (non-TCP, TCP seg-miss, non-segmentable TCP) the
    dispatcher makes an egress-MTU decision (`icmp_ptb.rs`,
    `forwarded_egress_mtu_decision`) BEFORE building the oversized frame.
    The decision sizes off the IP-DECLARED L3 datagram length (IPv4
    `total_len` / IPv6 `40 + payload_len`, each clamped to the buffer) —
    the SAME length authority the PTB builders quote — NOT the raw AF_XDP
    buffer length, so ethernet padding / trailing bytes never mis-fire or
    mis-size a PTB (#2783); an unparseable/truncated IP header fails open
    to forward. When that declared length exceeds the egress MTU and the
    sender forbade fragmentation (IPv4 DF) or it is IPv6, it generates an
    ICMP
    Frag-Needed (v4 type 3 code 4, next-hop MTU per RFC 1191) / Packet
    Too Big (v6 type 2, MTU per RFC 4443) back out the ingress interface
    and drops the oversized original (`mtu_signalled` keeps
    `retained_source_frame` false → the finalizer recycles the ingress
    descriptor; a suppressed/unbuildable reply is the fail-closed silent
    drop). The reply is built inside the `target_binding` borrow and
    enqueued onto `ingress_binding` once that borrow ends.
    For a plain forward the effective MTU is the minimum of the nonzero
    egress-interface MTU and the selected FIB route's optional RTAX_MTU;
    absent/zero route MTU adds no constraint. Tunnel MTUs stay in separate
    domains: the overlay route MTU constrains the inner packet, while the
    route to a GRE/WireGuard outer endpoint is combined with the physical
    interface MTU before encapsulation overhead/padding is converted into
    an inner budget. The inner route bound also caps tunnel TCP segments;
    PTB and encapsulation/drop guards use the same selected-route resolutions.
    **Post-transform PMTUD (#2330):** the #2301 decision above compares the
    SOURCE frame against the egress MTU, which is correct ONLY for a
    size-preserving plain forward. For the size-CHANGING paths (NAT64,
    native GRE, WireGuard) the on-wire frame grows (encap) or its header
    shrinks/grows (NAT64), so a source-vs-egress comparison is wrong and
    #2301 skipped them entirely — leaving the inner source with NO PMTUD
    signal (a silent blackhole). #2330 derives the INNER-source MTU (the
    largest inner IP packet whose TRANSFORMED frame fits the
    egress/transport MTU) from the #2300/#2331 SSOT helpers
    (`post_transform_inner_mtu` → `native_gre_inner_mtu` for GRE,
    `wg::mss::wg_inner_mtu` for WireGuard, the v6↔v4 ±20 header delta for
    NAT64) and runs the SAME `forwarded_egress_mtu_decision` + builders
    against the inner `source_frame` (which IS the pre-encap / pre-translate
    inner packet, with `meta.addr_family` the inner family). The generated
    PTB carries the INNER MTU and routes through `classify_generated_reply`
    (#2328) at the finalizer, identically to the plain path. This CLOSES the
    PTB signal #2331 deferred: an oversized GRE/WG inner now yields a
    Frag-Needed/PTB instead of a silent `GRE_ENCAP_DF_OVERSIZE_DROPS` /
    `encap_mtu_drops` — and because `mtu_signalled` skips the build entirely,
    there is no double-drop/double-count with those encap guards (a non-DF
    IPv4 inner gets no PTB: it is `ForwardOversizeNoDf`, and the encap guard
    remains the backstop; see that variant). `mtu == 0` (no MTU resolvable /
    unknown tunnel kind) fails open to `Forward`.
    **Per-peer WG underlay (#2845):** for WireGuard the underlay MTU is
    NOT one-per-interface — different peers of one wg endpoint can have
    different endpoints / transport routes / underlay MTUs. `post_transform_inner_mtu`
    threads the pre-encap inner destination to `frame::wg_selected_peer_outer`,
    which selects the SAME peer as the encap path (`engine.peer_for_dest` —
    AllowedIPs LPM on the inner destination) and resolves that peer's physical
    underlay route. The pad-aware WG inner-MTU calculation therefore matches
    the underlay the encap guard will actually admit the packet onto. When the
    inner destination is unavailable, no live engine is present, or no peer
    covers it, selection falls back to the first peer with an endpoint (the
    pre-#2845 per-interface behaviour — byte-identical when all peers share
    one underlay). A covering peer with NO endpoint resolves to the
    conservative logical-ifindex MTU rather than borrowing a different peer's
    underlay.
- `icmp_ptb.rs` — #2301 PMTUD error generators for the generic
  forwarder: the egress-MTU decision plus the ICMPv4 Frag-Needed /
  ICMPv6 Packet-Too-Big builders (MTU in the body). Mirrors
  `icmp.rs`'s reflected-error shape (L2 reflect + ingress-sourced outer
  IP + quoted inbound packet) but sets the MTU field; reuses the shared
  header/checksum helpers and the RFC error-suppression gate
  (`reject_icmp_reply_suppressed`, `is_non_first_fragment`,
  `dest_is_multicast_or_broadcast`). Kept separate from `icmp.rs` so the
  diff stays additive. #2314: the PTB gate (`ptb_reply_suppressed`) now
  also drops PTBs triggered by a multicast/broadcast-destined datagram
  (RFC 1812 §4.3.2.7 / RFC 4443 §2.4(e)), sharing the
  `dest_is_multicast_or_broadcast` predicate (`frame/inspect.rs`) with
  `icmp.rs`'s `can_generate_icmp_error_reply` so the PTB, reject, and
  Time Exceeded paths agree on the L3 destination test. #2325: the same
  gate now also drops PTBs triggered by a datagram delivered as a
  link-layer (L2) broadcast/multicast frame, giving the PTB path the same
  L2+L3 suppression the reject / Time-Exceeded path already had — both
  call the shared `l2_dst_is_group_or_broadcast` predicate
  (`frame/inspect.rs`, the IEEE I/G group bit on the destination MAC's
  first octet; all-FF broadcast is a group address). #2367: the gate now
  also drops PTBs triggered by a datagram whose IP SOURCE is not a single
  unicast host (unspecified, loopback, multicast, or — for IPv4 —
  broadcast). The PTB is addressed to the trigger's source, so a forbidden
  source would emit spoofable ICMP backscatter; this is the L3-SOURCE half
  of RFC 1812 §4.3.2.7 / RFC 4443 §2.4(e). Both `ptb_reply_suppressed` and
  `can_generate_icmp_error_reply` now call the shared
  `source_is_invalid_for_icmp_error` predicate (`frame/inspect.rs`), so the
  PTB, reject, and Time-Exceeded paths apply ONE bad-source set (the
  reject gate's inlined source check was refactored to call it, closing
  the forkable per-error-type suppression contract). No new counter: a
  suppressed PTB is folded into the existing fail-closed silent-drop path
  (the oversized original is still dropped via `mtu_signalled`). #2328: a
  PTB that IS generated is now classified by its OWN egress 5-tuple through
  the shared `classify_generated_reply` (`tx/cos_classify.rs`) before the
  enqueue in `tx/dispatch/mod.rs`, exactly like the ICMP/ICMPv6 Time
  Exceeded (#2238), policy-`reject`, and SYN-cookie generators — so an
  output firewall filter `discard`/`reject` / CoS forwarding-class / DSCP
  rewrite keyed on the generated ICMP fires, and the resulting
  `cos_queue_id`/`dscp_rewrite` drive the PTB TxRequest (pre-#2328 it was
  `None`/`None`). An output-filter drop lands on `ptb_output_filter_drops`;
  a parse failure of the built bytes fails CLOSED on
  `generated_reply_classify_parse_errors` (§6.2), never leaking the PTB
  past an output `discard`. #2411: the gate now ALSO drops ICMP errors
  (reject, Time-Exceeded, and PTB) triggered by an IPv4 datagram destined
  to a *subnet-directed* broadcast — the all-ones host of a configured
  connected prefix, e.g. `10.0.1.255` for a connected `10.0.1.0/24`. RFC
  1812 §4.3.2.7 forbids originating an ICMP error to any broadcast,
  directed broadcasts included; but a directed broadcast is a plain
  unicast to the limited-broadcast (`255.255.255.255`) / multicast tests,
  so recognizing it needs the configured subnet MASK. The new shared
  `dest_is_directed_broadcast` predicate (`frame/inspect.rs`) reuses the
  forwarding state's connected-route table (`connected_v4`, the SAME rows
  the FIB lookup scans — no new infrastructure) and suppresses when the
  destination equals `network | !mask` of a connected prefix shorter than
  /31 (a /31 has no broadcast per RFC 3021 and a /32's all-ones host is
  the host itself, so both are skipped to avoid mis-suppressing a
  legitimate unicast). `can_generate_icmp_error_reply` and
  `ptb_reply_suppressed` both take `&ForwardingState` and call it (v4-only
  — IPv6 has no broadcast), so the reject, Time-Exceeded, and PTB paths
  apply ONE directed-broadcast gate. The lookup is a COLD-path scan: it
  runs only when an ICMP error is about to be generated, never on the
  per-packet fast path. No new counter — a suppressed error folds into
  the existing fail-closed silent drop.
  #2487: the SOURCE-side sibling of #2411. A locally generated ICMP error
  is addressed TO the trigger packet's source, so a *subnet-directed
  broadcast* SOURCE (the all-ones host of a connected prefix, e.g.
  `10.0.1.255` for `10.0.1.0/24`) produces an error emitted to that
  directed broadcast — delivered to every host on the segment
  (Smurf-style amplification / backscatter). The limited-broadcast test
  in `source_is_invalid_for_icmp_error` (`is_broadcast()`) only catches
  `255.255.255.255`; a subnet-directed broadcast is a plain unicast to it
  and needs the configured subnet MASK. The new shared
  `src_is_directed_broadcast` predicate (`frame/inspect.rs`) reuses the
  SAME `connected_v4` scan (extracted into the shared
  `v4_addr_is_directed_broadcast` helper that `dest_is_directed_broadcast`
  also now calls) and the SAME `/31`/`/32` prefix-length guards. The IPv4
  arms of `can_generate_icmp_error_reply` and `ptb_reply_suppressed` call
  it alongside the existing source check (v4-only — IPv6 has no
  broadcast), so the reject, Time-Exceeded, and PTB paths apply ONE
  bad-source set covering both the limited and directed broadcast. Same
  cold-path scan, no new counter, fail-closed silent drop.
  #11438: non-first-fragment suppression is IPv4-only. IPv6 routers may
  generate a PTB for an oversized non-first fragment; the builder quotes its
  bytes as-is (including the Fragment header) and does not interpret fragment
  payload as a transport header. The PTB test pins the 1500-byte fragment on a
  1400-MTU egress plus the 1280-byte boundary.
  #2472: AFTER the RFC suppression + output-classification gates, all three
  locally-generated error reasons (Time Exceeded, PTB/Frag-Needed, and
  policy/filter `reject`) now also pass through a per-reason token-bucket
  RATE LIMITER (`icmp_ratelimit.rs`). Without it, a flood of TTL-1 packets,
  oversized-DF packets, or rejected flows (or a routing loop) made the box
  emit one generated error PER trigger packet, unbounded — a CPU/TX
  amplification sink and a reflection vector (the errors are addressed to the
  trigger's source, which an attacker can spoof). The bucket is
  GLOBAL-PER-REASON (no per-source / per-destination map → no
  attacker-driven state growth), modelled on Linux's `net.ipv4.icmp_msgs_per_sec`
  (a global per-host burst). Each reason has its OWN bucket so a TTL-exceeded
  flood cannot starve PTB or reject (per-reason isolation). Defaults:
  `DEFAULT_RATE_PER_SEC = 1000` tokens/s refill + `DEFAULT_BURST = 1000`
  capacity, PER reason (compile-time; a rate of 0 disables the limiter). The
  check is a single CAS loop over ONE atomic word — a GCRA (Generic Cell Rate
  Algorithm) theoretical-arrival-time, the same single-TAT pattern used by
  `event_stream/producer.rs` — on the cold generated-error path only, never per
  forwarded packet, no allocation. #2955: the limiter previously split its state
  into TWO atomics (a millitoken count + a last-refill timestamp) and CAS-
  committed only the token count, publishing the timestamp as a SEPARATE relaxed
  store. Under multi-worker contention two workers could read the new (lower)
  token count with the stale OLD timestamp and credit the same refill interval
  twice (double-credit), or both observe the first-use (`last_ns == 0`) branch
  and each refill to full burst — OVER-ADMITTING generated errors past the
  configured rate (a DoS-boundary weakening) and corrupting the
  `*_rate_limited_total` counters. Collapsing the state into the single GCRA word
  makes refill and consume commit together in ONE compare-exchange, so the
  admitted rate is hard-capped regardless of interleaving. On bucket-empty the generated reply is DROPPED (the TTL/reject
  paths fail-closed to the silent drop they already perform; the PTB path
  still drops the oversized original via `mtu_signalled`, so it never falls
  through to forward the MTU-violating frame) and a per-reason observable
  counter is bumped — surfaced via the coordinator status as
  `xpf_userspace_time_exceeded_rate_limited_total`,
  `xpf_userspace_packet_too_big_rate_limited_total`, and
  `xpf_userspace_reject_rate_limited_total`. The pre-existing SYN-cookie
  TX-frame budget gate on the reject path STAYS: it is queue protection (it
  keeps the reply ring from starving transit TX), a separate concern from the
  per-reason rate cap. Wired at the three generation sites:
  `icmp::build_local_time_exceeded_request`, the PTB build in
  `tx/dispatch/mod.rs`, and `poll_descriptor::reject_reply::enqueue_reject_reply`
  (covering both policy and filter reject — a single emit path).
- `cos/` — Class-of-Service scheduler: token-bucket admission, MQFQ
  active-bucket selection, fair-share lease (#1229 Phase 6 v8). See
  `docs/per-5-tuple/state.md` for the architectural ceiling.
- `forwarding/` — FIB lookup, next-hop selection, VLAN/GRE encap.
- `event_emit.rs` — fixed-size, non-blocking RT_FLOW event producers
  for userspace policy-deny, screen-drop, logged PBR filter hits, and
  non-PBR input/output/lo0 filter logs. Output filter-log identity is
  carried through live TX selection and cached forwarding so flow-cache
  hits emit the same compiled filter/term/action metadata as live paths.
  Terminal output `discard`/`reject` terms are carried in the TX selection
  descriptor and drop before enqueue; filter-log deny records must not
  describe traffic that still forwards.
  **RT_FLOW reject truthfulness (#3615):** a policy/filter `then reject`
  synthesizes an active TCP RST / ICMP unreachable, but that reply can
  fail-close AFTER the action is decided (TX-frame budget, reject token
  bucket empty, unparseable built frame, or an egress output-filter drop of
  the reflected reply). The deny/reject reply is therefore enqueued FIRST —
  `poll_descriptor::reject_reply::deny_reply_and_emit` (policy) and
  `poll_descriptor::filter::filter_terminal` (input/lo0 filter) — and its
  ACTUAL outcome is threaded into `emit_policy_deny_event` /
  `emit_filter_log_event`, which downgrade the RT_FLOW action REJECT→DENY
  when the reply was suppressed so the forensic log never claims an active
  reject that was not sent. Reply-free paths (flowless fragments, the
  PBR/output-filter forward path — #3608's silent-drop domain — and
  cached-log replay) pass `reject_reply_enqueued = false`. Suppression is
  also counted per SOURCE for explicit policy/filter rejects:
  `policy_reject_reply_budget_drops` /
  `policy_reject_output_filter_drops` / `policy_reject_rate_limit_drops`
  (policy) vs `filter_reject_reply_budget_drops` /
  `filter_reject_output_filter_drops` / `filter_reject_rate_limit_drops`
  (filter); the parse-error leg `generated_reply_classify_parse_errors`
  stays source-neutral (shared by every generated-reply type). The rate-limit
  split (#3661) attributes explicit policy/filter reject drops to their source
  at the consume site; session-miss resets have no source label. #3618 made
  the reject rate-limit budget PER INGRESS (from) ZONE: one
  per-source-fair `ZoneLimiter` per configured zone in
  `ForwardingState::reject_buckets` (#9901 F-074), resolved from the ingress
  interface's zone. A process-global `REJECT_FALLBACK_LIMITER` for an
  unzoned/unknown zone — so a rejected-flow flood in one zone no longer starves
  reject generation in another (and, within a zone, one source no longer
  starves another). The observable aggregate `reject_rate_limited_total`
  stays a SINGLE atomic bumped on any limiter denial. The policy/filter
  source split covers explicit `reject` paths only; zone `tcp-rst` session-miss
  resets also count in the aggregate but have no source attribution, so the
  source-specific sum may be lower. #5856 extended the SAME per-zone split
  to the TimeExceeded and PacketTooBig reasons (`ForwardingState::
  time_exceeded_buckets` / `packet_too_big_buckets`, resolved from
  `ingress_ident.ifindex`), so a TTL=1/hop-limit=1 or oversized-DF flood in one
  zone no longer suppresses traceroute / PMTUD replies in another; their
  aggregates (`{time_exceeded,packet_too_big}_rate_limited_total`) are likewise
  single atoms bumped per-zone. See `docs/generated-reply-rate-limit.md`.
  DSCP-matched input/output filters
  are intentionally not flow-cached because DSCP is packet metadata, not
  part of the session cache key; session hits re-evaluate DSCP-sensitive
  input filters per packet.

  **Logical tunnel ingress DSCP (#11809):** the shared GRE, WireGuard, and
  IPsec decap builder stamps `UserspaceDpMeta::dscp` from the inner IP DS field
  after the RFC 6040 ECN combine (`ToS` / Traffic Class shifted right by two),
  so behavior-aggregate CoS classification follows the inner codepoint rather
  than the outer tunnel DSCP.

  **Interface INPUT filter `then count` on cache hits (#3777/#14121):** the
  output/TX `then count` handles have been replayed on every flow-cache hit
  since #2573 (`tx_selection.filter_counters`); the INPUT side now mirrors
  that via `RewriteDescriptor::input_filter_counters`, captured once at seed
  by `evaluate_interface_input_filter_counters_cached` and replayed in
  `flow_cache_hit.rs`. A matched routing-instance (PBR) term's counter and
  `then log` are captured at seed (#14121) — the routing evaluator never
  runs on a cache hit, so excluding them reported only the first packet —
  and the captured set is deduped against `tx_selection.filter_counters`
  (`retain_absent_from`) so a count-plus-forwarding-class input term the cos
  TX-selection rebuild already folded in is not recorded twice. Cached
  PBR logs replay with the `Pbr` source (#17038): the seed capture and the
  uncached static hit share the single `established_input_filter_log`
  derivation, which freezes the source into `CachedInputFilterLog`, so a
  PBR-steered flow's `then log` reason byte no longer flips with cache
  residency; the cold packet also keeps `Pbr`.

  **Short-lived flow-backed deny caching (#11073):** `PolicyDenied` and
  `DiscardRoute` decisions are cached only for UDP and established TCP ACK
  traffic. Entries expire after one second and require matching config/FIB
  generations, RG epoch/lease, and scheduler lease. Policy-deny hits replay the
  policy hit counter, accepted INPUT `then count` / `then log`, RT_FLOW event,
  and exception accounting; an explicit `reject` reports REJECT only when its
  reply was actually enqueued. `DiscardRoute` stays a silent route drop;
  `RejectRoute` emits an ICMPv4/ICMPv6 Destination Unreachable through the
  shared generated-reject suppression, output-classification, TX-budget, and
  per-zone rate-limit gates, including for flowless and TCP packets.
  Transient `NoRoute` / `MissingNeighbor` dispositions, flowless packets,
  control traffic, and flows with DSCP- or per-packet-L4-sensitive INPUT
  filters remain uncached.

  **Per-packet CoS BA queue and LP rewrite on cache hits (#3778/#11430/#11679):** DSCP /
  IEEE 802.1p behavior-aggregate classifiers select each packet's egress queue
  and classifier-assigned loss priority; the flow-cache key excludes DSCP/PCP.
  `ba_reclassify` refreshes the queue and `(queue, loss-priority)` rewrite when
  no filter (input or output) forwarding class pins the queue. A filter-pinned
  queue stays fixed; the separate `cos_lp_reclassify` flag refreshes only the
  packet-dependent ingress LP rewrite when that queue has a rewrite entry.
  #14636: a filter-selected class also keys that rewrite (filter class, then
  BA class, then the pinned queue); the cached descriptor stores the filter
  class's global queue id so cache hits resolve the same entry.
  Rewrite precedence is policer, filter, fresh CoS, then the seed CoS result;
  a fresh `None` also replaces a stale seed rewrite. Direct fixed-size
  code-point tables and a bitmap of the final materialized queue set preserve
  allocation-free, no-scan cache-hit selection, including default-queue
  fallback and queue id 255. Dynamic classifier reads remain flag-gated.
  #11787: an explicit filter forwarding-class with no materialized queue
  resolves to the interface default and remains pinned, rather than falling
  through to a lower-precedence BA classifier. The miss increments the internal
  `FILTER_FORWARDING_CLASS_FALLBACKS_TOTAL` counter, which is not yet exported
  through ProcessStatus or Prometheus.
  Consumed ingress classifier bindings validate DSCP, 802.1p, and inet-
  precedence domains even when their logical unit is not admitted as egress
  CoS; unbound classifier entries are not consumed. Logical-unit rows sharing
  an ifindex must carry identical classifier bindings, while known base rows
  (`is_unit == Some(false)`) are excluded from that conflict check.
  `txn_flow_cache_hit_reclassifies_ba_dscp_per_packet_3778` pins the DSCP queue
  arm; `txn_flow_cache_hit_reclassifies_ba_pcp_per_packet_4422` pins the PCP
  queue arm; `txn_flow_cache_hit_reclassifies_ba_queue_and_lp_rewrite_per_packet_11430`
  covers BE/EF transitions, all four queue/LP cells, and filter rewrite precedence.
  `cached_filter_pinned_queue_refreshes_ingress_lp_rewrite_11679` exercises
  `stage_flow_cache_hit` with an injected cached descriptor; it asserts the
  staged `PreparedTxRequest` queue and DSCP rewrite plus frame presence, not wire
  bytes. It covers both DSCP transition orders, VLAN-specific bindings,
  default-queue filter fallback, and queue clamping with LP rewrite. Snapshot
  binding add/remove is omitted: `pkg/dataplane/userspace/manager_compile.go:1176-1177`
  bumps snapshot generations, and `userspace-dp/src/afxdp/flow_cache.rs:1171-1179`
  evicts cached entries on generation mismatch.
  **TTL/hop-limit precedes egress accounting on cache hits (#3779):** the
  cache-hit path used to run the output `then count` replay, the policy hit
  counter, the three-color policers, the filter logs, and the terminal drop
  BEFORE the TTL/hop-limit check, so a TTL=1 packet on a red-policer or
  terminal-output-drop cached flow was dropped/charged with NO ICMP Time
  Exceeded (and every expiring packet charged counters/logs for traffic that
  never egressed). The check is now hoisted to the TOP of the hit path (for
  `ForwardCandidate`/`FabricRedirect` dispositions), matching the session-hit /
  session-miss slow paths: a would-expire packet becomes a Time Exceeded reply,
  or — when TE is suppressed (ICMP-of-ICMP, rate limited, output-filter drop of
  the reply) — is dropped, in BOTH cases before any egress counter/policer/log
  moves. `observed_bytes`/active-epoch stamping in `lookup_counted` still counts
  the packet as SEEN (deliberate — it is flow-activity telemetry, not
  forwarded-byte accounting). #3779 pinned this ordering for the output
  `then count` counter;
  `txn_flow_cache_hit_ttl_expired_does_not_charge_three_color_policer_4422`
  (#4422) pins the THREE-COLOR POLICER interaction directly: a TTL=1 cache-hit
  packet leaves the egress output filter's policer green count unchanged, while
  a following live hit increments it once — proving the TTL check precedes
  `apply_cached_three_color_policers`, so an expired packet never drains a token
  bucket meant for real traffic.
  **Cached filter-log replay is seed-captured (first-packet term, #4423 M7):**
  `emit_cached_input_filter_log` / `emit_cached_output_filter_log` replay the
  single `FilterLogMatch` (`cached_descriptor.input_filter_log` /
  `tx_selection.filter_log`) frozen when the flow was cached from its SEED
  packet, so every hit logs the seed's matched `then log` term. This is a
  deliberate caching approximation limited to filter-log term selection: the
  BA queue and CoS rewrite are re-resolved per packet (#3778/#11430 above), but a
  filter whose `then log` term selection turns on a per-packet field (DSCP) logs
  the seed's term for the whole cached flow rather than re-evaluating the filter
  on each hit. The 5-tuple-stable common case is exact; re-running the cold-path
  filter evaluation per packet purely to correct a `then log` term would defeat
  the cache. Contrast the `then count` side, which #2573 (output) and #3777
  (input) fixed to replay EVERY matched counter — a count is a cheap handle bump,
  a log is a full RT_FLOW event, so the count/log asymmetry is intentional.
  Per-packet filter-log term selection remains seed-captured.
  **DSCP-rewrite `let _` is a benign no-op, not a silent failure (#4423
  M3/M4):** `apply_dscp_rewrite_to_frame` (`frame/mod.rs`) returns `None` when
  the frame has no IPv4/IPv6 DSCP field to rewrite — a non-IP frame (ARP, etc.)
  or one too short to hold its L3 header. The TX-path callers
  (`tx/transmit/rewrite.rs` prepared-TX, `tx/transmit/mod.rs` local-TX, the
  `cos/queue_service/drain.rs` CoS drains) `let _` the result deliberately:
  classification-resolved `req.dscp_rewrite` values (filter/policer or
  final-class CoS rewrite-rules; #19468 removed the drain-time per-queue
  uniform fallback) can still accompany non-IP frames, so `None` there is the
  correct "not applicable" outcome — not a dropped/mis-marked IP packet. A blanket
  failure counter would false-positive on every legitimate non-IP frame; the
  only genuine-error subset (an IP frame too short for its own header) is
  unreachable on this path because TX frames are already-parsed forwarded IP
  packets. The frame egresses either way; nothing is dropped.
  **Native GRE/WireGuard tunnel egress DSCP rewrite (#19326):** for traffic
  egressing native GRE or WireGuard (`tunnel_endpoint_id != 0`), `dscp_rewrite`
  is applied to the inner IP header BEFORE encapsulation (across regular
  transit, NAT64, TCP segmentation, sub-1280 outer-IPv4 fragmentation, and
  local-origin GRE) so the remark/bleach survives remote decapsulation (#11809),
  WireGuard AEAD authenticates the remarked inner bytes, and both uniform-model
  encapsulators (#2303) copy the remarked inner DSCP+ECN onto the outer header.
  The post-encap `TxRequest.dscp_rewrite` is cleared to `None` on those native-
  tunnel paths to avoid redundant outer re-writes at TX/drain time.
  **Local-origin tunnel metadata parity (#19327):** `tunnel.rs::local_origin_packet_meta`
  stamps `flow_src_addr`/`flow_dst_addr`, `dscp`, declared-bounded ports/ICMP
  identifiers, and fragment-safe `tcp_flags`/`tcp_flags_unknown` (mirroring
  `logical_ingress.rs` #15772/#11809); `advance_local_origin_meta_for_ethernet`
  advances `pkt_len` along with `l3_offset`/`l4_offset`/`payload_offset` (+14,
  #8581) on both GRE and WireGuard TUN-origin paths, and local-origin GRE uses
  `term_match_extra_from_frame(&inner_frame, meta)` so tunnel-unit `filter output`
  evaluates real wire fields across both flow-bearing and flowless packets.
  Producers must use the event-stream worker handle so rate limiting,
  queue-budget accounting, replay, and daemon callback ACK behavior stay
  centralized in `event_stream/`.
- `session_glue/` — bridges the userspace session table back to the
  BPF session map mirror so the CLI / GC see the same sessions.
- `types/` — shared structs: `BindingPlan`, `BindingStatus`,
  `WorkerRuntimeAtomics`, `SharedCoSQueueLease`, `BatchCounters`, …
- `poll_descriptor/` — the per-packet RX descriptor pipeline. `mod.rs` holds
  the poll-loop body extracted from the former top-level afxdp monolith (#1054,
  renamed to `afxdp/mod.rs` in #1084), and its
  stages live in siblings such as `flow_cache_hit.rs`, `session_admission.rs`,
  `prerouting_dnat.rs`, `transit_policy.rs`, `host_inbound_policy.rs`,
  `nat_exception.rs` (the source-NAT decision) and `frag_assoc.rs` (fragment
  association).

    **#8271 — both ICMP-error arms parse the DECAPPED frame.** The NAT64
    ICMP-error arm and the embedded-ICMP reversal arm each CLASSIFY on
    `packet_frame` at the inner `meta.l4_offset`, and each used to hand its
    helper `raw_frame` + `desc` — the still-encapsulated OUTER frame — with the
    INNER `meta`. On a native-GRE-decapped packet those describe different
    packets: `stage_native_gre_decap` rebinds `meta` to the inner frame while
    `desc` still references the un-decapped outer one, so the helper parsed
    outer bytes at inner offsets. This is the #1885/#1902 class; two sibling
    arms of `poll_binding_process_descriptor` were fixed for the identical
    pairing and carry comments saying so, and these two were not. Both helpers
    now take the frame they PARSE (`packet_frame`) and keep `desc` only for
    queueing the original UMEM frame, which is what `desc` is for. The
    `(area, desc)` wrapper `try_embedded_icmp_nat_match` was DELETED rather
    than left unused — its only behaviour was to pair whatever frame `desc`
    pointed at with whatever `meta` it was handed, so removing it removes the
    ability to make the mistake. Guarded by
    `gre_decapped_embedded_icmp_reversal_reads_the_inner_frame_8271` and
    `gre_decapped_nat64_icmp_error_reads_the_inner_frame_8271`
    (`tests_embedded_poll_filter.rs`), both on a VLAN-TAGGED underlay: on an
    untagged one the mis-paired read lands on a valid version nibble and fails
    as a miss, so an untagged fixture passes under the defect for the wrong
    reason.

- `forwarding_build/` — the `ConfigSnapshot → ForwardingState` translation
  (#1342): `mod.rs` orchestrates a linear sequence of per-entity sibling
  builders.
- `icmp_embed/` — the embedded-ICMP error path: reverse NAT and forwarding
  resolution for ICMP / ICMPv6 errors whose embedded inner header matches an
  existing session.
- `shared_ops/` — the cross-worker shared session maps: publish (`store.rs`),
  alias retirement (`retire.rs`), lookup, restamp, owner-RG indexes, reverse
  synthesis, and their counters.
- `ha/` — HA session state on the helper side: export to and import from the
  peer (`ha/export.rs`, `ha/session_import.rs`), HA group state, session domains
  (`ha/session_domain.rs`), bounded multi-page policy-READ captures
  (`ha/policy_capture.rs`), counter queries and tunnel purge.
- `bpf_map/` — the BPF maps shared with the XDP shim: pinning (`pin.rs`),
  conntrack-map I/O and value builders (`conntrack_io.rs`,
  `publish_conntrack.rs`), the control row, steering owners, the tuple gate,
  metrics, and the HA map (`bpf_map/ha.rs`, including the monotonic
  `heartbeat_fresh_mono` check the worker-liveness clock above relies on).
- `wg/` — clean-room WireGuard tunnel termination: engine, framing,
  allowed-IPs LPM, cookies, encap and decap (design:
  `docs/pr/wireguard-clean/plan.md`). The control thread that drives it is
  `coordinator/wg_control/`.
- `mirror/` — port mirroring: the clone fast path (`fast_path.rs`) and the
  mirror-target resolver (`resolver.rs`).
- `neighbor_dispatch/` — test-only: the `mirror_tests` child module of the
  sibling file `neighbor_dispatch.rs` (`xfrmi_6710_tests.rs`). The production
  code is `neighbor_dispatch.rs`.

The index is checked: `userspace-dp/tests/afxdp_readme_index_17341_guard.rs`
fails when a subdirectory of `afxdp/` (other than `testdata*`) has no entry
here, or an entry names something that no longer exists (#17341).

## Manager-neighbor replace generation envelope (#5864 → #6034 → #10035)

The Go control plane pushes an authoritative manager-neighbor table to the
helper over the `update_neighbors` control message (handler
`server/handlers/neighbors.rs`, applied by
`Coordinator::apply_manager_neighbors`). This is the "Go-snapshot" neighbor
write path (the fourth MAC→IP write path — the in-process monitor, the
data-path learn, and the on-demand resolver are the others).

- **#5864 clear-on-empty:** an authoritative `neighbor_replace = true` with an
  empty publishable set must CLEAR the table. The Go side dropped `omitempty`
  on `Neighbors`, and the handler applies a clear on absent/`null`/`[]` under
  replace instead of early-returning.
- **#6034 replace-generation envelope + ACK/retry:** each authoritative replace
  carries a monotonically increasing `neighbor_generation`
  (`Manager.neighborReplaceGen`, Go). `apply_manager_neighbors(replace,
  generation, ..)` REJECTS a replace whose `generation <= last applied`
  (`NeighborManager::applied_manager_generation`) — a stale / reordered
  delivery must not clobber a newer table — and returns `false` without
  touching the table. This is defense-in-depth: the single synchronous
  socket does not itself reorder. The applied generation is ACK'd back in
  `ProcessStatus.manager_neighbor_generation` (distinct from
  `neighbor_generation`, the dynamic ARP/NDP resolver epoch).
- **#10035 exact-match fence outcome:** the additive
  `ProcessStatus.neighbor_replace_applied` bit carries the helper's actual
  outcome for the most recent authoritative replace: `true` means applied and
  `false` means fenced. This bit is presence-tracked and omitted by older
  helpers, so the wire remains compatible. It resolves the one ambiguity the
  generation ACK cannot: a fence at `generation == last applied` returns an
  ACK equal to the sent generation, byte-identical to success. Go treats a
  present false bit as a fence even on that exact match, while a missing bit
  retains #9696's nonzero-ACK mismatch fence and legacy ACK-0 success fallback.
  A `generation == 0` (unversioned / pre-#6034) push bypasses the fence and
  never advances it. A fence retains retry debt; the next event-driven / 60s
  safety regeneration re-diffs and retries with a strictly higher generation.
  The retry piggybacks the existing regeneration cadence — it adds NO new
  control-socket caller.
- **#19034 resolution-change epochs:** the push rewrites the forwarding
  state's static table as well as the dynamic map, and lookups read the
  static table first. So `bulk_replace_neighbors`, which judges only dynamic
  rows, cannot see every change the push makes. The push therefore records
  the resolved MAC of every key it writes or withdraws before its writes,
  and after its publish advances the shard of each key whose resolution
  changed (`ShardedNeighborMap::bump_resolution_changed`). Two cases moved
  no epoch before #19034:
  - a dynamic-confirmed or NUD_PERMANENT MAC change whose dynamic row was a
    fresh insert (the state right after any snapshot refresh);
  - a replace that withdraws a key only the static table carried.

## Worker command-queue poison policy (#1790 → #1807)

Coordinator↔worker commands flow through per-worker
`Mutex<VecDeque<WorkerCommand>>` queues. A worker panic while holding
the lock (contained by the #925 supervisor) poisons the mutex. The
uniform policy lives in `worker_queue.rs` and is mandatory for every
access — do NOT call `.lock()` / `.try_lock()` on these queues
directly:

- `lock_recover` / `try_lock_recover` recover a poisoned lock via
  `into_inner`, **clear the poison** (restoring the fast unpoisoned
  path), and bump the recovery counter surfaced as
  `xpf_userspace_worker_command_queue_poison_recoveries_total`.
- The recovered deque holds the **committed prefix** of every completed
  push — a panic between the pushes of a multi-push section leaves
  exactly the commands pushed before it. Commands are individually
  self-contained, so consumers tolerate partial batches; discarding the
  deque would lose acknowledged HA/session commands.
- `push_bounded` is the ONLY way a command may be enqueued (#6929). It
  refuses at `MAX_PENDING_WORKER_COMMANDS` (4096, matching
  `MAX_PENDING_SESSION_DELTAS`) and bumps the counter surfaced as
  `xpf_userspace_worker_command_queue_drops_total`. Read that counter
  ALONGSIDE the poison counter above, never as a substitute: a poison
  recovery keeps the committed queue and loses nothing, a capacity drop
  discards a command, and the two have opposite remediations.
  - The expected steady-state value is **0**, but read it alongside the
    dead-worker SHED counter (`xpf_userspace_worker_command_queue_shed_total`):
    capacity drops mean a command was refused, while a dead-worker shed means
    a producer deliberately skipped a queue its worker cannot consume.
    Session-upsert replication and record-keyed producers count dead-worker
    skips as SHED instead of filling the dead queue. CoS redirect, PPTP
    broadcast, session-delete replication, and local-tunnel `UpsertLocal`
    fan-out still lack a dead check, so they can continue feeding a dead
    worker's bounded queue until it reaches capacity. A rising DROPS count
    therefore means a producer hit the queue cap—not simply that the dataplane
    is busy—and SHED is the signal for dead workers that liveness-aware
    producers skipped.
    - #6929 originally justified this as "the consumer drains the WHOLE
      deque in one `core::mem::take` per poll". **That is no longer how
      the drain works** — see the bounded prefix drain below — but the
      conclusion is unchanged, because it never rested on the drain
      granularity. The bounded drain absorbs the same commands/second
      and simply revisits the queue ~16x more often.
  - It refuses the NEWEST rather than evicting the oldest. The queue
    carries ordered state transitions (`UpsertSynced` then
    `DeleteSynced` for one key), so dropping from the front would apply
    a delete whose matching upsert was discarded — inverting the
    worker's view of that key rather than merely making it stale.
  - A source-level guard in `worker_queue_tests.rs` asserts every
    production `push_back` of a `WorkerCommand` under `src/afxdp` goes
    through `push_bounded`. Hand-seeded consumer fixtures
    (`session_glue/tests.rs`, `newflow_contention_tests.rs`) are
    excluded on purpose; they drive the consumer and routing them
    through the cap would change what they exercise.
- A refused imported `UpsertSynced` is repaired out-of-band rather than
  silently discarded. The helper already committed shared authority before
  fan-out, so it latches one latest-intent slot per key in a bounded
  per-worker map, positioned after the queue prefix present at refusal. At
  that FIFO boundary the worker re-reads the current shared row and applies
  it before later queued commands. If a newer delete removed the shared row,
  the worker instead applies the normal `DeleteSynced` path and returns that
  key for flow-cache invalidation; a stale queued upsert cannot resurrect it.
  The helper answers `ok=false` with the distinct
  `synced-import-repair:worker-repair-pending` status, so Go does not count
  the session as installed. A full repair map answers
  `synced-import-repair:worker-repair-overflow` instead. Overflow has no
  reserved per-key repair slot, so Go independently blocks HA takeover
  readiness until the manager is rebuilt and the full session inventory is
  replayed; ordinary successful writes do not clear that latch. Older Go
  readers see the distinct prefix as a generic helper error, fail closed,
  and do not classify the committed import as a rollback-triggering refusal.
  The queue-drop counter above remains the operator-visible push count for
  both outcomes.
- A refused REPLAY `UpsertSynced` takes the same repair obligation (#15105).
  The reconcile bring-up replay (`replay_preserved_sessions` →
  `Coordinator::replay_synced_sessions` → `replicate_session_upsert`) and the
  post-registration `replay_late_synced_sessions` both push through
  `push_bounded` into queues that can already be at the cap — the bring-up
  queues are empty but the replay set itself can exceed 4096 rows, and the
  late replay retains a non-upsert prefix. Before #15105 both discarded the
  refusal, so every worker silently received only the first 4096 rows of any
  larger shared table. Now each refused row is recorded as session-import
  repair debt (above) for that worker, positioned after the queue prefix at
  refusal; the worker re-reads the row from shared authority at that FIFO
  boundary. The per-worker repair bound is twice the queue cap
  (`2 * MAX_PENDING_WORKER_COMMANDS`) so a full queue ahead of a larger
  snapshot can obligate the whole refused tail; past that bound the #6929
  drop counter is the remaining signal.
- A synced PPTP session's association is re-derived at install, not only
  at import (#15153). The import fan-out queues one
  `InstallPptpAssociation` per import on the then-live worker generation;
  a respawned worker starts with an empty association table, and the
  reconcile replay (bring-up, late, and the repair re-read above) queues
  only `UpsertSynced`. So `handle_upsert_synced` re-derives the call from
  the shared entry's `pptp_call_ids` whenever the key discriminator is
  `Pptp(H)` and the pair decodes to that same handle, installing it via
  `install_synced_association`. Without this the respawned worker held
  the session but resolved the call's GRE to nothing (pre-#7699 flowless
  handling). A refused import-time association push takes the same
  repair debt as a refused upsert, keyed on the forward entry.
- `drain_bounded_into` is how a worker consumes that queue (#7201).
  `apply_worker_commands` takes a **bounded prefix** of at most
  `WORKER_COMMAND_DRAIN_BUDGET` (256) commands into a worker-owned
  recycled scratch deque, dispatches those, and leaves the remainder in
  the shared queue for the next poll.
  - A due session-import repair shortens the drain to its recorded FIFO
    boundary; the loop applies it before a later pass dispatches the queued
    suffix.
  - **It is a ring-service budget, not a fairness knob.** The worker
    does not touch its AF_XDP RX/TX rings while it dispatches commands,
    so batch size is wall-clock time the rings go unserviced. Draining
    a full 4096-command queue measured **3.85 ms** — a LOWER bound, at
    a steering-map fd of `-1`, where the `bpf_map_update_elem` calls fail
    at the fd check without paying the kernel-side insert (measured before
    #9560 put an owner-registry shard lock (and, on a worker, a holdings-shard
    lock) around each steering write, which a `-1` run also pays). A 4096-slot RX
    ring (`ring_entries`, `server/lifecycle.rs`) fills in ~1.97 ms at
    25 Gbps with 1500 B frames. The burst arrives at RG activation, the
    moment the node has just become forwarding-authoritative — hence
    "availability defect", not "allocation nit". 256 is the slice
    `sessions.drain_deltas(256)` already uses in the same loop, and
    bounds the unserviced window to ~256 µs.
  - The slice is a contiguous FRONT prefix, so FIFO and every ordering
    group survive a split by construction. The `UpsertSynced` →
    `DeleteSynced` transitions the queue carries are the reason a
    quota-filling or back-taking budget would be wrong.
  - **The backlog signal feeds `did_work`.** `WorkerCommandResults`
    carries `commands_backlogged`, and `worker/loop_body` seeds
    `did_work` from it. This is load-bearing, not bookkeeping:
    `did_work` is otherwise set only by `poll_binding` (packet work), so
    a budget WITHOUT this wiring is a regression rather than a partial
    fix — on a promoted standby with no traffic yet, `idle_iters` passes
    `IDLE_SPIN_ITERS` and each remaining slice waits behind a 1 ms
    `poll(2)`, turning a bounded 3.85 ms stall into ~16 ms of drain. A
    source-level guard pins that seed line.
  - Replacing `core::mem::take(&mut *pending)` also ends the zero-cap
    regrow: the take moved the producers' buffer out and left the shared
    deque at capacity 0, so the producers reallocated it under the lock
    on every pass.
- `try_lock_recover` keeps WouldBlock as a skip (`None`) — only the
  Poisoned arm changes behavior.

History: #1790 added recover-without-clear at the five coordinator
ha.rs sites; #1807 extended recovery to every producer/consumer site
(worker poll peek, `apply_worker_commands`, session replication,
activation prewarm, tunnel install/drain-wait, cross-binding shaped-TX
redirect) and retrofitted the coordinator sites onto the shared
helpers. Before #1807 a single poisoned queue made the worker
permanently deaf (poison read as "no commands") while producers
silently dropped or, for the tunnel drain-wait, spun to timeout.

## Shared-session map poison policy (#2402)

The HA promotion/demotion path reads and mutates three shared-session
maps (`Mutex<FastMap<SessionKey, SyncedSessionEntry>>` — synced, NAT, and
forward-wire) plus their owner-RG indexes. A worker panic while holding
one of these mutexes (contained by the #925 supervisor) poisons it, and
the map still holds every committed insert.

The old access patterns SWALLOWED that poison and lost the data:

- `prewarm_reverse_synced_sessions_for_owner_rgs` used
  `shared_sessions.lock().map(|s| { … }).unwrap_or_default()`. On a
  poisoned lock the `.map` closure was skipped and `unwrap_or_default()`
  substituted EMPTY `(forward_entries, reverse_entries)` — so RG
  activation proceeded as if there were **no sessions to promote** and
  silently dropped every active synced session at the exact moment of
  failover (the #2402 bug).
- `demote_shared_owner_rgs`, `publish_shared_session`,
  `remove_shared_session`, the `lookup_shared_*` helpers,
  `republish_bpf_session_entries_for_owner_rgs`, and the owner-RG index
  maintenance helpers used `if let Ok(..)` / `.lock().ok()` /
  `match .lock() { Err(_) => return }`, each of which silently SKIPPED its
  work (a missed demotion, a dropped publish/remove, a spurious lookup
  miss) on poison.

`shared_ops::lock_shared_recover` (`shared_ops/store.rs`) replaces those
`shared_ops/` helpers with poison
RECOVERY — `into_inner()` to keep the committed map, `clear_poison()` to
restore the fast path, and a bump of `SHARED_SESSION_POISON_RECOVERIES`
plus a sparse journald line so operators see the underlying worker panic.
This mirrors the worker-command-queue policy above (`worker_queue.rs`,
#1807): a contained panic must never void failover — promotion/demotion
proceeds with the existing session data. The unrelated `mode`-mutex
status reads in `state_writer.rs` / `slowpath.rs` keep
`.lock().map(..).unwrap_or_default()` deliberately (a momentary
default-mode status read is harmless and not on the session path).

### The policy binds READS that gate a refusal, not just writes (#5154)

The #2402 sweep covered `shared_ops/`, but the coordinator's HA
session-import path (`ha/session_import.rs`) kept three swallowing reads —
`upsert_synced_session` read the stored entry with `.lock().ok()` and the
map length with `.lock().map(..).unwrap_or(0)`, and
`delete_synced_session_gen` read with `.lock().ok()`. Each of those reads
gates a REFUSAL: the #2170 install/delete generation guards and the #5674
aggregate admission bound. Their writes, however, commit through
`publish_shared_session` / `remove_shared_session`, i.e. through
`lock_shared_recover`.

So validation and mutation applied OPPOSITE poison policies. After a
contained worker panic poisoned `sessions.synced`, the reads yielded
"nothing stored, empty map", every guard fell through, and the recovering
write committed the exact operation the guard exists to refuse — a
stale-generation install regressed the stored generation, a stale delete
removed a newer live entry, and an over-ceiling import bypassed the
admission bound. A fail-OPEN on an ordering guard, reached by a path the
#925 supervisor is designed to survive.

Those three reads in `ha/session_import.rs` now use `lock_shared_recover`,
and `upsert_synced_session` takes its stored-entry and length reads under
ONE guard (they were two separate locks, so the ceiling could be evaluated
against a map that had changed between them). Each of the three is pinned
by a test that poisons the mutex and asserts the guard still refuses —
including the #5674 ceiling, which the pre-existing ceiling test could not
cover because it runs on a healthy mutex.

### The policy is now module-wide, and a tripwire holds it there (#6652/#6653/#6654)

Until #6652/#6653/#6654 this section carried a table of "known remaining
sites" and the caveat that the shared-session surface as a whole did NOT
recover uniformly. That caveat is retired: every production access now goes
through `lock_shared_recover`, and
`every_shared_session_lock_in_production_recovers_from_poison_6653`
(`ha_tests.rs`) asserts the predicate directly against the source tree.

The six sites closed, and how each applied the OPPOSITE policy:

| Site | Pattern | Consequence | Issue |
|---|---|---|---|
| `coordinator/mod.rs` `snapshot_shared_session_entries` | `.unwrap_or_default()` | a reconcile crossing a poisoned mutex replays ZERO sessions | #6652 |
| `coordinator/mod.rs` teardown x3 | `if let Ok(..)` — skips | poisoned maps survive teardown | #6653 |
| `types/mod.rs` `SharedSessionOwnerRgIndexes::clear` x4 | `if let Ok(..)` — skips | poisoned indexes survive teardown, tearing them apart from the maps they mirror | #6653 |
| `ha/export.rs` `snapshot_all_sessions_export` | `.map_err(..)` — refuses | the refusal fires by lock order, not by any property of the data | #6654 |
| `ha/tunnel_purge.rs` `purge_remapped_tunnel_sessions` | `let Ok(..) else { return 0 }` | the #1873 R-D remap purge silently does NOTHING, so a live session re-resolves a remapped `tunnel_endpoint_id` into the WRONG tunnel | (sweep) |
| `ha/state.rs` RG-activation log | `.map(len).unwrap_or(0)` | the activation line reports `shared_sessions=0` — the single most misleading number to get wrong in a failover post-mortem | (sweep) |

The last two were **not named by any of the three issues**. They were found
by sweeping the PREDICATE rather than the cited call sites, and the
tunnel-purge one is arguably the most consequential of the six.

Two structural points worth keeping:

- **The nondeterminism is the defect, not the swallowed value.** Every
  recovering path CLEARS the poison, so the poisoned window closes the
  instant any of publish / lookup / remove / prewarm runs. Whether a
  reconcile preserved state, a teardown left a surface populated, or an
  export was refused therefore depended on which thread happened to lock
  first. A guard whose firing depends on scheduling is not a guard.
- **Teardown's asymmetry was worse than a leak.** Teardown is supposed to
  leave every surface empty; poison made it leave them INCONSISTENTLY
  empty — entries present in one map, absent from its siblings and from
  the indexes meant to mirror it. No later code is written to expect that,
  so the next start resolves stale sessions AND the survivors still consume
  the #5674 aggregate admission ceiling, refusing legitimate imports.

Six sites drifted from this policy across five separate issues (#2402,
#1807/#5154, and the three above), which is what says the policy was
carried by convention and convention lost. The tripwire is deliberately
narrow — it searches the exact field paths of the three maps and four
indexes, so it cannot red on unrelated mutexes — and it is
WRAP-INSENSITIVE, collapsing whitespace before matching, because the #6652
site was spelled across four lines and a line-oriented grep would have
walked straight past the very bug it exists for.

The `state_writer.rs` / `slowpath.rs` `mode`-mutex status reads keep
`.lock().map(..).unwrap_or_default()` deliberately, as before: they are not
shared-session surfaces and a momentary default-mode status read is
harmless.

**Direction of the fix — recover the read, do not refuse the write.**
Refusing to mutate on poison is not a coherent alternative here:
`lock_shared_recover` CLEARS poison, so the poisoned window closes the
instant any other shared-session path (publish, lookup, remove, prewarm)
touches the mutex. A refuse-on-poison write would therefore fire or not
fire depending on which thread locked first — a nondeterministic refusal
of legitimate HA session sync — and would wedge session sync on an HA pair
after a panic the supervisor already contained, which is its own outage.
A safety property cannot rest on a flag another thread erases.

Recovering also makes the panic MORE observable at these sites, not less:
`lock_shared_recover` bumps `SHARED_SESSION_POISON_RECOVERIES` and emits
the journald line, whereas the old `.ok()` reads recovered nothing and
logged nothing. Note that counter is still not exported as a Prometheus
metric, unlike its #1807 twin
(`xpf_userspace_worker_command_queue_poison_recoveries_total`) — see #6641.

### Shared-session lock order (#18658)

The shared-session maps and their indexes are separate mutexes. Any path
that holds two of them takes them in this order:

    frag-assoc shard  →  shared_sessions  →  bare_tuple_sessions / session_id_keys
                                          →  forward-wire map  →  wire_ambiguities  →  owner-RG index

- `remove_shared_session_if` holds `shared_sessions`, then takes the
  forward-wire map, then `wire_ambiguities` (survivor resolution needs
  both).
- `publish_shared_session` releases `shared_sessions` before its new-alias
  wire section, then takes the map before the index. On translation-changing or
  translation-removing republishes (#19179), it retires the previous forward
  row's obsolete forward-wire alias while `shared_sessions` is still held via
  `retire::retire_forward_wire_alias_locked` (exact same `shared_sessions` →
  forward-wire map → `wire_ambiguities` order as `remove_shared_session_if`),
  and retires obsolete reverse-NAT aliases in `shared_sessions` → NAT map
  (dropped) → `nat_ambiguities` order (pinned by
  `shared_ops/shared_session_wire_alias_19179_tests.rs`). First publishes and
  identical-NAT republishes fast-path out with zero extra locks.
- `bare_tuple_sessions` and `session_id_keys` (#19045) are leaf locks taken
  briefly under `shared_sessions` by the publish (`store.rs`), removal
  (`store.rs`), clear (`types/session_index.rs`), and keyed replica fence
  (`gc_teardown.rs`), and released before anything else is locked.
- A fragment-association lookup (`fragment_assoc::lookup_with_session`)
  holds its shard while its `session_is_live` closure locks
  `shared_sessions` (`poll_descriptor/mod.rs:8754`, `:8784`). So never lock
  a frag-assoc shard while holding any shared-session guard.
- Readers such as `lookup_shared_forward_wire_match` take the map and the
  index one at a time and never nest them.

Before #18658 the publish took `wire_ambiguities` first. A publish
holding the index and waiting for the map then deadlocked against a
removal holding the map and waiting for the index. Every worker and the
coordinator queued behind the pair until xpfd was restarted; this was
reproduced on tcp and loss after a 16000-session burst.

`shared_ops/wire_lock_order_18658_tests.rs` pins the order two ways. A
single-threaded cell probes, with `try_lock`, which wire lock each path
holds between its two wire locks, so it names the first lock with no
timing involved. A threaded cell forces the deadlock interleaving with
test-only pause points and fails through a bounded timeout rather than
hanging.

The NAT pair has no nested inversion: a publish takes `nat_ambiguities`
then the NAT map, while removal releases the NAT map before it takes
`nat_ambiguities`. Keep it that way, or extend the order above to cover
it.

## WireGuard handshake-session poison policy (#6227 item 5)

`afxdp/wg/handshake_session.rs` holds seven call sites across the
`WgEngine` `reconcile_lock` (peer-table/pending-handshake serialization)
and `cookie_gen` (per-peer initiator cookie state) mutexes. All seven used
`.lock().unwrap()`, so a control-thread panic while holding either lock
(contained by the same #925-class supervision as the worker/shared-session
cases above) poisoned the mutex and PANICKED the next unrelated caller too
— tearing down the tunnel's whole handshake path over one contained panic
that had nothing to do with it.

Mirrors the established policy exactly: a file-local generic
`lock_recover<T>` (`clear_poison()` + `into_inner()`) replaces all seven
sites, bumping `WG_HANDSHAKE_LOCK_POISON_RECOVERIES` and emitting a sparse
journald line on the cold recovery path, same shape as
`worker_queue::lock_recover` (#1807) and `shared_ops::lock_shared_recover`
(#2402). Every caller here is control-thread only (never the AF_XDP poll
worker — see the module doc), so a blocking `lock()` is correct; only the
poison-recovery arm is shared with the crate-wide pattern, not the
`try_lock` shape `worker_queue.rs` uses on its hot path.

## RG-activation prewarm dedup is O(N+M) (#4069)

`prewarm_reverse_synced_sessions_in_request` runs on the failover critical
path during RG activation. It unions the forward owner-RG session keys (M)
with the narrower reverse-prewarm keys (N) before restoring forward entries
and synthesizing reverse companions.
That union is deduplicated by `merge_owner_rg_candidate_keys`, which seeds
a `FastSet<SessionKey>` from the forward keys once (O(M)) and then probes
each reverse key in O(1) — O(N+M) total. The prior inline dedup used
`candidate_keys.contains(&key)`, a linear scan of the growing forward Vec
once per reverse key (O(N·M)); on a busy cluster with thousands of synced
sessions that quadratic scan measurably slowed how quickly a newly-primary
node fully forwarded. The result set and its order are identical to the old
dedup — forward keys first, then not-yet-seen reverse keys in first-seen
order — only the membership data structure changed. `ha_tests.rs` pins the
order/dedup contract and a large-N (N=M=200k) linear-time guard.

## Each forward steering row is written once per RG activation (#18641)

`handle_activated_rgs` runs the reverse prewarm and then
`republish_bpf_session_entries_for_owner_rgs`, in the same `update_ha_state`
request, under the same `session_map.fd >= 0` condition.

**What each step writes:**
- **The republish** rewrites the steering row of every key in the `sessions`
  owner-RG index (S). It re-reads the index and the shared map at that
  moment, behind the stale-replay fence.
- **The prewarm** leaves those keys' forward rows to the republish (step 1).
  Before step 1 it published them as well, so every S-forward was written
  twice per activation. The duplicate is the same set of syscalls as the
  republish, whose own cost was measured at ~13-18 ms per RG (#18654); the
  saving is to be measured by the #18641 A/B, not assumed.
- **Forwards found only through the reverse-prewarm index keep their prewarm
  publish.** These are split-RG forwards: the forward's own owner RG is not
  the activated one, so the republish does not reach them (#287/#524).

**The contract:** the republish is the ONLY writer of S-forward rows during
an activation. It must keep running right after the prewarm, on exactly
that condition.

**The cells**, in `ha_activation_steering_18641_tests.rs`:
- an S-forward is written exactly once and is present afterwards;
- a split-RG forward is still written once.

The other prewarm callers pass fd −1 and publish nothing, so they are
unaffected.

**What step 1 does not do: close the #19145 race.** Both the prewarm and the
republish write from a snapshot taken before a concurrent `sync_session`
delete can land. Step 1 narrows the S-forward window to the republish's own
collect-to-publish span; it does not close it. The fences in the next
section do.

## An activation writes nothing a concurrent delete has removed (#19145)

The prewarm and the republish write from snapshots taken under the
shared-session lock and released. A `sync_session` delete is served off the
server lock (#452), so it can land between a snapshot and its writes. Each
layer is now fenced against that.

**Steering** (`publish_steering_while_shared`, two-phase mirroring #19147):
- An activation steering write is a coordinator claim in the #9560 registry.
  Since #19147, `remove_shared_session_if` removes the shared entry and runs
  `release_coordinator_held_rows_deferred` (bookkeeping) under ONE
  `shared_sessions` lock hold, then commits the BPF deletes/restores after
  unlock (`commit_deferred_steering_ops`).
- `publish_steering_while_shared` mirrors that two-phase pattern with ZERO
  BPF syscalls under `shared_sessions`:
  1. Under `shared_sessions`, verify the exact `SharedIncarnation` (`session_id`,
     `nat`, `is_reverse`, `generation`; `session_id == 0` never wildcards) and
     stage coordinator claims via `stage_session_map_rows_deferred` (bookkeeping
     only, collecting stale-row ops), then drop `shared_sessions`.
  2. After unlock, `commit_deferred_steering_publish` re-checks each row's
     claim under `holdings -> row` before calling `write_steering_row` (rolling
     back the claim on error) and commits stale-row ops. A removal before Phase
     1 fails the incarnation check; a removal between Phase 1 and Phase 2 drops
     the staged claim so Phase 2 writes nothing; a removal after Phase 2 deletes
     the written row.
- This applies to the prewarm's forward and reverse writes and to the
  republish.

**Shared reverse** (`publish_shared_reverse_session_if`): restricted to
`entry.metadata.is_reverse`; a synthesized reverse is admitted only while the
exact forward `SharedIncarnation` it came from is present, checked under the
insert's own lock hold.

**Worker restores** (`WorkerCommand::PrewarmKeys`, #18641 step 2 B1 replacing
per-entry `PrewarmSynced`):
- `handle_activated_rgs` keeps `rg_epochs` bumps + `rg_runtime.store`,
  `RefreshOwnerRGS`, reverse synthesis + `publish_shared_reverse_session_if`,
  and every steering publish (reverses, R-only forwards, and S republish)
  synchronous in-request.
- Per-worker forward and reverse replica installs are deferred after
  `update_ha_state` returns via a single FIFO background executor
  (`ha/deferred_prewarm.rs`, `xpf-prewarm-b1`). The executor defers **keys
  only** (`PrewarmKeyItem { key, forward_key, restore_shared_promote_incarnation,
  owner_rg_id, owner_rg_epoch, batch_rg_id }`, never snapshot entries), chunked
  to `PREWARM_KEYS_CHUNK_SIZE = 64` inside immutable `Arc` batches. `stop_and_join`
  sets a cancellation flag checked between chunks in
  `enqueue_prewarm_keys_for_workers` so teardown aborts in-flight jobs without
  pushing onto stopping workers; an RAII guard resets `in_flight` on unwind,
  and a `spawn_supervised_aux` failure drains all queued jobs inline.
- **Epoch fence:** `update_ha_state` captures every activated RG's post-bump
  `rg_epochs[rg]` under `ha_mutex`. Before pushing each chunk to each worker,
  the executor acquires that worker's queue mutex, re-reads `rg_epochs`
  (`Ordering::Acquire`) STILL under that lock, and aborts the remainder of the
  job if any epoch moved; otherwise it pushes via `#7201` `push_bounded`.
- **Worker apply (`handle_prewarm_keys_command`):** re-checks `rg_epochs`
  (via `flow_cache::rg_epoch_index`, fencing out-of-range RGs `<= 0` or
  `>= MAX_RG_EPOCHS` on `rg_epochs[0]`, #2466) and live `rg_runtime` activity
  (defense in depth), plus per-item cross-RG epoch/activity fencing for
  split-RG forwards owned by a non-batch RG (blocking every non-cluster-synced,
  non-`TunOrigin` origin — including `SharedPromote`, `WorkerLocalImport`,
  `MissingNeighborSeed`, and `FabricPuntSeed` — when its owner RG is inactive).
  Takes ONE short `shared_sessions` lock per chunk, skips any absent key
  (preventing resurrection of sessions deleted after reply), verifies both
  reverse and forward companion AND incarnation (`session_id`, plus `generation`
  when `session_id == 0`) under the same lock hold (#19145 Seat 1 split-lock
  `DeleteSyncedConditional` guard), preserves `SharedPromote` (#15950) ONLY
  when collect-time `restore_shared_promote_incarnation` matches the current
  row's `(session_id, generation)` AND is owned by this batch's fenced RG (so a
  live-traffic promotion or replacement incarnation promoted during the deferred
  window installs as `WorkerLocalImport` on siblings), delegates to
  `handle_upsert_synced_command` (preserving `#10612` stale-replay fence,
  `#10582` clobber guard, `#19063` restore fence, `#19173` install-epoch
  carry, and `#19191` split-RG `FabricRedirect` carry), and clears `#19030`
  `unowned_local_authority` ONLY AFTER local authority is actually installed.
  Multi-RG activations enqueue one `DeferredPrewarmJob` per activated RG so
  demoting one RG never aborts still-active RGs. `drain_bounded_into_with_limit`
  accounts each `PrewarmKeys` batch's key count toward
  `WORKER_COMMAND_DRAIN_BUDGET` (256), bounding per-poll work so workers never
  stall AF_XDP rings.
- **Cells:** `prewarm_b1_18641_tests.rs` (at-reply contract, epoch fence +
  inside-lock mutant guard, resurrection prevention, install parity including
  replica-materialized-first `#19063`, overlapping FIFO + per-poll drain
  budget, split-RG cross-RG demotion race, inactive-RG seed/`WorkerLocalImport`
  blocking, live-traffic promotion + incarnation-bound `SharedPromote`
  preservation on siblings, reverse stale-incarnation parity `#19145` Seat 1,
  multi-RG partial demote + out-of-range RG 16 `#2466` fence + non-speculative
  `#19030` `unowned_local_authority` clear under pre-`set_ha` pause, valid-zone
  reply-alias refusal, and post-queue RG demote, plus `stop_and_join` in-flight
  chunk cancellation) plus `ha_prewarm_resurrection_18641_tests.rs` and
  `ha_tests.rs::update_ha_state_prewarms_split_rg_reverse_sessions_on_activation`.

**Lock order: shared-session → `coordinator_publication` (#19147) → registry
holdings shard → registry row shard.** No code takes a shared-ops lock while
it holds `coordinator_publication` or a registry shard, and no code takes
`coordinator_publication` while it holds a registry shard.
- The census is at `steering_owners.rs` `lock()`.
- Debug builds enforce it: each shard guard and `coordinator_publication`
  guard counts itself on its thread; `lock_shared_recover` and
  `lock_shared_publish` assert `steering_lock_held_by_this_thread()` is false,
  and acquiring `coordinator_publication` asserts
  `registry_shard_held_by_this_thread()` is false.

**The cells,** in `ha_prewarm_resurrection_18641_tests.rs`, each checking
six properties:
- controls in two shapes. When the forward's owner RG activates, the
  republish writes its steering row. When only the reverse's RG activates,
  the prewarm does.
- a real peer delete at each seam:
  - after the prewarm's snapshot (`PREWARM_AFTER_COLLECT_HOOK_18641`), in
    both shapes;
  - after the prewarm's admitted reverse publish
    (`PREWARM_AFTER_REVERSE_PUBLISH_HOOK_19145`);
  - after the republish's snapshot (`REPUBLISH_AFTER_COLLECT_HOOK_19145`). The
cost is measured by `activation_cost_bench_19145` and recorded in
`docs/log/19145.md`.

## The reverse-prewarm index is add-only while live, un-filed at removal (#7209)

`reverse_prewarm_sessions` is the one owner-RG index whose buckets are not all
carried on the entry. `reverse_prewarm_owner_rg_candidates` files a peer-synced
session under two RGs: the one its own `metadata.owner_rg_id` names — carried,
so it cannot drift — and the one that owns the egress interface a reply to
`key.src_ip` would leave by, which is **read out of the FIB** and is therefore a
property of *when* the question is asked. Its three siblings (`sessions`,
`nat_sessions`, `forward_wire_sessions`) take their bucket from
`metadata.owner_rg_id` alone, on both the publish and the remove half, so on the
RG axis they are symmetric by construction. (Their *key* is not carried either —
it is derived from `entry.decision.nat` — so a replace that changes the NAT
decision can strand an alias. Different axis, not addressed here.)

**The two directions are not symmetric, and that is the whole design.**
`prewarm_reverse_synced_sessions_in_request` re-derives each candidate's
reverse companion under live tables and re-checks `owner_rg_set.contains(..)`
before keeping anything, so an EXTRA bucket costs one discarded re-synthesis. A
MISSING bucket is never checked at all — the key does not enter the candidate
set, so the session is simply not pre-resolved when that RG activates. Over-
filing degrades a scan; under-filing drops reply traffic at a failover.

So: **add-only across a live entry's transitions, and un-file exactly once, at
removal.** A refresh can only ever name the buckets the FIB can resolve *right
now*, which is a strict subset of the truth whenever the FIB is momentarily
blind to the reply path — a RETH member down with the route not yet re-homed, or
`stop_inner` having emptied `forwarding` between a failed reconcile and its
retry. Nothing may be removed on that basis. The un-file needs no `forwarding`
at all, which is what lets it live in `remove_shared_session`, the choke point
every removal goes through — including `purge_translated_synced_hit` and the
LocalDelivery replacement after `take_synced_local`, neither of which calls the
refresh at all.

### This is the second attempt; the first one shipped

Recorded because both failure modes are instructive and the second was
introduced by the fix for the first.

1. **Originally** the removal half recomputed the PREVIOUS entry's candidate set
   against the CURRENT forwarding. Move a route between RGs while a synced
   session is live and the recomputed set names a bucket the key is not in,
   while the bucket it *is* in is never named again — the index is only READ,
   never rebuilt. Permanent strand, unbounded in the number of such sessions, on
   the path #4069 rewrote from O(N·M) to O(N+M) because its *size* measurably
   slowed a newly-primary node.
2. **PR #8479** fixed that by making every refresh un-file from EVERY bucket and
   re-file `candidates(next)`. That removes the strand and introduces its
   inverse: a refresh landing in a blind-FIB window narrows the filing, and
   nothing restores it. Two independent hostile reviews found it by different
   routes. Its own commit message had already named under-filing as "far worse
   than the leak it replaces" — the accept-side cell it shipped covered
   *neighbour* eviction and not *self* eviction, so the guard was aimed one
   step away from the harm the author had correctly identified.
3. **Now**: split the two. Add-only while live (so nothing un-re-derivable is
   ever dropped), authoritative un-file at removal (so the residue a route move
   leaves is bounded by the entry's lifetime rather than the process's).

The cells in `ha_tests.rs` pin both directions plus the paths that reach the
un-file without the delete verb: a deleted session strands nothing after a route
move; a delete does not evict a neighbouring session's key; a refresh under a
blind FIB does not drop a filing it cannot re-derive; a route move ADDS the new
bucket and the delete clears every accumulated one; and `remove_shared_session`
un-files regardless of the stored entry's origin — the leg that matters, because
the delete verb un-files too and masks the mechanism without it.

### Cost, stated rather than asserted

`HashMap::retain` is O(**capacity**), not O(len), and pruning does not shrink the
allocation's high-water capacity. Capacity is bounded by the number of distinct
owner-RG ids ever filed — single digits on a real chassis cluster.

**Two corrections to what this paragraph used to say (#9053).** It claimed the
helper "does not enforce that" and that bounding at the import boundary "is
worth doing and is not done today". **#8486 enforces it at the filing**, and
declined filings are counted (`owner_rg_filings_declined_total`,
`owner_rg_bound_8486_tests.rs`). And it claimed the walk runs "on the **control
thread**". It does not: `remove_shared_session` — the walk's caller — is invoked
from `session_delta.rs:520` and `:530`, **twice per Close delta, on WORKER
threads**. A comment asserting a threading property that is false is how the
next reader concludes a lock is uncontended and stops measuring it, which is
exactly the reader this file exists to inform.

What survives unchanged: the walk runs once per authoritative removal (never per
refresh), and allocates nothing.

## Which of the four blocking calls can leave the ServerState lock (#7209 item 2)

`sync_session` dispatches through the snapshot-wide `ServerState` mutex, and
`apply_snapshot` holds that mutex across four blocking calls. Scope item 2 of
#7209 proposes taking them off the lock with the locked-kick / unlocked-wait
split already used by #2962, #4054 and #5862. **Two of the four can be; two
cannot yet**, and the discriminator is what `Coordinator.forwarding` holds at
that instant — not the duration of the call.

Phase order inside `Coordinator::reconcile`:

| # | phase | `forwarding` there | blocking call | releasable today |
|---|---|---|---|---|
| 1 | `snapshot::preflight_map_fds` | previous table, still installed | BPF map-pin opens | **yes** |
| 2 | `teardown::tear_down` → `stop_inner(false)` | **emptied** | worker `join()` (unbounded) | no |
| 3 | still in `tear_down`, after `stop_inner` | **emptied** | mlx5 quiesce, 500 ms | no |
| 4 | `snapshot::apply_snapshot` assigns `coord.forwarding = new_forwarding` | new table installed | — | — |
| 5 | `bringup::bring_up_workers` | new table | worker-readiness barrier, **10 s** | **yes** |

The map-pin opens run BEFORE the teardown, so a reader in that window sees the
previous, coherent state. The readiness barrier runs AFTER
`apply_snapshot` has installed the new table, so a reader there sees the new
one. Neither exposes an empty table — and the barrier is the call that matters,
because it is the one that can exceed the Go side's 3 s session round-trip
budget and take the rest of a #5380 bulk batch down with it.

### Why phases 2 and 3 were blocked, and what unblocked them

Releasing the lock there exposes `forwarding = ForwardingState::default()` to a
concurrent `sync_session`, and the import's DERIVED state is computed from it:

1. `stop_inner(false)` empties the table but deliberately KEEPS the shared
   synced map (`clear_synced_state` is false for a reconcile), so an import
   landing in the window persists;
2. `synthesized_synced_reverse_entry` has exactly one early return, on
   `is_reverse` — there is no forwarding-dependent `None` arm — so the reverse
   companion is still built, from nothing, and published.

**Leg 3 no longer holds, and removing it is what unblocks these two phases.**
It used to read: *"`replay_synced_sessions` publishes `entry.decision` VERBATIM
and re-queues the entry. It never re-synthesizes, so the reconcile does not
repair it."* That was true when this section was written and is not now. The
replay REBUILDS each forward entry's companion under the live table
(`rederived_reverse_companions`, called from `replay_synced_sessions`) and
repairs **both** surfaces — the shared map, which is the authority a later
prewarm or export reads, and the replayed copy, which is what reaches the
kernel session map and the worker `SessionTable`s. Repairs are counted on
`xpf_userspace_synced_reverse_rederived_total`.

`reconcile` reaches the replay AFTER `snapshot::apply_snapshot` has assigned
`coord.forwarding = new_forwarding`, so the table read there is the new
generation's rather than the emptied one — which is the ordering that makes the
replay a repair point at all, and the same shape #8171 established for the
entries themselves.

So an import taken against a torn-down table is now repaired by the end of the
same reconcile, on every node, without needing an RG activation. Before this,
the only repair was `prewarm_reverse_synced_sessions_for_owner_rgs` at
activation, which a mid-life `apply_snapshot` on an already-ACTIVE node never
reaches — so the wrong reply-path row was permanent for any node that did not
subsequently fail over.

Legs 1 and 2 remain pinned in `ha_tests.rs`
(`stop_inner_empties_the_forwarding_table_that_a_released_lock_would_expose_7209`,
`an_import_under_an_emptied_forwarding_table_publishes_a_dead_reverse_companion_7209`),
and the repair itself by
`the_reconcile_replay_rederives_a_dead_reverse_companion_7209`, which replaced
the characterization cell that pinned the old leg 3. That cell went red the
moment the repair landed, which is what a characterization cell is for.

### Measured cost of the two candidate remedies — shape (ii) was taken

#7209 left item 1's shape open between refusing the companion when its inputs
are absent, and deferring the synthesis to the replay. Implementing each as a
mutation and running the full binary suite separated them, and **shape (ii)
landed on that evidence**:

| shape | cells red |
|---|---|
| (i) refuse the companion when the table cannot resolve it | **8** — the three above plus **six pre-existing**, including four capacity/refusal cells and `sync_session_upsert_reports_a_semantic_refusal_on_the_wire_6785` |
| (ii) re-derive the companion at replay under the live tables | **1** — only the characterization cell written to flip |

Shape (i)'s extra reds are not incidental. `synced_import_cap_for`'s 3x
aggregate bound is load-bearing: `synthesized_synced_reverse_entry` returns
`Some` for every non-reverse import, so each admitted peer forward occupies
two entries beside up to N local rows (N + 2N total). The cap derives from the
single replicated per-table ceiling, not worker count (#18687). Refusing the
companion changes that accounting. (Caveat on the
measurement: the mutant gates on `forwarding.egress.is_empty()`, so it also
fires for every fixture built on a default `Coordinator::new()`; the six reds
are real but their count is a property of the fixture population as much as of
the shape.) Shape (ii) is the one #8171 already established for the entries
themselves, and it is empirically the cheap one.

## Established cache-hit cost (#18533)

Two per-packet costs on the established flow-cache hit path, outside the
session table, were removed in #18533 (the session-table half is in
`session/README.md`, "Established cache-hit cost"):

- **Zero-hop-limit gate (`poll_descriptor/mod.rs`, #16841).** The gate runs
  before decap/session/cache for every valid packet. Its locality verdict
  is a full FIB walk (`lookup_forwarding_resolution`: table-name string
  compares, connected-prefix and route scans), and the #16841 call site
  computed it eagerly, so every IPv4 packet and every ordinary IPv6 packet
  paid it — the `lookup_forwarding_resolution_v4_inner` self time plus
  `memcmp` (~5.7% of worker cycles in the loss -P8 profile) that the
  profile charged to `poll_binding_process_descriptor_with_injection`.
  `zero_hop_limit_local_drop` now takes the verdict as a closure and runs it
  last, after the knob and `packet_hop_limit_v6 == Some(0)` checks; only a
  hop-limit-0 IPv6 packet walks the FIB. Verdicts are unchanged.
- **One flow-cache lookup per hit (`poll_descriptor/flow_cache_hit.rs`,
  #16217 fold B6).** The fabric-adoption mark revalidation used a
  side-effect-free `peek_entry` before the real lookup: a second set hash
  and way scan on every hit. The lookup matches the same identity (key,
  binding-substituted ingress, logical ingress) and writes neither input
  (`fabric_established`, `decision.resolution`), so the revalidation now
  reads the entry the lookup returned and `peek_entry` is gone.

Cells: `tests_icmp_zero_hop_15707.rs`
`zero_hop_gate_resolves_locality_only_for_ipv6_hop_limit_zero_18533` (the
helper evaluates the closure only for hop-limit-0 IPv6 with the knob unset),
`poll_descriptor_structure_13081_tests.rs`
`zero_hop_gate_fib_walk_stays_in_the_lazy_closure_18533` (the call site keeps
the walk inside the closure), and `flow_cache_hit_tests.rs`
`live_established_cache_hit_hashes_the_flow_key_twice_18533` (the whole live
hit stage hashes the flow key twice: flow-cache set index + session record).

Round 2 (#18534), against the integ6 loss -P8 profile
(`connected_owner_index_lookup` 2.3% + `connected_owner_rg_for_target_in_table`
1.2%, `ingress_routing_domain` 1.9%, `src_ip_on_link_for_ingress` 1.0%,
`learn_dynamic_neighbor_with_mac` 1.0%):

- **Forwarding snapshot identity.** `ForwardingState::publish_epoch` names
  a forwarding state's contents. The coordinator stamps it on every
  `publish_runtime_view` — its only path that hands workers a new
  forwarding `Arc` — counting up from 1, and a validation-only republish
  keeps it (same `Arc`). The one worker-local derivation, the ct-slice
  fabric swap in `run_ct_slice` (the published tables with `fabrics`
  replaced by the coordinator's live fabric set), restamps its copy with
  `ForwardingState::restamp_local_derivation`: a process-wide counter with
  the high bit set (`LOCAL_DERIVATION_EPOCH_BIT`), a range the coordinator
  never reaches. No stamped state is mutated afterwards, so two
  worker-visible states with different contents never share a nonzero
  epoch, and per-flow memos of pure functions of the forwarding tables key
  on it. The swap restamps rather than zeroing because 0 means "never
  stamped" (fixtures mutate their state in place) and disables every memo
  below until the next coordinator publish; a fresh epoch costs one
  re-resolution per flow, the same as a publish.
- **Destination-owner RG memoised per flow (HA validator).** The
  `ForwardCandidateEgressDeparted` destination-owner arm resolved the
  destination's connected owner on every ForwardCandidate hit of a
  clustered node: `connected_owner_index_current` (a sum over every
  interface's prefix list) plus one `FastMap` probe per prefix length with
  `&str` table compares (9 probes for a /24 destination, up to 66 v4 / 258
  v6 for a routed one). `FlowCacheEntry::destination_owner_rg` memoises the
  answer per `(publish_epoch, target)` in the entry (`DestOwnerMemo`, a
  `Cell`), and the hit hands it to
  `cached_flow_decision_invalid_reason_for_cached_flow` as a lazy closure.
  Only WHICH RG owns the destination is memoised; whether that RG is active
  is still judged against the live HA state per packet, so an RG departure
  (which does not publish a new forwarding snapshot) is seen on the next
  packet.
- **A cached FabricRedirect yields to its now-local destination (#18566,
  #18588).** On DIRECT ingress, the flow-cache validator judges a cached
  redirect against the fresh per-flow, HA-enforced resolution. It supersedes
  only if `reresolve_stored_session` would re-home the row and the resulting
  candidate survives its next cache hit: the stamp owner must be unknown or
  locally active (a peer-owned stamp is the #16222 option-B redirect), and
  the candidate must be a local `ForwardCandidate` or `MissingNeighbor` via
  a non-fabric egress whose RG is forwarding-active here. For a known
  connected destination, the candidate must leave via the destination's
  connected interface and that connected owner must be active; this preserves
  the redirect while the FIB still carries the connected row as peer-owned
  and for self-targeting alias reverses, whose fresh answer is `LocalDelivery`
  and which the slow path redirects again (#18531). For a routed destination
  with no connected owner (`dest_rg=0`, #18588), the slow path's #16524 rule
  re-homes any such active, non-fabric local egress, so the cache arm now does
  the same rather than retaining a redirect to the former egress owner.
  Interface-NAT local answers are checked before the FIB lookup: the bare FIB
  calls a local SNAT address `MissingNeighbor` on its connected /24. Fabric
  arrivals remain with the #10314 and owner-active arms; standalone nodes
  cannot produce an active candidate. Each eligible cached redirect hit pays
  for one fresh per-flow lookup (computed once and shared with the #16222
  block), including routed destinations whose egress RG must be discovered
  from that candidate. The own eviction counter,
  `post_hit_fabric_redirect_destination_now_local`, covers this arm.
- **Post-admission neighbor learn.** Every admitted hit re-ran the on-link
  scan, the owned-IP probes and the VLAN-alias resolve before the learn's
  dedup leg coalesced the duplicate. `LearnedNeighborDedup` now records the
  `publish_epoch` its derivations were confirmed under; a fresh duplicate
  (same key, same snapshot, inside the refresh interval, unchanged neighbor
  epochs) returns before them. Any neighbor MAC replacement or removal,
  snapshot rotation, interval expiry or new source MAC takes the full path.
- **One routing-domain resolution for both transit address-class gates.**
  `transit_class_routing_domain` resolves it once and the hit calls the
  `_in` variants of the destination and source gates; the stand-alone gates
  are thin compositions of the same helpers.

Still on the per-hit path and NOT removed: the per-flow FIB lookup the HA
validator makes for every cached FabricRedirect hit (not on fabric-link
ingress), and `prefer_local_forward_candidate_for_fabric_ingress_for_flow`
for other fabric-ingress hits. Their result depends on the dynamic neighbor
map as well as the snapshot (`select_v4_route` consults neighbor presence),
and the map has no generation that covers both inserts and removals
(`insert_generation` moves on every learn; the per-shard epochs move only on
replacement/removal), so no memo key is sound yet. Neither is on the
steady-state path of a cluster whose RGs are local (the integ6 profile shows
neither).

TX-side `memmove` (integ6: 2.0% under `transmit_prepared_queue`, 0.6%
under `VecDeque<PreparedTxRequest>::push_back_mut`): this is not a frame
copy. The default `SharedUmemPolicy` is cross-NIC for `mlx5_core`
(`shared_umem.rs`), which groups the LAN and WAN VFs into one UMEM per
worker when eligible, so a cross-binding hit takes the in-place path — the
same profile's 1.1% `HashMap<u64, PreparedTxRecycle>::insert` is recorded
only for in-place sends (`in_flight_prepared_recycles`), which corroborates
it; the status's shared-UMEM plan is the authority. The bytes moved are
the `PreparedTxRequest` itself (about 300 bytes by field count, ~184 of them
an `Option<OverlapAdmissionTokens>` that is `None` on every cache hit),
moved four times per packet between the hit, the stage and the finalise
queues. Shrinking it needs the overlap tokens off the struct without a
per-fragment allocation; not done here. A true cross-UMEM hit (separate
UMEMs) instead copies the whole frame in `build_forwarded_frame_into_from_frame`
on the fallback path, which no shared-UMEM loss hit takes.

Round-2 cells: `flow_cache_hit_tests.rs` — the memo
(`destination_owner_rg_is_never_memoised_unpublished_18534`,
`destination_owner_rg_resolves_once_per_snapshot_and_target_18534`,
`destination_owner_rg_resolves_again_on_a_new_snapshot_18534`), the live hit
reading it (`cached_hit_reads_a_current_destination_owner_memo_18534`,
`cached_hit_resolves_a_stale_destination_owner_memo_once_18534`), the
departure still judged per packet
(`memoised_destination_owner_still_sees_its_departure_18534`), the rollback
undo (`undroppable_cached_hit_records_no_rollback_undo_18533`,
`droppable_cached_hit_rolls_back_its_charge_18533`) and
`cached_hit_resolves_the_transit_routing_domain_once_18533`, plus the
policer half of the rollback predicate
(`red_policer_drop_rolls_back_the_probe_charge_18534`: a red-dropping
three-color policer and no cached discard);
`coordinator/forwarding_publish_epoch_18534_tests.rs`;
`worker/loop_body/fabric_swap_epoch_18534_tests.rs` (the ct-slice fabric
swap restamps its derived copy with a fresh high-bit epoch, two swaps never
share one, and no swap keeps the published state and its epoch);
`tests_neighbor_learn_fresh_18533.rs` (a fresh duplicate skips the full
learn; removal, a new source MAC, a new snapshot, interval expiry and an
unpublished snapshot all take it); and the ignored full-poll `MEASUREMENT`
`tests_hit_path_cost_18533.rs` (numbers in `docs/log/18534.md`).

## What a flow-cache hit validates (#19173)

A forwarding entry has no TTL (`deny_expires_at_secs = 0`), so it is served
only while every one of these holds:

- **Lookup** (`FlowCache::lookup_counted_with_scheduler_expiry`): key,
  physical and logical ingress (#5139); config and FIB generation; the
  owner-RG epoch of the seed-time stamp owner (#2466); the live runtime
  lease (#14943); the scheduler phase.
- **Neighbor** (`flow_cache_hit.rs`): the shard epoch of the cached next
  hop (#3048/#5147).
- **Decision**: the live HA/fabric verdict on the cached resolution
  (`cached_flow_decision_invalid_reason_for_cached_flow`, #16220 arms).
- **Backing row** (the fused probe, `session/mod.rs` `probe_hit_inner`):
  the key resolves a record that is live (#9991/#14945, #16223, #18656)
  AND is the incarnation the entry was seeded from (#19173). The seed
  (`stage_flow_cache_seed`) stamps `FlowCacheEntry::backing_install_epoch`
  from the record's write-once `install_epoch`; a same-key replacement
  (`UpsertSynced`, `UpsertLocal`, a local re-install) mints a new epoch
  unless it is an identical re-import of the same incarnation, which
  carries the old one (`replacement_keeps_incarnation`,
  `session/install.rs`), or (#19191) an HA import that differs from the row
  only by this node's own current HA judgment: on a split-RG non-owner the
  row keeps the `FabricRedirect` the slow path persisted, its validated
  forwarding stamp and its epoch across the periodic liveness re-imports of
  the raw local candidate (`ha_resolution_carry_applies`; the handler states
  the judgment through `direct_arrival_rederivation`, which runs
  `reresolve_stored_session`). A kept redirect is still fenced by every
  check in this list on an HA or generation change (`docs/log/19191.md`).
  The probe refuses a stale incarnation before any accounting
  (`ProbeHitVerdict::Replaced`, counted under the existing
  `post_hit_session_dead_no_record` arm: a dedicated arm's extra counter
  slot shifted `FlowCache`/`BindingLiveState` and cost the whole
  established hit about 6 ns, so it was folded). In-place row updates
  never move the epoch, so a steady flow keeps hitting. Design, the
  in-place-writer analysis, the carry's field list and numbers:
  `session/README.md` "Flow-cache hits bind to the row's incarnation" and
  `docs/log/19173.md`.
- **Replaced-row refusals, counted cold.** A refused hit is evicted and
  attributed by the out-of-line `#[cold]` `evict_refused_cache_hit`
  (`flow_cache_hit.rs`; the established hit carries only the call). Its
  `Replaced` arm also calls `flow_cache::note_flow_cache_replaced_eviction`,
  which bumps the process-global `FLOW_CACHE_REPLACED_EVICTIONS` (no field
  in `FlowCache`, `BindingLiveState` or any other hot struct, so no layout
  shift). Moving the refusal out of line measured 4 ns closer to the tip
  than counting inline (`docs/log/19173.md`). The
  Coordinator exports it (`flow_cache_replaced_evictions_total`) as
  `ProcessStatus.flow_cache_replaced_evictions` and Prometheus
  `xpf_userspace_flow_cache_replaced_evictions_total`. It is the replaced
  subset of the per-binding `post_hit_session_dead_no_record` arm: the
  difference is the genuine no-record (#18656 moved-session) count.

The entry grows by one `u64` for the token; its layout and the
per-hit cost are recorded in `docs/log/19173.md`.

## Matched-view grace for lagging shim stamps (#18560)

The shim stamps every packet with the config/FIB generations in
`userspace_ctrl`, and `classify_metadata` drops a packet whose stamp differs
from the worker's validation (`config_generation_mismatch` /
`fib_generation_mismatch`). Since #18598 the helper advances the stamp 28-48
us after its view store, so packets arriving after a publish carry the new
stamp. What is left is the packets ALREADY QUEUED in a binding's RX ring when
its worker adopts the new view. They are stamped with the view the worker just
left, and before this change they were dropped.

On loss (two diag probes, 0.0.29554 and 0.0.29557, 6 operator moves each under
8-stream load) that was 7-18k packets per move on the node gaining the RGs:
- 97-99.9% were BEHIND (stamp older than the worker); the rest were AHEAD.
- The last one fell within about 1 ms of the slowest worker's adoption, which
  was 5-26 ms after the store.
- For 100% of them the flow-cache entry seeded under their own view was still
  present when they were dropped.

The adoption delay is not the defect: a worker keeps draining its ring under
the old view (legally) until its tick ends. The workers on the gaining node
fall that far behind because a poll tick costs tens of us per packet after a
move (#18714).

The worker now keeps the views it leaves and serves such a packet from its
own view's flow-cache entry:

- **Retention** (`PrevViews`, `types/runtime.rs`). On every adoption the
  worker loop records the view it is leaving: the validation pair plus the
  `Arc<ForwardingState>` it was published with.
  - It keeps up to `MATCHED_VIEW_SLOTS` (2) views, each for at most
    `MATCHED_VIEW_GRACE_NS` (200 ms). Both constants carry their derivation
    from the probes.
  - **Early release** (`PrevViews::release_if_drained`). The views are
    dropped as soon as every binding of the worker has validated a native
    packet with the CURRENT stamp since the adoption and holds no parked
    packet. In native mode each ring has one producer (the queue's XDP
    execution stamps and enqueues together, and generations only go up), so
    nothing older can follow. A generic-mode ring can have several producer
    CPUs only under one of two conditions: RPS is on for its queue, or it
    belongs to a software device whose receive runs on the sender's CPU.
    With per-queue NAPI and RPS off, a generic-mode queue is fed from one
    CPU.
    - The fabric's xdpgeneric parent `ge-x-0-0` is the virtio NIC (`enp7s0`)
      that the `fab0` ipvlan sits on, not a software device.
    - On the loss cluster RPS is on for all six of its RX queues on both
      nodes (`rps_cpus` = `3f`, read 2026-11-01). The several-producer case
      therefore applies to the fabric there.

    When either condition holds, each CPU reads the stamp before taking the
    socket RX lock. For a few us an older-stamped packet can then land
    behind a current one. If the views were already released it is dropped
    as a mismatch, exactly as before this change, and never processed under
    the wrong tables.
    With traffic on every binding a view lives for the ring's drain time
    (milliseconds); only a worker with an idle binding keeps it until the
    200 ms expiry. Every worker tick expires views before any adoption,
    including a neighbor-only publish.

    The RPS path, read in a v6.19-4683-gb7ef56a07672 tree (the 7.0 merge
    window; the lab runs 7.0.0-rc7+):
    1. virtio_net's `receive_buf` records the RX queue
       (`drivers/net/virtio_net.c:2603`), then calls `napi_gro_receive`
       (`:2608`).
    2. `gro_normal_list` (`include/net/gro.h:524`) calls
       `netif_receive_skb_list_internal`. With RPS on, that function sends
       each skb to `get_rps_cpu`'s CPU via `enqueue_to_backlog`
       (`net/core/dev.c:6375-6380`).
    3. That CPU's `process_backlog` (`:6617`) calls
       `__netif_receive_skb_core`, where `do_xdp_generic` runs the program
       (`:5958-5962`). The stamp is read here.
    4. The program's rxq is the recorded queue (`netif_get_rxqueue`,
       `:5368-5376`). So every CPU passes `xsk_rcv_check` for the same
       queue's socket.
    5. Delivery is serialized only by `xsk_generic_rcv`'s `pool->rx_lock`
       (`net/xdp/xsk.c:357`), taken after the stamp was read.
  - **Memory.** A retained view pins the publisher's deep-cloned
    `ForwardingState`, routes included: on the order of 100-150 MB per copy
    with a full IPv4 table. Under BGP churn faster than the grace both slots
    of a worker can stay full, and a lagging worker can pin a different
    older pair than its siblings. So the bound is two copies per worker for
    at most 200 ms each, which the early release usually cuts to the drain
    time.
  - Only a forward move with both views installed earns a slot.
  - A generation that goes down (a reset) clears the list. A publish that
    changes the CoS runtime config clears it too, because the binding's
    queues are rebuilt for the new tables. A neighbor-only republish changes
    no stamp.
- **Park** (`poll_descriptor/mod.rs`, the non-Valid branch). A native RX
  descriptor whose stamp is a generation mismatch AND exactly matches a
  retained view (`PassView::parks`) is pushed onto `BindingWorker::view_held`
  instead of being dropped. It is not recycled.
  - AHEAD stamps never match: retained views are older than the current one.
  - A BEHIND stamp of a view the worker never held does not match either.
  - Both stay drops.
- **Held pass** (`worker/lifecycle.rs`, `poll_binding`). A binding with parked
  descriptors runs its next RX batch as a held pass: no RX read, no injected
  packet, no PMech replays.
  - The `WorkerContext` and validation are built from the retained view that
    matches the first parked stamp (`held_pass_view`).
  - A parked packet of yet another retained view is re-parked.
  - If the view expired, the pass runs under the current view, which drops
    the packet as a mismatch.
- **Flow-cache hit path, compare-only.** For ordinary forwarding traffic
  that reaches the flow-cache stage, a held packet is served only by an
  entry seeded under its own view.
  - The held pass's lookups compare without evicting
    (`FlowCache::held_compare_only`). The cache keeps one entry per key, and a
    lookup with other generations leaves the current entry in place.
  - A miss, or any hit-stage fall-through (an epoch or lease fence,
    egress/owner departed, a changed neighbor MAC, a superseded decision), is
    dropped as a held-view miss. It is not a metadata-generation mismatch:
    the packet is valid against the retained view, so this drop does not
    increment `config_gen_mismatches`, `fib_gen_mismatches`, or the
    AHEAD/BEHIND mismatch witnesses.
  - **Neighbor epochs and held passes (#19034).** The #3048/#5147 neighbor
    check is a per-SHARD epoch: a MAC change or removal of any neighbor in
    the shard marks every entry resolved through it stale. An ordinary pass
    pays one slow-path trip for that. A held pass cannot re-resolve. The hit
    stage evicts the first stale packet's entry, and every later queued
    packet of that flow finds no entry at all, so the flow's whole ring
    backlog is dropped.
    - Until #19034 that happened on every routes-only republish of an RG
      move. `refresh_runtime_snapshot_inner` removed every manager-owned
      neighbor from the dynamic map with nothing reinserted, which bumped
      the shard of each, although the new snapshot carried the same
      neighbors.
    - On loss that was about 90% of the packets a planned move lost
      (`docs/log/19034.md`): one iperf3 stream's backlog of up to about 4k
      segments at a time, and a 0.3-0.6 s stall of that stream.
    - The refresh now advances exactly the shards of keys whose resolution
      it changes (`coordinator/snapshot_refresh.rs`,
      `refresh_changed_neighbor_keys`; see
      `docs/flow-cache-simplification.md`).
      - A manager key it resolves the same way keeps its dynamic row.
      - Every row it does remove bumps. A later learn of the key is a first
        insert, which never bumps, and a later DELNEIGH must find the row.
        A retained view with no static row resolves the key through the
        dynamic map, so a silent removal would leave its flows on the old
        MAC.
      - A cached FabricRedirect takes its MACs from the fabric link. So the
        refresh and `refresh_fabric_links` also bump the
        `(parent_ifindex, peer_addr)` shard of every link whose peer MAC,
        local MAC or `up` state changed, or which went away.
    - Go's neighbor push (`apply_manager_neighbors`) applies the same rule to
      the keys it writes or withdraws. Before #19034 it bumped only for a
      dynamic-row change, so a static-table MAC change behind a fresh dynamic
      row, or a withdrawn static-only key, moved no epoch. Only the
      refresh's bump of every manager key hid that, and #19034 removed that
      bump.
    - The worker stamps every neighbor-dependent forwarding seed (deny seeds
      carry no epoch) from an epoch snapshot taken
      once per tick, BEFORE the tick's view load
      (`worker/loop_body/reconcile.rs`,
      `snapshot_epochs_then_refresh_view`). Go's push and
      `refresh_fabric_links` publish and then bump without moving the
      generation pair, so a per-descriptor snapshot could pair a post-bump
      epoch with the view the tick had already loaded (R4 review of
      b5a55949e3).
    - A genuine MAC change or removal still bumps, and a held pass still
      drops the backlog of a flow whose next hop really moved. That
      includes an entry a worker seeded under the old view in the middle of
      a snapshot refresh: the refresh bumps its changed keys once with the
      row removals and again after it publishes (Codex review F6-1).
    - Tunnel outer ECMP (#19078): `ForwardingResolution::outer_egress_ifindex`
      records the exact outer transport L3 egress ifindex selected by
      `map_outer_onto_tunnel_logical`, and `outer_neighbor_ifindex` returns it
      directly without re-resolving. Both the seed epoch stamp
      (`flow_cache_seed.rs`) and `FlowCacheEntry::neighbor_shard`
      (`flow_cache.rs`) therefore key the member the live resolution actually
      used — even over dynamic-only outer ECMP or across a concurrent neighbor
      change — so a MAC change or withdrawal on that member evicts the entry
      (including on a held pass). Cells: `n1_probe_*` in `flow_cache_tests.rs`
      and `held_pass_drops_tunnel_over_dynamic_only_outer_ecmp_on_live_member_change_19078`
      in `tests_matched_view_18560.rs`.
  - This describes the ordinary flow-cache route, not every pre-cache arm.
    An admitted IPsec passthrough can reinject before the cache, and a
    pending reverse PMech packet can be deferred before it; those paths are
    outside the `generation_held_hits` / `generation_held_misses` witnesses.
  - Any held packet that reaches the no-slow-path guard without being
    consumed by the cache is dropped there: no session lookup, install,
    re-resolution, synced-session purge/promotion/adoption, or NAT allocation.
    Letting held packets into the slow path is what regressed the first
    version: old tables against the current HA state left established flows
    with no session on a node demoting an RG.
- **What a held hit writes, and why that is safe.** The hit accounts the
  packet on its existing session: counters, idle refresh, the TCP probe-hit
  state update and its HA delta.
  - That is what a worker that had drained its ring before adopting would
    have written: same session, same per-flow order (the ring is FIFO and the
    queued packets precede every new one).
  - The cached translation is replayed, so nothing is allocated.
  - "No install" is literal for this worker's session table, flow cache, and
    the node's shared maps: a held hit whose packet completes a TCP handshake
    (`take_probe_stage_transition_forward`) runs the same #16217 shared
    restamps an ordinary hit runs, in `poll_descriptor/flow_cache_hit.rs`,
    and every restamp (including `restamp_shared_forward_wire_established`,
    #19473) mutates existing rows in place only and never inserts a new
    forward-wire alias row.
  - The hit path judges the entry against the LIVE state: the RG epochs, the
    HA lease in the batch's live HA snapshot, and the session's presence in
    THIS worker's session table. A session the current state has demoted or
    deleted is a miss and is dropped, so no held packet forwards for it or
    advertises it.
  - "Live" is per worker. A sibling worker's table is not consulted, so a
    sibling that has not yet applied a DeleteSynced cannot lend its entry to
    this one.
- **Session-table stamps.** A held pass does not run the prologue that
  stamps the session table's live revalidation generations. They stay on the
  current view: the filter, forwarding, policy and app-catalog generations.
  That includes the `policy_revalidation_gen` that `refresh_for_ha_transition`'s
  #10507 A2 reset compares rows against, which can run in
  `apply_worker_commands` (RG2's `RefreshOwnerRGS`) while views are retained.
- **#6592.** No packet is processed under tables newer or older than its own
  stamp: AHEAD stays a drop, and BEHIND runs only under the exact view whose
  pair it carries.
- **Operator semantic (ordinary flow-cache path).** A commit applies to
  packets arriving after its view is installed. An ordinary forwarding packet
  already queued in a receive ring when the worker adopts the new view uses
  its own view's cached decision or is dropped; it is not re-evaluated under
  the new policy. A just-committed deny therefore does not revoke a queued
  established flow's cached accept.
  - The IPsec passthrough reinject and pending reverse PMech deferral arms are
    pre-cache exceptions, as described above. A PMech replay is later checked
    under current validation and may be dropped as a mismatch.
  - The retained-view window for the ordinary path is the ring's drain time,
    bounded by 200 ms (`MATCHED_VIEW_GRACE_NS`). The same scoped statement is
    in `pkg/configstore/README.md`.
- **Witnesses** (per binding, in the status reply):
  - `generation_held_hits`: a held packet consumed by a flow-cache hit under
    its own view.
  - `generation_held_misses`: a held packet dropped at the post-cache
    no-slow-path guard (including no-flow/cache-ineligible packets, misses,
    and hit-stage fall-throughs); pre-cache IPsec reinject and PMech deferral
    are outside these witnesses.
  - `generation_mismatch_ahead` / `generation_mismatch_behind`: metadata
    generation-mismatch drops classified against the pass's validation pair,
    split by direction. A valid held-view miss is not a metadata mismatch
    and does not increment either counter.

  So the saving is measurable and so is what remains: AHEAD on rotated
  forwarding publishes stays a drop by design, while validation-only FIB
  publishes and straddling-batch reseeds are handled by `#19059` below.
- **Validation-only FIB bumps and straddling batches (#19059).**
  - **Eager adoption of validation-only FIB bumps (`types/runtime_view.rs`,
    `try_adopt_validation_only_fib_advance`).** On an AHEAD
    `FibGenerationMismatch` during an ordinary native descriptor pass (with no
    packets parked in the current batch), the worker checks the live
    `RuntimeView` and adopts its `ValidationState` in place **only** when
    `Arc::ptr_eq(worker_forwarding, live.forwarding())` holds (ABA-impossible
    while the worker holds its `Arc`), both snapshots are installed,
    `config_generation` and `neighbor_generation` are unchanged, and
    `fib_generation` strictly advanced. The left view is retained in
    `prev_views`, `seen_current_stamp` is cleared across all worker bindings,
    and `sessions.set_forwarding_revalidation_gen_with_neighbor` advances to
    the adopted pair. Any publish that rotated `ForwardingState`, changed
    `config_generation` or `neighbor_generation`, rolled back, or arrived as a
    spoofed ahead stamp fails closed as an AHEAD drop. The `#11075/#12074`
    route-change alarm in `worker_loop` tracks `last_alarmed_fib_generation`
    separately so eager adoption never suppresses it.
  - **Straddling-batch unread guard (`poll_descriptor/mod.rs`,
    `ReadRx::unread_last`).** When an ordinary batch has already parked at
    least one older-view native descriptor (`parked_in_batch`), the loop stops
    before processing the first subsequent current-view (or eagerly-adoptable
    AHEAD FIB) native descriptor: it calls `received.unread_last()` before
    recording RX/metadata telemetry and breaks so `ReadRx::release` + `Drop`
    cancel the unread tail back onto the RX ring. The immediately following
    `poll_binding` batch runs the held pass while the old-generation
    flow-cache entries are still intact (eliminating up to 63 `NEWER`
    held-misses per flow per publish), and the next batch processes the
    current-stamped tail in strict FIFO order.
- **Cost** (seat AE: stated, not "nothing").
  - Per packet of ordinary (Valid) traffic, the descriptor pass carries five
    well-predicted branches: `held_next < held_len`, the `!pass.held_pass`
    guard before the PMech pop, the register-local `parked_in_batch` guard
    (false on every non-straddling batch), the `metadata_packets` guard, and
    the `pass.held_pass` test on the flow-cache `Consumed` arm. It also carries
    one branch-free flag store, `seen_current_stamp`. Eager FIB adoption sits
    entirely on the cold AHEAD `FibGenerationMismatch` branch. The iperf3 A/B
    against master is the measurement (`docs/log/18560.md`).
  - The park check itself sits in the mismatch branch.
  - Per RX batch, the poll adds one `view_held.is_empty()` test and a
    two-slot `PrevViews::is_empty()` test.
  - Per worker tick, while views are retained, it adds one two-slot expiry
    check and the early-release scan over the worker's bindings. At an
    adoption it adds one flag reset per binding.
  - Parking never allocates: `view_held` is pre-sized to `2 * RX_BATCH_SIZE`,
    and a held pass appends re-parked packets before it drains its consumed
    prefix in place.
  - A held batch does not end the poll's batch loop (`BatchShape`).
- **What runs under the current view.** Only the descriptor pass (flow-cache
  lookup and replay, filters, zones) uses the left view's tables. The TX
  enqueue and its CoS queue selection and fences run under the current
  `forwarding`. A held packet's egress was decided by its flow-cache entry,
  and a CoS runtime change clears the retained views.
  - **Per-zone traffic/flood counters and cold-path histogram (#19536).**
    Before entering a held pass under a rotated retained view
    (`!std::ptr::eq(pass_forwarding, forwarding)`), `poll_binding` flushes
    any pending current-view `ZONE_PENDING`/`FLOOD_PENDING` deltas through
    `forwarding`'s caches (`flush_current_view_counters_before_held_pass`),
    and `poll_binding_process_descriptor_in_view` flushes the held pass's
    own pending deltas through `pass_forwarding`'s caches
    (`flush_pending_zone_and_flood_counters`) before returning. A publish
    that renumbers zone slots therefore never mis-attributes or drops
    held-pass (or preceding ordinary-pass) counts. Cold-path histogram
    accumulators (`binding.cold_path`) stay aligned with the current view's
    `ColdPathSlotMap`: held passes exit at the post-cache guard, and
    `WorkerColdPathCounters::record_policy_sample_for_pass` also skips
    recording whenever `held_pass` is true so a reassigned slot `P -> Q`
    can never latch `builder_collision`.
- **Ordering.** On single-producer (native) RX rings, `#19059`'s
  straddling-batch unread guard breaks the ordinary batch at the first
  current-stamped descriptor after any parked packet so the held pass drains
  the older-stamped prefix first, preserving strict FIFO transmission order
  across the publish. Only multi-CPU RPS reorder windows on generic rings can
  still deliver an older-stamped straggler behind a current-stamped packet.

## First-hit source-NAT revalidation on a non-owner (#16215, #18531, #18691, #18637)

`poll_descriptor/policy_revalidation.rs::source_nat_revocation_on_session_hit_with_demotion_window`
(and its wrapper `source_nat_revocation_on_session_hit_with_ingress`)
is the only producer of `StaleSourceNat`. It judges the FORWARD line of the
hit's pair against live NAT rules and the egress's addresses, once per stale
stamp, on the session-hit slow path (`poll_descriptor/mod.rs`; the flow-cache
hit path never judges). Translation validity belongs to the node that
forwards the egress, so the judgment is declined, keeping the session and
leaving the stamp stale, when the judged line is:

- terminal on a peer-synced row (#16109);
- `FabricRedirect` or `HAInactive`, for any origin (#16215, #18531);
- a non-owner's split-FIB gateway fallback (#18691,
  `judged_line_is_non_owner_gateway_fallback`). This is a local
  `ForwardCandidate`/`MissingNeighbor` that meets all three conditions:
  its egress is in an RG that is not forwarding-active here (an RG-less
  egress, such as a fabric link, never matches); the
  destination's connected owner RG is known and not active here; and the
  egress is not the destination's connected interface. The worker import
  (`session_glue/commands/upsert_synced.rs`) stores that line for a
  peer-owned forward row by design (#326). A reply arriving over the
  fabric judged it and revoked valid flows.

The owner keeps every ground (condition 2). A non-owner still judges a line
on the destination's connected interface (condition 4) and a gateway-routed
destination, which conditions 3 (owner `Unknown`) and 4 (no connected
interface) both exclude, so its end-to-end control pins neither alone. The
shape only condition 3 excludes, a destination whose connected owner RG is
forwarding here while the line leaves on another, inactive-RG egress, is
pinned by the predicate table (`non_owner_gateway_fallback_predicate_table_18691`).
A node with no HA view judges everything. When the node later activates the RG, the
decline is off and the line is judged as the owner's. That is correct only
after `RefreshOwnerRGS` re-resolves it against the activated FIB, which
relies on the #16270 ordering (connected prefixes republished before
`SetRGActive`). The window between the HA store and the queued refresh is
#18705. The operator-level account is in
`docs/ha-failover-status.md` (#18531, #18691).

Defense in depth for the #18620 demotion-window FIB/HA skew (#18637,
`session_glue/resolve.rs::is_demotion_window_fib_skew_non_forwarding`): on a
FIB-stale forward hit where ALL six conditions hold — (1) the stored forward
resolution is locally forwarding (`ForwardCandidate`/`MissingNeighbor`,
`egress_ifindex > 0`) and that egress row still exists in `forwarding.egress`;
(2) its egress RG (or, for a split-RG / RG-0 tunnel with `outer_egress_ifindex
> 0`, its outer underlay egress RG) is `> 0`; (3) live `ha_state` still says
that RG is forwarding-active; (4) `forwarding.peer_owned_rgs` (populated at
snapshot build from `iface.connected_rg_peer_owned`) marks that RG peer-owned;
(5) the raw pre-HA FIB lookup returned `ClusterTerminalHAInactive` or `NoRoute`
(never an operator `DiscardRoute`, `RejectRoute`, `LocalDelivery`, a `#9951`
leak-revoked synthetic `NoRoute`, or a real forwarding egress move); and (6)
the HA-enforced fresh disposition is non-forwarding — `resolve.rs` suppresses
`deferred_forwarding_revalidation` instead of overwriting the stored egress
with `DiscardRoute`/`NoRoute` (egress 0), the packet itself drops cleanly on
its non-forwarding disposition (skipping `DiscardRoute`/`NoRoute` deny-cache
seeding, zone-0 `transit_policy_adjudication`, and kernel TUN slow-path
reinjection), and SNAT, zone-policy, `owner_hit_icmp_verdict`, and
`foreign_hit_verdict` all judge the STORED forward pair against live NAT rules,
live interface addresses, and live zone policy without stamping either
generation (mirroring the reply path's `stored_pair_only` rule). Any real SNAT
withdrawal, interface readdress, policy deny/reject/removal, admitting-interface
zone move into a deny, real route/zone move, `#9951` leak revocation, genuine
operator `DiscardRoute`/`RejectRoute`, or non-skewed `NoRoute` still revokes /
fails closed immediately. Pinned by `tests_demotion_window_fib_18637.rs`.

A reverse hit whose forward companion this worker has not materialized
(`SourceNatRevalidationTarget::NoLocalEntry`) can be judged on the forward row
in the SHARED map (#18710 / #18792, `shared_forward_companion_for_reverse_hit`).
Under #18710 (pre-fanout window for freshly created flows) and #18792 (lazy
per-worker materialization for synced/promoted HA flows and local split-RSS
flows), a reverse-only worker does not hold the forward row in its local
`SessionTable`. The sessionless arm, which fails closed without
`forward_ingress_vlan_id`, would otherwise drop that reply (for TCP SYN-ACK on
fresh flows, and for every reverse packet on split-RSS HA-synced sessions after
failover or RG move).

The shared row is judged only when all four of these hold:
- it is a forward row (`!metadata.is_reverse`);
- its own translation maps back to this reply's reverse key. A shared row at
  the original tuple can belong to a newer flow with a different translation
  (the same client tuple reused), and a stale reverse row of the older flow
  must not be validated by it;
- it carries a non-zero `session_id`, and any shared reverse row and any local
  reverse row name this forward incarnation by carrying its exact full session
  ID, including the worker namespace. The owner and sibling replicas preserve
  that ID; equal counter values from different workers cannot alias. A scoped
  delete uses the reverse key plus that same identity. An initial reply with no
  reverse row yet has no old incarnation to confuse with the shared forward
  row. This prevents a new static-SNAT row from validating an old dynamic-SNAT
  reply;
- it is an authoritative transit forward origin: local-create origins
  (`ForwardFlow`, `MissingNeighborSeed`) or synced/promoted transit origins
  (`SyncImport`, `SyncLiveness`, `SharedMaterialize`, `WorkerLocalImport`,
  `SharedPromote`) whose authoritative forward row lives in `shared_sessions`
  under #18792. Because a shared-companion reverse hit has no local forward
  row (`canonical_key == None`) and therefore no local `judged_epoch`, the
  `#16217` established-session decline on `canonical_key == None` is scoped
  strictly to unpromoted cluster-synced rows (`is_cluster_synced_origin()`)
  whose forward and reverse halves (shared and local) are both open,
  established, and traffic-carrying (`fwd_packets + rev_packets > 0 ||
  last_served_ns > 0`), AND whose sole validation failure is structural
  unmapped egress (`invalid_reason.is_none()`, stored egress absent from
  `forwarding.egress`, plain dynamic SNAT `stored_static == Some(false)` with
  no NAT64/NPTv6/DNAT and live dynamic rules present).
  All rule, provenance, static-precedence, NAT64, NPTv6, DNAT, dynamic-SNAT
  rebound, and allocation-conflict invalidations revoke immediately on both
  `SyncImport` and `SharedPromote` regardless of traffic counters.
Every other origin keeps the sessionless arm:
- `FabricPuntSeed` is a local note of a flow whose authoritative session is
  the peer's;
- `LocalMiss`, `ReverseFlow` and `TunOrigin` are not a transit flow this node
  translated.

A reply with no shared companion also keeps the sessionless arm. With no
local row, a failed judgment drops only the packet.

## A superseded stale Close sends no HA close (#19026)

`session_delta.rs::flush_session_deltas` already treats a Close whose tuple
now holds a different incarnation as STALE
(`close_delta_is_stale_incarnation`): it still owes scoped, id-conditional
teardown, but skips the bare-keyed BPF/conntrack deletes. #19026 adds one
narrower case on top of it. A stale Close is SUPERSEDED when its EXACT key
(routing domain and discriminator included) holds a different nonzero
incarnation, in the flushing worker's table or in the shared primary map
(`close_delta_is_superseded_on_exact_key`), and that incarnation reaches the
peer's row for the key (`replacement_reaches_the_peer`). For a superseded
Close the flush
skips only the HA session-sync legs: the binary event-stream frame and the
RPC fallback. The id-conditional local teardown and the RT_FLOW
SESSION_CLOSE still run.

- **Why.** The binary HA Close (type 2) carries no session id, and the
  daemon's id-conditional peer delete exists only for a stated routing
  domain (`pkg/daemon/daemon_ha_userspace_stream.go`,
  `queueDeltaSink.deleteV4/V6`). In routing domain 0 it is a bare delete.
  Arriving after the replacement's Open, it deleted the replacement on the
  peer (Codex R16 F1). The close-permit barrier made that order reachable on
  ONE worker: a Close parked at the RX bound (`worker/loop_body/close_barrier.rs`)
  lets RX admit a replacement on the exact key, and the post-RX export
  flushes Open(B) before the next tick retries Close(A).
- **Why skipping is safe.** The replacement's own Open overwrites the peer's
  row for that exact key, and the replacement's own Close later retracts it.
- **Other-scope staleness** (the same bare tuple under another routing domain
  or discriminator, #10512) is not superseded, so the old key keeps its HA
  Close. It is the old key's own delete.
  - **Residual, pre-existing (#10512 class; R14 review of bbe57884f2, B).**
    A routing-domain-0 Close goes out as a BARE delete
    (`queueDeltaSink.deleteV4/V6` needs a stated domain for the scoped
    form). The peer resolves it through its bare-keyed mirror
    (`pkg/dataplane/types.go` `SessionKey` has no domain;
    `session_store.go` `DeleteWithCompanions*` -> `GetSession*` ->
    `DeleteKnown*`).
  - So if the peer's mirror row for the bare tuple is the OTHER scope's
    session, the domain-0 Close can retract it. That session is an import
    there, so the #9714 guard does not refuse it.
  - Master has the same cross-worker. Parking adds the same-worker order.
    Gating it is a #10512 design question.
- **A replacement the peer never hears of does not supersede** (R13 review of
  bbe57884f2, F1-gap). A `MissingNeighborSeed` is telemetry-only (#13974),
  and the Go sender drops both it and a `LocalDelivery` session
  (`daemon_ha_userspace_stream.go`). With such a replacement the peer still
  holds A, so A keeps its HA Close.
  - A `FabricPuntSeed` is also dropped by the Go sender, but it stands for a
    flow the PEER adjudicated (#7770, #18620). The peer's own row is the
    authority there, and a bare delete would remove it, so it still
    supersedes.
    - Residual (R14 review of bbe57884f2, C): if the peer's row for the key
      is still A, nothing announces a replacement, and A ages out by the
      peer's own idle or HOLD-ceiling expiry, `min(3 x timeout, ABS)`. That
      is bounded and converging.
- **Residual.** A different local or shared id is not proof that the peer
  received Open(B). If Open(B) is lost (stream loss), the peer keeps A until
  the loss latch's LossResync re-exports table truth, B's own Close retracts
  the key, or the peer's own idle or HOLD expiry removes it.
- **Not claimed: RT_FLOW exactly-once.** The gate removes only the HA legs of
  a superseded Close. A restored `SharedPromote` session still has a copy on
  every worker, and each copy closes at its own idle deadline, as on master.
  Its RT_FLOW Close is therefore emitted once per copy (3 on the three-worker
  restore fixture). One Close per restored session is #19063.
- Cells: `worker/loop_body/superseded_close_ha_leg_19026_tests.rs` (the
  same-worker schedule through the real flush and a connected event stream,
  its non-superseded twin, the other-scope flush, the exact-key gate, and the
  non-announcing replacement twins).

## Post-respawn local-authority re-earn (#19030)

After a worker teardown/respawn that preserves `shared_sessions`
(`Coordinator::stop_inner(false)` + `replay_synced_sessions` /
`replay_late_synced_sessions`), every preserved locally-owned row
(`ForwardFlow`, `ReverseFlow`, `LocalMiss`, `SharedPromote`) is replayed to the
fresh workers as a `WorkerLocalImport` replica (preserving translated-port
reservations). Without an authority re-earn path, no worker holds local
authority to emit expiry `Close`, HA delete, or RT_FLOW `SESSION_CLOSE`.

- **Signal (`SharedSessionOwnerRgIndexes::unowned_local_authority`):** a
  `shared_sessions`-synchronized set paired with a lock-free `AtomicUsize`
  count (`types/session_index.rs`). Marked in `stop_inner(false)` and
  `replay_synced_sessions`; cleared on `publish_shared_session`,
  `remove_shared_session_if`, `demote_shared_owner_rgs`, `clear`, and
  `handle_prewarm_keys_command` (via `prewarm_reverse_synced_sessions_in_request`)
  restoring `SharedPromote`.
  In steady state (`count == 0`), `WorkerLocalImport` hits and shared-map
  publishes/removals pay a single atomic load and zero mutexes.
- **Re-earn path (`session_glue/promote.rs`, `session_glue/materialize.rs`, `session_glue/commands/upsert_synced.rs`):**
  on a `WorkerLocalImport` hit (or pre-drain shared-hit materialize, or a
  reverse hit's forward partner `F`), when this node forwards the session's RG
  (`node_forwards_session_rg`, rejecting standby / expired-lease /
  non-forwarding RGs even on fabric hits), the shared row is the same non-zero
  incarnation with `SessionOrigin::is_reearnable_local_authority()`, and no
  live worker holds authority, the worker verifies the unowned mark read-only
  under the `#18552` `TupleGate` install permit + `shared_sessions` lock
  (`verify_reearn_row_incarnation`), promotes to `SharedPromote`, ensures its
  SNAT/NAT64 worker holder bit is reserved (`reserve_reearned_forward_nat_for_worker`),
  publishes (atomically removing the key from `unowned_local_authority` under
  `shared_sessions` while the install permit is still held), and replicates
  `WorkerLocalImport` to siblings with no Close and no delete fan-out. Any
  pre-publish abort drops the permit without rollback, and any racing sibling
  observes `Deferred` and suppresses flow-cache seeding. `handle_upsert_synced`
  never allows a `WorkerLocalImport` replica upsert to replace a live local
  authority row, so queued replay upserts never clobber a pre-drain re-earned
  `SharedPromote` row (standalone mode included). Exactly one racing worker
  wins; subsequent idle expiry closes the session once (1 HA Close, 1 RT_FLOW
  `SESSION_CLOSE`, shared row removed, NAT reservation released).
- **Scope / residual:** Design `(a')` in `#19030` covers packet-hit re-earn.
  An idle preserved locally-owned session that receives zero packets after
  respawn (and no RG-activation prewarm) remains as `WorkerLocalImport`
  replicas until traffic hits it or its RG activates.
- Cells: `worker/loop_body/respawn_authority_reearn_19030_tests.rs`.

## Hot-path constants

- `RX_BATCH_SIZE = 64`
- `TX_BATCH_SIZE = 64`
- `MAX_RX_BATCHES_PER_POLL = 4`
- `FILL_WAKE_SAFETY_INTERVAL_NS = 500_000` (lost-wakeup safety net)
- `HEARTBEAT_GRACE_PERIOD_NS = 6 * 1_000_000_000`

These are paired with cache-footprint and CoS-quantum invariants —
const-asserts catch unintentional changes.

## CPU pinning

`worker::pin_current_thread(worker_id)` (in `neighbor.rs`) honors the
inherited systemd `CPUAffinity=` mask. Worker N pins to the N-th
*allowed* CPU in that mask, so `CPUAffinity=2 3 4 5` puts workers
0..3 on CPUs 2..5 — outside the default mask but inside the unit's.
Don't revert to absolute-index pinning; the `CPUAffinity=` test catches
it explicitly.

## Reading order

`coordinator/mod.rs` for ownership and lifecycle, then
`worker/mod.rs` for the dispatch, then the sibling `poll_stages.rs`
for the per-packet stages, then peer modules as needed.
