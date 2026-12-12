# #18734 — Carry Resolved Forwarding Class & Loss Priority in the Fabric Stamp (Design)

- **Issue:** `#18734` (`fabric: carry the forwarding class in the fabric stamp, removing the #13967 BA fallback (design)`)
- **Status:** Design proposal (no implementation code in this change)
- **Base commit audited:** `origin/master` (`dd33517aa4`)
- **Related issues:** `#18719` (scoped fabric advisories & segment watcher), `#13967` (V2 BA classification preservation & fallback advisory), `#14663` / `#14636` / `#16506` / `#19468` (filter forwarding-class finality & final-class-only DSCP rewrite keying), `#11337` (V2 NAT-scope stamp), `#15916` (ambiguous all-RGs-local stamp withholding), `#16023` / `#18733` (fabric stamp authentication), `#18518` (V1 low-16 zone resolution)

---

## 0. Problem Statement & Design Goals

When an HA cluster node redirects a packet across the fabric (`ForwardingDisposition::FabricRedirect`), the egress node receives the frame on its fabric parent/overlay interface (`ingress_ifindex = fabric.parent_ifindex`):

- **V2 scoped stamps (`02:bf:73:<24-bit-id>`)** carry a deterministic hash of `(zone_id, ifname, routing_instance)` (`userspace-dp/src/afxdp/forwarding/fabric.rs:808-853`). Stage 9 recovers the peer's local logical ifindex into `meta.fabric_ingress_ifindex` (`userspace-dp/src/afxdp/poll_stages.rs:950-962`), and `#13967` / `#14663` re-derive BA classification and re-walk the customer input filter on the receiver using `fabric_ingress_ifindex` (`userspace-dp/src/afxdp/tx/cos_classify_ba.rs:45-78`, `userspace-dp/src/afxdp/tx/cos_classify.rs:92-104`).
- **V1 zone-only stamps (`02:bf:72:fe:<zone-hi>:<zone-lo>`)** carry only the low 16 bits of `StableZoneID` (`forwarding/fabric.rs:761-787`, `frame/inspect.rs:3169-3184`). Because `meta.fabric_ingress_ifindex` stays `0`, the receiver cannot look up the peer's ingress BA classifier or customer input filter and falls back to the fabric parent's local binding — or egress best-effort defaults if the fabric parent has none (`docs/cos-traffic-shaping.md:1308-1326`, `#13967`).
- **Even on V2 stamps today**, two structural defects remain:
  1. **802.1p PCP loss across fabric:** `resolve_fabric_redirect_from_list` emits fabric frames with `tx_vlan_id: 0` (`forwarding/fabric.rs:748`), stripping the customer's ingress 802.1Q tag. Re-running an `ieee-802.1` BA classifier on the receiver therefore sees `ingress_vlan_present == 0` and misses.
  2. **Redundant receiver work:** The receiver repeats the ingress BA table walk and customer input-filter re-walk (`cos_classify.rs:797-841,1739-1802`) for information the sender already had in L1d when it punted the frame.

**Goal:** Carry the sender-resolved ingress CoS verdict — forwarding-class queue ID, loss priority, classification authority (`None` / `IngressBA` / `IngressFilterFinal`), ingress-filter DSCP-lock bit, and a 16-bit forwarding-class table identity hash — inside a fixed-size, XDP-transparent fabric trailer (unifying cleanly with `#18733`'s authenticated fabric trailer). This eliminates the `#13967` BA fallback for **every** stamped arrival (V1 and V2), fixes 802.1p PCP across fabric, preserves `#14663`/`#16506`/`#19468` filter finality and rewrite semantics, supports zero-downtime rolling upgrades, and retires `fabricBAFallbackAdvisory13967`.

---

## 1. Q1 — Space & Wire Encoding

### 1.1 Exact Semantic Bit Budget (Codebase Ground Truth)

Issue `#18734` initially estimated 5–6 bits assuming Junos-classic queues `0..7` (3 bits). Auditing `origin/master` (`dd33517aa4`) proves xpf's queue domain is **8 bits (`0..=255`)**, not 3 bits:

| Signal | Codebase Source (`dd33517aa4`) | Domain | Exact Width |
| :--- | :--- | :--- | :--- |
| Forwarding-class queue ID (`fc_queue_id`) | `pkg/config/compiler_validate_strict_cos.go:793-824` ("xpf's valid queue range is `0..255` (the dataplane's `u8` queue id), NOT the Junos-classic `0..7`"); `pkg/config/compiler_class_of_service.go:580-708` (strict 1:1 `FC <-> queue` bijection); `userspace-dp/src/afxdp/types/cos.rs:86,110` (`queue_id_bitmap: [u64; 4]`, `Option<u8>` preserving queue 255); `forwarding_build/cos.rs:709` (`QueueId::try_from_snapshot`) | `0..=255` | **8 bits** |
| Loss priority (`plp`) | `userspace-dp/src/afxdp/types/cos.rs:106` (`COS_LOSS_PRIORITY_LEVELS = 4`); `forwarding_build/cos.rs:123-131` (`low=0`, `medium-low=1`, `medium-high=2`, `high=3`) | `0..=3` | **2 bits** |
| Classification authority (`authority`) | Must distinguish: `0b00` = explicitly evaluated & unclassified (suppresses fabric-parent fallback), `0b01` = ingress BA classifier, `0b10` = ingress firewall filter `then forwarding-class` final (`#14663`), `0b11` = reserved/invalid | 4 states | **2 bits** |
| Ingress filter DSCP-lock (`dscp_lock`) | `tx/cos_classify.rs:1886` (`effective_dscp_rewrite.or(cos_rewrite)`): an ingress input filter `then dscp` (already applied on sender before punt) must prevent the receiver's egress CoS rewrite-rule from overwriting it, while still letting an egress output filter `then dscp` override it | bool | **1 bit** |
| CoS class-map hash (`fc_map_hash16`) | Deterministic FNV-1a-16 digest of the sorted `(fc_name, queue_id)` table (see §3.2) — detects queue-renumbering / add / delete skew in a single 16-bit compare during mixed-config commit/rollback windows | `u16` | **16 bits** |
| **Total lossless payload** | | | **29 bits** (4 bytes aligned) |

> **Why a 3-bit or 4-bit FC encoding is rejected:** Restricting the wire encoding to queues `0..7` or `0..15` would silently break valid, strictly-committed xpf configurations using queues `8..255` (`pkg/config/compiler_validate_strict_cos.go:793`), re-introducing a partial `#13967` fallback for higher-numbered forwarding classes and violating the bijection invariant.

### 1.2 Current V1 & V2 MAC Wire Layout and Collision Math

Current fabric source-MAC layouts (`userspace-dp/src/afxdp/mod.rs:638-640`, `forwarding/fabric.rs:784-785,845-852`, `frame/inspect.rs:3122-3184`, `pkg/config/zoneid.go:57-63`):

- **V1 zone stamp:** `[0x02, 0xbf, 0x72, 0xfe, zone_hi, zone_lo]` — 4-byte fixed prefix (`02:bf:72` shared with RETH virtual MACs; `0xfe = FABRIC_ZONE_MAC_MAGIC`) + **16 bits** (`StableZoneID(name) as u16`, `0x0000` unusable; collisions fail closed as `Invalid` drop per `#18518` at `types/forwarding/state.rs:881-922` and `forwarding_build/zones.rs:254-281`). **0 free bits.**
- **V2 NAT-scope stamp:** `[0x02, 0xbf, 0x73, id_hi, id_mid, id_lo]` — 3-byte fixed prefix (`FABRIC_NAT_SCOPE_MAC_PREFIX`) + **24 bits** (`fabric_nat_scope_stamp_id(zone_id, ifname, routing_instance)` FNV-1a, non-zero; collisions drop the unit back to V1 per `forwarding_build/interfaces.rs:2987-3020`). **0 free bits.**
- Both prefixes are pinned in the `#18719` segment watcher (`pkg/fabricsegment/tracker.go:147-149`: `src[0]==0x02 && src[1]==0xbf && (src[2]==0x72 || src[2]==0x73)`).

Stealing $k$ bits from V1 or V2 yields birthday collision probability $P(n, M) \approx 1 - e^{-n(n-1)/(2M)}$ where $M = 2^{b-k} - 1$:

| Stamp | Bits Stolen ($k$) | Remaining ID Bits ($b-k$) | $n=16$ | $n=64$ (`MaxZones`) | $n=256$ units | $n=1000$ units | Failure Mode on Collision |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **V1 (current)** | 0 | 16 | 0.18% | **3.03%** | — | — | Terminal `Invalid` drop (`#18518`) |
| **V1 (lossy 6b CoS)** | 6 | 10 | 11.1% | **86.1%** | — | — | Terminal `Invalid` drop (catastrophic) |
| **V1 (lossless 12b CoS)** | 12 | 4 | 100% | **100%** | — | — | Unusable ($M=15$) |
| **V2 (current)** | 0 | 24 | 0.0007% | 0.012% | **0.194%** | 2.93% | Demotes unit to V1 (loses NAT scope) |
| **V2 (lossy 6b CoS)** | 6 | 18 | 0.046% | 0.77% | **11.7%** | **85.1%** | Demotes unit to V1 |
| **V2 (lossless 12b CoS)** | 12 | 12 | 2.89% | **38.9%** | **99.97%** | 100% | Unusable |

Stealing even 6 bits makes V1 unusable at `MaxZones = 64` (86.1% collision -> terminal drops) and degrades V2 to 11.7% at 256 logical units — while still failing to represent queues `8..255`, carrying no `fc_map_hash16`, and offering zero path to `#18733` cryptographic authentication.

### 1.3 Wire-Format Options Trade-Off Table

| Option | Bit Capacity | V1/V2 Collisions | XDP BPF Shim (`userspace-xdp/src/lib.rs`) | NIC RSS & Switched Fabric VLANs | Unifies with `#18733` Auth? | Rolling-Upgrade Safe? | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **A. Pack into V1/V2 MAC bytes** | ≤6b (lossy; drops queues `8..255`) | Severe (V1: 86% @ 64 zones; V2: 11.7% @ 256 units) | Unchanged | Preserved | No (still unauthenticated L2 MAC) | Requires new OUI + `fabricsegment` update | **REJECT** |
| **B. Repurpose 802.1Q VLAN tag (PCP/DEI/VID)** | 16b | Unchanged | Hard-drops QinQ (`userspace-xdp/src/lib.rs:682-685`, `USERSPACE_FALLBACK_REASON_QINQ_DROP`) | **Broken**: conflicts with operator switched fabric VLANs (`pkg/fabricsegment/tracker.go:172`); bridges rewrite/strip PCP | No | No | **REJECT** |
| **C. Custom EtherType shim between L2 and L3 (e.g. `0x88b5`)** | Arbitrary | Unchanged | **Broken**: `userspace-xdp/src/lib.rs:666-701` passes every non-IP/IPv6 EtherType via `pass_non_ip_l2_direct()` (`XDP_PASS` to kernel), bypassing AF_XDP | **Broken**: defeats NIC inner IP/L4 RSS hashing; requires lockstep BPF upgrade | Possible, but BPF flag-day | **No** (old peer XDP passes all punts to kernel) | **REJECT** |
| **D. Fixed-size Ethernet Trailer anchored at `raw_declared_end`, unified with `#18733`** | **Lossless** (8B standalone `XPFC`; 4B inside `#18733` envelope) | **Zero** (V1 keeps 16b, V2 keeps 24b) | **100% transparent**: outer EtherType stays `0x0800`/`0x86dd`, `l3_offset` unchanged | **100% preserved**: NIC RSS & 802.1Q fabric VLANs work untouched | **Yes — native**: `#18733`'s MAC covers the CoS bytes | **Yes**: gated on `capFlag2FabricCoSStamp` + unconditional RX dual-parse | **RECOMMEND** |

### 1.4 Recommended Wire Format (Option D — `XPFC` Trailer & `#18733` Unification)

#### Placement: Anchored at Unclamped `raw_declared_end` (Immune to NIC 60-Byte Minimum-Frame Padding & Truncated-Header Lies)

A naive fixed-tail trailer (`frame[frame.len() - 8..]`) breaks on short frames: a 20-byte IPv4 packet (14B Eth + 20B IP + 8B trailer = 42 bytes < 60-byte Ethernet minimum without FCS) gets zero-padded by the NIC to 60 bytes, shifting `frame.len()` past the trailer. Conversely, the existing `declared_l3_end` helpers (`userspace-dp/src/afxdp/frame/inspect.rs:1792-1839`) **clamp** IPv4 `total_len` / IPv6 `40 + payload_len` to `[l3 + hdr, frame.len()]`, which would hide a lying-long or truncated datagram and read/write the wrong offset.

Instead, both TX and RX MUST compute an **unclamped `raw_declared_end`**:

```text
raw_declared_end:
  IPv4: require frame.len() >= l3_offset + 20; ihl = (ip[0] & 0x0f) * 4;
        require ihl >= 20 && total_len >= ihl;
        raw_declared_end = l3_offset + total_len
  IPv6: require frame.len() >= l3_offset + 40;
        payload_len = u16::from_be_bytes([ip[4], ip[5]]);
        // RFC 2675 jumbogram guard: omit XPFC when payload_len == 0 AND
        // (next_header == 0 [Hop-by-Hop] || frame.len() > l3_offset + 40 has non-zero tail)
        raw_declared_end = l3_offset + 40 + payload_len
```

- **TX precondition (sender):** Emit `XPFC` ONLY when `raw_declared_end` succeeds and `raw_declared_end <= source_frame.len()` (rejecting truncated / lying-long IPv4 headers and IPv6 `payload_len == 0` jumbograms). When the precondition fails, omit the trailer (keeping the bare V1/V2 MAC stamp) and increment `xpf_userspace_fabric_cos_trailer_unencodable_omitted_total`.
- **RX Stage 9 precondition (receiver):** Compute unclamped `raw_declared_end` and require `raw_declared_end + FABRIC_COS_TRAILER_LEN <= frame.len()`. Read the 8-byte trailer using unaligned `u64::from_be_bytes` (matching TX's unaligned `u64::to_be_bytes` write at `raw_declared_end`, since `raw_declared_end` can have arbitrary byte alignment).
- **Minimum-frame padding & NIC FCS precondition:**
  - When `raw_declared_end + 8 >= 60` (all normal TCP/UDP frames ≥ 46B IP payload): `frame.len() == raw_declared_end + 8` with zero NIC padding.
  - When `raw_declared_end + 8 < 60`: the NIC appends trailing zero-pad bytes *after* `raw_declared_end + 8`; the receiver reads `frame[raw_declared_end .. raw_declared_end + 8]` at the exact deterministic offset and verifies any remaining bytes `frame[raw_declared_end + 8..]` are all zero (valid Ethernet min-frame pad only when `raw_declared_end + 8 < 60`).
  - **NIC offload constraint:** `NETIF_F_RXFCS` MUST remain disabled on fabric parent NICs (as in all xpf AF_XDP bindings); enabling `NETIF_F_RXFCS` would append 4 non-zero FCS bytes after the trailer and trip the non-zero trailing-pad guard.
- **Stage 9 strip invariant:** Once Stage 9 extracts the trailer, it immediately clamps the packet extent to `raw_declared_end` (`meta.pkt_len = raw_declared_end as u16` and trimmed frame slice `&packet_frame[..raw_declared_end]`). This preserves the `UserspaceDpMeta::pkt_len` invariant (`userspace-dp/src/afxdp/types/mod.rs:184-215`) so downstream filter/policy/policer/session/zone byte counters never count trailer bytes, and neither in-place descriptor rewrite (`apply_rewrite_descriptor_with_l3_info`) nor `build_forwarded_frame_into_from_frame` (which already trims to `declared_l3_end` via `trim_l3_payload` at `userspace-dp/src/afxdp/frame/mod.rs:1880-1915`) ever leaks trailer bytes onto customer egress.

#### Standalone 8-Byte `XPFC` Trailer Layout (when `#18734` runs without `#18733` or with `#18733` auth disabled)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   magic = "XPFC" (0x58504643)                 |  bytes 0..4
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|ver|L|R|au |plp|  fc_queue_id  |         fc_map_hash16         |  bytes 4..8
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Field specification (big-endian on wire):
- `bytes[0..4]`: `magic = [0x58, 0x50, 0x46, 0x43]` (`"XPFC"` — distinct from `"BPFX"`, `"XPFA"`, `"XPFE"`, `"XPFT"`, `"XPFR"` in `pkg/cluster/heartbeat_wire.go:26-95`).
- `byte[4]` (`version_flags`, 8 bits MSB → LSB):
  - `bits 7..6` (`ver`, 2 bits): `0b01` = v1 (`0b00`/`0b10`/`0b11` invalid → fail-safe ignore per §3.3).
  - `bit 5` (`L` = `FLAG_INGRESS_FILTER_DSCP_LOCK`, 1 bit): `1` iff the sender's ingress input firewall filter (or ingress 3-color policer) set an explicit DSCP rewrite on this packet.
  - `bit 4` (`R`, 1 bit): reserved, MUST be `0` on transmit; non-zero → fail-safe ignore.
  - `bits 3..2` (`au` = `authority`, 2 bits): `0b00` = `None` (evaluated & unclassified), `0b01` = `IngressBA`, `0b10` = `IngressFilterFinal` (`#14663`), `0b11` = Reserved/Invalid (fail-safe ignore).
  - `bits 1..0` (`plp`, 2 bits): `0` = `low`, `1` = `medium-low`, `2` = `medium-high`, `3` = `high`.
- `byte[5]`: `fc_queue_id: u8` — full `0..=255` forwarding-class queue ID bijection (`0` when `authority == 0b00`).
- `bytes[6..8]`: `fc_map_hash16: u16` (big-endian) — `FNV-1a-16` over the node's canonical sorted `(fc_name, queue_id)` table XOR-folded with `u16::from_be_bytes([src_mac[4], src_mac[5]])`.
  - **Dual purpose in 16 bits:** XOR-folding with the fabric `src_mac` low bytes binds the trailer to this frame's MAC stamp AND simultaneously verifies cross-node forwarding-class table equality (preventing both accidental collision with random trailing slack and silent mis-classification across queue-renumbering commits — see §3.2).

#### Security Model, `#18733` Unification & Anti-Downgrade Invariant

**Standalone `XPFC` Threat Model (Explicit Disclosure):**
The standalone 8-byte `XPFC` trailer uses an **unkeyed** `fc_map_hash16 ^ mac_low16` integrity/skew fold, NOT a cryptographic MAC. Therefore, on an **untrusted/shared L2 fabric segment** where `#16023` `require_authenticated_fabric_stamps` is off and `#18733` is not yet active, an L2-adjacent attacker who can already clone a valid V1/V2 outer source MAC (`#10105` / `#16023` residual) could also forge `XPFC` claims — specifically `authority = IngressFilterFinal`, `dscp_lock = 1`, or priority queue elevation on `Ambiguous` session-hit arrivals. Shared-L2 deployments MUST rely on `#16023` V0 link authentication (MACsec/802.1X) or `#18733` keyed trailer authentication; standalone `XPFC` assumes the `#10105` private two-peer fabric boundary (`docs/fabric-cross-chassis-fwd.md:1382-1390`).

**Unification with `#18733` (Authenticated In-Band Fabric Trailer) & Wire Reconciliation:**
Issue `#16023` / `#18733` proposes an authenticated in-band fabric trailer carrying a 16-byte keyed MAC (dual SipHash / HMAC), epoch, and header flags, signalled by distinct authenticated outer source-MAC prefixes (`02:bf:74` / `02:bf:75`) and a fixed-tail trailer format. Reconciling the two designs:

1. **Hard `#18733` Anti-Downgrade Invariant:** When `#18733` `required` authentication mode is armed, **standalone unauthenticated `"XPFC"` trailers MUST be rejected** (the outer unauthenticated frame drops at Stage 9 and no unauthenticated CoS bytes are ever honored). Under `#18733` `required` mode, CoS metadata is trusted **only** when carried inside `#18733`'s MAC-verified envelope (covered by the 16-byte keyed tag alongside `src_mac` and the authenticated prefix).
2. **If `#18733` lands first:** `#18734` places its 4-byte CoS sub-record `[version_flags: u8, fc_queue_id: u8, fc_map_hash16: u16]` directly inside `#18733`'s authenticated envelope (0 extra framing bytes beyond `#18733`; the same fixed-tail vs `raw_declared_end` framing rule applies uniformly because `#18733`'s trailer is ≥ 28 bytes, making even a 20-byte IPv4 packet `14 + 20 + 28 = 62 >= 60` bytes with zero NIC min-frame padding!).
3. **If `#18734` lands first:** `#18734` ships the standalone 8-byte `raw_declared_end`-anchored `XPFC` trailer under `02:bf:72` / `02:bf:73` (disabled/permissive posture). When `#18733` later lands, `02:bf:74` / `02:bf:75` authenticated frames carry the identical 4-byte CoS sub-record inside `#18733`'s MAC-verified envelope, keeping Stage 9's `FabricCoSStamp` consumer and `tx/cos_classify.rs` 100% unchanged.
4. **Capability-bit budget coordination:** In `pkg/cluster/sync_fence_ack_7147.go:196-245`, `localCapabilityFlags2` bits `0..5` are already allocated (`1 << 4` is `#19302` `capFlag2NonTCPAppReplyPromotion`, `1 << 5` is `#18621` `capFlag2RethNeighborSync`), leaving **only bits `1 << 6` and `1 << 7` free**. `#18734` claims `1 << 6` (`capFlag2FabricCoSStamp`) and reserves `1 << 7` for `#18733` (or vice versa if `#18733` lands first); any subsequent capability will add a third capability byte (`localCapabilityFlags3`).

#### UMEM Tailroom Safety, Post-L2 MTU Guard, Complete TX Builder Census & Retry Idempotency

1. **UMEM capacity & in-place tailroom guard:**
   - `tx_frame_capacity()` is **`UMEM_FRAME_SIZE as usize = 4096`** (`userspace-dp/src/afxdp/mod.rs:368,732-734`), NOT `3584` (the kernel adds `UMEM_HEADROOM = 256` + `XDP_PACKET_HEADROOM = 256` at the front of the 4096-byte UMEM chunk, leaving `4096 - offset_in_chunk` tailroom).
   - **Mandatory tailroom check on EVERY in-place TX path:** `classify_in_place_l2_rewrite` returns `SameLength` without verifying that 8 extra trailing bytes fit inside the current 4096-byte UMEM chunk. On a jumbo frame near the chunk boundary, blindly writing 8 bytes past `tx_offset + tx_frame_len` would corrupt the adjacent UMEM chunk. Therefore, every in-place TX path MUST check `descriptor_view_in_same_umem_frame(desc.addr, tx_offset, tx_frame_len + FABRIC_COS_TRAILER_LEN)`; if tailroom < 8 bytes, fall back to the copy-TX path (which starts at offset 0 of a fresh 4096-byte TX chunk) or omit the trailer and count `fabric_cos_trailer_mtu_omitted_total`.
2. **Post-L2-rewrite MTU guard (deriving ceiling from `ForwardingState.egress`):**
   - `FabricLink` (`userspace-dp/src/afxdp/types/forwarding/fabric.rs`) carries no `mtu` field. The sender derives the fabric parent's L3 MTU from `forwarding.egress.get(&fabric.parent_ifindex).map(|e| e.mtu)` (0 = unconstrained / fallback to `tx_frame_capacity()`).
   - **Post-L2-rewrite math:** The MTU guard MUST evaluate against the **post-L2-rewrite TX frame length** (not RX `raw_declared_end`, which is 4 bytes larger when an ingress 802.1Q VLAN tag is stripped by `tx_vlan_id = 0`):
     - `tx_ip_len + FABRIC_COS_TRAILER_LEN <= fabric_l3_mtu` (equivalently `tx_frame_len + 8 <= fabric_l3_mtu + 14` untagged, or `fabric_l3_mtu + 14 - 4` if the fabric parent carries a VLAN tag).
   - **Default 1500-MTU fabric disclosure:** On a default non-jumbo 1500-MTU fabric parent (`fabric_l3_mtu = 1500`), full-MSS customer packets with `tx_ip_len` in `1493..=1500` bytes cannot fit an 8-byte trailer without exceeding the fabric NIC's L2 MTU. Those frames **omit `XPFC`** (forwarding safely with bare V1/V2 MAC stamp rather than dropping at the NIC), increment `xpf_userspace_fabric_cos_trailer_mtu_omitted_total`, and fall back to `#13967` on V1. Consequently, `#13967` Retirement Gate #3 (§6.2) requires a commit-time advisory whenever `fabric_mtu < max_data_iface_mtu + 8` (i.e. non-jumbo fabric links `< 1508` MTU for 1500-MTU data interfaces).
3. **Complete Census of ALL 6 `FabricRedirect` TX Frame Builders (Every One Must Emit or Explicitly Guard `XPFC`):**
   1. **`build_forwarded_frame_into_from_frame`** (`userspace-dp/src/afxdp/frame/build/mod.rs`) — copy-TX path; note `build_forwarded_frame_from_frame_inner` (`userspace-dp/src/afxdp/frame/mod.rs:1093`) MUST bump its pooled buffer allocation from `frame.len().saturating_add(4)` to `frame.len().saturating_add(4 + FABRIC_COS_TRAILER_LEN)` (`+ 12`).
   2. **`rewrite_forwarded_frame_in_place`** (`userspace-dp/src/afxdp/frame/mod.rs:1729`) — generic in-place TX path; gated by `descriptor_view_in_same_umem_frame(..., tx_frame_len + 8)` and post-L2 MTU guard.
   3. **`apply_rewrite_descriptor_with_l3_info`** (`userspace-dp/src/afxdp/frame/mod.rs:1334-1359`, called from `poll_descriptor/flow_cache_hit.rs:1180`) — flow-cache fast-path in-place rewrite; same UMEM tailroom + MTU guard.
   4. **Embedded ICMP error fabric punt** (`userspace-dp/src/afxdp/icmp_embed/builders.rs:775` + `poll_descriptor/embedded_icmp.rs:594` → `PendingForwardFrame::PrebuiltTransit` at `tx/dispatch/mod.rs:1553-1573`) — **V1 zone-only** by construction (`#18174`); builder writes `XPFC` into the prebuilt buffer (with `+ 8` capacity) from the ICMP error's ingress BA/filter verdict.
   5. **Software TSO / TCP segmentation** (`userspace-dp/src/afxdp/tx/tcp_segmentation.rs:151-365`, `frame/tcp_segmentation.rs:147,396`, `tx/dispatch/mod.rs:1786,1829`) — when segmenting a `FabricRedirect` frame, subtract `FABRIC_COS_TRAILER_LEN` (8 bytes) from `segment_payload_max` when `peer_fabric_cos_stamp_capable && fabric_l3_mtu > 0` (or apply the per-segment MTU emit/omit guard) and append `XPFC` to each emitted segment.
   6. **Established NAT64 `FabricRedirect`** (`userspace-dp/src/afxdp/frame/mod.rs:431` `build_nat64_forwarded_frames_with_dscp`, `tx/dispatch/mod.rs:978`) — allocate `+ FABRIC_COS_TRAILER_LEN` on each translated output frame and append `XPFC` from the pre-translation ingress CoS classification.
4. **TX retry idempotency (closing the `#18733` review MAJOR 2 hazard by construction):**
   - Both TX ring sinks (`tx/transmit/mod.rs` `transmit_batch` and `tx/transmit/finalise.rs:25-80` `finalise_prepared`) return staged requests to `pending` on `inserted == 0` or partial ring insertion.
   - **Hard invariant:** The `XPFC` trailer is written **once**, inside the 6 frame-construction / in-place-rewrite builders above, **never** inside `transmit_batch` or `transmit_prepared_queue`. A retried `PreparedTxRequest` or `TxRequest` already has its final bytes and `len` frozen, so retries are strictly idempotent and can never stack duplicate trailers.
5. **Re-punt safety & outgoing MAC re-XOR (`forward_request.rs:303-333`):**
   - Because Stage 9 strips the incoming `XPFC` trailer by clamping `meta.pkt_len = raw_declared_end` and stores the decoded `FabricCoSStamp` in `ForwardPacketMeta`, a fabric-arrived frame that is re-punted writes at most one trailer at `raw_declared_end`.
   - When re-punting a preserved `FabricCoSStamp` (`forward_request.rs:306-312`), the sender MUST recompute `fc_map_hash16 = forwarding.cos.fc_map_hash16 ^ u16::from_be_bytes([outgoing_src_mac[4], outgoing_src_mac[5]])` using the **outgoing** `decision.resolution.src_mac` (never copying raw incoming trailer bytes, because the outgoing MAC may switch between V2 and V1 or change stamp bytes).

---

## 2. Q2 — Authority and Precedence

### 2.1 Existing Single-Node Classification Precedence (`dd33517aa4`)

From `userspace-dp/src/afxdp/tx/cos_classify.rs:402-452,509-696,781-951,1315-1895`, `tx/cos_classify_ba.rs:119-364`, and `docs/cos-traffic-shaping.md:1290-1356`:

1. **Forwarding class & queue selection:**
   - **1st:** Egress **output firewall filter** `then forwarding-class <fc>` (matched on **post-NAT** wire tuple).
   - **2nd:** Ingress **input firewall filter** `then forwarding-class <fc>` (matched on **pre-NAT** ingress tuple; output-overrides-when-set, NOT output-presence-clears-ingress, `#hb166 T-3`).
   - **3rd:** Logical **ingress unit BA classifier** (`DSCP -> inet-precedence -> 802.1p` via `forwarding.cos.ingress_classifier_bindings`; egress unit's own BA classifier is used **only** for locally generated packets with `ingress_ifindex == 0`, `cos_classify_ba.rs:128-135`).
   - **4th:** Egress interface `default_queue` (also used as the clamp target when a selected class has no materialized queue in `egress_iface.queue_id_bitmap`, `#hb166 T-4`, incrementing `FILTER_FORWARDING_CLASS_FALLBACKS_SHARDS` when filter-selected).
2. **Loss priority (`plp`):** Always resolved from the ingress unit BA classifier (`resolve_trusted_ba_loss_priority`, `cos_classify_ba.rs:165-223`, default `0 = low`), **even when a firewall filter overrides the forwarding class** (`cos_classify.rs:881-885`, `cos_classify_ba.rs:289-307`).
3. **Egress DSCP rewrite (`#14663`, `#16506`, `#19468`):**
   - **1st:** Egress output filter `then dscp` / metered 3-color policer DSCP remark.
   - **2nd:** Ingress input filter `then dscp` / metered 3-color policer DSCP remark.
   - **3rd:** Egress CoS rewrite-rule keyed **exclusively** on `(final_class_queue_id, plp)` in `lp.dscp_rewrite_by_fc_lp` (or `dscp_rewrite_by_queue_lp` only when `queue_id == final_class_queue_id` or when no class was assigned at all). Filter `then forwarding-class` is **final** (`#14663`): neither the overridden BA class nor a clamped default queue may supply a rewrite (`#16506`, `#19468`).

### 2.2 Sender-Side Resolution at Fabric Punt (Node A)

When Node A builds a `FabricRedirect` (`userspace-dp/src/afxdp/forward_request.rs:303-333`, `userspace-dp/src/afxdp/poll_descriptor/flow_cache_seed.rs`, `userspace-dp/src/afxdp/poll_descriptor/flow_cache_hit.rs:1049-1273`) for a packet that ingressed on a **non-fabric** local customer unit `logical_ingress`:

> **Important plumbing invariant (`CoSTxSelection` vs `fabric.parent_ifindex`):** On a `FabricRedirect`, `decision.resolution.egress_ifindex` is `fabric.parent_ifindex`. Today `resolve_cos_tx_selection_internal` (`userspace-dp/src/afxdp/tx/cos_classify.rs:1821-1833`) returns early with `queue_id: None` when `forwarding.cos.interfaces.get(&fabric.parent_ifindex)` is `None`, and merges `effective_dscp_rewrite.or(cos_rewrite)` when the fabric parent *does* have a `CoSInterfaceConfig` (`cos_classify.rs:1886`). Therefore, the sender MUST NOT derive `fc_queue_id` or `dscp_lock` from `cos.queue_id` / `cos.dscp_rewrite`. Instead, extend `CoSTxSelection` (or invoke a dedicated `resolve_fabric_punt_cos_stamp` helper that does not depend on `fabric.parent_ifindex`'s `CoSInterfaceConfig`) to expose **`ingress_filter_fc_qid: Option<u8>`** and **`ingress_filter_dscp_rewrite: Option<u8>`** cleanly separated from any fabric-parent CoS rewrite.

1. **Compute `plp`** from `forwarding.cos.ingress_classifier_bindings.get(&logical_ingress)` using `(meta.dscp, meta.ingress_pcp, meta.ingress_vlan_present != 0)` (`resolve_trusted_ba_loss_priority`, default `0`). This reads the **true customer 802.1Q PCP** *before* the fabric frame strips `tx_vlan_id`!
2. **Check ingress input firewall filter (`iface_filter_v4/v6_fast[logical_ingress]`):**
   - Capture `(ingress_filter_fc_qid, ingress_filter_dscp_rewrite)` from the pre-NAT ingress tuple (evaluated inline on fresh/slow path via the extended `CoSTxSelection` / sender helper; cached on `RewriteDescriptor` at flow-cache `FabricRedirect` seed).
   - **Dynamic per-packet policer `dscp_lock` on cached `FabricRedirect` hits (`userspace-dp/src/afxdp/poll_descriptor/flow_cache_hit.rs:923-1002`):** Do NOT freeze `dscp_lock` at seed time! Compute `dscp_lock` per packet as `policer_action.dscp_rewrite.or(cached_descriptor.tx_selection.filter_dscp_rewrite).is_some()` so dynamic yellow three-color policer DSCP remarks (which vary packet-by-packet as token buckets drain) set `dscp_lock = 1` on the exact remarked packets and leave green packets unlocked.
   - If `ingress_filter_fc` matched a term with `then forwarding-class <fc_name>`:
     - Look up `qid = forwarding.cos.forwarding_class_queue.get(fc_name)`.
     - If `Some(qid)`: stamp **`authority = IngressFilterFinal (0b10)`**, `fc_queue_id = qid`, `plp`, `dscp_lock`.
     - If `None` (dangling name on tolerant-load config): record `record_filter_forwarding_class_fallback()` and stamp **`authority = None (0b00)`**, `fc_queue_id = 0`, `plp = 0`, `dscp_lock` (fails safe to egress default without mis-keying rewrite).
3. **Otherwise (no ingress filter `then forwarding-class`), check ingress BA classifier:**
   - Look up `resolve_trusted_ba_class_queue_id` using `ingress_classifier_bindings[logical_ingress]` (order `DSCP -> inet-precedence -> 802.1p`).
   - If `Some(qid)`: stamp **`authority = IngressBA (0b01)`**, `fc_queue_id = qid`, `plp`, `dscp_lock`.
   - If `None`: stamp **`authority = None (0b00)`**, `fc_queue_id = 0`, `plp = 0`, `dscp_lock`.
     - **Why emit `authority = None` instead of omitting the trailer?** Emitting `authority = None` explicitly distinguishes *"Node A is `#18734`-capable and evaluated the customer ingress unit as unclassified"* from *"legacy pre-`#18734` peer (or MTU-omitted)"*. Node B therefore does **not** fall back to the fabric parent's local BA classifier when `authority == None`.
4. **Always populate `fc_map_hash16 = forwarding.cos.fc_map_hash16 ^ u16::from_be_bytes([outgoing_src_mac[4], outgoing_src_mac[5]])`.**

### 2.3 Receiver-Side Security Gating & Precedence State Machine (Node B)

#### Stage 9 & Owner-RG Security Coupling (`#6458`, `#15916`, `#16023`, `#14663 leg 3b`)

The CoS trailer is **never** trusted independently of the outer fabric stamp's security disposition:

| Stage 9 Outer Stamp (`parse_zone_encoded_fabric_ingress_from_frame`) | Stage 9 Action on `XPFC` Trailer | Owner-RG & Session-Hit Promotion Gates |
| :--- | :--- | :--- |
| **`Invalid`** (bad MAC, unattested under `#16023` V0, non-RG zone, unknown/colliding low-16 or scope ID) | **Terminal DROP** at Stage 9 (`poll_descriptor/mod.rs:1712-1716`). CoS trailer never parsed. | N/A |
| **`Absent`** (unstamped fabric arrival) | **Do NOT trust trailer.** If `XPFC` magic appears on an unstamped frame, increment `fabric_cos_unstamped_trailer_ignored_total` and leave `fabric_cos_stamp = Absent`. | N/A |
| **`Ambiguous`** (`#15916`: all zone RGs locally active) | Parse and **withhold** `ambiguous_cos_stamp` alongside `ambiguous_zone` / `ambiguous_scope_ifindex` (still clamp `meta.pkt_len = raw_declared_end` if a recognized trailer is present on a fabric arrival). | Promoted to active `fabric_cos_stamp` **iff**: (a) `admission_zone_override` promotes the zone at the 3 miss gates (`poll_descriptor/mod.rs:6012,10512,12592`) or embedded-ICMP gate (`poll_descriptor/embedded_icmp.rs:748` + `poll_descriptor/mod.rs:10007`), **OR** (b) on `stage_flow_cache_hit` (`userspace-dp/src/afxdp/poll_descriptor/flow_cache_hit.rs:228-295,953-1002`), thread `ambiguous_cos_stamp` explicitly and promote **iff** `fabric_session_live == true` (`sessions.live_ingress_zone_matches_at(...) == Some(true)`), matching `userspace-dp/src/afxdp/poll_descriptor/session_hit_authority.rs:189-201`. Otherwise stays `Absent`. |
| **`Valid` (V1) or `ValidScoped` (V2)** | Decode into `fabric_cos_stamp` and clamp `meta.pkt_len = raw_declared_end`. | If `admission_zone_override` returns `None` at any of the 3 miss gates (`poll_descriptor/mod.rs:6024-6026,10521-10523,12601-12603`) or embedded-ICMP gate (`poll_descriptor/embedded_icmp.rs:516-555,748`, `poll_descriptor/mod.rs:10007`), **zero `fabric_cos_stamp = Absent`** right beside `meta.fabric_ingress_ifindex = 0` (exact `#14663 leg 3b` parity). |

**Embedded-ICMP path wiring (`poll_descriptor/embedded_icmp.rs:516-555,748`):** Copy `wire_forward_meta.fabric_cos_stamp = gated_cos_stamp` right alongside `wire_forward_meta.fabric_ingress_ifindex = meta.fabric_ingress_ifindex` (`:522`), gated by `admission_zone_override` (`:748` / `poll_descriptor/mod.rs:10007`), so arriving fabric-stamped ICMP errors also preserve resolved CoS and cannot be steered by a rejected stamp.

#### Egress TX Selection State Machine on Node B (`userspace-dp/src/afxdp/tx/cos_classify.rs`)

**Mandatory rule: Node B ALWAYS evaluates its egress output firewall filter** (`iface_filter_out_v4/v6`, post-NAT wire tuple). Output `discard`, `reject`, `log`, `count`, three-color policers, `then dscp`, and `then forwarding-class` remain 100% authoritative on the egress node.

Given `output_result` from Node B's egress output filter and validated `stamp: FabricCoSStamp` (after Q3 `fc_map_hash16` and `configured_class_queue_bitmap` checks — see §3.3):

| Priority | State / Condition | Final Forwarding Class (`final_fc`) | Selected Egress Queue (`queue_id`) | Loss Priority (`plp`) | Egress DSCP Rewrite Precedence | Receiver Ingress Filter Re-walk? |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | Output filter matched `then forwarding-class <fc_out>` | `fc_out` (global queue ID) | `fc_out` if bit set in `egress_iface.queue_id_bitmap`, else `default_queue` (+ `FILTER_FORWARDING_CLASS_FALLBACKS`) | `stamp.plp` if stamped, else local BA `plp` (0) | `out_policer_dscp` > `out_filter_dscp` > (`dscp_lock` → none) > `lp_rewrite(fc_out, plp)` (final-class only, `#14663`/`#16506`) | **No** (for FC; Node A already ran ingress filter) |
| **2** | No output filter FC; `stamp.authority == IngressFilterFinal` (`0b10`) & valid in Q3 | `stamp.fc_queue_id` (**filter-final**, `#14663`) | `stamp.fc_queue_id` if bit set in `egress_iface.queue_id_bitmap`, else `default_queue` (+ `FILTER_FORWARDING_CLASS_FALLBACKS`) | `stamp.plp` | `out_policer_dscp` > `out_filter_dscp` > (`dscp_lock` → none) > `lp_rewrite(stamp.fc_queue_id, plp)` (never BA or default-queue rewrite, `#16506`/`#19468`) | **No** (avoids double-metering & works on V1!) |
| **3** | No output filter FC; `stamp.authority == IngressBA` (`0b01`) & valid in Q3 | `stamp.fc_queue_id` | `stamp.fc_queue_id` if bit set in `egress_iface.queue_id_bitmap`, else `default_queue` (`#hb166 T-4` clamp) | `stamp.plp` | `out_policer_dscp` > `out_filter_dscp` > (`dscp_lock` → none) > `lp_rewrite(stamp.fc_queue_id, plp)` (pre-clamp class key, `#13968`/`#16506`) | **No** (V1 & V2 both resolved on Node A) |
| **4** | No output filter FC; `stamp.authority == None` (`0b00`) | `None` (explicitly unclassified on peer ingress) | `egress_iface.default_queue` (**NO fabric-parent BA fallback!**) | `0` (`low`) | `out_policer_dscp` > `out_filter_dscp` > (`dscp_lock` → none) > `lp_rewrite_by_queue(default_queue, 0)` | **No** |
| **5** | `stamp == Absent` (legacy pre-`#18734` peer, MTU-omitted, or Q3 `fc_map_hash16` mismatch on V2) | Legacy path: V2 re-walks `fabric_ingress_ifindex` (`#13967`/`#14663`); V1/unstamped uses fabric parent or default | Legacy path | Legacy path | Legacy path | Only on V2 (`fabric_ingress_ifindex != 0`) |

#### Flow-Cache Interaction on Node B (`flow_cache.rs` & `flow_cache_hit.rs:950-1002`)

Because packets within one 5-tuple flow may carry varying DSCP/PCP values (and thus varying stamped `(authority, fc_queue_id, plp)` per packet), and because caching provenance across packets can cause cross-scope/cross-packet aliasing (the `#16023`/`#18733` Kimi MAJOR 1 lesson):

- **Invariant:** The flow cache on Node B **never caches** the peer's stamped `(authority, fc_queue_id, plp, dscp_lock)` as a substitute for the arriving packet's own Stage-9 stamp.
- At seed time (`resolve_cached_cos_tx_selection_impl`, `cos_classify.rs:699-951`):
  - If an **output filter** pinned `fc_out`, store `filter_class_queue_id = Some(fc_out)` and set `cos_lp_reclassify = true` (whenever `egress_iface` has LP rewrites and no output filter DSCP rewrite) so every cache hit reads `plp` and `dscp_lock` from the **current packet's** `FabricCoSStamp`.
  - Otherwise, for any fabric-arrived flow (`meta.meta_flags & FABRIC_INGRESS_FLAG != 0`), set `ba_reclassify = true` so every cache hit resolves `(queue_id, dscp_rewrite)` directly from the **current packet's** `FabricCoSStamp` via O(1) bitmap test + optional `lp_rewrite` lookup (~2 ns, zero classifier walk).
- **Egress unit's own BA classifier:** Remains strictly unused for transit fabric packets (`meta.ingress_ifindex != 0`, matching `cos_classify_ba.rs:128-135`).

---

## 3. Q3 — Cross-Node Class Identity & Mixed-Config Fail-Safe

### 3.1 How Forwarding-Class Identity Is Guaranteed in Steady State

1. **Bijection & domain:** `pkg/config/compiler_class_of_service.go:580-708` enforces a strict 1:1 bijection between `forwarding-class` name and `queue` ID, and `pkg/config/compiler_validate_strict_cos.go:793-824` pins the domain to `0..=255` (`u8`). Both nodes run the identical deterministic compiler.
2. **Cluster config sync:** `pkg/cluster/sync.go:79,138-141,1956` replicates the full config tree (including `class-of-service`) via `syncMsgConfig` / `syncMsgConfigEncrypted`, tracking convergence via `syncMsgConfigApplyAck` (`capFlag2ConfigApplyAck`, `pkg/cluster/peer_config_stale_9569.go`) and `syncMsgConfigApplyNack`.
3. **`${node}` / `groups node0|node1` divergence prevention:** Today an operator could theoretically place differing `class-of-service forwarding-classes` under `groups node0` vs `groups node1`. The implementation PR will add a commit-time check (`validateClusterCoSForwardingClassParity`, mirroring `emitNodeExpandedZoneNames` in `pkg/config/zoneid.go:98-120`) verifying that View 2 (`node0`) and View 3 (`node1`) compile identical `forwarding-classes` bijections — rejecting (strict) / warning (lenient) on mismatch. **Nil-view guard (`pkg/config/zoneid.go:98-103`):** If `gateNodeView(tree, 1, false)` (or `node0`) returns `nil` (for example, a legitimate cluster config declaring only `groups node0` with `${node}`, where `node1` falls back to `node0` on compile), skip parity rejection rather than false-failing valid commits.

### 3.2 Two-Layer Runtime Verification on Node B

At snapshot build time (`userspace-dp/src/afxdp/forwarding_build/cos.rs:704-711,1608-1613`), `CoSState` gains two tiny, read-only, cache-hot fields (34 bytes total):

1. **`fc_map_hash16: u16`**: Deterministic 16-bit FNV-1a XOR-fold over the sorted `(fc_name, queue_id)` pairs of `forwarding_class_queue`, with **empty map pinned to `0`**:
   ```rust
   // Built once at snapshot build time (cold path):
   // If forwarding_class_queue.is_empty() { return 0; }
   // Otherwise sort (name, queue_id) by name; feed len(name) || name || queue_id into FNV-1a-64;
   // fold to u16: h32 = (h ^ (h >> 32)) as u32; h16 = (h32 ^ (h32 >> 16)) as u16;
   ```
   - Pinning empty map to `0` guarantees `CoSState::default()` (`cos: None`) and `cos: Some(empty)` produce identical `fc_map_hash16 == 0` (preventing false mismatch across a node with no `class-of-service` stanza and one with an empty stanza).
   - Identical on both nodes whenever their `forwarding-classes` tables match (zero control-plane state to sync).
   - Immediately mismatches if **any** class is added, deleted, renamed, or **renumbered** on one node during a commit-in-flight, `commit confirmed` rollback, or `syncMsgConfigApplyNack` window!
2. **`configured_class_queue_bitmap: [u64; 4]`** (32 bytes): Bit `qid` is `1` iff some configured forwarding class maps to `qid` in `forwarding_class_queue`.
   - **Gated strictly on `authority ∈ {IngressBA, IngressFilterFinal}`:** When `authority == None (0b00)`, `fc_queue_id` MUST be `0` (non-zero treated as malformed trailer per §3.3) and **`configured_class_queue_bitmap` is NOT consulted** — ensuring valid configurations that omit queue `0` never false-trigger `unknown_class_fallbacks_total` or break §2.3 Priority 4!
   - Distinguishes a **valid unmaterialized class** (configured globally, no `scheduler-map` entry on this egress interface — valid Junos `#hb166 T-4` / `#13968` / `#16506`) from an **unknown class ID** (does not exist in Node B's snapshot at all).

### 3.3 Exact Mixed-Config & Corruption Fail-Safe Matrix

**Guiding invariant:** A CoS stamp anomaly or mixed-config skew **never drops a legitimate transit packet** (only outer `#6458`/`#16023`/`#18733` security validation drops packets). Every CoS anomaly fails safe to forwarding on `egress_iface.default_queue` without bleaching or fabricating a DSCP rewrite, and increments a dedicated per-worker sharded `CachePaddedAtomicU64` counter:

| Failure / Skew Condition | Detection Mechanism | Queue Selection | Egress CoS DSCP Rewrite | Diagnostic Counter (Prometheus) |
| :--- | :--- | :--- | :--- | :--- |
| **Explicitly unclassified (`authority == None`)** | `fc_map_hash16` matches AND `authority == 0b00` AND `fc_queue_id == 0` (`configured_bitmap` NOT consulted) | `egress.default_queue` (no fabric-parent fallback) | `lp_rewrite_by_queue(default_queue, 0)` (unless filter DSCP / `dscp_lock`) | None (steady state) |
| **Known class, materialized on egress** | `authority ∈ {0b01, 0b10}` AND `fc_map_hash16` matches AND `configured_bitmap[qid]==1` AND `egress.queue_id_bitmap[qid]==1` | `qid` | `lp_rewrite(qid, plp)` (unless filter DSCP / `dscp_lock`) | None (steady state) |
| **Known class, NOT materialized on egress** | `authority ∈ {0b01, 0b10}` AND `fc_map_hash16` matches AND `configured_bitmap[qid]==1` AND `egress.queue_id_bitmap[qid]==0` | Clamp to `egress.default_queue` (`#hb166 T-4`) | `lp_rewrite(qid, plp)` via `dscp_rewrite_by_fc_lp` only (`#13968`/`#16506`; never default-queue rewrite) | `FILTER_FORWARDING_CLASS_FALLBACKS_SHARDS` (only if `authority == IngressFilterFinal`) |
| **Mixed-config skew: class added/deleted/renumbered** (commit in flight, rollback, or `syncMsgConfigApplyNack`) | `received_hash != (cos.fc_map_hash16 ^ mac_low16)` | **If V2 (`fabric_ingress_ifindex != 0`):** fall back to Node B's local V2 re-classify under Node B's own consistent snapshot. **If V1:** `egress.default_queue` | V2 fallback: local V2 rewrite. V1: **`None`** (preserve wire DSCP; output filter `then dscp` still applies) | `xpf_userspace_fabric_cos_map_mismatch_fallbacks_total` |
| **Unknown `fc_queue_id`** (e.g. hash collision during skew + bit unset, or crafted stamp) | `authority ∈ {0b01, 0b10}` AND `configured_bitmap[qid] == 0` | `egress.default_queue` | **`None`** (preserve wire DSCP; never inherit default-queue rewrite) | `xpf_userspace_fabric_cos_unknown_class_fallbacks_total` |
| **Invalid `ver != 0b01`, `reserved != 0`, `authority == 0b11`, `authority == 0b00 && fc_queue_id != 0`, or non-zero post-trailer pad** | Header bitmask / pad check at Stage 9 | Ignore trailer -> V2 local fallback or V1 `egress.default_queue` | V2 local fallback or **`None`** | `xpf_userspace_fabric_cos_invalid_trailer_total` |
| **Out-of-range loss priority** | **Structurally impossible** (`plp` is a 2-bit field `0..=3 == 0..COS_LOSS_PRIORITY_LEVELS`) | N/A | N/A | N/A |

---

## 4. Q4 — Compatibility & Zero-Downtime Rolling Upgrade

### 4.1 Protocol Version & Capability Surface Audit (`dd33517aa4`)

xpf has four distinct protocol surfaces; each has strict rules documented in `pkg/cluster/` and `pkg/dataplane/userspace/`:

| Surface | Current Value (`dd33517aa4`) | Change for `#18734`? | Rationale |
| :--- | :--- | :--- | :--- |
| **`CurrentHAProtocolVersion`** (`pkg/cluster/heartbeat_wire.go:39`) | `1` (`MinCompat == Current == 1`) | **NO BUMP** | `MinCompatHAProtocolVersion == CurrentHAProtocolVersion` (`pkg/cluster/README.md:4034-4036`): bumping refuses heartbeat/RG handoff with an N-1 peer during a rolling upgrade. |
| **`SessionSyncWireVersion`** (`pkg/cluster/sync.go:69`) | `3` | **NO BUMP** | `GateProtocolCompat` gates on exact equality (`pkg/cluster/sync.go:59-67,102-109`); bumping turns an additive dataplane upgrade into a flag-day session-sync outage. |
| **Inter-node `localCapabilityFlags2`** (`pkg/cluster/sync_fence_ack_7147.go:196-245`) | Bits `0..5` used (`capFlag2ConfigApplyAck`..`capFlag2RethNeighborSync`) | **ADD `capFlag2FabricCoSStamp = 1 << 6`** (coordinate with `#18733` for bit `1 << 6` vs `1 << 7`) | Standard additive capability negotiation: N-1 peers ignore unknown bits and report `0`; cleared immediately on disconnect / peer incarnation reset. |
| **Local Daemon↔Helper `ProtocolVersion` / `CONFIG_SNAPSHOT_PROTOCOL_VERSION`** (`pkg/dataplane/userspace/protocol.go:553`, `userspace-dp/src/protocol/control.rs:358`) | `81` | **BUMP in lockstep (`81 -> 82` or `N -> N+1` at landing)** + update `userspace-dp/tests/fixtures/protocol_wire_v1.json` | Daemon and helper on one node upgrade atomically; exact equality refuses a stale v81 helper that would ignore `peer_fabric_cos_stamp_capable` (`pkg/dataplane/userspace/protocol.go:106-120`). |

### 4.2 Control-Plane Propagation (Go Daemon → Rust Helper)

1. `pkg/cluster/sync_fence_ack_7147.go`: Add `capFlag2FabricCoSStamp uint8 = 1 << 6` to `localCapabilityFlags2` and expose `SessionSync.FabricCoSStampCapable() bool` (mirroring `RethNeighborSyncCapable()` at `pkg/cluster/sync_fence_ack_7147.go:515`), **paired with `peerCapabilitiesLearned()`** so capability stays `false` until the peer's capability frame is received for the current incarnation.
2. `pkg/dataplane/userspace`: Add `PeerFabricCoSStampCapable bool` (`json:"peer_fabric_cos_stamp_capable,omitempty"`) to `ConfigSnapshot` (and live refresh RPC on capability edge transitions — peer connect / disconnect / incarnation change — so activation does not wait for a config commit).
3. `userspace-dp`: Store `peer_fabric_cos_stamp_capable: bool` on `ForwardingState` (atomically published via the existing snapshot/refresh publish path; zero locks on the packet path).

### 4.3 Four-Phase Zero-Downtime Rolling Upgrade & Rollback Sequence

**Core Rule:** Receivers **always dual-parse** (both trailer-bearing and bare V1/V2 frames). Senders **emit the `XPFC` trailer ONLY when `peer_fabric_cos_stamp_capable == true`**.

1. **Phase 0 (Node 0 = N-1, Node 1 = N-1):** Bare V1/V2 stamps; `#13967` fallback applies to V1/unstamped.
2. **Phase 1 (Node 0 upgraded to N, Node 1 still N-1):**
   - Node 0 advertises `capFlag2FabricCoSStamp`. Node 1 ignores the unknown bit and advertises `0` for bit 6.
   - Node 0's `FabricCoSStampCapable()` is `false` → **Node 0 suppresses `XPFC` emission** and sends bare V1/V2 stamps.
   - *Why emission gating is essential:* While an N-1 Node 1 already trims valid L3 forwards to `declared_l3_end` via `trim_l3_payload` (`userspace-dp/src/afxdp/frame/mod.rs:1334-1359`), it does **not** strip `XPFC` from `meta.pkt_len` at Stage 9. Sending `XPFC` to an N-1 peer would inflate N-1 filter/policy/session/zone byte counters and three-color policer metering by +8 bytes/packet (`meta.pkt_len - l3_offset`), and leak raw trailing trailer bytes to raw-frame consumers (`admit_cache_hit_mirror_clone` SPAN mirrors and slow-path kernel reinject).
   - Node 0 dual-parses Node 1's bare V1/V2 frames via Priority 5 (§2.3). Zero packet loss, zero behavior regression.
3. **Phase 2 (Node 1 upgraded to N; both nodes = N):**
   - Both nodes exchange `syncMsgPeerCapabilities` with `capFlag2FabricCoSStamp` set.
   - Both daemons push `peer_fabric_cos_stamp_capable = true` to their local helpers.
   - Both helpers immediately emit `XPFC` on all V1 and V2 punts (subject to MTU guard) and decode it at Stage 9. The `#13967` fallback is now eliminated for all stamped traffic.
4. **Phase 3 (Rollback: Node 1 downgraded back to N-1 while Node 0 = N):**
   - On session-sync disconnect (before Node 1 even finishes booting N-1), Node 0 clears peer capability flags → `peer_fabric_cos_stamp_capable = false` → Node 0 immediately ceases `XPFC` emission.
   - When Node 1 reconnects at N-1 without bit 6, emission remains off and Node 0 cleanly dual-parses Node 1's bare V1/V2 frames. Zero flag day, zero outage.

### 4.4 V1 / V2 / Unstamped Interaction Matrix

| Fabric Arrival Shape | Outer Stamp Validated? | `XPFC` Present (Both Nodes N)? | Receiver Behavior |
| :--- | :---: | :---: | :--- |
| **V1 zone stamp** (`02:bf:72:fe:HH:LL`) | Yes (`Valid` / promoted `Ambiguous`) | **Yes** | Uses stamped `(authority, fc_queue_id, plp, dscp_lock)` — **`#13967` fallback eliminated for V1!** NAT interface/RI scope remains V2-only (`#11337`). |
| **V1 zone stamp** | Yes | No (peer N-1 or MTU-omitted) | Legacy `#13967` fallback (fabric parent binding / egress default). |
| **V2 NAT-scope stamp** (`02:bf:73:SS:SS:SS`) | Yes (`ValidScoped` / promoted `Ambiguous`) | **Yes** | Uses stamped `(authority, fc_queue_id, plp, dscp_lock)` — skips BA/filter re-walk, preserves 802.1p PCP, keeps `fabric_ingress_ifindex` for NAT scope + V2 skew fallback! |
| **V2 NAT-scope stamp** | Yes | No (peer N-1 or MTU-omitted) | Existing `#13967`/`#14663` local re-classification via `fabric_ingress_ifindex`. |
| **Unstamped arrival** | No (`Absent`) | Ignored (counted if present) | Unchanged: dropped on RI deployments unless `allow-unstamped-fabric-ingress` (`#11061`); single-table uses fabric parent / egress default. |

---

## 5. Q5 — Fast-Path Cost & Verification Plan

### 5.1 Hardware & Memory-Layout Cost Analysis

Design adheres strictly to zero-lock, zero-atomic, zero-allocation fast-path discipline:

#### Struct & ABI Impact
- **`UserspaceDpMeta` (`userspace-dp/src/afxdp/types/mod.rs:170-247`):** **0 bytes added, 0 offset changes** (stays pinned at 96 bytes; `USERSPACE_META_VERSION = 4` in `userspace-xdp/src/lib.rs:14` untouched; BPF-written `dscp_rewrite` at offset 41 untouched).
- **New `FabricCoSStamp(u16)` (`#[repr(transparent)]`, `Copy`):**
  - Packed 16-bit value (`0 = Absent`; non-zero = `[fc_queue_id: 8 | present: 1 | dscp_lock: 1 | authority: 2 | plp: 2 | reserved: 2]` — fits in a single general-purpose register).
  - Returned inside stack-only `FabricIngressOutcome` from Stage 9 (`poll_stages.rs:933-980`) and packed directly into **`ForwardPacketMeta`'s existing 2-byte alignment pad at offsets `58..60`** (between `flow_dst_addr: [u8; 16]` ending at offset 58 and `fabric_ingress_ifindex: u32` aligned at offset 60 in `userspace-dp/src/afxdp/types/mod.rs:249-277`) — keeping **`size_of::<ForwardPacketMeta>() == 64`** (1 cache line, pinned with a compile-time `const _` assertion) with **0 bytes of struct growth**!
- **`CoSState` (`types/cos.rs:17-38`):** Adds `fc_map_hash16: u16` + `configured_class_queue_bitmap: [u64; 4]` = 34 bytes (read-only after snapshot publish, shared in L1d).
- **Diagnostics counters:** Per-worker 64-byte-aligned `CachePaddedAtomicU64` shards (`[CachePaddedAtomicU64; MAX_COUNTER_SHARDS]`, mirroring `FILTER_FORWARDING_CLASS_FALLBACKS_SHARDS` at `tx/cos_classify.rs:20-37`) — incremented only on cold error/skew/omission paths with single-writer relaxed writes, **zero cross-core RFOs**.

#### Per-Packet Cycle, Branch, and Cache-Line Budget

| Code Path | Extra Instructions / Branches | Extra Atomics / Locks / Allocs | Cache-Line Impact | Estimated Cost (3 GHz x86_64) |
| :--- | :--- | :---: | :--- | :--- |
| **Non-fabric local forward (RX & TX)** | **0** (guarded by `native_ingress_memo` at `poll_descriptor/mod.rs:1677-1690` and `disposition == FabricRedirect` at `forward_request.rs:303`) | 0 / 0 / 0 | **0 lines** | **0 ns** |
| **TX Punt — Slow path (`forward_request.rs`)** | 1 predictable `peer_fabric_cos_stamp_capable` branch + 1 `ingress_classifier_bindings` lookup + 2 array loads (`queue_by_dscp`, `lp_by_dscp`) + branchless `u64::to_be_bytes` write at `raw_declared_end` | 0 / 0 / 0 | 64B frames (`raw_declared_end=54`, `54+8=62<=64`): **0 extra lines**. 1500B untagged (`1514 % 64 = 42`, `42+8=50<=64`) / VLAN (`1518 % 64 = 46`, `46+8=54<=64`): stays within 1 tail line (no split across 2 lines; 1 write-allocate line on zero-copy in-place TX, immediately read by NIC DMA) | **~4–8 ns** (~12–25 cycles) |
| **TX Punt — Cached `FabricRedirect` hit (`userspace-dp/src/afxdp/poll_descriptor/flow_cache_hit.rs`)** | Ingress `CoSIngressClassifierBindings` + filter-final FC cached on `RewriteDescriptor` at seed → **0 hash lookups**; 1 slice index + per-packet `dscp_lock` + 1 unaligned `u64::to_be_bytes` write | 0 / 0 / 0 | Same as above (0 lines on ≤56B, 1 tail line on 1500B) | **~3–5 ns** (~10–15 cycles) |
| **RX Stage 9 Decode (`poll_stages.rs` + `frame/inspect.rs`)** | Unclamped `raw_declared_end` from already-L1d-hot IP header + 1 length compare + 1 unaligned `u64::from_be_bytes` load + 1 magic compare + 1 `u16` hash XOR compare + branchless shift/mask unpack | 0 / 0 / 0 | 0 extra lines on ≤56B; 1 tail read line on 1500B (already in L2/L3 from NIC DDIO RX DMA) | **~2–4 ns** (~6–12 cycles) |
| **RX Egress TX Selection (`tx/cos_classify.rs`)** | 2 branchless bit tests (`configured_class_queue_bitmap[qid>>6]`, `egress_iface.queue_id_bitmap[qid>>6]`) + optional `lp_rewrite` lookup | 0 / 0 / 0 | **Net savings on V2:** eliminates `ingress_classifier_bindings` `FastMap` hash lookup + classifier walk + ingress input-filter re-walk (`cos_classify.rs:797-841,1739-1802`) | **V1: +1–2 ns; V2: −15 to −40 ns (NET FASTER)** |

### 5.2 Concrete Verification Plan (Pre-Landing Acceptance Gates)

#### A. Unit & Property Test Matrix (`cargo test` + `go test`)
1. **Wire codec & framing (`userspace-dp`):**
   - Exhaustive round-trip across all 256 `fc_queue_id` (`0..=255`), all 4 `plp` (`0..=3`), all 4 `authority` values, and `dscp_lock` (`0`/`1`), plus empty-map `fc_map_hash16 == 0` parity (`cos: None` vs `cos: Some(empty)`) and `authority == None` on configs without queue `0`.
   - Unclamped `raw_declared_end` guards: lying-long/truncated IPv4 (`total_len > frame.len()` or `total_len < ihl`) and IPv6 `payload_len == 0` jumbograms omit `XPFC` cleanly; minimum-frame NIC zero-padding (20B IPv4 -> 42B padded to 60B) decodes cleanly at `raw_declared_end = 34`; non-zero trailing pad fails safe and increments `fabric_cos_invalid_trailer_total`.
   - All 6 `FabricRedirect` TX builders (`build_forwarded_frame_into_from_frame` with `+12` buffer cap, `rewrite_forwarded_frame_in_place` + `apply_rewrite_descriptor_with_l3_info` with `descriptor_view_in_same_umem_frame` tailroom fallback, embedded ICMP `PrebuiltTransit`, software TSO segmentation, and established NAT64), plus re-punt outgoing-MAC `fc_map_hash16` re-XOR.
   - 1500B untagged and 802.1Q VLAN-tagged fabric frames: post-L2-rewrite MTU guard (accounting for stripped ingress VLAN); Stage 9 trims `meta.pkt_len` to `raw_declared_end`; egress customer frame bytes contain **zero** trailing `XPFC` bytes; filter/session/zone byte counters equal direct single-node byte counts.
   - Non-jumbo 1500-MTU fabric parent: 1493–1500B IP frames omit trailer cleanly, forward with bare V1/V2 stamp, and increment `fabric_cos_trailer_mtu_omitted_total`.
   - TX retry idempotency: fault-inject `inserted == 0` and partial insert at both `transmit_batch` and `finalise_prepared`; assert exact byte length and **exactly one** `XPFC` trailer on wire.
2. **Precedence & CoS semantics (`userspace-dp`):**
   - Full matrix across `{V1, V2} × {fresh, cached-seed, cached-hit, flowless, embedded-ICMP}`:
     - Output filter `then forwarding-class` > Stamped `IngressFilterFinal` > Stamped `IngressBA` > Stamped `None` > Legacy unstamped.
     - Sender without CoS config on `fabric.parent_ifindex` still extracts `(ingress_filter_fc_qid, ingress_filter_dscp_rewrite)` independently; cached `FabricRedirect` hit dynamically toggles `dscp_lock` per packet on yellow vs green three-color policer verdicts.
     - Stamped `authority == None` does **not** fall back to a BA classifier bound on the fabric parent and does not trip `unknown_class_fallbacks_total` when queue `0` is unconfigured.
     - `#14663`/`#16506`/`#19468`: stamped `IngressFilterFinal` with unmaterialized egress class clamps queue to default while keying egress DSCP rewrite strictly on `stamp.fc_queue_id` (no default-queue rewrite bleach); `dscp_lock == 1` suppresses egress CoS rewrite while still honoring output filter `then dscp`.
     - 802.1p PCP BA classification on a VLAN-tagged customer ingress unit survives a VLAN-stripped (`tx_vlan_id = 0`) V1 and V2 fabric hop.
     - Flow-cache per-packet DSCP variation: packet 1 (EF -> voice) and packet 2 (CS0 -> best-effort) on the same 5-tuple fabric flow receive distinct queues/rewrites on Node B (zero cached provenance aliasing).
3. **Security & mixed-config fail-safe (`userspace-dp` + `pkg/config`):**
   - `Invalid` outer stamp drops at Stage 9; `Ambiguous` (`#15916`) withholds CoS until owner-RG promotion (miss & embedded-ICMP) or `fabric_session_live == true` on `stage_flow_cache_hit`; owner-RG rejection zeroes `fabric_cos_stamp` (`#14663 leg 3b`); `XPFC` on unstamped arrival ignored + counted; under `#18733` `required` auth mode, standalone `XPFC` is rejected (anti-downgrade).
   - `fc_map_hash16` mismatch (simulated queue renumbering during commit skew): V2 falls back to local V2 re-classify, V1 falls back to `default_queue` + `dscp_rewrite = None`, counter increments.
   - Unknown `fc_queue_id` (`authority ∈ {IngressBA, IngressFilterFinal}` with `configured_class_queue_bitmap` bit 0): forwards on `default_queue` + `dscp_rewrite = None` + counter increments.
   - `validateClusterCoSForwardingClassParity` rejects differing `groups node0` / `groups node1` forwarding-class mappings on strict commit, and cleanly skips when `gateNodeView(tree, 1, false)` returns `nil`.
4. **Compatibility & rolling upgrade (`pkg/cluster` + `pkg/dataplane/userspace`):**
   - `capFlag2FabricCoSStamp` bit `1 << 6` disjoint from bits `0..5`, advertised in `localCapabilityFlags2`, cleared on disconnect/incarnation reset.
   - Emission gated off when peer omits `capFlag2FabricCoSStamp`; dual-parse always active on receiver.
   - `ProtocolVersion` exact-equality fence (`81 -> 82`) + `protocol_wire_v1.json` completeness test (`protocol_wire_fixture_completeness_16132_test.go`).

#### B. Microbenchmark Suite (`userspace-dp/benches/fabric_cos_stamp.rs`)
Matching existing harnesses under `userspace-dp/benches/`:
- **`bench_fabric_cos_encode_64b` & `bench_fabric_cos_encode_1500b`:** Slow-path and cached `FabricRedirect` encode — **gate: ≤ 15 ns/pkt (slow), ≤ 5 ns/pkt (cached)**.
- **`bench_fabric_cos_decode_stage9_64b` & `bench_fabric_cos_decode_stage9_1500b`:** Stage-9 parse + `raw_declared_end` trim + bitmap lookup — **gate: ≤ 10 ns/pkt**.
- **`bench_v2_fabric_rx_end_to_end_ab`:** Pre-`#18734` V2 re-classify vs `#18734` stamped decode — **gate: ≤ 0 ns regression (expected net speedup)**.
- **`bench_non_fabric_rx_tx_regression`:** Direct single-node forward — **gate: 0 ns delta (within ±1% noise)**.

#### C. Live-Cluster Gates (Per-Cluster Lock Discipline)
1. **Split-RG functional & wire-hygiene gate (`loss` cluster):**
   - Split LAN RG (node0) / WAN RG (node1); configure DSCP EF/CS7 BA classifier, 802.1p PCP classifier, and ingress input filter `then forwarding-class` on customer units with NO classifier on fabric parent.
   - Exercise both V1 (forced / un-scoped unit) and V2 punts; verify egress CoS queue counters and post-egress wire DSCP match direct single-node ingress bit-for-bit, and packet capture on customer egress shows **0** trailing `XPFC` bytes.
2. **Throughput gate (`tcp` & `udp` clusters, per-cluster baseline):**
   - Measure 64B and 1500B fabric-redirected and local-forwarded throughput before/after on the same cluster in one lock cell: **≤ 1.0% regression on fabric-punted flows**, **0% regression on local non-fabric flows**, zero `fabric_cos_invalid_trailer_total` / `fabric_cos_map_mismatch_fallbacks_total` / `tx_submit_error_drops`.
3. **Live rolling-upgrade & rollback gate (`loss` cluster):**
   - Upgrade node0 to N while node1 runs N-1 under continuous split-RG traffic: verify zero drops, zero leaked trailer bytes on node1 egress, `capFlag2FabricCoSStamp` inactive.
   - Upgrade node1 to N: verify capability negotiates automatically without reconnect disruption, V1 CoS classification activates, and rollback of node1 to N-1 cleanly reverts emission to bare V1/V2.

---

## 6. Explicit Retirement Plan for `#13967` (`fabricBAFallbackAdvisory13967`)

When the `#18734` implementation lands, `fabricBAFallbackAdvisory13967` ceases to be an unavoidable steady-state constraint for stamped fabric traffic (both V1 and V2 now carry resolved CoS).

### 6.1 Complete Codebase Inventory of `#13967` / `fabricBAFallbackAdvisory13967` (`dd33517aa4`)

| File & Lines | Current Role | Action at `#18734` Implementation Landing |
| :--- | :--- | :--- |
| `pkg/config/compiler_fabric_stamp_10105.go:16-20,24,35-42,55-57,87-164,189-219` | Defines `fabricBAFallbackAdvisory13967`, emits it in `fabricStampSharedSegmentAdvisories10105`, and computes `fabricReachableBAClassifierBindings18719` (`:87-127`), `unitBABindings18719` (`:129-141`), `fabricMemberNames18719` (`:143-164`), `configuredFabricInterfaceNames18719` (`:189-211`), and `normalizeFabricMemberName18719` (`:213-219`) | **Remove** `fabricBAFallbackAdvisory13967`, its emission (`:55-57`), and all five now-dead helpers (`fabricReachableBAClassifierBindings18719`, `unitBABindings18719`, `fabricMemberNames18719`, `configuredFabricInterfaceNames18719`, `normalizeFabricMemberName18719` — verify zero callers via `go vet` / `deadcode`). Keep `#10105` advisory (`fabricZoneStampAdvisory10105`) and `clusterFabricInterfaceNames18719` (`:166-187`) intact! |
| `pkg/config/advisory_scope_18719.go:32,110-116` | Registers `{text: fabricBAFallbackAdvisory13967, scope: fabricBAFallbackScope18719}` in `changeScopedAdvisories18719` | **Remove** the `#13967` entry (line 32) and `fabricBAFallbackScope18719` (lines 110-116). Retain `#10105` entry and `DropUnchangedScopedAdvisories` infrastructure. |
| `pkg/config/compiler_fabric_stamp_10105_test.go:43-77` | `hasFabricIngressBaTrustAdvisory13967` and 3 tests asserting `#13967` emission | **Replace** with a negative regression test (`TestFabricIngressBaFallbackAdvisoryRetired18734`) pinning that a configured fabric + fabric-reachable BA classifier no longer emits `fabric ingress BA fallback (#13967)`. |
| `pkg/config/advisory_scope_18719_test.go:8,11-14,145-235,271-272` | Defines `fabricBAClassifier18719` (`:11-14`), tests `#13967` classifier-binding trigger (`:145-195`) and change-scoping (`:197-235`), and seeds `TestChangeScopedAdvisoryRegistryMatchesEmitters18719` with `fabricBAClassifier18719` (`:271-272`) | **Remove** `fabricBAClassifier18719` and `#13967`-specific tests/subcases (`:145-195`, `#13967` assertions in `:197-235`, and the extra classifier arg at `:271-272`); keep all `#10105` attestation, private-leaf, and change-scoping tests plus `TestChangeScopedAdvisoryRegistryMatchesEmitters18719`. |
| `pkg/config/compile_tree_seam_16167_test.go:80,178,186,234,261-280` | Pins warning order (`#10308` MgmtZone vs `#10105`/`#13967` Fabric) | **Update** comments and remove the `indexOf(cfg, "(#13967)") < 0` assertion (keep `#10308` vs `#10105` order pin intact). |
| `pkg/config/compiler.go:987-988` | Comment documenting warning suffix order (`Fabric(#10105/#13967)`) | **Update** comment to `Fabric(#10105)`. |
| `pkg/configstore/store_commit.go:327,706` | Comments referencing `(#10105/#13967 fabric advisories)` | **Update** comments to reference `#10105` (and any future registered reminders). |
| `pkg/config/README.md:34` | Notes `#10105` and `#13967` reminders | **Update** to note `#10105` reminder and `#13967` retirement by `#18734`. |
| `docs/cos-traffic-shaping.md:1308-1326,1349-1355,1639` | Documents `#13967` V1 fallback and commit warning | **Update** to document `#18734` resolved CoS fabric stamp for V1 & V2, note that the `#13967` commit warning is retired, and retain a concise note that *unstamped* arrivals (single-table legacy / MTU-omitted / N-1 mixed-upgrade peer) still fall back to fabric parent / egress defaults. |
| `docs/config-schema.md:2208-2210` | Uses `#13967` as example of "fires only when the config can make it matter" | **Update** example to note `#13967` was retired by `#18734` (while keeping the `#18719` rule itself). |
| `userspace-dp/src/afxdp/tx/cos_classify_tests.rs:7412` & `poll_stages_tests.rs:7146` | Unit tests for `#13967` V2 scoped BA fallback | **Keep** as legacy-peer (absent-trailer) compatibility tests; add sibling `#18734` stamped-trailer tests for V1 & V2! |

### 6.2 Mandatory Removal Gates Before Retiring `fabricBAFallbackAdvisory13967`

The commit that deletes `fabricBAFallbackAdvisory13967` MUST NOT land until **all five** gates are verified green:

1. **V1 + V2 CoS stamp parity proven:** Unit tests prove V1 and V2 stamped arrivals match single-node direct ingress across fresh, cached-seed, cached-hit, and flowless paths for DSCP, inet-precedence, 802.1p PCP, and ingress/egress firewall `then forwarding-class` / `then dscp`.
2. **Mixed-config & rolling-upgrade safety proven:** Unit tests prove `fc_map_hash16` skew fail-safe, unknown-class fail-safe, `capFlag2FabricCoSStamp` gated emission, and unconditional dual-parse.
3. **Non-jumbo fabric MTU advisory & headroom gate wired:** Because a default 1500-MTU fabric parent omits `XPFC` on full-MSS 1493–1500B packets (falling back to `#13967` on V1), retiring the blanket `#13967` advisory requires either jumbo fabric MTU (`>= max_data_iface_mtu + 8`, e.g. `>= 1508` for 1500-MTU data interfaces) or an explicit, change-scoped non-jumbo fabric MTU advisory warning that packets in `(fabric_l3_mtu - 8)..=fabric_l3_mtu` omit the CoS trailer when `fabric_mtu < max_data_iface_mtu + 8` (replacing the broad `#13967` warning with an exact, fixable condition).
4. **Microbenchmark & live-cluster gates passed:** All §5.2B and §5.2C thresholds green with zero leaked trailer bytes on customer egress.
5. **Doc/test hygiene verified:** `go test ./pkg/config ./pkg/configstore ./pkg/cluster ./pkg/dataplane/userspace`, `cargo test --manifest-path userspace-dp/Cargo.toml --test cos_doc_drift`, and `protocol_wire_fixture_completeness_16132_test.go` all pass (plus `deadcode` clean after deleting `fabricReachableBAClassifierBindings18719`).

### 6.3 Recommended Implementation Breakdown (Follow-Up PRs)

To keep review slices bounded and independently verifiable:

- **PR 1 (Wire codec & Stage 9/TX plumbing in `userspace-dp`):** `FabricCoSStamp(u16)` packed into `ForwardPacketMeta` pad (`58..60`), `XPFC` trailer encode/decode at unclamped `raw_declared_end` across all 6 `FabricRedirect` TX builders, `fc_map_hash16` (empty-map `0`) + `configured_class_queue_bitmap` (gated on `authority != None`), precedence state machine in `tx/cos_classify.rs`, sender `CoSTxSelection` extension + per-packet policer `dscp_lock`, `Ambiguous` promotion in `flow_cache_hit.rs` & `embedded_icmp.rs`, UMEM tailroom & post-L2 MTU guards, sharded counters, unit tests, and `benches/fabric_cos_stamp.rs`. (Behind `peer_fabric_cos_stamp_capable = false` default.)
- **PR 2 (Control plane, capability negotiation & `#13967` retirement):** `capFlag2FabricCoSStamp` (`1 << 6`) in `pkg/cluster`, `ProtocolVersion` bump (`81 -> 82`) + `protocol_wire_v1.json`, `PeerFabricCoSStampCapable` snapshot/refresh plumbing, `validateClusterCoSForwardingClassParity`, non-jumbo fabric MTU advisory, retirement of `fabricBAFallbackAdvisory13967` (§6.1), doc updates, and live-cluster gates (§5.2C).
