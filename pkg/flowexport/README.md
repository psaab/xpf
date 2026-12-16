# pkg/flowexport

NetFlow v9 and IPFIX (NetFlow v10) exporters. Both ship flow records to
remote collectors with per-zone direction filters and 1-in-N session
sampling. Wired off `pkg/logging.EventReader` SESSION_OPEN and
SESSION_CLOSE events in `pkg/daemon/daemon_flowexport.go`, not the
the retired Go conntrack GC's delete callback (`pkg/conntrack`, deleted in #17155). No per-packet sampling path.

**Open-time decisions and orphan-close fallback (#15946/#16303/#16742).**
The single SESSION_OPEN fanout callback (`flowExportOpenCallback`)
evaluates `SampledForOpen` once per instance. Selected and rejected
outcomes are remembered: selected state is held in the tracker or
close-only sampled set, while rejected state has its own bounded set.
A close with retained state consumes that decision without a second
sampling slot; selected flows export their close remainder and rejected
flows do not export. If open-time state is absent, the #16742 close-time
fallback makes one fresh decision and exports only if selected. See
"Open-time sampling, tracker, and live feed" below for the full contract,
including absent-open and inactive-expiry behavior.

Flow record *assembly* is **entirely control-plane**: the userspace
dataplane does NOT build/format NetFlow/IPFIX records — close records
are assembled in this package from SESSION_CLOSE `logging.EventRecord`s,
and tracker interim/final records from the open-time template plus live
counters (`tracker_15655.go`). The Rust dataplane carried a dead
`FlowExporter` and a write-only `flow_export_config` field that emitted
nothing; both were removed in #2130. (The Go→Rust `flow_export` snapshot
wire field is retained as reserved/ignored to preserve the #1977
decode-safety tests.)

**#2460 — the SESSION_CLOSE events ARE now produced in userspace mode.**
Before #2460, the userspace dataplane emitted a session close ONLY as a
minimal `MSG_SESSION_CLOSE` (type 2) HA session-sync delta on the
SessionDeltaInfo channel (`handleEventStreamDelta`), never as an RT_FLOW
`SESSION_CLOSE` event on the raw dataplane-event channel that these
exporters consume — so the NetFlow/IPFIX session-close callbacks never
fired and userspace session-close export was silently non-functional
(per-packet deny/screen/filter RT_FLOW export already worked). The helper
now emits, on every session close, an ADDITIONAL RT_FLOW SESSION_CLOSE
frame (`EventFrameTypeSessionClose`, type 14) carrying the canonical
144-byte `dataplane.Event` payload on the raw channel (the trailing
`policy_id` LE u32 at [136:140] carries the admitting policy ID on close,
[140:144] reserved; #3056). The daemon decodes
it into a `Type:"SESSION_CLOSE"` `EventRecord` via
`eventReader.ProcessRawEvent`, which fires the callbacks below. The type-2
HA delta is unchanged and emitted as a 1:1 pair with the type-14 frame —
the RT_FLOW frame is additive, not a replacement, so HA session sync is
unaffected. The record carries the real 5-tuple, NAT translated tuple,
zones, and protocol. Since **#2501** (CLOSED) the AF_XDP forwarding path
maintains per-session accounting, so the frame carries the real forward AND
reverse byte/packet volume counters (both were 0 before #2501). The forward
counts populate the standard IANA `octetDeltaCount`/`packetDeltaCount`; the
reverse (server→client) counts are exported by IPFIX as the RFC 5103 biflow
reverse IEs — see "#3746 — biflow reverse volume (IPFIX)" below.

**#2465 — the exported flow StartTime uses the measured session-creation
time when it is available.** The SESSION_CLOSE RT_FLOW frame carries the
session's creation instant in the `created` wire field (offset 108,
absolute Unix **seconds**, little-endian u32) and the close instant in
`timestamp_ns` (offset 0, absolute Unix **nanoseconds**, little-endian u64).
The dataplane stamps creation at session install and converts it to wall
time at emit. The Go decoder surfaces it as `logging.EventRecord.Created`;
`flowStartTime` sets `StartTime` from that value (plus the #2853 nanos)
when non-zero, clamping clock skew to EndTime.

**#11699 — a missing creation time is not a measured start.** Synthesized
closes (including clear-session, HA purge/promotion, and `tunnel_purge`) and
old-format close frames may have `Created == 0`. Packet counts cannot recover
the actual start, so NetFlow v9 and IPFIX report `StartTime = EndTime`
(zero duration) rather than backdating a heuristic as fact. The
`EstimatedDurations()` counter remains and counts these missing-`Created`
records. Closes with a real `Created` timestamp keep their measured start
and sub-second resolution. Since #2501 the byte/packet **volume** counters
are real too — forward counts use the standard IANA counters and reverse
counts use the #3746 IPFIX biflow reverse IEs.

**#2853 — the flow StartTime keeps MILLISECOND resolution.** #2465's
`created` field is integer Unix **seconds** (offset 108, u32), so every
flow opened in the same wall-clock second exported the same StartTime —
up to ~1000ms of error for short flows (DNS, single HTTP requests),
flattening IPFIX `flowStartMilliseconds` / `flowStartMicroseconds` and
making the data unusable for micro-burst analysis or sub-second billing.
The SESSION_CLOSE RT_FLOW frame now ALSO carries the creation instant's
sub-second **nanosecond** remainder (0..=999,999,999) in the
close-unused `policy_id` slot (offset 44, little-endian u32). The Go
decoder surfaces it as `logging.EventRecord.CreatedNanos` (and zeroes
`PolicyID`, since a close never carried a real policy id, so the
close-record policy-name resolution is unchanged); `flowStartTime`
combines both as `time.Unix(Created, CreatedNanos)`. The exported
`flowStartMilliseconds` (`StartTime.UnixMilli()`) and NetFlow
`uptimeMs` reflect the true sub-second start when `Created` is present.
When `Created == 0`, #11699 reports a zero-duration close-time record and
increments the retained `EstimatedDurations()` counter.

Values outside the wire contract are clamped to `999,999,999` ns before
conversion to `time.Time`; `logging.InvalidCreatedNanos()` reports the
process-lifetime count of rejected remainders. This prevents `time.Unix`
from carrying a malformed sub-second value into the following second.

**#2526 — the exporters now carry the post-NAT (translated) tuple.**
Before #2526 both the NetFlow v9 and IPFIX templates/encoders exported
only the pre-NAT 5-tuple, so a collector saw the private endpoint of a
NAT'd flow but never the public translated address/port — no NAT
correlation for security audit / compliance / forensics. The
SESSION_CLOSE `logging.EventRecord` already carried the translated tuple
(`NATSrcAddr`/`NATDstAddr`); the daemon callbacks
(`daemon_flowexport.go`) now parse it into `SessionCloseData.NAT{Src,Dst}{IP,Port}`
and `ExportSessionClose` resolves the post-NAT tuple (`resolvePostNAT`,
`manager.go`) onto `FlowRecord.NAT{Src,Dst}{IP,Port}`.

The exported elements (IANA "IPFIX Entities" registry, RFC 5103 /
RFC 8158) are appended LAST in every template:

| Element | ID | Type | Bytes | Family |
|---|---|---|---|---|
| postNATSourceIPv4Address | 225 | ipv4Address | 4 | v4 |
| postNATDestinationIPv4Address | 226 | ipv4Address | 4 | v4 |
| postNAPTSourceTransportPort | 227 | unsigned16 | 2 | both |
| postNAPTDestinationTransportPort | 228 | unsigned16 | 2 | both |
| postNATSourceIPv6Address | 281 | ipv6Address | 16 | v6 |
| postNATDestinationIPv6Address | 282 | ipv6Address | 16 | v6 |

NetFlow v9 reuses the same IANA element type IDs in its template
FlowSet. With the #2613 drop, the #2749 re-adds of `ingressInterface`
(IE 10, 4B), `ipClassOfService` (IE 5, 1B), `tcpControlBits` (IE 6, 2B) and
`egressInterface` (IE 14, 4B), and the #3746 biflow reverse counters
(2×8B, IPFIX only) the IPv4 IPFIX record is 86 bytes (45 pre-NAT
body + 2 src/dst mask + 4 ingressInterface + 7 CoS/egress + 16 biflow
reverse + 12 post-NAT) and the IPv6 record is 134 bytes (69 + 2 + 4 + 7 + 16
+ 36); the NetFlow v9 record
sizes derive from the template via `recordSize` — the plain sum of the field
lengths, 61 v4 / 109 v6 (NetFlow `tcpFlags` is 1B not 2B; v9 carries no reverse
element), so they track the template automatically. **#4896: a v9 data record
is NOT per-record padded.** Records are contiguous at the template-advertised
width (RFC 3954); only the enclosing Data FlowSet is rounded up ONCE to a 32-bit
boundary (`dataFlowSetLen`), matching how the IPFIX sibling
(`ipfixRecordSize`/`ipfixDataSetLen`) already encodes. An earlier `recordSize`
padded each record to 4 bytes while the template still advertised the unpadded
width, so a standards-compliant collector — walking by the template width —
misdecoded every record after the first in a multi-record FlowSet. #3270: with
`export-extension flow-dir` the templates splice in `flowDirection` (IE 61, 1B)
before the post-NAT trailer — the IPFIX record grows to 87 (v4) / 135 (v6); the
v9 record grows to 62 (v4) / 110 (v6) (`ipfixRecordSize(isV6, includeDir)` /
`buildTemplateFieldsV4/V6` carry the flag).
The init-time
assertion in `ipfix.go` pins the BASE `ipfixRecordSizeV4/V6` to the sum of their
template field lengths so a template/encoder length drift fails the
process at startup (a mismatch would corrupt every record). Golden
byte-level encoder tests (`postnat_test.go`) pin the field offsets/values
and the template/encoder length agreement for v4 and v6 on both exporters.

**Zero-NAT decision: post == pre (Junos/vSRX behaviour).** The post-NAT
elements are non-optional template fields, so every record of a template
MUST carry them — they cannot be conditionally omitted per-record without
a second template. When a flow was not translated (the dataplane reports
the unspecified address `0.0.0.0` / `::` and port 0 for that half), the
converter copies the pre-NAT value into the post-NAT field so the
collector always receives a usable tuple, matching Junos/vSRX (which
always emits the post-NAT fields). The address and port halves fall back
independently, so an address-only or port-only translation reports the
translated half and the pre-NAT other half. A collector distinguishes a
NAT'd flow from a non-NAT'd flow by post != pre.

**#2613 — stop advertising fields the close path cannot populate.** The
templates previously advertised `ipClassOfService`/SrcTos (5),
`tcpControlBits`/TCPFlags (6), `flowDirection`/Direction (61),
`ingressInterface`/InputSNMP (10) and `egressInterface`/OutputSNMP (14),
but the SESSION_CLOSE builder (`ExportSessionClose`) never set
`FlowRecord.{TOS,TCPFlags,Direction,InIf,OutIf}` — and there is nowhere
to set them from. The dataplane→Go SESSION_CLOSE RT_FLOW frame is a fixed
144-byte wire shape (`pkg/logging/ringbuf.go`) that carries no DSCP/TOS,
no observed TCP flags, no per-flow direction and no egress ifindex, and
the Rust encoder hardcodes the ingress-ifindex slot to 0 on close frames
(`userspace-dp/src/event_stream/codec/rt_flow.rs::encode_session_close_rt_flow`). So every one
of those IEs reached collectors as an authoritative zero. The five fields
were removed from both NetFlow v9 templates and the IPFIX v4/v6 templates
(and their record encoders / size constants).

**#2749 — `ingressInterface` (IE 10) restored, then `ipClassOfService` (5),
`tcpControlBits` (6) and `egressInterface`/OutputSNMP (14) restored with real
values.** The ingress half came first: #2615 stamps the closing binding's
ifindex into the `[128:132]` slot of the RT_FLOW close frame (the Rust encoder
no longer hardcodes 0); `pkg/logging/ringbuf.go` retains the raw numeric value
(`EventRecord.IngressIfindex`), the daemon callbacks copy it into
`SessionCloseData.InIf`, and `ExportSessionClose` threads it into
`FlowRecord.InIf` — a **Go-only** change (the ifindex was already on the wire).

The remaining three needed a **wire-format extension**, which #2749 added: the
SESSION_CLOSE RT_FLOW frame grew 144 → 152 bytes with an ADDITIVE `[144:152]`
block — `[144]` src ToS (DSCP<<2), `[145]` cumulative TCP control bits,
`[148:152]` egress ifindex (`[146:148]` reserved — #3270 derives flowDirection
in Go from the per-zone sampling-direction, so this byte stays reserved for a
possible future intrinsic zone-role signal).
Conntrack-side, `SessionEntry.observed_tos` / `observed_tcp_flags` are stamped
on the AF_XDP forwarding path (`account_packet` — forward DSCP, OR of TCP flags
both directions) and harvested onto the close `SessionDelta` in
`session/expire.rs` like the #2501 counters; the egress ifindex comes off the
session's `ForwardingResolution`. The Go reader decodes the block into
`EventRecord.{TOS,TCPControlBits,EgressIfindex}` (length-guarded — the minimum
frame stays 144, so the growth is rolling-upgrade-safe in BOTH directions), the
daemon callbacks copy them into `SessionCloseData.{TOS,TCPFlags,OutIf}`, and
both exporters re-advertise the IEs (placed after `ingressInterface`, before
the post-NAT trailing block so #2526 offsets are unchanged) and write the
values. Presence-with-real-value is pinned by `cos_fields_test.go`
(`TestNetflowCosFieldsPopulated` / `TestIPFIXCosFieldsPopulated`) and the
ingress pins in `ingress_interface_test.go`; the Rust side pins the stamping
(`close_delta_carries_observed_tos_and_tcp_flags`) and the wire encode
(`test_encode_session_close_rt_flow_v4_wire_layout`); the Go decode round-trip
is pinned by `TestDecodeRawEventCloseCarriesCosBlock`.

**#3939 — `protocolIdentifier` (IE 4) sourced from the record's numeric
protocol, not a name re-lookup.** The exporters previously set
`FlowRecord.Protocol` from `SessionCloseData.Protocol`, which the daemon
callbacks filled via `parseProtocol(rec.Protocol)` — a NAME→number table that
covered only `TCP`/`UDP`/`ICMP`/`ICMPv6`. Every other protocol (GRE 47, ESP 50,
AH 51, and any numeric-only protocol) fell through to `0`, so a collector saw
those tunnel/other flows all reported as protocol 0 (HOPOPT) and could not tell
an ESP tunnel from a GRE flow — tunnel-traffic capacity/security analytics were
wrong. The fix sources the exported `protocolIdentifier` directly from
`EventRecord.ProtocolNum` — the raw numeric IP protocol (0-255) the dataplane
stamps on the close frame and `pkg/logging/ringbuf.go` decodes verbatim — in
both `ExportSessionClose` builders. The daemon callbacks also set
`SessionCloseData.Protocol = rec.ProtocolNum` (removing the lossy
`parseProtocol`). Since #11699, `flowStartTime` no longer derives an age from
the protocol or packet count when the creation stamp is absent. The rendered
protocol NAME (`EventRecord.Protocol`) stays a display-only string for `show`
output; the exported numeric field remains authoritative.
Fail-on-revert is pinned by `protocol_num_test.go`
(`TestNetflowProtocolIdentifierFromProtocolNum` /
`TestIPFIXProtocolIdentifierFromProtocolNum`), which encode GRE/ESP/AH +
TCP/UDP/ICMP and assert the wire byte equals the numeric protocol; reverting to
the name lookup makes every case encode 0.

**#3270 — `flowDirection` (IE 61) populated from the per-zone
sampling-direction, opt-in.** flowDirection is exported again, but only when a
template configures `export-extension flow-dir`, and the value is a REAL signal
derived in Go — never the synthetic ingress=0 #2613 removed. The signal source
is the per-zone, per-family (#14608) sampling-direction xpf already
consults to DECIDE at SESSION_OPEN whether to export a flow
(via `SampledForOpen`; the direction itself is `FlowDirectionIface`): a flow is exported because
its ingress zone has `sampling input` in the flow's own family (observed
at ingress → `0`) or its egress zone has `sampling output` in that family
(observed at egress → `1`). `ExportConfig.FlowDirectionIface` mirrors that
decision (RFC 5102 ingress/egress observation point; the exact mapping
Junos SRX inline active-flow-monitoring uses for input- vs output-applied
sampling). **Ingress wins ties** (both directions sampled) to match the
record's initiator-tuple anchor.

The dataplane is unchanged: it has no zone-role/trust signal, so the original
"Rust-stamp `[146]`" idea is infeasible — the reserved `[146]` byte on the
SESSION_CLOSE frame stays reserved. The daemon callback computes
`sd.Direction = lead.FlowDirectionIface(rec.InZone, rec.OutZone, sd.IsIPv6, rec.IngressIface, rec.EgressIface)` and the v9 / IPFIX
encoders write it **only** in groups whose template enabled flow-dir
(`IncludeFlowDir`). The templates splice IE 61 in just before the post-NAT
trailer (`buildTemplateFieldsV4/V6`, `ipfixTemplateFieldsV4/V6`); a config that
did not opt in keeps the field absent. With flow-dir enabled the IPFIX record
grows by one byte (V4 70→71, V6 118→119); the v9 record absorbs the byte into
the existing 4-byte FlowSet padding.

The compiler still warns — but now only when `export-extension flow-dir` is set
with **no** `sampling input`/`output` configured anywhere
(`anySamplingDirectionConfigured`), because flowDirection would then be a
constant 0. Fail-on-revert pins: `TestFlowDirectionFromSampling` (the
mapping + ingress-wins tie-break), `TestV9TemplateFlowDirConditional` /
`TestIPFIXTemplateFlowDirConditional` (IE 61 present iff opt-in, with the
record-size delta), the encode-value pins, and the daemon end-to-end
`TestSessionCloseFlowDirectionEgress` (egress-sampled flow exports
flowDirection=1). The base-template absence (no opt-in) is still pinned by
`dropped_fields_test.go`.

**#2866 — `srcMask` / `dstMask` populated from the FIB.** The NetFlow v9
templates advertised `srcMask` (IE 9) / `dstMask` (IE 13) and the IPv6
variants (IE 29 / IE 30) and the v9 encoder wrote `FlowRecord.SrcMask` /
`.DstMask`, but `ExportSessionClose` never assigned those members, so
every flow reached collectors with a `/0` mask. (IPFIX did not advertise
the mask IEs at all.) The mask fields are the prefix length of the
routing-table entry that matches the flow's source / destination address
— the same FIB-longest-prefix-match semantics Junos/vSRX export. That
prefix length is NOT on the SESSION_CLOSE wire frame (unlike the deferred
#2749 fields, which need a dataplane wire extension), but it IS cheaply
derivable from the local FIB at export time. `routemask.go` resolves it
with `netlink.RouteGetWithOptions(ip, {FIBMatch:true})` (RTM_F_FIB_MATCH
makes the kernel report the matched FIB entry's prefix, so a default-route
match returns the real `/0` rather than echoing the queried host as a
`/32`), behind a short-TTL cache (`routeMaskCache`, default 10s) so the
per-flow close path does not issue an RTM_GETROUTE syscall per record.
The cache is also size-bounded at `routeMaskCacheMax` (8192) entries: the
TTL bounds the syscall *rate* but not the footprint, and on an
internet-facing firewall the destination-IP cardinality is effectively
unbounded, so an uncapped map would grow for the daemon's lifetime (a
slow leak). On insert at the cap, `evictLocked` first purges expired
entries (cheap, usually recovers headroom because TTLs are short) and, if
still at the cap, clears the map — a simple hard ceiling rather than
per-entry LRU bookkeeping for a syscall-amortization cache. The bound is
pinned by `TestRouteMaskCacheBounded` (inserting >cap distinct keys keeps
`len(entries)` <= cap; removing the bound flips it RED).

**#3743 — the FIB lookup runs OFF the EventReader callback.** `resolve()`
is called from `ExportSessionClose`, which runs inside the EventReader
session-close callback (`daemon_flowexport.go` `flowExportCallback` /
`ipfixExportCallback`). A *synchronous* `RTM_GETROUTE` there stalls the
event reader — and every other callback behind it, including the trace
writer — for the netlink round-trip; under high destination-IP churn the
cache thrashes and close handling becomes a netlink-bound path. So a cache
miss no longer blocks: `resolve()` returns the safe default (mask 0,
`ok=false`) immediately and schedules a bounded, deduplicated **background**
lookup (`scheduleLookupLocked` → `populate`) that warms the cache for the
NEXT flow to that prefix. A `pending` set dedups concurrent misses for the
same IP; `inflight` caps concurrent lookups at `defaultRouteMaskInflight`
(32) so a slow/loaded netlink socket cannot spawn unbounded goroutines —
once the cap is hit, further misses just return the default and are retried
on a later flow. An approximate mask (0) on the first flow to a new prefix
is the accepted trade-off for never blocking the shared event-reader path;
the common per-host / per-subnet aggregate resolves correctly from the warm
cache on the second flow onward. Pinned by
`TestRouteMaskResolveMissDoesNotLookupSynchronously` (a miss with a blocking
lookup returns the default, not the lookup's value),
`TestExportSessionCloseDoesNotBlockOnFIBLookup` (end-to-end: a blocking FIB
lookup does not stall `ExportSessionClose`) and
`TestRouteMaskCacheAsyncPopulateAndHit` (miss → default → background
populate → warm hit). Reverting to the synchronous lookup-in-`resolve`
flips these RED (the first two by blocking / returning the wrong value).

**#3744 — the route-mask lookup is scoped to the flow's VRF table and an
unresolved lookup is counted.** Before #3744 the FIB lookup was
VRF/table-blind: `fibMatchMask` issued `RouteGetWithOptions(ip,
{FIBMatch:true})` with no interface, so it always resolved against the
**main** table, and `resolveMasks` discarded the `ok` bit. In a multi-VRF
/ routing-instance deployment every flow's mask was therefore looked up in
the wrong table (a leaked or per-instance prefix resolved to the wrong
length, often `/0`), and a genuine miss was exported as a bogus `/0`
indistinguishable from a real default-route match.

*Scoping (Option A).* The SESSION_CLOSE event already carries the
ingress/egress ifindex (#2615/#2749 → `SessionCloseData.InIf`/`OutIf`),
and xpf enslaves interfaces to real l3mdev VRF master devices
(`pkg/routing/vrf.go`), so each interface's VRF master selects a distinct
kernel table. `MaskResolver` takes an `ifindex`; `fibMatchMask` maps it
to its l3mdev master (`vrfOifForIfindex`) and sets
`RouteGetOptions.OifIndex`, which makes the kernel perform an *output-path*
route lookup in that VRF's table. (#3744 originally set
`RouteGetOptions.IifIndex` — an input-path lookup with no source address.
The kernel's IPv4 input path rejects a zero source as martian (EINVAL),
so every IPv4 lookup on an attributed interface failed and masks were
always exported as unresolved 0 — #14610. An output lookup needs no
source address; `RTA_OIF` set to an l3mdev master selects the VRF table.)
`resolveMasks(r, srcIP, dstIP, inIf, outIf)` scopes
**both** the source and destination half by the **ingress** instance
(`inIf`): Junos attributes the session to the ingress routing-instance and
next-table / rib-group leaked routes to the destination appear in that
ingress table. When the dataplane reported no ingress attribution
(`inIf==0`) it falls back to `outIf`, then to the global table
(`inIf==outIf==0`) — bit-identical to the pre-#3744 main-table lookup, so
single-VRF / default deployments are a no-op. The async #3743 cache key

*Unresolved bit (Option B).* The wire field is a `u8` prefix length
(0..128) with no room for an "unresolved" sentinel a collector would
understand, so an unresolved lookup is surfaced **out-of-band**:
`resolveMasks` returns the number of halves that did not resolve, and each
exporter accumulates them into a `routeMaskUnresolved atomic.Uint64`
(`RouteMaskUnresolved()` accessor, mirroring `EstimatedDurations`). Since
#3797 the first flow to any cold `(ifindex, prefix)` key resolves `0`
while the background lookup warms, so a nonzero counter is expected in
steady state; a value climbing in lockstep with exported flows is the only
operator-visible signal that an exported mask-`0` is *unresolved* versus a
real default-route `/0`.

*Documented residual.* Pure fwmark / `ip rule` PBR (`pkg/routing/rules.go`)
selects a table by mark or source address, and the mark is **not** carried
on the SESSION_CLOSE event, so an ifindex-scoped lookup cannot reproduce a
mark-only PBR decision. The dominant multi-table case — VRF /
routing-instance — IS covered; carrying the fwmark is a separate future
item if demand appears.

Pinned by `TestRouteMaskLookupScopedByIfindex` (same dst IP → different
mask per ingress ifindex, `(ifindex,IP)` key does not collide across
VRFs), `TestResolveMasksScopesByIngressInstance` (both halves scope by
`inIf`, fall back to `outIf`, then to the global table),
`TestResolveMasksMissCount` and `TestExporterRouteMaskUnresolvedCounter`
(an unresolved half increments the counter and still exports `0`, no
sentinel). Reverting the `(ifindex,IP)` key, the ingress scoping, or the
miss count flips one of these RED.

`Exporter` / `IPFIXExporter` carry a `MaskResolver` func (defaulted by
`NewExporter`/`NewIPFIXExporter` to `NewRouteMaskResolver`; nil on a
zero-value exporter → masks stay 0, the pre-#2866 behaviour and the test
seam). `ExportSessionClose` calls it for the pre-NAT src/dst IP. IPFIX
also gains the four mask IEs (9/13/29/30, 1 byte each), placed in the same
record slot as the v9 masks (after `flowEnd`, before `ingressInterface`)
so the two protocols keep a parallel layout; the IPFIX record sizes grow
by 2 bytes (v4 61→63, v6 109→111). Presence-with-real-value is pinned by
`srcmask_dstmask_test.go` (`TestNetflowSrcDstMaskPopulated` /
`TestIPFIXSrcDstMaskPopulated`: the template advertises the mask IE AND
the encoded record carries the resolved prefix length, not zero — a
deterministic injected resolver keeps the test free of a kernel-FIB
dependency).

**#3746 / #19318 — biflow reverse volume (IPFIX).** Since #2501 the SESSION_CLOSE
frame carries the reverse (server→client) byte/packet counters — decoded to
`logging.EventRecord.RevSessionPkts` / `.RevSessionBytes`
(`pkg/logging/ringbuf.go`) — and since #19318 the userspace dataplane's
`SessionCounterRegistry` (`userspace-dp/src/session/sibling_counters.rs`)
merges reply-direction packet/byte volume and responder `tcpControlBits`
accounted on sibling workers' `WorkerLocalImport`/`SyncImport`/`SharedPromote`
replicas onto the authoring worker's `SessionDeltaKind::Close` across all
expiry and explicit/control close orderings (so multi-queue RSS / SNAT biflows
never report zero/partial reverse IEs). Previously the exporters wired only the
forward counts into the standard `octetDeltaCount` (IE 1) / `packetDeltaCount`
(IE 2), so a collector systematically under-reported the larger half of an
asymmetric flow (small request / large download). The IPFIX exporter now also
emits the reverse direction as the **RFC 5103 biflow reverse Information
Elements**: `reverseOctetDeltaCount` (IE 1) and `reversePacketDeltaCount`
(IE 2), both under the reverse **Private Enterprise Number 29305**.

These are the codebase's first **enterprise** IEs. `ipfixField` gained an
`enterprise uint32` column (0 = IANA, unchanged). In the **Template Set** an
enterprise field specifier is 8 bytes — the element ID with the top bit
(`0x8000`) set, the 2-byte length, and the 4-byte PEN (RFC 7011 §3.2) — while
IANA specifiers stay 4 bytes; the template encoder sizes and writes each
accordingly (`ipfixFieldSpecsLen` / `encodeIPFIXFieldSpec`). The template
record's field **count** is unchanged (each enterprise IE is one field). In
the **Data Record** the reverse counts are plain 8-byte unsigned64 values, so
the record grows by 16 bytes (v4 70→86, v6 118→134). The two reverse IEs are
spliced after the forward CoS/egress block and before the post-NAT trailer, so
the #2526 post-NAT tuple stays last and the #3270 `flowDirection` byte (when
`export-extension flow-dir` is set) still sits just before the post-NAT block.
Template IDs stay **256/257** — the content grows once (like #2526/#2749/#2866)
and a collector re-learns the template on the next refresh; an unknown-PEN
collector simply skips the 8-byte field via the template-declared length
(RFC 7011 §8), so the change is backward-safe. The #3740 stable
SourceID/ODID and the #2609 sequence-across-refresh behaviour are untouched
(the close still yields one final record; active-timeout interims for a
long-lived flow are additional delta records — see below).

The counters are **always present** (like the #2526 post-NAT tuple), not
opt-in: they are core accounting data and skippable by a collector that does
not implement PEN 29305. Fail-on-revert pins in `ipfix_biflow_test.go`:
`TestIPFIXTemplateCarriesBiflowReverseIEs` (the two reverse IEs decode from
the template with the enterprise bit + PEN 29305 + length 8, in both the base
and flow-dir templates, and the Template Set length matches the bytes walked —
catching an off-by-one in the 8-byte specifier sizing),
`TestIPFIXRecordCarriesBiflowReverseCounts` (the encoded record carries the
reverse packet/byte counts at the reverse IEs' offset),
`TestIPFIXExportSessionCloseWiresReverseCounts` (the `EventRecord` reverse
counters reach the `FlowRecord`), and `TestIPFIXBiflowReverseWireLoopback`
(the IEs + counts survive the real exporter UDP wire path). Removing the
reverse IEs flips all four RED.

**NetFlow v9 reverse direction — DEFERRED.** NetFlow v9 (RFC 3954) has no
standard reverse element and no enterprise/PEN namespace, so there is no
in-record, single-record way to carry the reverse direction. The two
non-standard alternatives each break a deliberate design choice: a second
reversed-tuple record contradicts the one-record-per-session / initiator-tuple
anchor the #3270 flow-dir semantics rely on (and would be low-fidelity — the
dataplane tracks no reverse-direction post-NAT tuple or ToS), and summing both
directions into `octetDeltaCount` corrupts that IE's per-direction semantics.
So **v9 exports the initiator-direction volume only; use IPFIX for
bidirectional accounting.** `FlowRecord.RevPackets`/`RevBytes` are populated
for both exporters but consumed only by IPFIX. See the converged research plan
on #3746.

**#3748 (sub-part b) / #5312 — IPFIX sampler Options Template + record.** Before
#3748 `ipfixSetIDOptionsTemplate` (Set ID 3) was a bare constant: the IPFIX
exporter emitted DATA templates (256/257) only and never advertised the
sampling rate, so a collector receiving 1-in-N-sampled records could not
learn N and could not scale the sampled record count. The exporter now emits,
on the SAME template-refresh cadence, an **Options Template** (Set ID 3,
template ID **258** — distinct from the 256/257 data IDs) and an **Options
Data Record** (Set ID 258) carrying the sampling configuration.

**#5312 — describe FLOW selection, not packet sampling.** xpf samples 1-in-N at
**SESSION-RECORD (Flow) granularity**: `SampledForOpen` applies the modulo at SESSION_OPEN,
selecting whole Flows, *not* 1-in-N packets in the datapath
the way Junos jflow does. #3748 originally advertised this with the PSAMP
**packet-selection** IEs (`selectorAlgorithm` 304 / `samplingPacketInterval` 305
/ `samplingPacketSpace` 306), which tell a standards-based collector this is
*packet* sampling and to renormalize each record's `octetDeltaCount` /
`packetDeltaCount` by N — inflating the already-complete per-session volume by
N× (bogus traffic/capacity/billing estimates). The record now carries the
**RFC 7014 (Flow Selection Techniques) flow-selection IEs**, the flow-granularity
analog of the PSAMP IEs, so a collector interprets the sampling correctly:

| Field | IE | Len | Role | Value |
|-------|----|----|------|-------|
| `observationDomainId` | 149 | 4 | **scope** | the group's stable ODID (#3740) |
| `flowSelectorAlgorithm` | 390 | 2 | option | `1` (systematic count-based, IANA "Flow Selector Algorithm") |
| `samplingFlowInterval` | 396 | 8 | option | `1` (Flows consecutively selected) |
| `samplingFlowSpacing` | 397 | 8 | option | `N-1` (Flows skipped between intervals) |

A collector reads flow selection as "you received 1/N of all Flows" and scales
the **population** (flow count / aggregate volume) by N, while each exported
record's per-session `octetDeltaCount` / `packetDeltaCount` stays complete and
is **NOT** renormalized by N. (The `selectorIDTotalFlowsObserved` 394 /
`selectorIDTotalFlowsSelected` 395 pair could express the same ratio with live
counters; we use the static systematic count-based interval/spacing form because
it is the direct analog of the fixed per-group config and needs no live state.)

The record is scoped by `observationDomainId` (IE 149) — the group's #3740
ODID, which also stamps the message header — so the sampling config binds to
this observation domain. `encodeIPFIXOptionsTemplateSet` /
`encodeIPFIXOptionsSamplerDataSet` build the two sets; `sendSamplerOptions`
packages them into one IPFIX Message (template first, then its data record).
The `ipfixOptionsSamplerRecordSize` (22) is pinned against the field slices at
build time (same discipline as the #2526 data-record pins), so a
template/encoder drift panics at init.

**Emitted only for sampled groups (`SamplingRate > 1`).** This matches the
open-time gate exactly (one slot consumed by `SampledForOpen` at SESSION_OPEN). An unsampled / export-all group (rate 0 or 1)
advertises **nothing** — a collector then correctly assumes 1-in-1 — which
also keeps the #2609 template-refresh sequence behaviour bit-identical for the
common unsampled case. The Options Template and record are precomputed once at
construction (`emitSampler` / `optionsTemplateSet` / `optionsDataSet`) since
the rate and ODID are fixed per group.

**Sequence-number accounting.** The Options Data Record rides a Set with ID
≥ 256, so it is a **Data Record** and advances the header Sequence Number by
one (RFC 7011 §3.1) — a sequence-tracking collector counts it, so skipping the
increment would look like the loss #2609 fixed. `sendSamplerOptions` captures
the current cumulative count for the message header, then increments, exactly
as `sendRecords` does. The template-only data-template refresh still carries
the cumulative count without advancing it (#2609 unchanged).

**SEMANTIC NUANCE — record-granularity sampling, expressed as flow selection
(#5312).** Because the record uses the RFC 7014 flow-selection IEs, the
semantics are unambiguous on the wire: a collector scales the **population**
(flow count / aggregate volume across the network) by N, while each exported
record's **full per-session** `octetDeltaCount` / `packetDeltaCount` stays
complete and is **NOT** renormalized by N. This is the whole point of #5312 —
the previous packet-selection IEs carried no wire signal that the per-record
volume was already complete, so a standards collector would have double-counted
by N. This is documented on `sendSamplerOptions` too.

Fail-on-revert pins in `ipfix_sampler_test.go`:
`TestIPFIXOptionsTemplateSetDecode` (Set ID 3, template 258, one scope field =
IE 149, flow-selection option IEs 390/396/397 with correct lengths + set-length
integrity, and the packet-selection IEs 304/305/306 asserted ABSENT — #5312),
`TestIPFIXOptionsSamplerDataSetDecode` (flowSelectorAlgorithm=1, interval=1 /
space=N-1 across sampled and degenerate rates), `TestIPFIXSamplerOptionsWireLoopback`
(the real exporter UDP path emits the options message after the data template,
scope == header ODID, flow-selection rate = N-1 with no packet-selection IEs, and
the record advances the sequence by one), and
`TestIPFIXSamplerOptionsAbsentWhenUnsampled` (rate 0/1 emit no options
message). Removing the sampler emission flips these RED.

**Sub-part (a) — active-timeout interim records — IMPLEMENTED
(#15655/#15946/#16303).** A configured `flow-active-timeout` emits
interim delta records for long-lived flows via the tracker (see
"Open-time sampling, tracker, and live feed" below); interim + final +
close-remainder deltas sum to the session total with no double count.

## Open-time sampling, tracker, and live feed (#15946/#16126/#16303)

**Open-time single decision.** Since #15946/#16303 there is one sampling decision at SESSION_OPEN:
the daemon's single `flowExportOpenCallback` (registered once via
`ensureFlowExportOpenCallback`, so dual-format v9+IPFIX deployments do
not evaluate an open twice) fans the SESSION_OPEN record to every
published instance, and each instance's lead config consumes exactly one
slot via `SampledForOpen` (the single production zone/interface
gate, built on the pure `eligible` predicate). A sampled open is remembered per exporter
group: `TrackFlowOpenRecord` registers the tracker entry carrying the
open-time template (tuple/NAT/ifindex/ToS/flags), or, for a close-only
exporter, `MarkFlowSampledAtOpen` records the key in `sampledFlows`.
An observed but unselected open is also remembered in `rejectedFlows`,
so its close is not mistaken for an orphan and cannot consume another
sampling slot. Repeated local/HA sync opens and updates are idempotent
per protocol instance; same-key replacement exporters inherit these
decisions. The rejected set is bounded at `rejectedFlowsMax` (131,072
keys per exporter, matching the dataplane's `DEFAULT_MAX_SESSIONS` ceiling,
#19279): inserting a novel key at the cap evicts only the oldest entry in
FIFO order (never a wholesale clear), increments `RejectedFlowEvictions()`,
and emits a rate-limited warning log. A later close for an evicted
rejection follows the existing orphan close-fallback behavior (#16742).
The SESSION_CLOSE callbacks
(`flowExportCallback` / `ipfixExportCallback`) skip SESSION_OPEN records,
and make no second 1-in-N decision at close for selected or retained-rejected
opens; selected groups queue `ExportSessionCloseRemainder`.

**Close handling for retained and missing state.** A close for a key
retained from a selected or rejected open consumes that decision without
another sampling slot; selected groups queue `ExportSessionCloseRemainder`,
while rejected opens export nothing. Same-key replacements inherit live
decision state, with daemon admission/close processing serialized against
the carry-and-publish transition. When no state remains — for example, the
open was never delivered or its rejected marker was evicted oldest-first at
the 131,072-key cap (#19279) — the existing #16742 close-time fallback makes
one sampling decision
and exports only if selected. Exporter retirement without a same-key
replacement likewise leaves the new exporter to treat a close as an orphan.

**Tracker active/inactive semantics (#15655, `tracker_15655.go`).**
`NewFlowTracker(FlowActiveTimeout, FlowInactiveTimeout)` returns nil
when both timeouts are <= 0, and a nil tracker is a safe no-op:
close-only export. With a tracker:

- *Active*: when `now - lastExport >= FlowActiveTimeout`,
  `CollectDueExports` emits an interim record carrying the delta since
  the last export (saturating per-field, #16750) and resets the window;
  the flow stays tracked. Interim records copy the open-time template,
  so fields only the close enrichment computes (route masks, flow
  direction) are absent/zero on interims (tracked separately).
- *Inactive*: when `now - lastActivity >= FlowInactiveTimeout` (checked
  first, so an idle flow gets one final record, not an interim plus a
  final), the tracker emits a final delta record unless a prior active
  interim already covered all four counters (zero-delta inactive-final
  suppression, #20377, mirroring #19377), saves its cumulative
  baselines in a bounded sampled-idle marker (preserving the covering
  interim's `lastExport` when suppressed), and removes the live entry.
  `Keys()`/`Has()` retain the marker for live polling; counter progress
  re-arms the flow with the marker's baselines. While the marker remains,
  the eventual close still consumes the selected open decision and does
  not sample again. The marker set is bounded at `idleMarkerMax` (131,072
  per tracker, matching `DEFAULT_MAX_SESSIONS`, #19279) with LRU/FIFO
  ordering: live-feed polls refresh marker recency, stale unconfirmed
  markers past `defaultIdleMarkerMaxAge` (2 h) are swept from the oldest
  end (`IdleMarkerExpired()`), and if the ceiling is still reached only
  the single oldest marker is evicted (`IdleMarkerEvictions()` +
  rate-limited warning, never a wholesale clear). Only an individually
  evicted marker falls back to #16742 without inactive-final baselines.
- *Real close*: `CloseFlow` atomically forgets a tracked flow or retained
  idle marker and returns its last-export baselines (`CloseBaseline`,
  including `LastExport` and `PriorExport`); `ExportSessionCloseRemainder`
  queues only the unexported remainder (lifetime counters minus baselines,
  saturated at zero), so a flow with retained state does not re-export
  interim/final coverage (#16303 fold 2, per-exporter baselines). When a
  prior interim or inactive-final export already occurred and all
  protocol-relevant remainder counters saturate to zero, the close record
  is suppressed rather than emitting a duplicate 0-packet/0-octet record
  (#19377); non-zero post-export remainders advance `StartTime` to the
  post-export window (`>= LastExport`, clamped to `EndTime` on clock skew)
  instead of spanning back to session creation. A close
  after inactive expiry with its marker retained does not re-decide. If
  the marker was evicted at the cap, the close has no baselines and may be
  selected by #16742, potentially re-exporting inactive-final counters.
- Re-opening an existing key resets its window and template.

Timeouts come from the referenced template (`flow-active-timeout` /
`flow-inactive-timeout`, seconds); an absent or out-of-range value falls
back to the built-in defaults `FlowActiveTimeout` = 60s and
`FlowInactiveTimeout` = 15s (`defaultTemplateContext`, #6769
range-checked), so a tracker is present by default and close-only export
requires explicitly configuring both timeouts <= 0 in a hand-built
`ExportConfig` (exporters built by the resolvers always carry the
defaults). **#19509 — minimum `flow-inactive-timeout` is 15s (or 0 for
default 15s).** On the userspace dataplane, `liveFlowCounters` reads the
BPF session mirror whose counters are refreshed incrementally by
`refresh_bpf_conntrack_last_seen` (`CT_REFRESH_WINDOW_NS` = 10s nominal;
`NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS` = 13s at 2x HA import
population) rather than polling the diagnostic-only `session_counters`
control-socket RPC (#7919). With the 1s `flowLiveFeedInterval` poll,
for steady-state tables up to 2x HA import population (262,144 slots),
worst-case counter observation latency is ~14s (< 15s), so positive inactive
timeouts below `config.MinFlowInactiveTimeoutSeconds` (15s) race the
mirror cadence and falsely expire continuously active flows every cycle
(defeating `FlowActiveTimeout`). Strict commit (`ValidateFlowInactiveTimeout`
and `validateFlowExportSecondsStrict`) rejects `1..14s` on both v9 and
IPFIX; lenient load / peer-sync warns (#1960) and
`inactiveSecondsToDuration` falls back to 15s. The tracker map is keyed
by the pre-NAT 5-tuple `FlowKey` and bounded only by live sampled flows
— there is no size cap or LRU eviction; entries leave via close,
inactive expiry, or exporter teardown.

**Live feed source and cadence (#16303 F5).** Open/close events alone
cannot drive the timers: the daemon runs a daemon-lifetime live-counter poll
(`ensureFlowLiveFeed`, 1s ticker `flowLiveFeedInterval`) that, for each
published exporter group, reads the cumulative forward+reverse counters
for exactly the keys that group's tracker holds (`TrackedKeys` — no
full session enumeration) from the dataplane session store's forward
entry (`liveFlowCounters`) and feeds them via
`TouchFlowBidirectional`. A key the store no longer holds is skipped;
it leaves via its close or inactive expiry. Each exporter's `Run` loop
drains due interim/final records on its 100ms batch ticker
(`CollectDueExports` + flush), and templates refresh on
`TemplateRefreshRate` (default 60s).

**Shared core (#16126).** Both exporters embed `exporterCore`
(`exporter_core.go`): the `buildFlowRecord` enrichment, the close /
close-remainder path, `CollectDueExports` batch draining, and the
open-decision bookkeeping (`MarkFlowSampledAtOpen` / `CloseFlow` /
`TrackFlowOpenRecord`) are defined once; only the stateful v9/IPFIX
encoders and sequence/template semantics stay per-protocol.

## File layout

The package is split by responsibility (#1988):

- `manager.go` — resolved export config (`ExportConfig`,
  `CollectorConfig`, `SamplingDir`), the sampling scheduler
  (`SampledForOpen` / `SampledForClose`, both built on the pure
  `eligible` predicate and `zoneSelected` helper (the direction
  leg duplicates the zone check inline), shared with
  `FlowDirectionIface`), the shared `FlowRecord`/`SessionCloseData` shapes,
  and the `BuildExportConfig` / `BuildIPFIXExportConfig` /
  `BuildSamplingZones` config resolvers.
- `exporter_core.go` — the shared `exporterCore` embedded by both
  exporters (#16126): `buildFlowRecord` enrichment, the close /
  close-remainder path, and the open-decision bookkeeping
  (`MarkFlowSampledAtOpen` / `CloseFlow` / `TrackFlowOpenRecord`).
- `tracker_15655.go` — `FlowTracker` active/inactive timeout
  enforcement (#15655): open registration, live-counter `Touch`, and
  `CollectDueExports` interim/final delta records.
- `netflow.go` — NetFlow v9 template/record encoding and the `Exporter`
  that drives it.
- `ipfix.go` — IPFIX (v10) template/record encoding and the
  `IPFIXExporter` that drives it.
- `exporterid.go` — `stableExporterID(protocol, instance, template, isV6)`
  (#3740/#12148): the stable, nonzero 32-bit per-group id used as the v9
  SourceID / IPFIX Observation Domain ID. See "Exporter identity" below.
- `routemask.go` — the `MaskResolver` func type and
  `NewRouteMaskResolver` (#2866): a TTL-cached, size-bounded FIB
  longest-prefix-match lookup that resolves a flow's `srcMask`/`dstMask`
  (route prefix length) at export time, plus the `resolveMasks` helper both
  exporters call. The netlink `RTM_GETROUTE` runs on a bounded background
  goroutine, never on the EventReader callback that calls `resolve()`
  (#3743): a cache miss returns the default and warms the cache for the next
  flow. The lookup is scoped to the flow's VRF table by the ingress ifindex
  and the cache is keyed by `(ifindex, IP)` (#3744); an unresolved lookup is
  counted into each exporter's `routeMaskUnresolved`
  (`RouteMaskUnresolved()`).
- `transport.go` — shared collector connection management
  (`collectorConns`: dial / fan-out write / close) and the per-family
  batch accumulator (`flowBatch`) used by both exporters. `dialCollectors`
  binds each connection to its per-collector `CollectorConfig.SourceAddress`
  (the resolved bind — #3745), surfaces any `SourceAddress`/destination
  resolve error (a misconfigured source-address is never silently dropped
  to an OS-chosen bind) and, on any mid-loop resolve or dial failure,
  closes the connections opened earlier in the loop before returning — no
  descriptor leak on partial failure. Each `collectorConn` records its
  `srcAddr` so the health snapshot can attribute a failure to the specific
  source-bound connection.

## Header sequence number — v9 vs IPFIX (#2609)

The two protocols define the header sequence number differently, and the
exporters MUST NOT share the same rule:

- **NetFlow v9 (RFC 3954)** — the header `SeqNumber` counts **export
  packets**. Every datagram, *including* a template-only refresh,
  advances the counter. `Exporter.sendTemplates()` therefore reads and
  post-increments `e.seq` exactly like a data send.
- **IPFIX / NetFlow v10 (RFC 7011 §3.1, §10.3.2)** — the header
  `SequenceNumber` is the **cumulative count of Data Records** sent in
  all prior Messages for this Observation Domain (the sequence of the
  *next* Data Record). A Message that carries only (Options) Template
  Sets contains no Data Records, so `IPFIXExporter.sendTemplates()`
  carries the **current** cumulative value WITHOUT advancing it. Emitting
  a hardcoded `0` on every periodic refresh (the pre-#2609 bug) rewound
  the header sequence, which loss/sequence-tracking collectors (pmacct,
  Elastiflow) read as packet loss or an exporter restart. Pinned by
  `TestIPFIXTemplateRefreshPreservesSequenceNumber` (fail-on-revert).

## Exporter identity — SourceID / Observation Domain ID (#3740/#12148)

The resolvers start **one exporter per (sampling-instance, template, family)
group** (`ResolveV9TemplateGroups` / `ResolveIPFIXTemplateGroups`). Before
#3740 every exporter hardcoded the NetFlow v9 header **SourceID** (RFC 3954
§5.1) and IPFIX header **Observation Domain ID** (RFC 7011 §3.1) to `1`.
#3740 derived a stable id from the instance and template, giving groups pointed
at the SAME collector distinct domains. #6811 then split groups by family to
prevent cross-family export but left the family out of the id. A same-instance,
same-template dual-family setup therefore reused the ID across its inet and
inet6 groups. For NetFlow v9, collectors commonly key streams on
`(exporter source IP, SourceID)`, so same-source-IP groups could expose
independent sequence streams as false loss or exporter restarts. IPFIX/UDP
Transport Sessions include ports, so its separate sockets already distinguish
those streams for conforming collectors; distinct family ODIDs are still used
for consistent per-group identity.

Each exporter derives a **stable, nonzero 32-bit id** via
`stableExporterID(protocol, instance, template, isV6)` (`exporterid.go`):
FNV-1a 64 over backslash-escaped `"protocol|instance|template"` for inet and
`"...|v6"` for inet6 (#12542: each field escapes `\` → `\\`, `|` → `\|`
so a literal `|` in a name cannot forge a field boundary or the family
suffix), xor-folded to 32 bits and mapped into `[1, 0xFFFFFFFF]`. It mirrors
`config.StableTunnelEndpointID` (#1873).
`NewExporter` stamps it as the v9 SourceID; `NewIPFIXExporter` as the IPFIX
Observation Domain ID.

- **Template IDs stay 256/257.** A unique ODID/SourceID restores the RFC
  scoping key, so 256 under ODID-A is a different template from 256 under
  ODID-B — no per-group template-ID allocator needed.
- **Per-exporter sequence counters stay** (each group has its own observation
  domain and sequence stream).
- **HA symmetry (load-bearing).** Flow export is NOT gated on RG mastership
  (`reconcileFlowExporters` has no master/standby guard), so both cluster nodes
  run exporters from the same synced config. The ID is a pure function of
  config-synced fields (protocol/instance/template/family) and of NOTHING
  node-specific, so both nodes compute the IDENTICAL ID for a group and a
  failover never presents the collector a new observation domain.
- **Protocol and family identity.** The protocol tag (`"netflow9"` vs
  `"ipfix"`) disambiguates exporter versions. The address family is also part
  of the identity: inet IDs retain their existing value, while inet6 hashes
  append `|v6`.
- **Degenerate-default guard.** A hand-built `ExportConfig{}` with no instance
  AND no template keeps the inet SourceID/ODID = `1`, preserving the
  pre-#3740 wire for the unnamed default. An inet6 group still gets a
  family-suffixed ID so it cannot collide with the inet default.

**ID migration (#12148).** Existing inet groups keep their IDs. Each inet6
group's SourceID/ODID changes to its family-suffixed hash after upgrade, which
separates v9 streams that previously shared an ID. Collectors or dashboards
keyed on the former inet6 ID may need their filters updated; templates are
re-announced automatically. This is a NetFlow/IPFIX wire-value change to the
external collector only, not an internal Go↔Rust snapshot wire change (no
`protocol_wire_v1.json` regen).

**ID migration (#12542).** Names containing `|` (previously ambiguous) or
`\` (the escape character) hash differently once escaped, so those groups
also get a new SourceID/ODID after upgrade — for example a template named
`C:\flows`. Names without either byte keep their IDs, including the #12148
inet pins.

Fail-on-revert pins: in `exporter_id_3740_test.go` and
`exporter_id_family_12148_test.go` (loopback UDP), the #3740 tests preserve
per-group uniqueness, the 12148 cells require distinct inet/inet6 IDs through
the real resolver path for a same-destination dual-family instance, and
`TestStableExporterIDFamilyMigration` pins existing inet values while
requiring distinct, deterministic inet6 values. In
`exporter_id_pipe_12542_test.go`, each escaping rule has a pair, checked
under both protocols, that collides when the rule breaks: inet template
`t|v6` vs inet6 template `t` (template written raw), inet6 template `t\` vs
inet template `t|v6` (`\` left unescaped), and inet instance `i|t` with
template `v6` vs inet6 instance `i` with template `t` (instance written
raw). `TestStableExporterIDZeroAlloc12542` pins that the ID build makes no
heap allocation when the escaped key fits its 128-byte stack buffer.


## Unusable collectors are excluded at build time (#8163)

`collectInstanceVersionCollectors` drops a `flow-server` that can never
receive a record — no `port`, or a port outside 1-65535 — before it
reaches `CollectorConfig`. The verdict is the shared
`config.FlowServerExcludedReason`, the SAME predicate the show surfaces
annotate `NOT INSTALLED` with (#7422), so the exporter and
`show security flow monitoring` cannot disagree about which collectors
are live.

Why it has to happen HERE and not further down, because the blast radius
is the whole point:

- `dialCollectors` treats a dial failure as fatal for the entire group —
  it closes every socket opened so far and returns the error.
- `NewExporter` / `NewIPFIXExporter` propagate that out of the
  constructor, so the exporter object is never built.
- `Daemon.reconcileFlowExporter` builds the full replacement set in a
  loop and `return`s on the FIRST constructor error (`daemon_flowexport.go`).

So one unusable `flow-server` disabled NetFlow **and** IPFIX export for
every template/family group, not just its own siblings. Under the #3742
build-before-swap design the previously-running exporters were kept, so a
reload left stale export up; on a boot with nothing running it published
the empty bundle and export was simply off, with a `slog.Warn` and
`Daemon.FlowExportError()` — which no show surface, REST field or metric
reads — as the only record.

Severity comes from reachability: nothing validates a flow-server port at
commit (`validateSamplingTemplateRefsStrict` checks template references
only), so `set forwarding-options sampling instance s1 family inet output
flow-server 10.0.0.2` with no `port` commits cleanly. This was an
operator typo silently disabling flow export, not a drift-only state.

Nearby behaviour notes:

- **`reconcileFlowExporter` no longer returns on the first constructor
  error (#15230).** It builds each group independently, publishes the
  groups that build, and marks only the failing group failed/retried;
  a failing group keeps its previously running exporter (the #3742
  availability property, now per-group). The collectors excluded above
  are decidable from config and can never succeed later, which is what
  makes dropping them safe and a dial-time tolerance unsafe.
- **`dialCollectors` still fails the group on a dial error.** A
  well-formed collector that is merely unreachable must stay fatal at
  construction; per-collector unreachability is handled afterwards by the
  #2464 write-health path below.

**#9166 — a transient failure was invisible, and nothing retried.** The
availability design above is right, and it left two gaps.

*It was invisible.* A failed build produced the SAME observation as "flow
export is not configured" on every surface: the daemon's
`FlowExportError()` had zero production readers; the
`xpf_flow_export_collector_*` family is omitted entirely when the health
slice is empty, which is exactly what a failed build produces; and `show`
renders the configuration as present, because the config IS present. So
"flow export is dead" and "flow export was never turned on" read
identically — and only one of those is worth waking someone for. NetFlow
is frequently the only record of what traversed the box, and its absence
looks exactly like a deployment where it was never enabled, which is why
nobody investigates.

`BuildState` (this package) carries `ConfiguredGroups` and `BuildFailed`
per family; the daemon fills it from a count recorded by each reconcile
BEFORE its hash gate, and the collector emits
`xpf_flowexport_configured_groups{family}` and
`xpf_flowexport_build_failed{family}` — both for both families on every
scrape, **including at zero**. That is what makes the three states three
distinguishable observations:

| observation | meaning |
|---|---|
| `configured=0, failed=0` | not configured |
| `configured>0, failed=0` | configured and healthy |
| `configured>0, failed=1` | configured, and the build FAILED |

The count of RUNNING exporters cannot stand in for `ConfiguredGroups`: on
a build failure with nothing previously running it is also 0, which is
the not-configured reading.

*Nothing retried.* `reconcileFlowExporters` runs only from the apply tail
and the boot block, so the retry cadence was "the next commit" — which on
a stable box is never, while both faults the design cites (a pinned
source bind before the interface is up, collector DNS) clear on their own
minutes later. `armFlowExportRetry` now starts a single-flight loop that
re-reconciles every 30s against the **live active config** — reading the
live config, not the config captured at failure, so a commit that removes
flow export converges the loop instead of resurrecting deleted config
(the same reason `activeConfigForRebind` exists, #4899). The loop is
cancelled and JOINED at shutdown under a bounded timeout, so a late tick
cannot reconcile against a torn-down subsystem and a pathological tick
cannot push the stop sequence past the systemd `TimeoutStopSec` and get
the process SIGKILLed before the HA takeover fence runs.

Not changed: the `d.flowHashSet = false` on the failure path. The finding
narrated that as the defect; it is the FIX — without it the next commit
would be hash-gated into a permanently dead family.

**#15230 — per-group build isolation and per-interface sampling.**
The #3742/#8163 text above described reconcile returning on the first
constructor error as deliberate for transient faults. That froze the
whole family: one collector whose warn-only source-address was not yet
local (the HA-VIP-on-secondary shape) stopped every collector of every
instance and kept the previously running config. Reconcile now builds
each template group independently: groups that build are published with
the new config, only the failing group is marked failed
(`FlowExportFailedGroups`, family `BuildFailed` stays set, hash not
recorded so the 30s retry / next commit retries it), and a failing
group with a previously running exporter keeps that exporter.
Each exporter runs under its own child context (#16752) so a partial
swap retires exactly the replaced groups and never closes a retained
group; teardown joins every live group through `joinWithBudget`.

Interface sampling is likewise no longer zone-OR-ed: `BuildSamplingZones`
also records `IfacesV4`/`IfacesV6` keyed by authored unit ref, and the
daemon open path gates on `SampledForOpen(..., rec.IngressIface, rec.EgressIface)` — the
flow's own interfaces (from Ingress/EgressIfindex via the ifindex->name
table). An unsampled
interface in a sampled zone is denied before the 1-in-N counter and
counts as zone-filtered; a record naming no interface falls back to zone
semantics, and hand-built configs without per-interface
data keep the prior zone semantics through the same gate.

The `if fs.Port > 0` guard before `net.JoinHostPort` is kept even though
the exclusion makes `Port >= 1` on every path that reaches it. It is the
fail-loud leg: if the exclusion is ever moved or bypassed, a bare address
dies at dial with a named error, whereas an unconditional `JoinHostPort`
would emit `host:0` — which dials successfully and discards every record
silently.

**#16742 — close-time fallback, state carry, promote opens.**
After #16303 the close exported only if THIS exporter object recorded
the open, so flows spanning an RG failover (promoted node gets no
CREATE) or an exporter-replacing commit lost their close record while
the sampler still advertised 1-in-N. Three legs restore the contract:
(1) When no group of an instance holds open state for the key
(`HasFlowState`), the close makes ONE close-time 1-in-N decision per
instance (`SampledForClose`, shared across the instance's groups via
`sync.OnceValue` in the daemon callbacks; `CloseFlowOrSample` per
group). A recorded open still consumes no second slot. (2) A
replacing reconcile carries tracker/sampled state to the same-group-key
replacement (`TransferFlowStateTo`/`AbsorbSampledInto`,
`carryFlowState*Locked`) before publishing, preserving interim
baselines so the close exports exactly one remainder record. (3) A
peer-synced open queued by the HA session-sync walker registers for
flow export via `trackFlowOpenFromSync` — an open for export without
a syslog CREATE (the helper still emits CREATE only for fresh
admissions, #15126).

## Per-collector write-health (#2464)

Flow export is forensics/compliance data; a collector going unreachable
used to be invisible — every failed UDP write in `writeAll` was
`slog.Debug`-logged and dropped while the exporter kept counting
"exported", so an operator got no warning that records were being lost.
Issue #10713 corrects the exported-flow/packet statistics: a packet counts
as exported only when at least one collector write succeeds. Each
`collectorConn` tracks `WriteAttempts`, `WriteFailures`,
`LastError`/`LastErrorTime`, `LastFailureTime`, `LastSuccessTime`, a
`Healthy` flag, and the `SourceAddress` (local bind) the connection was
dialed with (#3745 — so two same-family collectors that pin distinct
sources are distinguishable in every surface). These are atomic counters
plus a mutex-guarded snapshot, race-safe against a concurrent status
reader. A failure to one collector does not stop delivery to the others:
DATA writes are still attempted to every eligible collector and failures
remain non-fatal.

`writeAll` emits a state-change log ONLY on the
unhealthy↔healthy edge (a `slog.Warn` when a healthy collector first
fails, a `slog.Info` when it recovers), never once per failed write —
`writeAll` runs on the 100ms batch ticker plus each template refresh, so
a per-write warn would flood the journal (project logging rule: no
Warn/Info in a per-tick loop). The per-write `slog.Debug` line is kept
for deep tracing.

Since #15073 the dialed socket is not terminal: `dialCollector` is the
single dial path shared by the build (`dialCollectors`) and recovery.
A write failure on a proven-healthy socket whose `LocalAddr()` is no
longer assigned re-dials once (re-resolving the destination and
re-picking the live implicit source) and retries that packet on the
fresh socket; a healthy socket whose source was renumbered away but
whose writes still succeed (the IPv6 leg) is re-dialed by the
pre-write canary, and `health()` reports it unhealthy with a
not-assigned reason. "Assigned" means an assigned address's IP exactly
equals the socket source, ignoring the on-link mask (#16757) — prefix
containment would miss a same-subnet DHCP/SLAAC renumber. A failure
with the source still assigned keeps the unhealthy+backoff behaviour
with no re-dial churn. A failed re-dial parks the collector unhealthy
behind the existing probe backoff instead of writing from the removed
address.

The snapshot is surfaced through `Exporter.CollectorHealth()` /
`IPFIXExporter.CollectorHealth()` → `Daemon.FlowCollectorHealth()`
(annotated with protocol / instance / template via
`ExporterCollectorHealth`) on four surfaces:
- **Prometheus** — `xpf_flow_export_collector_{write_attempts_total,
  write_failures_total,healthy,last_success_timestamp_seconds,
  last_failure_timestamp_seconds}`, labeled `{protocol,collector,source}`
  (the `source` label carries the per-collector local bind — #3745 — and
  is `""` when the OS selected it; emitted before the dataplane gate —
  exporters are control-plane).
- **REST** — `GET /api/v1/services/flow-exporters` (the JSON carries
  `source_address`, omitted when empty).
- **gRPC / CLI show** — `show flow-monitoring statistics` (gRPC ShowText
  topic `flow-monitoring-statistics`; both the remote `cli` binary and
  the in-daemon interactive CLI) — the collector line prints
  `... source <src>` for a source-bound collector (#3745).

## Route-mask cache telemetry (#13306)

The process-wide `routeMaskCache` exposes `RouteMaskCacheStats()` snapshots
for cache hits, misses, full clears, in-flight lookup drops, lookup errors, and
current entries. Prometheus emits the fixed-cardinality families
`xpf_flowexport_routemask_cache_{hits_total,misses_total,clears_total,
inflight_drops_total,lookup_errors_total}` and
`xpf_flowexport_routemask_cache_entries` on every scrape, even when no flow
exporter is configured. `lookup_errors_total` includes both netlink errors and
empty route results; the latter remain cached as unresolved entries under the
existing behavior.

## Bounded export batch + drop visibility (#3747)

`ExportSessionClose` does not write to the collector inline — it queues the
`FlowRecord` into the per-family accumulator `flowBatch` (`v4`/`v6`), which the
exporter `Run` goroutine drains every 100 ms and hands to the send path. Before
#3747 `flowBatch.add` appended without any bound and the batch was drained
ONLY from `Run`, so if `Run` was stopped or stalled — the reconcile window
(the exporter briefly swapped out), a blocked/slow collector write, or a
`SESSION_CLOSE` storm (scan / failover) outrunning the 100 ms flush — the
queue grew with the close-event rate: unbounded memory growth (a DoS / OOM
risk) with no depth or drop visibility to diagnose it.

The batch is now **bounded per family** by `defaultFlowBatchCap` (65 536
records/family; a test-only `capOverride` makes the drop path reachable). When
the target family is at capacity `add` **drops the incoming record**
(drop-newest) and increments an atomic `dropped` counter rather than growing
the slice. Drop-newest is deliberate: it is O(1) with no slice shift or
reallocation churn under sustained overflow, it never blocks the caller, and it
leaves the happy path (below cap) a plain append. Crucially the flow-close
callback runs on the event-reader path, so `add` MUST NOT block — dropping a
record is strictly preferable to backpressuring into the session reap/close
path. Which end is dropped barely matters for forensic value in a close storm
(all closes are near-contemporaneous); O(1) non-blocking does. A `maxDepth`
high-water mark records the worst-case backlog so a transient stall is visible
after a later drain empties the queue.

The counters are surfaced through `Exporter`/`IPFIXExporter`
`BatchDepth()` / `BatchMaxDepth()` / `BatchDropped()` / `Stats()` →
`Daemon.FlowExportBatchStats()` (annotated with protocol / instance / template
and address family via `ExporterBatchStats`) as the Prometheus families
`xpf_flow_export_batch_{depth,max_depth,dropped_total}`, plus
`xpf_flow_export_flows_exported_total` and
`xpf_flow_export_data_packets_exported_total`, all labeled
`{protocol,instance,template,family}` (one bounded series per configured
flow-server group and address family; emitted before the dataplane gate —
exporters are control-plane). Exported counts include only successful data
datagram writes and exclude periodic template refreshes. A climbing
`dropped_total`, or a sustained nonzero `depth`, signals that the export drain
cannot keep up.

The daemon's live-counter feed (#16760) counts session-store lookups that
found no entry for a tracked flow in `Daemon.FlowLiveFeedMisses()`, surfaced
as the unlabeled Prometheus counter `xpf_flow_export_live_feed_misses_total`
(omitted when unwired, emitted before the dataplane gate). Session-key ports
on the map are `__be16`, so the feed converts the host-order `FlowKey` ports
with `userspaceHostToNetwork16`; a sustained climb of the miss counter while
flows are tracked means the feed is not reaching the store and active
interims will export zero counters.

## Retirement handoff admission lease (#4963)

`#3742` publishes the new exporter bundle BEFORE tearing the old generation
down, so the swap window itself never drops a record. But the session-close
callback loads the live bundle (`d.flowBundle.Load()`) and only *then* iterates
its groups calling `ExportSessionClose` → `flowBatch.add`. A callback that
loaded the OLD bundle *just before* the reconcile's `Store` could still call
`add` **after** the old exporter's `Run` did its FINAL `flushBatches` on ctx
cancel and returned. That late record was appended into a batch nothing would
ever drain again — permanently stranded, while every queue/collector metric
looked healthy. `#3742` fixed the swap window; this is the loaded-old-bundle
residual.

Each `flowBatch` now carries an **allocation-free admission lease**: `add`
increments an atomic `inflight` counter, then checks a `retired` flag. On
teardown the daemon calls `Exporter.Retire()` / `IPFIXExporter.Retire()`
(`flowBatch.retire`) on the OLD generation **after** publishing the new bundle
and **before** cancelling `Run`. `retire` sets `retired` then spins until
`inflight` drains — so any `add` that had already passed the gate finishes
appending and is still drained by the final flush (the record is NOT lost). An
`add` that arrives after `retired` is set is **rejected and counted** in a
distinct `handoffDropped` counter (separate from the `#3747` capacity
`Dropped`) instead of being silently stranded. `sync/atomic` sequential
consistency guarantees the ordering: an `add` that observes `retired==false`
was sequenced before `retire`'s `Store(true)`, so its `inflight++` is visible to
the drain loop, which then waits for it.

Because a retired exporter leaves the live bundle immediately, its per-exporter
`handoffDropped` would become unreadable through `FlowExportBatchStats`. Each
exporter is therefore also injected (`SetHandoffCounter`) with a pointer to one
**fixed-cardinality per-family** counter on the daemon
(`flowHandoffDropped` / `ipfixHandoffDropped`); `add` increments both on a
reject. The per-exporter value is surfaced on live exporters via
`ExporterBatchStats.HandoffDropped`, and the family totals via
`Daemon.FlowExportHandoffDropped()`. A nonzero family total is the
operator-visible signal that day-2 flow-export reconciles are losing close
records at handoff — the failure that used to be completely silent.

## Export-pipeline resiliency (#4423)

Three hardening fixes to the exporter goroutine and its sysUptime clock.

- **Per-collector write deadline + unhealthy-collector backoff (H07).**
  `writeAll` (`transport.go`) fans a packet out to every collector in the group
  SERIALLY, in the ONE per-exporter `Run` goroutine that also drives the
  template refresh, the 100 ms batch flush, and the shutdown drain. A
  connected-UDP `Write` is normally instantaneous but can block indefinitely on
  a full socket send buffer (ENOBUFS / a congested or down egress path parks
  the goroutine in the netpoller until the buffer drains). One blocked write
  therefore stalled ALL of the above INDEFINITELY — the other collectors
  starved, templates stopped refreshing, the batch backed up (see #3747, which
  bounds the resulting memory growth but does not un-stall the drain), and
  ctx-cancel shutdown hung past the unit `TimeoutStopSec`.

  Two bounds are applied. (1) Each ATTEMPTED write sets `SetWriteDeadline(now +
  collectorWriteTimeout)` (default 2 s): this does NOT eliminate the stall — it
  CAPS it, so a slow collector blocks the shared goroutine by at most the
  timeout per attempt, never indefinitely (the datagram is then dropped,
  best-effort UDP, and the collector is marked unhealthy #2464). (2) A
  per-collector `nextRetryAt` backoff gate then SKIPS an already-unhealthy
  collector until `unhealthyProbeInterval` (default 30 s) elapses, so a
  PERSISTENTLY-dead collector costs one bounded probe per interval instead of a
  fresh timeout on every flush — without which a dead collector would still
  delay the healthy collectors + the template/flush cadence by up to 2 s every
  100 ms forever. A successful re-probe clears the gate and resumes normal
  per-flush writes. Skipped writes are counted (`skipped` →
  `CollectorHealth.WriteSkipped` → `show services flow-monitoring` +
  `xpf_flow_export_collector_write_skipped_total`) so the backoff is
  observable, not a silent drop. `collectorWriteTimeout` and
  `unhealthyProbeInterval` are package `var`s so tests shrink them.
- **Template-refresh ticker clamp (M10).** `Run` built its template ticker with
  `time.NewTicker(cfg.TemplateRefreshRate)`, which PANICS on a `<= 0` duration
  — fatal under `go e.Run(ctx)`. The production resolver always fills at least
  60 s, but the public `NewExporter` / `NewIPFIXExporter` constructors accept
  any `*ExportConfig`. `templateRefreshInterval` (`transport.go`) now clamps a
  non-positive rate to `defaultTemplateRefreshRate` (60 s).
- **sysUptime anchored at device boot + wall-clock parity (M13, #19510).** The
  NetFlow v9 header `SysUptime` and the record `FirstSwitched`/`LastSwitched`
  fields are all "system uptime" relative (RFC 3954). The exporter originally
  anchored them at `time.Now()` taken when the exporter was CONSTRUCTED, so
  after a daemon restart (commit, crash recovery, HA failback) any flow that
  started before the restart had `StartTime` earlier than the anchor and
  `uptimeMs` clamped its `FirstSwitched` to 0 — truncating the flow age to "at
  boot". #4423 M13 anchored `bootTime` at `now − CLOCK_BOOTTIME` at construction,
  but Go's `time.Now().Add(-uptime)` retained a monotonic reading: header
  `SysUptime` then subtracted on `CLOCK_MONOTONIC` while wall-only close/open
  record timestamps subtracted on `CLOCK_REALTIME`, so any post-construction NTP
  wall-clock step skewed RFC 3954 collector timestamps permanently and could
  invert `FirstSwitched > LastSwitched` on tracker exports. #19510 resolves
  `(now, boot)` per packet in a single wall-clock domain
  (`boot = now.Round(0) - CLOCK_BOOTTIME`, falling back to construction
  `bootTime` if `CLOCK_BOOTTIME` is unavailable; tests pin `bootTimeFunc`,
  `netflowNowFunc`, or `systemUptimeFunc`), strips monotonic readings in
  `uptimeMs` / `switchedUptimeMs` (clamping inverted records and shifting
  future-relative-to-header queued records onto `headerNow` while preserving
  duration so `FirstSwitched <= LastSwitched <= SysUptime` holds outside a
  2^32 ms wrap), and anchors wall-only `FlowTracker.TrackFlowOpen` timestamps
  to the monotonic clock (`anchorMonotonic`) while projecting `deltaRecord`
  windows `[StartTime, EndTime]` into `now`'s wall-clock domain so neither
  NetFlow v9 nor IPFIX tracker records invert across wall-clock steps. IPFIX
  close records export absolute `flowStart/EndMilliseconds`, not uptime-relative
  values.

NetFlow v9 `SysUptime`, `FirstSwitched`, and `LastSwitched` are uint32
milliseconds and wrap every 2^32 ms (~49.7 days); `NetflowSysUptimeWrapMs`
names that exact boundary. Collectors MUST NOT interpret a decrease in these
fields alone as a device reboot. Correlate with packet `UnixSecs` and the
exporter sequence number to distinguish wrap from restart.

## Entry points

NetFlow v9:
- `Exporter` — `netflow.go`.
- `NewExporter(cfg *ExportConfig) (*Exporter, error)` — `netflow.go`.
  Takes `*ExportConfig` (never a value copy): `ExportConfig` embeds the
  live 1-in-N `sampleCounter` (`atomic.Uint64`), and copying it would
  fork the counter (a go-vet "copies lock value" failure) — see #2224.
- `Run(ctx context.Context)` — `netflow.go`. Main export loop.
- `Exporter.ExportSessionClose(rec, evt)` — emit one record.

IPFIX:
- `IPFIXExporter` — `ipfix.go`.
- `NewIPFIXExporter(cfg *ExportConfig) (*IPFIXExporter, error)` — `ipfix.go`.
  Also takes `*ExportConfig` (never a value copy) for the same #2224
  reason as `NewExporter`.
- `IPFIXExporter.Run(ctx context.Context)` — `ipfix.go`.
- `IPFIXExporter.ExportSessionClose(rec, evt)` — emit one record.

Shared:
- `exporterCore` / `buildFlowRecord(rec, evt, includeReverse)` — `exporter_core.go` (#16126).
  The single FlowRecord enrichment pipeline (flow-start fallback, post-NAT
  resolution, route masks, protocol number) plus the shared batch/collector/
  stats lifecycle, embedded by both exporters. The only enrichment divergence
  is `includeReverse`: IPFIX populates the RFC 5103 biflow reverse counters,
  NetFlow v9 leaves them zero. The encoders stay separate and stateful — v9
  sequence is per-message, IPFIX sequence is the cumulative data-record
  count — and their wire bytes are frozen in `testdata/golden_16126.txt`
  (captured before the refactor; see `golden_16126_test.go`).
- Tracker records (#16754): `exporterCore.collectDueExports` enriches
  active-interim and inactive-final records drained from the FlowTracker
  with the same field pipeline as the close path — Direction derived
  from the exporter's sampling config (`FlowDirectionIface` over the
  open-time zone/interface snapshot on the template) when the template
  left it unset, and route masks resolved with the ingress VRF
  (`resolveMasks`, InIf/OutIf). Before this, tracker records were
  verbatim open-template copies with SrcMask/DstMask 0 and Direction 0
  while the same flow's close record carried the resolved values.
- `ExportConfig` — `manager.go`. Resolved per-group config: the collectors that
  referenced one template **and share one address family** (#2461 + #6811), that
  template's timeouts / field options, plus the instance-shared sampling state
  (see "Per-flow-server template binding" below and "Family is part of the group
  key (#6811)").
- `ResolveV9TemplateGroups(...) []*ExportConfig` /
  `ResolveIPFIXTemplateGroups(...)` — `manager.go`. The per-template-group
  resolvers the daemon uses (#2461).
- `BuildExportConfig(svc *config.ServicesConfig, fo *config.ForwardingOptionsConfig) *ExportConfig` — `manager.go`.
  Returns nil (no v9 exporter) unless BOTH `forwarding-options sampling`
  has a flow-server AND `services flow-monitoring version9` is configured
  (#2129). This mirrors the `BuildIPFIXExportConfig` `version-ipfix` gate.
  Before #2129 the v9 exporter started on sampling alone, emitting an
  unrequested v9 stream to an IPFIX-only operator's collector. Its
  collector set now contains ONLY the flow-servers bound to v9 (#2136 —
  see "Per-flow-server export-version binding" below).
- `BuildIPFIXExportConfig(...)` / `BuildSamplingZones(...)` — `manager.go`.
- `SamplingDir` — `manager.go`. Direction enum.
- `SessionCloseData` — `manager.go`. Wire shape built from
  `logging.EventReader` SESSION_CLOSE records (in
  `pkg/daemon/daemon_flow.go`).

## Per-flow-server export-version binding (#2136)

Junos binds each `flow-server` to exactly one export version + template.
`BuildExportConfig` (v9) and `BuildIPFIXExportConfig` (IPFIX) therefore
no longer flatten every flow-server into both collector sets — they each
take only the flow-servers resolved to their own version, via the shared
`collectVersionCollectors` / `resolveFlowServerVersion` helpers in
`manager.go`. A given collector address:port appears in at most one of
the two sets, so it never receives both a NetFlow v9 (version 9) AND an
IPFIX (v10) datagram for the same flow.

Before #2136 both builders returned every flow-server, and the daemon
started both exporters against the same collector socket — each with its
own SESSION_CLOSE callback and its own independent 1-in-N counter — so a
flow-server reachable under both global version stanzas was exported
twice with mismatched sampling.

Resolution order for one flow-server (`resolveFlowServerVersion`):

1. **Explicit per-server selector wins.** A flow-server configured with
   `version9 { template … }` / `version9-template …` binds to v9; one
   configured with `version-ipfix { template … }` /
   `version-ipfix-template …` binds to IPFIX (parsed by
   `compiler_services.go` into `FlowServer.Version`). It is then bound to
   that version *only if* the matching global `services flow-monitoring`
   stanza exists (the global stanza supplies template timeouts/fields); a
   server bound to a version whose global stanza is absent exports
   nothing and does NOT silently fall back to the other version.
2. **Unbound server inherits the single configured global version.**
3. **Unbound server with BOTH global versions configured → IPFIX**
   (documented precedence). IPFIX (v10) is the IETF-standard superset of
   NetFlow v9, so an operator who enabled both but did not pin the
   collector gets the modern protocol — and, critically, exactly ONE
   datagram stream rather than the pre-#2136 double-export. To send v9 to
   such a collector, pin it explicitly with a per-server `version9`
   selector.

## Per-flow-server template binding (#2461)

After #2136 routes each flow-server to the right *version*, #2461 routes
it to the right *template*. Junos binds each flow-server to one template
under its version; before #2461 the resolver ignored that reference
entirely — it built ONE export config from the FIRST Go-map-iteration
template and broadcast it (timeouts, `flow-dir` export-extension) to every
collector of the version. A collector that asked for a specific template
silently received whichever the map yielded first, and that choice flipped
across process restarts (map order is not an operator contract).

The resolver now groups collectors by the template they referenced and
emits one `*ExportConfig` per group:

- **`ResolveV9TemplateGroups` / `ResolveIPFIXTemplateGroups`** (`manager.go`)
  return `[]*ExportConfig`, one per referenced template. The group key is
  `(version, template_name)`; **source-address is a deterministic sort
  tiebreak, NOT part of the grouping key** — collectors that share a
  template but pin different source-addresses share ONE group and each
  still receives its own source-pinned UDP connection (via
  `dialCollectors`). Each group carries the timeouts / `V9TemplateOpts` of
  the template its collectors referenced. A collector that referenced no
  template lands in the default (`TemplateName == ""`) group, which inherits
  the lone template's parameters when exactly one is configured (the common
  single-template case — unchanged) and otherwise the built-in defaults.
- **Determinism.** Groups are sorted by template name and each group's
  collectors by address, so process restarts produce identical exporter
  wiring — the map-iteration nondeterminism is gone.
- **Validation.** A flow-server referencing an UNDEFINED template is
  hard-rejected at commit / commit-check by
  `validateFlowServerTemplateReferencesStrict` (`pkg/config`). The tolerant
  load / peer-sync path downgrades it to a warning (#1960) and the resolver
  DROPS that group, so a leniently-loaded bad config exports nothing for
  that collector rather than the wrong template.
- **Per-instance sampling.** 1-in-N sampling is a sampling-INSTANCE
  property (#2462). The template groups of ONE instance share that
  instance's `sampleCounter` (a pointer); two different instances each get
  their own counter. The daemon evaluates `SampledForOpen` exactly once per
  instance at SESSION_OPEN and fans the (close/interim) records out to that instance's
  groups (see "Open-time sampling, tracker, and live feed").
- `BuildExportConfig` / `BuildIPFIXExportConfig` (singular) are retained
  for single-aggregate callers and now return the first resolved group.

## Multi-sampling-instance isolation (#2462)

`forwarding-options` can define several `sampling instance <name>` blocks,
each with its own input rate, families, and flow-servers. Before #2462 the
resolver flattened EVERY instance into one global export policy:
`collectVersionCollectors` merged all instances' flow-servers into one
collector set, `samplingRate()` returned the first-nonzero `InputRate` in
Go map order, and one `sampleCounter` was shared by the whole family. Flows
from instance A exported to instance B's collectors and the effective rate
depended on map-iteration order.

The resolver now treats each instance as a first-class export policy. The
grouping key is `(instance, version, template)`:

- **Own collectors.** `collectInstanceVersionCollectors` walks ONE
  instance's flow-servers, so instance A's collectors never receive
  instance B's flows.
- **Own rate.** Each instance's `ExportConfig.SamplingRate` is its own
  `InputRate` — the first-nonzero map-order global rate is gone.
- **Own 1-in-N counter.** Each instance gets a distinct `sampleCounter`, so
  1-in-N is independent per instance (and still shared across that
  instance's template groups, the #2461 invariant scoped to one instance).
- **Attribution by family.** The only per-flow instance selector available
  is the address family: there is **no per-interface
  sampling-instance selector** in the config model. So `ServesInet` /
  `ServesInet6` record which families an instance has a surviving collector
  group for (a group whose template is undefined does not count; see the
  #9172 bullet below), and `ExportConfig.ServesFamily(isIPv6)` gates a flow — an
  inet-only instance never exports an IPv6 flow. The daemon open callback walks
  the contiguous per-instance run of groups, applies the family gate + the
  single per-instance sampling decision at open, then fans to that instance's
  groups.
- **Interface sampling is per-family (#14608).** `family inet { sampling }`
  and `family inet6 { sampling }` are separate selections: the compiler
  carries four flags on the unit (`SamplingV4Input/Output`,
  `SamplingV6Input/Output`), `BuildSamplingZones` returns a
  `FamilySamplingDirs` (one zone->direction map per family), and
  the open gate (`SampledForOpen`) / `FlowDirectionIface`
  consult only the flow's own family. Once any family is sampled, a
  family sampled nowhere fails closed (non-nil empty map) and never
  consumes a 1-in-N slot; no sampling anywhere keeps both maps nil
  (export-all). This is distinct from the collector-side `ServesFamily`
  gate above: a dual-family instance passes that gate for IPv6 yet still
  denies an IPv6 flow whose interfaces sampled only `family inet`.
- **The family flags describe the groups that SURVIVE (#9172, V076).** Both
  resolvers drop a template group whose template is undefined (the strict
  commit gate rejects the reference; the tolerant load / peer-sync path
  drops it). `collectInstanceVersionCollectors` derives the flags from every
  eligible flow-server, before that drop, so an instance whose only inet6
  group named an undefined template used to keep `ServesInet6`: an IPv6
  record passed the family gate, consumed a 1-in-N slot on the instance's
  shared counter, and was exported nowhere, diluting the inet group's
  effective rate below the configured 1-in-N (the rate an IPFIX collector
  reads from the #3748 sampler Options record; NetFlow v9 has no such record
  and is diluted the same way).
  `narrowToSurvivingFamilies9172` now clears a family with no surviving
  group, in both resolvers.
- **Determinism.** Instances are resolved in lexical name order
  (`sortedInstanceNames`), so restarts produce identical wiring.

### Supported vs rejected matrix

| Configuration | Result |
|---|---|
| Single sampling instance (any rate / families / collectors) | **Supported** — unchanged from pre-#2462 (the common case) |
| Two instances, different families (A: inet, B: inet6) | **Supported** — attributed by flow family |
| Two instances, different export versions (A: version9, B: version-ipfix) on the same family | **Supported** — distinct datagram streams |
| Two instances both exporting the same `(version, family)` pair | **Rejected at commit** — no per-flow instance selector exists, so the runtime cannot attribute a flow to one instance |

The reject is `validateSamplingInstanceConflictsStrict` (`pkg/config`):
strict on commit / commit-check (hard reject so the operator sees it),
lenient on load / peer-sync (downgraded to a warning via
`opts.lenientSamplingInstanceConflicts` so an already-persisted or
peer-synced config still boots — #1960; the resolver still emits both
instances' independent `ExportConfig`s, duplicating eligible flows to both
rather than bricking the load).

### Daemon wiring (one exporter per (instance, template) group)

`reconcileFlowExporters` starts **N exporters per family** — one per
`(instance, template)` group — instead of a single exporter.
`d.flowExporters` / `d.ipfixExporters` are slices; the atomic `flowBundle`
/ `ipfixBundlePtr` carry the group set; the once-registered session-close
callback walks each contiguous per-instance run, applies the family gate +
the single per-instance sampling decision, and exports to that instance's
groups. The per-family config-hash gate, transient-create-failure retry (no
hash recorded), and shutdown teardown all operate over the slice.

## Callers

`pkg/daemon/daemon_flowexport.go::reconcileFlowExporters` owns the
exporter lifecycle (#2075). It runs at boot (after the EventReader
exists) AND on every config commit from `applyConfigLocked`, and is
config-hash-gated per family so an unrelated commit never bounces a
healthy exporter (preserving its template-refresh cadence and 1-in-N
sampling counter). A commit that changes `forwarding-options sampling`
/ `services flow-monitoring` — or that ADDS / REMOVES flow export
entirely — therefore takes effect immediately, without a daemon
restart (before #2075 the exporters were started only at boot and
stopped only at shutdown).

Because the `EventReader` callback list is append-only (clear-all only,
no per-callback removal), the reconcile registers ONE stable
indirection callback per family exactly once
(`flowCBOnce`/`ipfixCBOnce`) that reads the live `(exporter, config)`
pair lock-free from an `atomic.Pointer` bundle; reconcile swaps the
bundle atomically. The callbacks handle SESSION_CLOSE via
`CloseFlow` + `ExportSessionCloseRemainder`; the separate single
`flowExportOpenCallback` handles SESSION_OPEN (one `SampledForOpen` per
instance, fanned to both families). The resolved `*ExportConfig`
is shared by pointer everywhere — in the bundle, by the callbacks'
sampling decision, AND inside the exporter — so there is exactly ONE live
1-in-N `sampleCounter` (`atomic.Uint64`) per sampling INSTANCE (#2462;
shared across that instance's template groups, distinct between
instances). `ExportConfig` is
never copied by value: doing so would fork the atomic counter (a go-vet
"copies lock value" failure) and silently re-seed the modulo cadence the
moment any caller sampled off the copy (#2224).
`stopFlowExporter`/`stopIPFIXExporter` drain the exporter at shutdown.

## Dependencies

`pkg/config`, `pkg/logging`.

## Sampled-idle markers after inactive expiry (#16747)

Inactive expiry emits a flow's final record and removes it from the live
tracker, but the session itself may still be alive in the dataplane
(SSH, DB pools, keepalives routinely idle past the 15 s default). The
tracker therefore retains a **bounded sampled-idle marker**
(`idleMarkerMax` = 131,072 per tracker, matching `DEFAULT_MAX_SESSIONS`,
#19279) holding the final record's cumulative baselines and template in an
intrusive LRU/FIFO doubly-linked list. Live-feed polls (`Touch` /
`TouchBidirectional`) refresh recency for open idle sessions so they stay
at the MRU tail; unconfirmed markers whose `SESSION_CLOSE` was lost age
out past `defaultIdleMarkerMaxAge` (2 h, counted in `IdleMarkerExpired()`),
and crossing the cap evicts only the oldest entry at the head (counted in
`IdleMarkerEvictions()` with a rate-limited `slog.Warn` — never a
wholesale `clear()`). `Keys()`/`Has()` include marker keys (walked
oldest-to-newest so `AbsorbSampledInto` preserves eviction order across
rebuilds), so the daemon live feed keeps
polling them: a `Touch`/`TouchBidirectional` showing per-field cumulative
progress (any one counter advancing, #17804 — not the forward+reverse
sums, which a backwards-racing mirror field can hold flat) re-arms a live
entry whose export baselines are the marker's (the final
span is never recounted), and the real `SESSION_CLOSE` — via
`CloseWithBaseline` — reports sampled with those baselines and the
post-export window timestamp (inactive-final export time, or the re-arm /
subsequent interim timestamp if a resumed poll landed first), so
`ExportSessionCloseRemainder` suppresses the close record when
nothing resumed (no duplicate 0-packet/0-octet record, #19377) and
exports only the post-expiry remainder with `StartTime >= LastExport`
when post-expiry traffic occurred.
Markers are created only for flows that were tracked at expiry (never
for unsampled or never-opened flows), are dropped on re-open or close,
and are the only post-expiry state: no second sampling decision is made.
Markers are open state for exporter replacement too (#17834): a
flowexport config rebuild swaps exporter groups, and
`AbsorbSampledInto`/`TransferFlowStateTo` carry each marker to the
replacement exactly like a live tracker entry (state already present in
the destination wins). Without the transfer, a rebuild landing inside an
idle window silenced the key's polling — resumed traffic went unobserved
again — and the real close fell to the #16742 close-time fallback, which
could consume a second sampling slot and re-export the full lifetime the
inactive final had already emitted, or drop the remainder entirely.


## Gotchas

- 1-in-N sampling uses a monotonic counter on `ExportConfig`. With small
  N a burst of close events can sample several consecutive flows; that's
  expected.
- NetFlow v9 templates refresh every 60 s. If a collector restarts and
  misses a refresh it sees opaque records until the next cycle —
  configure the collector to handle template re-resolution.
- Two batches are maintained inside `flowBatch` (`v4` and `v6`, split
  by family, not by zone — `transport.go`). Both flush on a 100 ms
  ticker or on shutdown. Each is **bounded** at `defaultFlowBatchCap`
  records; overflow drops (drop-newest) and increments `dropped` rather
  than growing without bound (#3747 — see "Bounded export batch" above).
- `BuildSamplingZones` resolves a zone's interface references
  (`parseIfaceRef`, `manager.go`) into (physical-name, unit) pairs to
  decide which zones have sampling enabled. The unit suffix is parsed
  strictly (#2463): a bare reference with no dot is the implicit unit 0
  (a legitimate config form), but a reference WITH a dot must carry a
  clean unsigned decimal unit after the FINAL dot — `strconv.Atoi`, no
  sign, space, empty suffix, or trailing junk. A malformed reference
  (`ge-0/0/0.1abc2`, `ge-0/0/0.foo`, `ge-0/0/0.-1`, `ge-0/0/0.`) is
  WARNED once and SKIPPED, not silently coerced. The previous
  digit-accumulation scan accepted them all — `1abc2` became unit 12,
  `foo` and an empty suffix became unit 0, `-1` became unit 1 — so
  sampling could be enabled on the wrong unit or silently on unit 0,
  diverging from the operator's interface list.
- On a configured interface, a well-formed explicit logical-unit suffix must
  name an existing unit; a unitless interface-level tunnel retains implicit
  unit 0. The strict config compiler rejects other absent units at commit.
  If a tolerant load still carries an absent-unit zone ref while sampling is
  configured on another unit of that interface, `BuildSamplingZones` preserves
  a non-nil empty restriction (both families — the absent unit's family
  flags are unknowable) and the sampling gate denies sessions of that family
  rather than interpreting the filtered result as export-all. Both family
  maps nil continues to mean that no zone restriction is configured.
- The close record is built synchronously from the event-reader
  callback (`ExportSessionCloseRemainder` via `CloseFlow`). The export goroutine (started in `Run(ctx)`)
  is what actually transmits and refreshes templates; record assembly
  itself isn't offloaded.
- Collector destination and source-bind addresses are built with
  `net.JoinHostPort` (`manager.go` / `transport.go`), so an IPv6
  flow-server or `source-address` is bracketed (`[2001:db8::9]:4739`)
  and parses under `net.ResolveUDPAddr` / `net.Dial`. A plain
  `"%s:%d"` / `addr+":0"` left an IPv6 literal unbracketed and
  unparseable, so IPv6 collectors silently never dialed (#2183). IPv4
  addresses are unaffected.


## Family is part of the group key (#6811)

A sampling instance may legitimately carry BOTH address families —
`family inet { flow-server A }` and `family inet6 { flow-server B }` under one
instance — and the strict commit validator explicitly permits it (it rejects only
two DIFFERENT instances claiming the same `(version, family)`).

That shape used to cross-fan. `collectInstanceVersionCollectors` merged both
families into ONE collector slice and collapsed family into two per-INSTANCE
booleans (`servesInet` / `servesInet6`); `CollectorConfig` carried no family;
grouping keyed on template alone; and `ServesFamily` was evaluated per instance.
With both families configured both booleans were true, so the gate passed for
either family and the daemon fanned the record to **every** group of the
instance. IPv4 records reached the IPv6-only collector and IPv6 records reached
the IPv4-only one.

Nothing caught it because nothing configured the shape: the #2462 isolation tests
use family-DISJOINT instances (where the instance-level gate IS sufficient) and
the template tests use a single family.

The fix partitions family at BUILD time and gates on it at send time:

| Layer | Before | After |
|---|---|---|
| `CollectorConfig` | `Address`, `SourceAddress`, `Template` | + `IsV6` |
| dedup key | address + source + template | + family |
| group key | template | `collectorGroupKey{Template, IsV6}` |
| `ExportConfig` | `ServesInet`/`ServesInet6` (per instance) | + `GroupIsV6` (per group) |
| `flowExportCallback` | instance gate, then fan to every group | instance gate, then **per-group family gate** |

**Family is in the group key so the hot path stays a gate, not a search.** Every
group is single-family by construction, so the per-record cost is one comparison
against a precomputed flag. Keeping template-only groups and filtering
connections per record would put a collector scan on the export path for every
flow.

**`ServesInet`/`ServesInet6` deliberately stay per-INSTANCE.** They keep their
#2462 meaning — *does this instance serve this family at all* — and gate the
single sampling DECISION, which must run before the slot is consumed (`SampledForOpen` at
SESSION_OPEN) so a flow of an
unserved family never consumes a 1-in-N slot. `GroupIsV6` gates which groups that
decision then fans out to. Collapsing the two would either re-open the cross-fan
or change the sampling denominator.

**The same collector under both families is kept twice, not deduped.** Family is
part of a collector's identity, so `10.0.0.1:2055` configured under both families
is two destinations-with-family; collapsing them would silently stop exporting
one family to a collector the operator explicitly configured for both.

Note that `BuildExportConfig` / `BuildIPFIXExportConfig` return only the FIRST
group, so for a multi-family instance they now return a single family's
collectors. They have no production callers — the daemon uses the resolvers — but
a test reaching for "the" ExportConfig of a multi-family instance must iterate
`ResolveV9TemplateGroups` instead.
