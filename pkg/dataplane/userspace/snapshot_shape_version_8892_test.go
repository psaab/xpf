package userspace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Issue 8892: `routing_domain` was added to the config snapshot WITHOUT bumping
// ProtocolVersion, so a helper built before it advertised the same 8, passed
// the exact-equality gate, ignored the field, and resolved every interface to
// domain 0 -- the cross-tenant session aliasing #7160 exists to close.
//
// WHAT A LOCKSTEP CHECK WOULD NOT HAVE CAUGHT, and this is the whole design of
// the guard below. A cell asserting "the Go constant equals the Rust constant"
// is the obvious defence and it would have passed straight through this defect:
// BOTH sides stayed at 8 and therefore AGREED. The drift was not between the
// two constants -- it was between the snapshot's SHAPE and its version.
//
// The existing TestSnapshotProtocolVersionLockstepWithRust already pins the two
// constants to each other and is NOT duplicated here: it answers the other
// question (did someone bump one side alone), and it would have passed straight
// through this defect.
//
// The digest pins the shape of fields the helper parses by name. Opaque
// subtrees are excluded only by an explicit boundary in opaqueToHelper8892,
// paired with a Rust type assertion that expires if the subtree becomes typed.
// A changed helper-parsed field moves the digest and requires the human to
// decide whether ProtocolVersion must move too. The digest cannot tell a
// compatible addition from an incompatible one, and does not try: it forces
// that decision at the moment the field is added.

// snapshotShapeStructs8892 are the structs whose wire shape the helper parses.
// Explicitly exempted opaque subtrees are declared in opaqueToHelper8892.
// Adding a new snapshot struct here is part of adding one to the protocol.
func snapshotShapeStructs8892() []any {
	return []any{
		ConfigSnapshot{}, InterfaceSnapshot{}, FlowSnapshot{},
		AddressBookSnapshot{}, SnapshotSummary{}, FabricSnapshot{},
		IpsecBindlessSelectorSnapshot{},
	}
}

// opaqueToHelper8892 names walked fields the Rust helper deserializes
// into an opaque value and never reads by field name, so their Go layout
// is not helper-parsed wire shape and must not move this digest.
// ConfigSnapshot.Config is `pub config: serde_json::Value`
// (userspace-dp/src/protocol/snapshot.rs); the Rust cell
// config_snapshot_config_stays_opaque_to_helper17244 in that file pins
// that type so this exemption expires if Rust ever types the field.
// (#17244: 988/1692 was a stale pre-v77 measurement. On #18326's v77 baseline
// the subtree is 1018/1725 lines before exclusion; 707 lines remain in this
// digest after the opaque ConfigSnapshot.Config exemption.)
var opaqueToHelper8892 = map[string]bool{
	"ConfigSnapshot.Config": true,
}

func shapeDigest8892(t *testing.T) (string, int) {
	t.Helper()
	var lines []string
	var walk func(rt reflect.Type, prefix string, depth int)
	walk = func(rt reflect.Type, prefix string, depth int) {
		if depth > 4 || rt == nil {
			return
		}
		for rt.Kind() == reflect.Ptr || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Array {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct {
			return
		}
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			if f.PkgPath != "" {
				continue // unexported: not on the wire
			}
			tag := f.Tag.Get("json")
			lines = append(lines, fmt.Sprintf("%s%s %s %q", prefix, f.Name, f.Type.String(), tag))
			if opaqueToHelper8892[prefix+f.Name] {
				continue // opaque to the helper: record the field, do not descend
			}
			walk(f.Type, prefix+f.Name+".", depth+1)
		}
	}
	for _, s := range snapshotShapeStructs8892() {
		rt := reflect.TypeOf(s)
		walk(rt, rt.Name()+".", 0)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:]), len(lines)
}

// snapshotShapeGolden8892 is the pinned digest of the helper-parsed snapshot shape.
// If it moves, a helper-parsed field changed: either bump ProtocolVersion and
// update this value in the same commit, or explain why the shape change is
// invisible to the helper.
//
// v10 (issue 9054): `ConfigSnapshot.LearnedRouteImportCapped`. ProtocolVersion
// WAS bumped alongside it, deliberately, and the reason is the one this cell's
// header states: an old helper that ignores the field keeps black-holing every
// learned destination whenever the #8355 cap trips, and black-holing IS the
// defect the field was added to fix. That is the "is what it enforced before
// acceptable?" question answering no, so the exact-equality gate must REFUSE
// the pairing rather than let it degrade silently.
// v10 STANDS (issue 9125): `StaticRoute.HasPreference` was added to the typed
// Config, which moved that digest because ConfigSnapshot embedded Config. At
// that time `json:"-"` kept the field out of serialized config, so helpers
// could not observe it. This is the "explain why the change is invisible to a
// helper" arm the header offers, not a version bump: bumping for a field
// nothing transmitted would spend the one signal that tells a helper the wire
// actually changed.
// v36 STANDS (#11328): `StaticRoute.NoInstall` carries compile-time route
// intent. At v36 it was `json:"-"`, and flagged routes were filtered before
// snapshot-row construction, so helper route rows carried neither the field
// nor the route. ConfigSnapshot embedded Config, so the reflection digest
// still moved; the serialized shape and ProtocolVersion remained unchanged.
// #17249 later removes `json:"-"` from both fields so compiled-config JSON,
// including the opaque ConfigSnapshot.Config payload, carries them. That
// payload is excluded from the shape walk under #17244, so this additive
// visibility change does not move the snapshot-shape digest.
// v36 -> v37 (#11402): RouteSnapshot.NextHopWeights is a real wire field. A
// v36 helper silently discards it and keeps uniform selection for unequal
// learned ECMP, so the shape and protocol version move together intentionally.
//
// The digest still moved because this walk records the json TAG, deliberately:
// adding `json:"-"` to an EXISTING wire field would be a silent removal, and
// the cell has to see that. So a tag change costs a golden update and a
// sentence, which is the intended price.
//
// v10 STANDS (issue 9246): `SecurityConfig.MalformedZonePairs` was added to the
// typed config, and ConfigSnapshot embeds the whole Config, so it moved this
// digest for the same reason HasPreference did. Same arm, same answer: it is
// tagged `json:"-"`, it is a COMPILE-TIME DIAGNOSTIC recording zone-pair
// statements whose shape shows a bracketed-list collapse, and it is nil in
// every valid config. Nothing transmits it, so no helper of any vintage can
// observe it, and bumping the protocol for it would spend the one signal that
// says the wire really changed.
//
// v10 STANDS (issue 9424): `InterfacesConfig.MalformedAddresses` was added to
// the typed config, and ConfigSnapshot embeds the whole Config, so it moved
// this digest for the same reason HasPreference and MalformedZonePairs did.
// Same arm, same answer: it is tagged `json:"-"`, it is a COMPILE-TIME
// DIAGNOSTIC recording a token inside a bracketed interface address list that
// is neither a valid address for its family nor an `address` sub-statement, and
// it is nil in every valid config. Nothing transmits it, so no helper of any
// vintage can observe it, and bumping the protocol for it would spend the one
// signal that says the wire really changed.
//
// Recorded here rather than only in a commit message because this is now the
// FOURTH field to reach this cell by embedding, and the fourth to need the same
// paragraph. The general rule the four share: a field added to ANY pkg/config
// struct lands on the helper wire via ConfigSnapshot, so it is answerable to
// this cell whether or not the author was thinking about the helper -- and the
// gate that catches it is `go test ./...`, not the packages the diff touched.
// #9424 is the case in point: its change is entirely inside pkg/config and
// pkg/configstore, and a scoped run over those two packages is green.
//
// v10 -> v11 (issue 9425): `ScreenMissingProfileRef.alarm_without_drop`. This
// one is the OTHER arm — a real, transmitted wire field, so the version moved.
// A zone whose screen profile is DEFINED but enables no check gets no `screens`
// entry, so the helper's resolved `alarm_without_drop` lookup missed and the
// #7888 substituted conservative default HARD-DROPPED. An old helper that
// ignores the new field decodes false and keeps hard-dropping, and hard-dropping
// IS the defect — so the answer to "is what it enforced before acceptable?" is
// no. "Purely additive needs no bump" is a TRUE rule that would have licensed
// exactly this regression, which is what this cell exists to refuse.
//
// v11 STANDS (issue 9408): `OSPFConfig.ReferenceBandwidth` was RENAMED to
// `ReferenceBandwidthMbps`, so the compiled field carries the unit that
// separates the Junos leaf (bits per second) from the FRR directive it feeds
// (megabits per second).
//
// THIS IS NOT LIKE THE THREE "STANDS" ENTRIES ABOVE, and the difference is why
// it is spelled out rather than pointed at them. Those were ADDITIONS of
// `json:"-"` fields -- nothing transmits them, so the reasoning is one
// sentence. This is a RENAME of a field with NO json tag, which means its Go
// name IS its wire key: an old helper looking for the old key would find
// nothing, which is exactly the shape this cell exists to refuse. So the
// invisibility was MEASURED, not argued by analogy:
//
//   - the Rust side models this whole subtree as ONE opaque value --
//     `pub config: serde_json::Value` in userspace-dp/src/protocol/snapshot.rs.
//     It names no field inside it, so no deserialization can break and
//     `deny_unknown_fields` cannot bite;
//   - `grep -rn "reference_bandwidth\|ReferenceBandwidth" userspace-dp/src/`
//     returns ZERO hits. Nothing in the dataplane reads it, of any vintage;
//   - the field's only consumer is pkg/frr, which renders the FRR managed
//     section Go-side, and every Go reader is compiler-checked by the rename.
//
// Bumping here would make a mixed-base pair REFUSE to apply any snapshot (the
// handler gates on exact equality) in exchange for a wire change no helper can
// observe -- spending the one signal that says the wire really moved. It is the
// FIFTH field to reach this cell by embedding, and #9424's "the gate that
// catches it is `go test ./...`, not the packages the diff touched" applies
// unchanged: this change lives in pkg/config and pkg/frr, and a scoped run over
// those two packages is green.
// v11 STANDS (issue 9416): `SNMPCommunity.ClientListNames` and
// `SNMPConfig.ClientLists` were added to the typed config, and ConfigSnapshot
// embeds the whole Config, so they moved this digest.
//
// UNLIKE the three "STANDS" entries above these are NOT `json:"-"` — they are
// serialized, so an old helper really does receive two new keys. They are
// nonetheless unobservable to it, and this was MEASURED rather than argued from
// the additive-field rule (a rule that is TRUE and would have licensed a
// regression once already):
//
//   - the Rust side models this whole subtree as ONE opaque value --
//     `pub config: serde_json::Value` in userspace-dp/src/protocol/snapshot.rs
//     (line 560). It names no field inside it, so a new key cannot break a
//     deserialization and `deny_unknown_fields` cannot bite;
//   - `grep -rn "ClientList\|client_list" userspace-dp/src/` returns ZERO
//     hits, as does a search for `snmp` in the snapshot protocol -- the
//     dataplane does not serve SNMP at all;
//   - the fields' only consumers are pkg/config (resolution), pkg/snmp (the
//     agent, in-process) and pkg/daemon (the reconcile hash), all Go-side.
//
// The snapshot handler gates on EXACT version equality, so bumping for a field
// no helper can observe would make a mixed-base pair refuse every snapshot in
// exchange for nothing -- spending the one signal that says the wire moved.
// v12 BUMPED (issue 9546): `session_value.routing_domain` was appended to the
// on-map conntrack ABI (144 -> 152 / 192 -> 200). The digest above did NOT move
// -- the BPF value is not a snapshot struct -- so this cell fired on its VERSION
// pin alone, which is the correct behaviour, and the entry is recorded rather
// than waved through.
//
// It is the mirror image of the STANDS entries above, and they supply the test:
// is the change OBSERVABLE to a mismatched helper? For those, measurably not.
// Here, measurably yes, and harmfully. The helper WRITES the struct: a new
// daemon creates the map at 152 bytes, an old helper hands bpf_map_update_elem
// a 144-byte buffer, and the kernel copies value_size bytes -- 8 past the
// helper's struct, into the routing_domain slot a new reader trusts. That is a
// garbage domain on a delete, which can name ANOTHER TENANT's row. Exact-
// equality refusal is the only mechanism that stops the pairing.
// v24 STANDS (issue 9984): `EventPolicy.PlantClass` was added to the typed
// config, and ConfigSnapshot embeds the whole Config, so it moved this digest.
// Like #9416 (not like the `json:"-"` STANDS entries), the field IS serialized,
// so an old helper really does receive one new key. It is nonetheless
// unobservable to it, and this was MEASURED in the #9408/#9416 manner:
//
//   - the Rust side models this whole subtree as ONE opaque value --
//     `pub config: serde_json::Value` in userspace-dp/src/protocol/snapshot.rs.
//     It names no field inside it, so a new key cannot break a
//     deserialization and `deny_unknown_fields` cannot bite;
//   - `grep -rn "PlantClass\|plant_class\|plant-class" userspace-dp/src/`
//     returns ZERO hits, as does a search for `EventOptions` -- the dataplane
//     never reads event policies at all, of any vintage;
//   - the field's only consumers are pkg/config (stamping), pkg/configstore
//     (persistence), pkg/eventengine (fire-time adjudication) and the
//     show surfaces, all Go-side and manager-local. Mixed-version direction is
//     fail-closed: an old peer's policyless JSON reads as legacy metadata and
//     is quarantined rather than executed as root.
//
// Bumping for a field no helper can observe would make a mixed-base pair
// refuse every snapshot in exchange for nothing. The golden below moved to the
// #9984-merge digest; ProtocolVersion was 24 until #10018's lease-wire bump.
const (
	// v90 -> v91 (#19734): SourceNATRuleSnapshot.RuleSet moved from `json:"-"` to
	// `json:"rule_set,omitempty"` so shared-pool PCP grants bind to their
	// originating `<rule_set>/<name>` rule and outside zone.
	// v91 -> v92 (#20011): ConfigSnapshot.PCPListenPort serialized as
	// `json:"pcp_listen_port,omitempty"` so Rust AF_XDP host-inbound honors
	// custom `security nat pcp listen-port` in lockstep with nftables.
	// v92 -> v93 (#20932, #20933, #20934): InterfaceSnapshot adds `lag_parent`,
	// `vrrp_virtual_macs`, `vrrp_no_accept_ips`; BridgeDomainSnapshot adds `vrrp_groups`.
	snapshotShapeGolden8892 = "79312f97778585a3285ca6dcb39f66906625dd7d85054c81125b04cd25e95a2e"
	// v13 BUMPED (issue 9412) against the SAME digest. The TCP close class
	// crosses the HA session-sync path, and the old behaviour is the defect it
	// fixes, so the v9 rule requires the bump. The session-sync messages are not
	// snapshot structs, which is why the digest below did not move.
	// v13 -> v14 BUMPED (issue 9521), and this one DID move the digest above:
	// `ConfigSnapshot.WgSteeredListenPort` is a real, transmitted field. It is the
	// one WireGuard listen port the shim steers, and the helper uses it to refuse
	// writing any OTHER port's kernel-path transport plaintext to that tunnel's
	// wgN TUN, plaintext the kernel would otherwise forward with no zone policy.
	// An old helper ignores the field and keeps writing it, and that IS the
	// defect; a new helper under an old daemon reads 0 and refuses kernel-path
	// transport for every endpoint — the v10/v11 arm, not a STANDS entry. #9521
	// had claimed 13 against v12; #9412 took 13 first, so by the v8 rule this
	// change moves past both numbers.
	// v14 -> v15 BUMPED (issue 9520), and it moved the digest:
	// `ConfigSnapshot.ContentDigest` is transmitted. The helper compares it when an
	// apply reuses its installed generation; an old helper ignores it and keeps
	// admitting that apply content-blind, which IS the defect, so this is the
	// v10/v11 arm again.
	// v15 STANDS (issue 9173), and it moved the digest:
	// `ConfigSnapshot.SYNCookieKeyRing` (`syn_cookie_key_ring`) is transmitted.
	// Unlike #9416 the new helper DOES read it, so the question is #9425's -- is
	// what a MISMATCHED helper enforces acceptable? -- and it was checked rather
	// than taken from the additive-field rule:
	//
	//   - at origin/master `git grep syn_cookie_key_ring -- userspace-dp/src/`
	//     returns ZERO hits and protocol/snapshot.rs carries no
	//     `deny_unknown_fields`, so an old helper ignores the key instead of
	//     failing the parse (`syn_cookie_key_ring_is_secret_and_additive_both_ways_9173`
	//     pins the unknown-field direction);
	//   - what that old helper enforces instead is `syn_cookie_master_key`, which a
	//     new daemon sets to the key of the period the snapshot was built in
	//     (TestSYNCookieRingCarriesTheBaseAndTheAdditionalBase9173). It mints and
	//     validates with a key derived from the new base (the cluster
	//     authentication-key, or a per-daemon-start random secret), not the root
	//     password, so the #9173 defect is fixed for it too. It and a new helper
	//     still disagree on every cookie, in both directions, from the first one.
	//     Every helper that ignores the ring predates #9740, so its cookie MAC
	//     absorbs the 16-bit zone id where a new helper's absorbs the zone's name
	//     tag (syn_cookie_mint_binds_the_zone_tag_twice_and_refuses_a_pre_9740_cookie_9740).
	//     It also keeps its key until its next full snapshot, while a new helper
	//     picks each cookie's key by the cookie's own epoch
	//     (syn_cookie_mixed_version_pair_disagrees_from_the_first_boundary_9173
	//     models that difference alone). So a handshake straddling a failover
	//     between them is refused. The client has already sent its ACK and does not
	//     resend the SYN, so that connection fails and its application must
	//     reconnect: a mismatched deployment failing a straddling handshake
	//     visibly, not a fail-open and not a black hole;
	//   - a NEW helper under an OLD daemon receives no ring and falls back to
	//     `syn_cookie_master_key`: the pre-#9173 key behaviour, with #9740's zone
	//     tag, so it refuses an old peer's cookies the same way.
	//
	// #9740 moved no snapshot field, so neither the digest nor this version moves
	// for it.
	//
	// Both mismatched pairings enforce something acceptable, and the coordinator's
	// acceptance for #9173 requires an older helper to ignore the added field. A
	// bump would instead make both pairings refuse every snapshot.
	// v15 -> v16 BUMPED (issue 9714) against the SAME digest, the v13 shape:
	// `SessionSyncRequest.PeerDelete` crosses the HA session-sync path, and the
	// old behaviour (delete a live local session on a peer's say-so) is the defect
	// it closes. The session-sync messages are not snapshot structs, which is why
	// the digest above did not move.
	// v16 -> v17 BUMPED (issue 9587), and this one DID move the digest above:
	// `ConfigSnapshot.WgSteeredListenPorts` is a real, transmitted field. It is
	// the bounded set of WireGuard listen ports the shim steers, and the helper
	// uses it to decide which control threads may write kernel-path transport
	// plaintext to their wgN TUN. An old helper ignores the field and falls back
	// to the absent singular key, which decodes to 0 and delivers kernel-path
	// transport for NO endpoint — a total loss of kernel-path inbound delivery,
	// transport for every endpoint — the v10/v11 arm, not a STANDS entry.
	// v18 (issue 9637) moved NO snapshot field (dual-outlet behavioral
	// contract), so neither the digest nor this comment block moved for it.
	// v18 -> v19 BUMPED (issue 9874), and this one moved the digest twice over:
	// `SourceNATRuleSnapshot.LenientMatchDropped` is a real, transmitted field,
	// and the typed-config `NATRule.LenientMatchDropped` diagnostic that feeds
	// it is walked via the embedded Config (it is `json:"-"`, so it moves the
	// digest by tag only — the #9246 arm, folded into this bump rather than a
	// separate STANDS entry). The helper fails a marked rule CLOSED (drop +
	// count) instead of installing the catch-all translator an empty match set
	// otherwise reads as. An old helper ignores the marker and keeps installing
	// the catch-all, which IS the defect — the v10/v11 arm, not a STANDS entry.
	// v19 -> v20 BUMPED (issue 9875), and this one DID move the digest above:
	// `FirewallTermSnapshot.FromUnrepresentable` is a real, transmitted field.
	// It is set when the term's `from` carried a match leaf the dataplane does
	// not enforce (term.UnknownFrom, #3307) or a value-bearing leaf written
	// with no operand (term.ValuelessFrom, #8480). An old helper ignores the
	// new key and enforces the SURVIVING match set — byte-identical to a term
	// authored without the leaf — so an accept term over-permits and a
	// discard/reject term over-drops, which IS the defect the marker closes;
	// a new helper under an old daemon reads the key absent (false) and
	// enforces the widened term exactly as before — the pre-fix window, closed
	// on upgrade. Exact equality refuses both pairings — the v10/v11 arm, not
	// a STANDS entry.
	// v20 -> v21 BUMPED (issue 9821), and this one DID move the digest above:
	// `InterfaceSnapshot.is_unit` is a real, transmitted field. It is the
	// structural row identity the helper reads instead of parsing name shape;
	// an old helper parses every row by name and reads a dotted base row as a
	// unit row, which IS the defect the field closes.
	// v21 STANDS (issue 9956 F-032): `Config.QuarantinedRoutingInstances` was
	// added to the typed config, and ConfigSnapshot embeds the whole Config,
	// so it moved this digest for the same reason HasPreference did. Same arm,
	// same answer: it is tagged `json:"-"`, it is a COMPILE-TIME record of the
	// instances the #9622/#3855 passes dropped (with membership, for the Go
	// snapshot builders' sentinel-domain binding), and it is nil in every
	// config with nothing quarantined. Nothing transmits it, so no helper of
	// any vintage can observe it, and bumping the protocol for it would spend
	// the one signal that says the wire really changed.
	// v21 -> v22 BUMPED (issue 9752) against the SAME digest: the
	// installing-table identity crosses the HA session-sync path, and the old
	// behaviour (re-resolve every PBR-steered session in inet.0) is the defect
	// it closes. The session-sync messages are not snapshot structs, which is
	// why the digest above did not move.
	// v23 -> v24 BUMPED (#9955): RouteSnapshot.RulePriority is a real
	// transmitted field added on top of the v23 DHCPv6 relay contract (#9553).
	// An old helper silently retains the one-list prefix-length leak model and
	// cannot fall through a target-table miss. Exact equality refuses the mixed
	// pairing, and the combined v24 snapshot shape requires the refreshed
	// golden.
	// v24 -> v25 STANDS (#10018): RoutingScope is on the lease control wire,
	// not any ConfigSnapshot struct walked by this digest. The shared protocol
	// version still moves so the manager can fence old helpers before lease
	// verbs, while this shape's field set and golden remain unchanged.
	// v25 -> v26 STANDS (#10196): WireGuard changes the meaning of the existing
	// transport_table value; the ConfigSnapshot field set and this shape golden
	// remain unchanged, but old helpers must be fenced before they install it.
	// v26 -> v27 BUMPED (#9522): the ConfigSnapshot field set and this shape
	// golden remain unchanged, but `learned_route_import_capped` changed
	// disposition meaning. A v26 helper still delegates capped NoRoute frames;
	// v27 adjudicates and denies them. The protocol version must move even
	// without a snapshot-shape change so exact equality refuses that pairing.
	// v27 -> v28 BUMPED (#9506 S5): permit_epoch and queue_epochs are real
	// transmitted authority fields; an old helper would use stale q0 ownership.
	// v28 -> v29 BUMPED (#9506 P-MECH): IPsec tunnel-row identity carries
	// the D14 authoritative stn/if_id/logical_ifindex fence.
	// v29 -> v30 BUMPED (#10485): the capture-generation stamp paired with
	// tunnel rows rejects same-key stale NFQUEUE identity.
	// v30 -> v31 BUMPED (#10510): zone_set_validated authenticates the
	// collision-free zone identity set before removed-zone purge. The re-pinned
	// golden additionally fences the #10511 ancestry/rebind/extensive fields.
	// v30 -> v31 STANDS (#10512): the helper-first session verbs (epoch/
	// idempotency identities, policy READ matches, mirror counts) ride the
	// session-sync control wire, not any ConfigSnapshot struct walked by this
	// digest. The shared protocol version still moves so the manager can fence
	// old helpers before the new verbs, while this shape's field set and
	// golden remain unchanged.
	// v31 -> v32 BUMPED (#10683): bind-less VPN selector pairs are published
	// independently of SA/capture state, and an old helper would ignore the
	// rows and keep forwarding matching cleartext through AF_XDP.
	// v32 -> v33 BUMPED (#10702): the snapshot fields and shape digest stay the
	// same, but the refusal-kind interpretation changes, so the version moves to
	// prevent a v32 manager from mistaking dead workers for retained state.
	// v33 -> v34 BUMPED (#10703): TCP no-syn-check selectors become authoritative
	// over transit session-miss admission; a v33 helper would ignore the opt-out
	// and keep black-holing configured mid-stream TCP.
	// v34 -> v35 BUMPED (#10827 follow-up): `WebManagementConfig.TLSCertificate`
	// / `TLSPrivateKey` ride the snapshot wire (siblings untagged, and the
	// 7484 spelling gate keys comparability off struct tags, so `json:"-"`
	// is not available for leaves whose values matter). A v34 helper ignores
	// them, benign today, but the shape moved and the version must agree
	// with it; exact equality refuses mixed pairings rather than letting a
	// future helper-side consumer silently misread one.
	// v35 STANDS (#11060): Config.QuarantinedRIMemberDeviceConflicts and
	// Config.QuarantinedRIMemberPrimaryClaims are tagged `json:"-"` and carry
	// compile-time conflict/ownership evidence only; neither enters ConfigSnapshot
	// JSON. The reflection digest moves, but the transmitted field set does not.
	// v35 -> v36 BUMPED (#11064): ICMP type/code terms now travel on source-NAT
	// applications. Without the version gate, an older helper would ignore the
	// nested fields and widen the typed match; exact equality rejects v35
	// before applying instead.
	// v36 -> v37 BUMPED (#11402): RouteSnapshot.NextHopWeights preserves Linux
	// multipath member weights. A v36 helper ignores them and keeps uniform
	// ECMP for unequal routes, so mixed versions must be refused.
	// v37 -> v38 BUMPED (#11411): RouteSnapshot.MTU carries Linux RTAX_MTU.
	// A v37 helper ignores it and forwards oversized DF packets.
	// v38 -> v39 BUMPED (#11434): InterfaceSnapshot.NativeVLANID selects the
	// configured logical unit for VID-0 ingress; a v38 helper attributes those
	// frames to the parent / unit-0 instead.
	// v39 -> v40 BUMPED (#11404): InterfaceSnapshot.LinkUp carries kernel
	// admin/oper liveness for interface-only ECMP egress. A v39 helper ignores
	// it, keeping the known-down path this field closes.
	// v40 -> v41 BUMPED (#11420): ConfigSnapshot.ForwardingTables identifies
	// FI tables so Rust can authorize qualified gateways and, after #12036,
	// interface-only members to use default-domain egress without permitting
	// ordinary foreign-VRF scope.
	// v41 -> v42 BUMPED (#11503): ProcessStatus adds two status-wire cause
	// counters; this golden digest stays unchanged because ProcessStatus is
	// outside the ConfigSnapshot shape walk.
	// v42 -> v43 BUMPED (#11463): InterfaceSnapshot.AdminDisabled excludes
	// disabled route members from the userspace FIB.
	// v43 -> v44 BUMPED (#11423): TunnelEndpointSnapshot.LinkUp carries
	// keepalive-driven tunnel liveness; an old helper would keep down ECMP
	// members live. The shape digest therefore moves with the contract.
	// v44 STANDS (#11387): BridgeDomainConfig.Members and
	// InterfaceUnit.FamilyInet are compiler-only (`json:"-"`), so the helper's
	// ConfigSnapshot JSON wire is unchanged. This reflection digest sees these
	// Go-only fields, so refresh it without a bump.
	// v44 STANDS (#11782): ConfigSnapshot.Config's recursive shape walk also
	// sees RoutingInstanceConfig.GenerateRoutes, RibGroups,
	// ForwardingTableExport, and ForwardingTableExports. Rust keeps `config`
	// as opaque serde_json::Value and has no consumer for these retained values,
	// so they move this Go digest without changing helper-consumed behavior.
	// The clean base already had window drift: its digest was e138f7… rather
	// than the old 5f4e… pin. Fold that pre-existing drift into this v45 golden.
	// v45 STANDS (#12288): Policy.MalformedZonePairShapes is compiler-only
	// source-shape provenance (`json:"-"`) on the synthetic malformed-zone-pair
	// carrier. ConfigSnapshot embeds Config, so this walk sees the field under
	// both global and hierarchical policy collections even though the field is
	// absent from ConfigSnapshot JSON. The changed rejection-reason string is
	// diagnostic-only; Rust has no consumer for it, so no helper-visible
	// behavior or snapshot wire shape changes.
	// Master already had independent shape drift (golden b579834b, master
	// 6daa3234), tracked by #12509. Fold that drift and this field into the v45
	// golden below; do not blame the digest change solely on the base.
	// v45 STANDS (#12185): BGPNeighbor.CrossFamilyInet is compiler-only
	// state (`json:"-"`) used by the Go FRR renderer to suppress default AF
	// activation for an IPv6 peer. ConfigSnapshot embeds Config, so this
	// reflection walk sees it even though it is absent from the snapshot JSON.
	// Rust keeps `config` as an opaque serde_json::Value and has no consumer
	// for this field (grep userspace-dp/src returns no CrossFamilyInet use).
	// No helper-visible behavior or wire shape changes; ProtocolVersion stays
	// at 45. This is the same v45 STANDS arm used for #12288.
	// v45 STANDS (#12217): SecurityConfig.UnknownPoliciesChildren is a
	// compile-time diagnostic (`json:"-"`, the #9246 MalformedZonePairs
	// precedent) naming unknown direct children of `security policies` (and, since
	// #12629, qualified misnested contexts such as from-zone "A" to-zone
	// "B" polcy),
	// and Policy.UnknownSecurityPoliciesChildren (`json:"-"`, the F1
	// carrier cause) carries those names on the synthetic poison carrier.
	// ConfigSnapshot embeds Config, so this reflection walk sees the
	// SecurityConfig field plus the Policy field under both global and
	// hierarchical policy collections although all are absent from
	// snapshot JSON; Rust keeps `config` opaque and has no consumer.
	// Measured delta vs the af02ee89 base is exactly these three
	// `json:"-"` lines. No helper-visible wire change; ProtocolVersion
	// stays at 45.
	// v45 STANDS (#12247): Config.ZoneQuarantineNames is compile-time
	// metadata (`json:"-"`): the main/node0/node1 zone-name set that Go-side
	// runtime quarantine decides over. ConfigSnapshot embeds Config, so this
	// walk sees it although it is absent from snapshot JSON, and the zones the
	// helper receives are already quarantined in Go. Measured delta vs the
	// 51ace11d0 base is exactly that one `json:"-"` line; Rust has no consumer.
	// No helper-visible wire change; ProtocolVersion stays at 45.
	// v45 STANDS (#12509): the b579834b -> 6daa3234 base drift folded into the
	// v45 golden above is eight added reflection-walk lines from two landing
	// commits, all `json:"-"` compiler metadata invisible to every helper:
	// `AddressBook.CollidingNames` and `ApplicationsConfig.CollidingNames`
	// (#12049, b729ad2fa) record tolerant name-collision evidence the policy
	// compiler must refuse to resolve, and `BGPNeighbor.UnsupportedInetSAFI` /
	// `UnsupportedInet6SAFI` (#11815, 7fea9a427) record unsupported-SAFI
	// evidence that gates FRR activation. ConfigSnapshot embeds Config, so the
	// walk sees each field (the SAFI pair under Config, RoutingInstances, and
	// QuarantinedRoutingInstances alike); none is serialized, Rust models
	// `config` as opaque serde_json::Value with no consumer for these names,
	// and bumping for them would spend the one signal that says the wire
	// really changed. Proved by dumping the sorted walk at the b579834b pin
	// (3975d29d2) and the pre-#12288 base (056616954): the 6daa3234 digest
	// reproduces exactly, and the diff is exactly these eight lines.
	// v44 -> v45 BUMPED (#11812): single-rate PolicerSnapshot adds optional
	// marking-action and logical-interface-policer JSON fields. The keys are
	// omitted by default and the current Rust runtime ignores them; warnings
	// identify the retention-only behavior, while this version pins the shape.
	// v45 -> v46 BUMPED (#9506): ConfigSnapshot.PMechInventory carries the
	// main-table route inventory and per-tunnel P-MECH rows, and
	// ConfigSnapshot.RouteTableIdentities transmits the route-table name to
	// (domain, table) authority used by D14. Both are helper-consumed wire
	// fields; the golden is the digest measured on the v46 tree.
	// v46 STANDS (#12756): `AddressBook.UnknownBookEntries` was added by
	// #12622 (26d7cb86e) to the typed config, and ConfigSnapshot embeds the
	// whole Config, so it moved this digest. Same arm as #9246/#9956: it is
	// tagged `json:"-"`, it is COMPILE-TIME metadata recording unsupported
	// direct address-book children so strict compilation can reject them
	// and tolerant loads can warn, quarantine zone-local references, and
	// unbind the zone -- all decided Go-side before any snapshot is built.
	// Measured, not argued: dumping the sorted reflection walk at
	// 26d7cb86e^ and at HEAD differs by exactly three lines (the field
	// itself, tagged "-", plus its element type's Keyword/Names, which are
	// reachable only through the excluded field), the parent walk hashes
	// to the previous golden c2ea3156, and the HEAD walk hashes to the new
	// golden below. The element type's untagged fields never transmit on
	// their own. Rust models `config` as one opaque serde_json::Value
	// (userspace-dp/src/protocol/snapshot.rs:798), names no field inside
	// it, and `grep -rn UnknownBookEntries userspace-dp/src/` returns zero
	// hits; every consumer is in pkg/config. Nothing transmits the field,
	// so no helper of any vintage can observe it, and bumping for it
	// would spend the one signal that says the wire really changed.
	// ProtocolVersion stays at 46.
	// v46 STANDS (#12938): `SecurityConfig.EnforcementPoliciesChildren` and
	// `SecurityConfig.EnforcementPoliciesContent` were added by #12819
	// (56051932c) to the typed config, and ConfigSnapshot embeds the whole
	// Config, so they moved this digest. Same arm as #9246/#12217: both are
	// tagged `json:"-"`, they are COMPILE-TIME DIAGNOSTICS retaining the
	// policy-context children whose opaque subtree matched no known
	// non-enforcement grammar and the corresponding rejected content shape,
	// so strict compilation can reject them and tolerant loads can warn and
	// quarantine -- all decided Go-side before any snapshot is built.
	// Measured, not argued: dumping the sorted reflection walk at
	// 56051932c^ and at 56051932c differs by exactly two lines (the two
	// fields themselves, both tagged "-", with no reachable element fields),
	// the parent walk hashes to the previous golden c31d169a, and the HEAD
	// walk hashes to the new golden below.
	// Rust models `config` as one opaque serde_json.Value and does not read
	// these compile-time diagnostics, so they do not change the config snapshot
	// contract. ProtocolVersion 48 was instead used for persistent-lease
	// permissions carried on control/HA records. Version 49 adds the GRE
	// endpoint's clear_dont_fragment_bit setting to the snapshot shape.
	// Version 50 (#14322) carries EgressScope on the lease records — a
	// control-wire change, not a snapshot-shape change, so the golden below
	// is unchanged.
	// Version 51 (#14962) adds NAT64RuleSnapshot pool_unusable /
	// pool_unusable_reason to the snapshot shape; the golden below moves.
	// Version 52 (#14947) adds DestinationNATRuleSnapshot
	// lenient_match_dropped; the golden below moves.
	// Version 53 (#15113) adds MirrorConfigSnapshot ingress_vlan_id +
	// unit_scoped; the golden below moves.
	// Version 54 (#15155) adds InterfaceAddressSnapshot.primary; the
	// golden below moves.
	// Version 55 (#15283) adds NAT64RuleSnapshot port_low/port_high. It is
	// a field of an EXISTING walked struct (unlike the NAT64 fields added
	// at v51 before NAT64RuleSnapshot joined the walk), so the golden
	// below moves.
	// Version 61 (#15707): ConfigSnapshot carries
	// no_ipv6_reject_zero_hop_limit. The v60 pin/golden were left
	// stale by that bump and were corrected to 61 by #15935; the
	// protocol has since moved on (below).
	// Version 62 (#15930) adds NAT64RuleSnapshot source_constrained. It
	// is a field of an EXISTING walked struct, so the golden below moves.
	// Version 63 (#15932) adds NAT64RuleSnapshot from_zones; the
	// golden moves.
	// Version 64 (#16049) adds NAT64RuleSnapshot
	// from_routing_instances; the golden moves.
	// Version 65 (#16059) adds InterfaceSnapshot TunnelMode; it is a
	// field of an EXISTING walked struct, so the golden below moves.
	// Version 66 (#16063, after #16049 took 64 and #16059 took 65) adds
	// MirrorConfigSnapshot ingress_unit; the golden moves.
	// v66 STANDS (#16140): FirewallFilterTerm.Action and
	// FirewallFilterTerm.TerminalActions were retyped from string /
	// []string to the string-underlying FilterAction / []FilterAction
	// enum (NextTerm stays bool). Measured, not argued: this digest
	// does NOT move — the depth-4 walk reaches Config.Firewall (depth
	// 2 via ConfigSnapshot.Config) but FirewallFilterTerm sits below
	// the cutoff, so no walked line names the retyped fields, and the
	// pre/post digests are identical (f08c7403…). The serialized JSON
	// is likewise byte-identical: FilterAction marshals as the same
	// "accept"/"reject"/"discard"/"" tokens, and the userspace
	// snapshot boundary converts with string(term.Action) into the
	// unchanged FirewallTermSnapshot.Action string field. Rust models
	// config as opaque serde_json::Value and reads only that snapshot
	// field, so no helper of any vintage can observe the retype.
	// Marshal-diff vs the pre-change snapshot bytes is pinned by
	// TestFilterActionEnumMarshalDiff16140. No golden regen and no
	// ProtocolVersion bump: bumping for a wire-invisible retype would
	// spend the one signal that says the wire really changed.
	// Version 66 STANDS (#16142): AppCatalogEntrySnapshot.AppID changes its Go
	// type from uint16 to config.AssignedAppID (underlying uint16, same
	// `json:"app_id"` tag). The serialized JSON number is byte-identical
	// (pinned by TestAssignedAppIDJSONParity_16142 and
	// TestAppCatalogSnapshotJSONRoundTrip_M5), so no helper of any vintage
	// can observe the change; the reflection walk records the Go type
	// string, so only this golden moves. No ProtocolVersion bump.
	// v66 STANDS (master drift folded on rebase): #16146 retyped
	// Config.LenientNATUndefinedZoneRuleSets from map[string]bool to
	// map[NATRuleSetRef]bool (`json:"-"`, compile-time only). The
	// reflection walk reaches it under ConfigSnapshot.Config, moving
	// this Go digest, but the field never serializes and no helper can
	// observe it; the c3001a08… digest below therefore includes both
	// that drift and the #16142 AppID retype, still at ProtocolVersion 66.
	// Version 68 (#16056): SnapshotSummary interface_count/zone_count
	// now count the built sections and the helper refuses a mismatch;
	// no new wire field, so the golden below is unchanged in shape but
	// the version pin moves with ProtocolVersion.
	// v70 STANDS (#16077): Config.UnimplementedAAALeaves is compile-time
	// only (`json:"-"`). ConfigSnapshot embeds Config, so this reflection walk
	// sees the field, but it is absent from ConfigSnapshot JSON and Rust
	// keeps `config` as an opaque serde_json.Value with no consumer.
	// No helper of any vintage can observe the change, so ProtocolVersion
	// stays and only this golden moves.
	// The pre-change master digest was already drifted (base 29de2603… at
	// ProtocolVersion 70 while this pin still said 68/cf98a6a8…); this entry
	// folds that pre-existing drift with #16077's field into the
	// v70 golden.
	// v70 STANDS (#16141): CoS LossPriority fields (six CoS entries plus
	// FirewallFilterTerm), CoSScheduler.Priority (SchedulerPriority),
	// and TunnelConfig.Mode (TunnelMode) were retyped from string to
	// string-underlying types with consts. Measured: the post-change
	// digest and golden are IDENTICAL to pre-change (the snapshot
	// boundary converts with string(...) into the unchanged string
	// snapshot fields, and Config-embedded CoS/tunnel structs sit at
	// or below the depth the walk names with the same type spelling
	// only where it already did — verified by the shape test passing
	// unmodified). The serialized JSON is byte-identical: the typed
	// values marshal as the same "low"/"high"/"gre"/"" tokens
	// (pinned by TestCoSTunnelTypedMarshalDiff16141), and Rust models
	// config as opaque serde_json::Value. No helper of any vintage
	// can observe the retype, so no golden regen and no
	// ProtocolVersion bump.
	// v72 (#16581): FlowSnapshot carries tcp_fin_invalidate_session;
	// a v71 helper ignores it and holds FIN-closed sessions for the
	// closing/TIME_WAIT window (the defect). Golden regenerated.
	// v73 (#16614) and v74 (#16841) change helper-visible semantics
	// without adding snapshot fields. v75 (#16877) changes the idle-lease
	// control wire but not the snapshot shape; the protocol pin still moves.
	// v76 (#17684) changes RulePriority semantics only; the shape is stable.
	// v77 (#17099) adds typed pool identity to lease records; the protocol
	// pin moves. #17247 removes `Config.LenientNATUndefinedScopeRuleSets`,
	// a compile-time-only `json:"-"` field. The pre-exemption walk counted its
	// line, but the post-exemption walk skips ConfigSnapshot.Config entirely, so
	// the removal contributes zero lines and leaves the current digest unchanged.
	// v77 BASELINE RECONCILIATION (#18326, not a wire bump): ProtocolVersion
	// was already 77 (#17099), while this shape pin/golden remained at 76.
	// Reconciliation includes #17229's removal of UserspaceMapPins.DnatTable
	// and DnatTableV6, and #18148's widening of PolicySessionRebind ingress
	// and egress zones from uint16 to uint32. Both are intentional changes
	// already represented by v77; ProtocolVersion does not move here.
	// The digest also sees #17237's embedding of config.RFC2136Endpoint into
	// DHCPDynamicDNSConfig: the Go walk now records the embedded endpoint
	// instead of its leaves, but JSON embedding preserves the same flattened
	// keys, so this is digest-only and not another helper-visible change.
	// See docs/log/18326.md for the baseline comparison and disposition.
	// v77 SCOPE RECONCILIATION (#17244; no protocol bump): the digest keeps the
	// ConfigSnapshot.Config field declaration but stops descending into its Go
	// Config subtree. Rust reads this field as opaque serde_json::Value, so
	// config-type layout changes are not helper-parsed shape changes. The
	// config_snapshot_config_stays_opaque_to_helper17244 Rust cell pins that
	// boundary. Re-pinned on the #18326 v77 baseline; ProtocolVersion remains 77.
	// Digest: 9f1e98f40a45a87f20988483f6106cffdb45704d479f3f6b98830a159d5db341.
	// v77 STANDS (#18728): FirewallFilterSnapshot.ImplicitDiscard is
	// in-process show-surface metadata tagged `json:"-"`: it marks a filter
	// whose Terms end in the synthetic implicit-discard term. Nothing
	// serializes it, so the helper-parsed `filters` wire is unchanged; the
	// synthetic term itself is an ordinary FirewallTermSnapshot VALUE, which
	// every helper of this protocol already parses. The walk records the `-`
	// tag, so the digest moves by exactly that one line (measured against the
	// 3966cff11f base, which passes with 9f1e98f4...). ProtocolVersion stays
	// at 77. Digest: 3efa3788059188e138eae337a69e433f4116b0029f286d7dd1270daa4ccfaf68.
	// v77 -> v78 (#19465, rebased onto #19489 1d04ce1a02): NAT64RuleSnapshot
	// gains pool_name so the helper exports NAT64 PortAllocator occupancy and
	// exhaustion snapshots keyed by pool name in ProcessStatus.SourceNATPools,
	// and FabricSnapshot carries PeerMACPinned (#19489). ProtocolVersion and
	// golden move together.
	// Digest: 8d85ed52c28bfb6f049ad1c07e690648ba2b41e185dd5ac071fc8bfea74e7e68.
	// v78 -> v79 (#19447): FirewallFilterSnapshot carries origin_family so
	// dual-compiled `firewall family any filter` arms share one policer
	// bucket under scope family "any". ProtocolVersion and golden move
	// together.
	// Digest: a2598a2676e642ecea4974d1b707acf4a6543314c0c3464a2251fcfb0bffcd33.
	// v79 STANDS (#19425): SourceNATRuleSnapshot.RuleSet is in-process Go
	// metadata tagged `json:"-"`: it qualifies source-NAT overlap quarantine
	// and AppliedNATSnapshotVerdicts by (rule-set, rule) so distinct rule-sets
	// sharing a bare rule name do not cross-quarantine. Nothing serializes it,
	// so the helper-parsed `source_nat` wire is byte-identical (Rust consumes
	// each row's own `pool_unusable` independently). The walk records the `-`
	// tag, moving the digest by that single line (same STANDS arm as #18728).
	// ProtocolVersion stays at 79.
	// Digest: 954da79e32d698c704adb56440416b0f60d9dc3113df05e539dd5f0b31b00dc8.
	// v79 -> v80 (#19349): ConfigSnapshot adds authorized-clear markers
	// `clear_zones` (`ClearZones`) and `clear_interfaces` (`ClearInterfaces`),
	// mirroring #15937's `clear_policies` with Go `omitempty` and Rust
	// `#[serde(default, skip_serializing_if = bool_is_false)]`. Because #16056's
	// empty-over-nonempty zone/interface gate has been active since v68, a v79
	// helper would ignore `clear_zones`/`clear_interfaces` and refuse zone-less
	// commits and commit-confirmed rollbacks forever — the exact defect #19349
	// fixes — so ProtocolVersion and golden move together (79 -> 80).
	// Digest: 7c4d3998c1bd61a472b91b6fb9543630b270ccb5025d629d49cfca80dd6275c5.
	// v80 -> v81 (#19317): FlowSnapshot adds `default_source_session_limit`
	// (`DefaultSourceSessionLimit`) and `default_source_session_limit_disable`
	// (`DefaultSourceSessionLimitDisable`), and ScreenProfileSnapshot adds
	// `session_limit_src_unlimited` (`SessionLimitSrcUnlimited`). A v80 helper
	// ignores these fields and keeps enforcing the un-disableable 4096 default
	// quota under configured session-limit, so ProtocolVersion and golden move
	// together (80 -> 81).
	// Digest: 069d2ee9f418b271fb803448da9def27b21c6ef83f1e689418d79adf4b9dd038.
	// v81 -> v82 (#18603): UserspaceMapPins adds `ctrl_gen` (`CtrlGen`) for
	// the helper-only `userspace_ctrl_gen` map; Go no longer writes
	// `userspace_ctrl.{config_generation,fib_generation}` and the #18560 grant
	// is removed. Exact equality fences v81 so mixed pairs never leave
	// `userspace_ctrl_gen` at 0/0. ProtocolVersion and golden move together
	// (81 -> 82).
	// Digest: d66c04ed98178ac47bde4134b2dcea81674910b6db29609fbfc02fb68bba337f.
	// v82 -> v83 (#19585): FirewallTermSnapshot adds `packet_lengths` and
	// `packet_length_unrepresentable` for `from packet-length` matching, and
	// PolicerSnapshot adds `pps_limit` and `burst_packets` (and Rust now reads
	// `then_action`) for per-packet (PPS) filter policers and DSCP remarking.
	// A v82 helper ignores packet_lengths (widening a discard/reject term to
	// match all packet lengths) and ignores pps_limit/burst_packets (failing a
	// PPS policer closed as 0-rate), so ProtocolVersion and golden move
	// together (82 -> 83).
	// Digest: 8dbb728e30322026e71a181591fd01e9ca511f0a11bb6236b85eb74b3f8a1be5.
	// v83 -> v84 (#19584): ConfigSnapshot adds `geoip` (GeoIPTableSnapshot),
	// PolicyRuleSnapshot adds source/destination country & ASN + exclusion
	// fields, and FirewallTermSnapshot adds source/destination country & ASN +
	// -except fields. Exact equality fences v83 so an older helper cannot
	// silently ignore GeoIP policy/filter constraints and fail open.
	// Digest: acfc77f9da22b0cbb635c9812e7bce46e64bf12fc684db3e6767c39fd97630f0.
	//
	// v84 -> v85 (#19577): native MPLS label switching adds InterfaceSnapshot.FamilyMPLS,
	// ConfigSnapshot.MPLS (MplsConfigSnapshot with LFIB + prefix-bound imposition routes),
	// and ProcessStatus.MPLS.
	//
	// v85 -> v86 (#19583): ConfigSnapshot adds `dpi_config` (`DPIConfig`) and
	// PolicyRuleSnapshot / FirewallTermSnapshot add `dynamic_applications`,
	// `application_categories`, `cos_forwarding_class`, `pbr_routing_instance`.
	// Exact equality fences v85 helpers that would ignore dynamic-application
	// policy criteria. ProtocolVersion and golden move together (85 -> 86).
	//
	// v86 -> v87 (#19575): ConfigSnapshot adds `bridge_domains`
	// (`BridgeDomains`) and `l2_filters` (`L2Filters`) for native userspace L2
	// switching, bridge domains, stateless L2 ACLs, and userspace IRB/BVI. A
	// v86 helper ignores both fields and drops all bridged/BVI traffic instead
	// of switching or terminating it in userspace, so ProtocolVersion and
	// golden move together (86 -> 87).
	//
	// v87 -> v88 (#19581): SourceNATRuleSnapshot adds pool_exclude_addresses,
	// pool_routing_instance, port_overloading_factor, and dynamic PBA params.
	//
	// v88 -> v89 (#19587): InterfaceSnapshot adds inner_vlan_id, outer_tpid,
	// peer_ifindex, peer_interface; TunnelEndpointSnapshot adds sequence_numbers.
	//
	// v89 -> v90 (#19576): BridgeDomainSnapshot adds `vxlan`
	// (`BridgeVxlanSnapshot`) for RFC 7348 VXLAN overlay encap/decap, PMTU,
	// and live BGP EVPN FDB control-plane sync (`evpn_domains`, `vxlan_vteps`,
	// `evpn_entries`, `vxlan_stats`). A v89 helper ignores `bridge_domains[].vxlan`
	// and drops overlay traffic, so ProtocolVersion and golden move together
	// (89 -> 90).
	// v90 -> v91 (#19734): SourceNATRuleSnapshot.RuleSet serialized as `rule_set,omitempty`.
	// v91 -> v92 (#20011): ConfigSnapshot.PCPListenPort serialized as `pcp_listen_port,omitempty`.
	// v92 -> v93 (#20932, #20933, #20934): InterfaceSnapshot adds `lag_parent`,
	// `vrrp_virtual_macs`, `vrrp_no_accept_ips`; BridgeDomainSnapshot adds `vrrp_groups`.
	snapshotShapeVersion8892 = 93
)

func TestSnapshotShapeIsPinnedToProtocolVersion8892(t *testing.T) {
	got, fields := shapeDigest8892(t)
	// LIVENESS: a digest over an empty field set would be stable and would
	// assert nothing. RoutingDomain in particular must be in the walk, since it
	// is the field whose silent addition this cell exists to catch.
	if fields < 50 {
		t.Fatalf("shape walk collected only %d fields — it is not reaching the snapshot structs, "+
			"so the digest below is stable for the wrong reason", fields)
	}
	if !strings.Contains(strings.Join(func() []string {
		var out []string
		rt := reflect.TypeOf(InterfaceSnapshot{})
		for i := 0; i < rt.NumField(); i++ {
			out = append(out, rt.Field(i).Name)
		}
		return out
	}(), ","), "RoutingDomain") {
		t.Fatal("InterfaceSnapshot no longer carries RoutingDomain — this cell was written to " +
			"guard that field's wire contract and can no longer see it")
	}

	if ProtocolVersion != snapshotShapeVersion8892 {
		t.Fatalf("ProtocolVersion is %d but this cell's golden was recorded at %d. "+
			"Update snapshotShapeVersion8892 AND snapshotShapeGolden8892 together, "+
			"in the commit that changes the wire", ProtocolVersion, snapshotShapeVersion8892)
	}
	if got != snapshotShapeGolden8892 {
		t.Errorf("the config-snapshot WIRE SHAPE changed while ProtocolVersion stayed at %d.\n"+
			"  want digest %s\n  got  digest %s\n"+
			"A helper built before this change advertises the same version, passes the "+
			"exact-equality gate, and reads the rows differently. That is #8892: routing_domain "+
			"was added at v8 with no bump, so an old helper resolved every interface to domain 0 "+
			"and reverted #7160's cross-tenant isolation.\n"+
			"Bump ProtocolVersion (and CONFIG_SNAPSHOT_PROTOCOL_VERSION in "+
			"userspace-dp/src/protocol/control.rs) and update both constants here.",
			ProtocolVersion, snapshotShapeGolden8892, got)
	}
}

func TestRouteMTUWireField11411(t *testing.T) {
	field, ok := reflect.TypeOf(RouteSnapshot{}).FieldByName("MTU")
	if !ok {
		t.Fatal("RouteSnapshot is missing the selected-route MTU")
	}
	if field.Type.Kind() != reflect.Int || field.Tag.Get("json") != "mtu,omitempty" {
		t.Fatalf("RouteSnapshot.MTU wire field = %s %q, want int json:mtu,omitempty",
			field.Type, field.Tag.Get("json"))
	}

	wire, err := json.Marshal(RouteSnapshot{MTU: 1400})
	if err != nil {
		t.Fatalf("marshal route with MTU: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatalf("unmarshal route wire: %v", err)
	}
	if string(decoded["mtu"]) != "1400" {
		t.Fatalf("serialized route MTU = %s, want 1400", decoded["mtu"])
	}
	wire, err = json.Marshal(RouteSnapshot{})
	if err != nil {
		t.Fatalf("marshal route without MTU: %v", err)
	}
	decoded = nil
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatalf("unmarshal default route wire: %v", err)
	}
	if _, present := decoded["mtu"]; present {
		t.Fatalf("zero route MTU should be omitted from the wire: %s", wire)
	}
}
